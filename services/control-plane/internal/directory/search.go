package directory

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/age"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servertag"
	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
	"golang.org/x/text/unicode/norm"
)

type searchParams struct {
	tsQuery    string
	emptyQuery bool
	tags       []string
	language   string
	adultsOnly *bool
	nsfw       string
	hasTag     *bool
	serverTag  string
	sort       string
	cursor     *Cursor
	limit      int
}

type rawSearchRow struct {
	listing PublicServerListing
	rawTag  servertag.RawTag
	nextCur Cursor
}

// SearchServers handles GET /api/v1/directory/servers.
// It performs deterministic, non-curated search and filtering with a strict
// fail-closed NSFW boundary and downgrade-safe server tag resolution.
func (h *Handler) SearchServers(c *gin.Context) {
	userID := c.GetString("user_id")
	params, err := parseSearchParams(c)
	if err != nil {
		writeValidationOrBadRequest(c, err)
		return
	}

	if params.emptyQuery {
		c.JSON(http.StatusOK, gin.H{"servers": []PublicServerListing{}, "next_cursor": nil})
		return
	}

	ctx := c.Request.Context()
	nsfwMode, earlyEmpty, err := h.resolveEffectiveNSFWMode(ctx, userID, params.nsfw)
	if err != nil {
		h.log.Error("Directory NSFW eligibility check failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to search directory"})
		return
	}
	if earlyEmpty {
		c.JSON(http.StatusOK, gin.H{"servers": []PublicServerListing{}, "next_cursor": nil})
		return
	}
	params.nsfw = nsfwMode

	results, nextCursor, err := h.executeDirectorySearch(ctx, params)
	if err != nil {
		h.log.Error("Directory search failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to search directory"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"servers":     results,
		"next_cursor": nextCursor,
	})
}

func (h *Handler) resolveEffectiveNSFWMode(ctx context.Context, userID, requested string) (mode string, empty bool, err error) {
	if requested == NSFWFilterExclude {
		return NSFWFilterExclude, false, nil
	}
	canAccess, err := age.CanAccessNSFW(ctx, h.db, userID)
	if err != nil {
		return "", false, err
	}
	if canAccess {
		return requested, false, nil
	}
	if requested == NSFWFilterOnly {
		return NSFWFilterOnly, true, nil
	}
	return NSFWFilterExclude, false, nil
}

func (h *Handler) executeDirectorySearch(ctx context.Context, params searchParams) ([]PublicServerListing, *string, error) {
	needsTagPostFilter := (params.hasTag != nil) || params.serverTag != ""
	maxIterations := 1
	if needsTagPostFilter {
		maxIterations = 5
	}

	collected := make([]PublicServerListing, 0, params.limit)
	cur := params.cursor
	var lastFetchedCursor *Cursor
	hasMoreDB := false

	for iter := 0; iter < maxIterations && len(collected) < params.limit; iter++ {
		rows, more, err := h.fetchSearchPage(ctx, params, cur)
		if err != nil {
			return nil, nil, err
		}
		hasMoreDB = more
		if len(rows) == 0 {
			break
		}

		filtered, stoppedMidPage := h.hydrateAndFilterPage(ctx, rows, params, params.limit-len(collected))
		collected = append(collected, filtered...)

		if stoppedMidPage {
			// Filled limit mid-page; cursor points to last emitted item.
			last := collected[len(collected)-1]
			c := buildCursorFromListing(params.sort, last)
			lastFetchedCursor = &c
			hasMoreDB = true
			break
		}

		c := rows[len(rows)-1].nextCur
		if len(collected) == params.limit {
			c = buildCursorFromListing(params.sort, collected[len(collected)-1])
		}
		cur = &c
		lastFetchedCursor = &c
		if !more {
			break
		}
	}

	var nextCursorStr *string
	if hasMoreDB && lastFetchedCursor != nil && len(collected) > 0 {
		enc, err := EncodeCursor(*lastFetchedCursor)
		if err != nil {
			return nil, nil, err
		}
		nextCursorStr = &enc
	}
	return collected, nextCursorStr, nil
}

func (h *Handler) fetchSearchPage(ctx context.Context, params searchParams, cur *Cursor) ([]rawSearchRow, bool, error) {
	query, args := buildSearchSQL(params, cur)
	rows, err := h.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]rawSearchRow, 0, params.limit+1)
	for rows.Next() {
		var r rawSearchRow
		var tags, keywords pq.StringArray
		var tagText, tagIcon, tagColor sql.NullString
		var listedAt time.Time
		if err := rows.Scan(
			&r.listing.ServerID,
			&r.listing.Name,
			&r.listing.Description,
			&r.listing.IconURL,
			&r.listing.BannerURL,
			&r.listing.PrimaryLanguage,
			&tags,
			&keywords,
			&r.listing.IsAdultsOnly,
			&r.listing.IsNSFW,
			&r.listing.AutoNSFW,
			&r.listing.EffectiveNSFW,
			&r.listing.MemberCount,
			&r.listing.InviteCode,
			&listedAt,
			&tagText,
			&tagIcon,
			&tagColor,
		); err != nil {
			return nil, false, err
		}
		r.listing.Tags = []string(tags)
		r.listing.Keywords = []string(keywords)
		r.listing.ListedAt = listedAt
		r.rawTag = servertag.RawTag{
			ServerID: r.listing.ServerID,
			Text:     tagText,
			Icon:     tagIcon,
			Color:    tagColor,
		}
		r.nextCur = buildCursorFromListing(params.sort, r.listing)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}

	hasMore := len(out) > params.limit
	if hasMore {
		out = out[:params.limit]
	}
	return out, hasMore, nil
}

func (h *Handler) hydrateAndFilterPage(
	ctx context.Context,
	rows []rawSearchRow,
	params searchParams,
	remaining int,
) (out []PublicServerListing, stoppedMidPage bool) {
	tiers := h.resolveTiersMap(ctx, rows)
	out = make([]PublicServerListing, 0, min(len(rows), remaining))

	for i, r := range rows {
		tier := tiers[r.listing.ServerID]
		if tier == "" {
			tier = entitlements.TierGroundspeed
		}
		r.listing.ServerTier = tier
		r.listing.ServerTag = servertag.FilterForTier(tier, r.rawTag)

		if !matchesLiveTagFilter(r.listing.ServerTag, params.hasTag, params.serverTag) {
			continue
		}
		out = append(out, r.listing)
		if len(out) == remaining {
			return out, i < len(rows)-1
		}
	}
	return out, false
}

func (h *Handler) resolveTiersMap(ctx context.Context, rows []rawSearchRow) map[string]string {
	if h.serverTiers == nil || len(rows) == 0 {
		return map[string]string{}
	}
	ids := make([]string, len(rows))
	for i, r := range rows {
		ids[i] = r.listing.ServerID
	}
	return h.serverTiers.GetServerTiers(ctx, ids)
}

func matchesLiveTagFilter(tag *models.ServerTag, hasTag *bool, serverTagPrefix string) bool {
	if serverTagPrefix != "" {
		return tag != nil && strings.HasPrefix(strings.ToLower(tag.Text), strings.ToLower(serverTagPrefix))
	}
	if hasTag != nil {
		return (tag != nil) == *hasTag
	}
	return true
}

func buildCursorFromListing(sort string, item PublicServerListing) Cursor {
	switch sort {
	case SortNameAsc:
		folded := strings.ToLower(item.Name)
		return Cursor{Sort: SortNameAsc, NameFold: &folded, ServerID: item.ServerID}
	case SortMembersDesc:
		mc := item.MemberCount
		return Cursor{Sort: SortMembersDesc, MemberCount: &mc, ServerID: item.ServerID}
	default:
		t := item.ListedAt.UTC()
		return Cursor{Sort: SortNewest, ListedAt: &t, ServerID: item.ServerID}
	}
}

type sqlQueryBuilder struct {
	conds []string
	args  []any
}

func (b *sqlQueryBuilder) add(condTemplate string, val any) {
	b.args = append(b.args, val)
	b.conds = append(b.conds, fmt.Sprintf(condTemplate, len(b.args)))
}

func (b *sqlQueryBuilder) addTwo(condTemplate string, val1, val2 any) {
	b.args = append(b.args, val1, val2)
	b.conds = append(b.conds, fmt.Sprintf(condTemplate, len(b.args)-1, len(b.args)))
}

func buildSearchSQL(params searchParams, cur *Cursor) (string, []any) {
	b := &sqlQueryBuilder{
		conds: []string{
			"sdl.is_listed = TRUE",
			"sdl.delisted_at IS NULL",
			"si.is_directory_invite = TRUE",
			"si.is_revoked = FALSE",
			"NOT EXISTS (SELECT 1 FROM account_erasure_jobs j WHERE j.user_id = s.owner_id)",
		},
	}
	applySearchFilters(b, params)
	applyCursorPredicate(b, params.sort, cur)

	b.args = append(b.args, params.limit+1)
	limitPlaceholder := fmt.Sprintf("$%d", len(b.args))

	orderBy := sortOrderClause(params.sort)
	query := fmt.Sprintf(`
		SELECT sdl.server_id, s.name, sdl.description, s.icon_url, s.banner_url,
		       sdl.primary_language, sdl.tags, sdl.keywords,
		       sdl.is_adults_only, sdl.is_nsfw, sdl.auto_nsfw, sdl.effective_nsfw,
		       mc.member_count, si.code, sdl.listed_at,
		       s.tag_text, s.tag_icon, s.tag_color
		FROM server_directory_listings sdl
		INNER JOIN servers s ON s.id = sdl.server_id
		INNER JOIN server_invites si
			ON si.server_id = s.id AND si.is_directory_invite = TRUE AND si.is_revoked = FALSE
		CROSS JOIN LATERAL (
			SELECT COUNT(*)::int AS member_count
			FROM server_members sm
			WHERE sm.server_id = s.id
		) mc
		WHERE %s
		ORDER BY %s
		LIMIT %s
	`, strings.Join(b.conds, " AND "), orderBy, limitPlaceholder)

	return query, b.args
}

func applySearchFilters(b *sqlQueryBuilder, params searchParams) {
	switch params.nsfw {
	case NSFWFilterExclude:
		b.conds = append(b.conds, "sdl.effective_nsfw = FALSE")
	case NSFWFilterOnly:
		b.conds = append(b.conds, "sdl.effective_nsfw = TRUE")
	}
	if params.tsQuery != "" {
		b.add("sdl.search_document @@ to_tsquery('simple', $%d)", params.tsQuery)
	}
	if len(params.tags) > 0 {
		b.add("sdl.tags @> $%d::text[]", pq.Array(params.tags))
	}
	if params.language != "" {
		b.add("sdl.primary_language = $%d", params.language)
	}
	if params.adultsOnly != nil {
		b.add("sdl.is_adults_only = $%d", *params.adultsOnly)
	}
	if (params.hasTag != nil && *params.hasTag) || params.serverTag != "" {
		b.conds = append(b.conds, "s.tag_text IS NOT NULL AND s.tag_icon IS NOT NULL AND s.tag_color IS NOT NULL")
	}
	if params.serverTag != "" {
		prefix := EscapeLikePrefix(strings.ToLower(params.serverTag)) + "%"
		b.add(`LOWER(s.tag_text) LIKE $%d ESCAPE '\'`, prefix)
	}
}

func applyCursorPredicate(b *sqlQueryBuilder, sort string, cur *Cursor) {
	if cur == nil {
		return
	}
	switch sort {
	case SortNameAsc:
		b.addTwo("(LOWER(s.name), sdl.server_id) > ($%d, $%d::uuid)", *cur.NameFold, cur.ServerID)
	case SortMembersDesc:
		b.addTwo("(mc.member_count, sdl.server_id) < ($%d, $%d::uuid)", *cur.MemberCount, cur.ServerID)
	default:
		b.addTwo("(sdl.listed_at, sdl.server_id) < ($%d, $%d::uuid)", *cur.ListedAt, cur.ServerID)
	}
}

func sortOrderClause(sort string) string {
	switch sort {
	case SortNameAsc:
		return "LOWER(s.name) ASC, sdl.server_id ASC"
	case SortMembersDesc:
		return "mc.member_count DESC, sdl.server_id DESC"
	default:
		return "sdl.listed_at DESC, sdl.server_id DESC"
	}
}

func parseSearchParams(c *gin.Context) (searchParams, error) {
	p := searchParams{
		nsfw:  NSFWFilterExclude,
		sort:  SortNewest,
		limit: defaultSearchLimit,
	}

	rawQ := strings.TrimSpace(c.Query("q"))
	if rawQ != "" {
		p.tsQuery = BuildTSQuery(rawQ)
		if p.tsQuery == "" {
			p.emptyQuery = true
		}
	}

	if err := parseTagAndLanguageParams(c, &p); err != nil {
		return p, err
	}
	if err := parseBoolAndNSFWParams(c, &p); err != nil {
		return p, err
	}
	if err := parseSortCursorLimitParams(c, &p); err != nil {
		return p, err
	}
	return p, nil
}

func parseTagAndLanguageParams(c *gin.Context, p *searchParams) error {
	if rawTags := strings.TrimSpace(c.Query("tags")); rawTags != "" {
		split := strings.Split(rawTags, ",")
		validated, err := ValidateTags(split, false)
		if err != nil {
			return err
		}
		p.tags = validated
	}
	if rawLang := strings.TrimSpace(c.Query("language")); rawLang != "" {
		lang, err := ValidateLanguage(rawLang)
		if err != nil {
			return err
		}
		p.language = lang
	}
	if rawServerTag := strings.TrimSpace(norm.NFC.String(c.Query("server_tag"))); rawServerTag != "" {
		if utf8.RuneCountInString(rawServerTag) > MaxServerTagFilterRunes {
			return newValidationError("invalid_server_tag_filter", "server_tag filter is too long")
		}
		p.serverTag = rawServerTag
	}
	return nil
}

func parseBoolAndNSFWParams(c *gin.Context, p *searchParams) error {
	var err error
	if p.adultsOnly, err = parseOptionalBool(c.Query("adults_only"), "adults_only"); err != nil {
		return err
	}
	if p.hasTag, err = parseOptionalBool(c.Query("has_tag"), "has_tag"); err != nil {
		return err
	}
	if rawNSFW := strings.ToLower(strings.TrimSpace(c.Query("nsfw"))); rawNSFW != "" {
		switch rawNSFW {
		case NSFWFilterExclude, NSFWFilterInclude, NSFWFilterOnly:
			p.nsfw = rawNSFW
		default:
			return newValidationError("invalid_nsfw_filter", "nsfw must be exclude, include, or only")
		}
	}
	return nil
}

func parseSortCursorLimitParams(c *gin.Context, p *searchParams) error {
	if rawSort := strings.ToLower(strings.TrimSpace(c.Query("sort"))); rawSort != "" {
		if !IsValidSort(rawSort) {
			return newValidationError("invalid_sort", "sort must be newest, name_asc, or members_desc")
		}
		p.sort = rawSort
	}
	if rawLimit := strings.TrimSpace(c.Query("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 1 || n > maxSearchLimit {
			return newValidationError("invalid_limit", fmt.Sprintf("limit must be between 1 and %d", maxSearchLimit))
		}
		p.limit = n
	}
	if rawCur := strings.TrimSpace(c.Query("cursor")); rawCur != "" {
		cur, err := DecodeCursor(rawCur, p.sort)
		if err != nil {
			return err
		}
		p.cursor = &cur
	}
	return nil
}

func parseOptionalBool(raw, field string) (*bool, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return nil, nil
	}
	switch trimmed {
	case "true":
		v := true
		return &v, nil
	case "false":
		v := false
		return &v, nil
	default:
		return nil, newValidationError("invalid_boolean", fmt.Sprintf("%s must be true or false", field))
	}
}
