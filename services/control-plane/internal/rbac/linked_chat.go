package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"sync"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/requestid"
	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
)

// A voice channel's linked chat is a 'text' row with linked_voice_channel_id
// set. It has no authority of its own (#467): every resolver derives its
// permissions from its voice channel through LinkedChatPermissions.

// LinkedChatPermissions maps a voice channel's effective permissions onto its
// linked chat. The chat is visible exactly when the voice channel is (#467, L7).
//
// When the voice channel grants bit 9 (View Voice Channels), the chat keeps the
// voice channel's bits less the voice-only bits, and gets bit 10 (View Text
// Channels) in place of bit 9. Without bit 9, every channel-scoped bit is
// dropped: a member who cannot see the voice channel can neither see the chat
// nor read its history. Server-scope bits are kept either way. Has keeps the
// Administrator short-circuit, so bit 62 maps to bits 62 and 10.
//
// The caller passes the voice channel's MASKED value, so this runs after
// MFAMask.Apply, once, at each exit. It never adds a bit other than bit 10.
func LinkedChatPermissions(parent Permission) Permission {
	if !parent.Has(PermViewVoiceChannels) {
		return parent &^ ChannelOverridablePermissions
	}
	return (parent &^ (VoiceOnlyChannelPermissions | PermViewTextChannels)) | PermViewTextChannels
}

// channelAuthority names the channel whose overrides and cache entry decide a
// requested channel: the voice channel for a linked chat, else the channel
// itself.
type channelAuthority struct {
	authorityID string
	linked      bool
}

// channelAuthorityQuery is the remap statement. The inner select returns one
// row per requested ID; the outer one folds them into a single row, so the
// statement runs on a rowQuerier.
const channelAuthorityQuery = `
	SELECT COALESCE(array_agg(a.id), '{}'::text[]),
	       COALESCE(array_agg(a.found), '{}'::bool[]),
	       COALESCE(array_agg(a.parent_id), '{}'::text[]),
	       COALESCE(array_agg(a.parent_ok), '{}'::bool[])
	FROM (
		SELECT want.id::text AS id, c.id IS NOT NULL AS found,
		       COALESCE(c.linked_voice_channel_id::text, '') AS parent_id, p.id IS NOT NULL AS parent_ok
		FROM unnest($2::uuid[]) AS want(id)
		LEFT JOIN channels c ON c.id = want.id AND c.server_id = $1
		LEFT JOIN channels p ON p.id = c.linked_voice_channel_id AND p.server_id = $1 AND p.type = 'voice'
	) AS a`

// resolveChannelAuthority is the channel half of every channel-scoped resolve.
// It returns each requested channel's authority, keyed by canonical channel ID.
//
// Base permissions come from serverID and overrides from the channel, and
// nothing else ties the two together: without this, an owner or administrator
// of one server would be handed their full base set for any channel ID a
// caller passed alongside it. Every production caller derives the server from
// the channel row today; this keeps a future caller that takes them from
// separate request fields from turning that into a cross-server grant (#2869).
//
// It returns ErrChannelNotInServer when any channel is missing from serverID,
// or is linked to a channel that is not a voice channel of serverID (#467,
// D15). Run it before any owner or administrator short-circuit.
func resolveChannelAuthority(ctx context.Context, q rowQuerier, serverID string, channelIDs []string) (map[string]channelAuthority, error) {
	var ids, parentIDs pq.StringArray
	var found, parentOK pq.BoolArray
	if err := q.QueryRowContext(ctx, channelAuthorityQuery, serverID, pq.Array(channelIDs)).
		Scan(&ids, &found, &parentIDs, &parentOK); err != nil {
		return nil, fmt.Errorf("failed to resolve channel authority: %w", err)
	}
	if len(found) != len(ids) || len(parentIDs) != len(ids) || len(parentOK) != len(ids) {
		return nil, errors.New("failed to resolve channel authority: column lengths differ")
	}
	authorities := make(map[string]channelAuthority, len(ids))
	for i, id := range ids {
		switch {
		case !found[i]:
			return nil, ErrChannelNotInServer
		case parentIDs[i] == "":
			authorities[id] = channelAuthority{authorityID: id}
		case !parentOK[i]:
			return nil, ErrChannelNotInServer
		default:
			authorities[id] = channelAuthority{authorityID: parentIDs[i], linked: true}
		}
	}
	return authorities, nil
}

// channelLinkMemoMax bounds the memo. A full memo is replaced by an empty one.
const channelLinkMemoMax = 65536

// channelLink is what the memo keeps for one channel. parentID is "" for a
// channel that is not a linked chat.
type channelLink struct {
	serverID string
	parentID string
}

// channelLinkMemo maps a channel ID to its server and voice channel, so a
// cached permission check learns whether a channel is a linked chat without a
// SQL read (#467, D4). It is safe because channels.server_id and
// channels.linked_voice_channel_id are written only by INSERT, and channel IDs
// are never reused. It holds only rows resolveChannelAuthority accepted.
//
// A nil memo stores nothing and finds nothing.
type channelLinkMemo struct {
	mu      sync.Mutex
	entries map[string]channelLink
	limit   int
}

func newChannelLinkMemo(limit int) *channelLinkMemo {
	return &channelLinkMemo{entries: make(map[string]channelLink), limit: limit}
}

// get returns the channel's voice channel ("" when it is not a linked chat).
// An entry stored for another server is a miss.
func (m *channelLinkMemo) get(channelID, serverID string) (parentID string, ok bool) {
	if m == nil {
		return "", false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	link, found := m.entries[channelID]
	if !found || link.serverID != serverID {
		return "", false
	}
	return link.parentID, true
}

// put stores one accepted channel. At capacity it first replaces the map with
// an empty one; there is no LRU.
func (m *channelLinkMemo) put(channelID, serverID, parentID string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.entries[channelID]; !exists && len(m.entries) >= m.limit {
		m.entries = make(map[string]channelLink)
	}
	m.entries[channelID] = channelLink{serverID: serverID, parentID: parentID}
}

// errMsgLinkedVoiceChat is the refusal's message (#467, D8).
const errMsgLinkedVoiceChat = "A voice channel's chat uses its voice channel's permissions"

// errLinkedVoiceChat refuses a write that would give a linked chat authority
// of its own: an override upsert or delete, or enabling category sync (#467,
// L2, D8). Each route decides it twice, after its authorization: on the pool,
// and again under the channel row lock in its write transaction.
var errLinkedVoiceChat = errors.New("linked voice chat has no own permissions")

// respondLinkedVoiceChat writes the one 400 every refused linked-chat write
// returns, whichever stage refused it.
func respondLinkedVoiceChat(c *gin.Context) {
	c.JSON(http.StatusBadRequest, gin.H{"error": errMsgLinkedVoiceChat, "linked_voice_chat": true})
}

// refuseLinkedChatOnPool is the pool stage of the refusal. The route calls it
// right after its pool authorization verdict, so a caller without access gets
// the route's own 403 and cannot learn which channel is a chat. It writes the
// 400 and returns true when linked is set.
func (h *Handler) refuseLinkedChatOnPool(c *gin.Context, linked bool) bool {
	if !linked || h.skipLinkedChatPoolStage {
		return false
	}
	respondLinkedVoiceChat(c)
	return true
}

// lockLinkedChatsQuery locks the linked chat of every given channel. Every row
// it locks is a chat, so the order is plain id order here; it is written out
// so one rule covers every statement that locks more than one channel row
// (#467, D16).
const lockLinkedChatsQuery = `
	SELECT id FROM channels
	WHERE server_id = $1 AND linked_voice_channel_id = ANY($2::uuid[])
	ORDER BY (linked_voice_channel_id IS NOT NULL), id
	FOR UPDATE`

// linkedChatIDsQuery is lockLinkedChatsQuery without the lock, for the pool.
const linkedChatIDsQuery = `
	SELECT id FROM channels
	WHERE server_id = $1 AND linked_voice_channel_id = ANY($2::uuid[])
	ORDER BY id`

// LockLinkedChatsTx locks the linked chat of every voice channel in
// channelIDs and returns the deduplicated union of channelIDs and those chats,
// in canonical form (#467, D6). A fenced writer passes the union to its key
// capture and revocation, so a member who loses a voice channel loses its
// chat's key too (L5, I3).
//
// The union is in the D16 order: the channels that are not those chats first,
// then the chats, each group sorted by id. The revocation walks it in that
// order, so a voice channel is always rotated before its chat. When that
// rotation deletes the voice channel and its chat, the chat is then skipped
// (D13), whichever id sorts first. A chat in channelIDs whose voice channel
// is not there sorts with the first group; no rotation in the call can delete
// it.
//
// The caller already holds every row in channelIDs. Each chat this locks
// belongs to a voice channel the transaction holds, which is the one channel
// row lock D16 allows after a multi-row lock (§6.12, rule b).
//
// A malformed server or channel ID is refused before any statement runs, so
// it cannot abort the caller's transaction.
func LockLinkedChatsTx(ctx context.Context, tx *sql.Tx, serverID string, channelIDs []string) ([]string, error) {
	canonicalServerID, err := requestid.Canonical(serverID)
	if err != nil {
		return nil, fmt.Errorf("invalid server ID: %w", err)
	}
	canonicalIDs, err := canonicalSortedChannelIDs(channelIDs)
	if err != nil || len(canonicalIDs) == 0 {
		return canonicalIDs, err
	}
	chatIDs, err := queryLinkedChatIDs(ctx, tx, lockLinkedChatsQuery, canonicalServerID, canonicalIDs)
	if err != nil {
		return nil, fmt.Errorf("lock linked chats: %w", err)
	}
	return linkedChatFenceOrder(canonicalIDs, chatIDs), nil
}

// linkedChatFenceOrder returns channelIDs less chatIDs, then chatIDs. Both
// arrive canonical, distinct and sorted by id.
func linkedChatFenceOrder(channelIDs, chatIDs []string) []string {
	chats := make(map[string]struct{}, len(chatIDs))
	for _, chatID := range chatIDs {
		chats[chatID] = struct{}{}
	}
	union := make([]string, 0, len(channelIDs)+len(chatIDs))
	for _, channelID := range channelIDs {
		if _, chat := chats[channelID]; !chat {
			union = append(union, channelID)
		}
	}
	return append(union, chatIDs...)
}

// lockLinkedChatQuery locks one voice channel's linked chat. A voice channel
// has at most one (idx_channels_linked_voice), so it locks one row at most.
const lockLinkedChatQuery = `
	SELECT id, server_id FROM channels
	WHERE linked_voice_channel_id = $1
	FOR UPDATE`

// RevokeLinkedChatKeyIfDeniedTx revokes userID's key for the linked chat of
// voiceChannelID after a temporary voice grant ends (#467, L8, §6.8). It
// returns nil when the voice channel has no chat, or when userID still sees
// the chat, which is when they still see the voice channel. Otherwise it
// records the chat's key revocation and purges userID's wrapped key and
// pending request for the chat, in tx.
//
// The caller already holds the voice channel's row: the voice channel's own
// key revocation locks it first. So the chat is locked after its voice
// channel, the one later channel row lock D16 allows (§6.12, rule b). When
// that revocation deleted an incomplete voice channel, the chat went with it
// and this returns nil.
func (r *Resolver) RevokeLinkedChatKeyIfDeniedTx(ctx context.Context, tx *sql.Tx, voiceChannelID, reason, actorID, userID string) (*keyrotation.Rotation, error) {
	var chatID, serverID string
	err := tx.QueryRowContext(ctx, lockLinkedChatQuery, voiceChannelID).Scan(&chatID, &serverID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("lock linked chat: %w", err)
	}
	viewers, err := r.FilterVisibleUserIDsForChannelTx(ctx, tx, serverID, chatID, []string{userID})
	if err != nil {
		return nil, fmt.Errorf("check linked chat visibility: %w", err)
	}
	if len(viewers) > 0 {
		return nil, nil
	}
	rotation, err := keyrotation.RecordKeyRevocationAndPurgeUserTx(
		ctx, tx, r.CanDistributeChannelKeyTx, chatID, reason, actorID, userID,
	)
	if err != nil {
		return nil, fmt.Errorf("revoke linked chat key: %w", err)
	}
	return rotation, nil
}

// LinkedChatIDs returns the linked chats of the given channels, sorted by id,
// without locking them. It is for post-commit effects on the pool.
func LinkedChatIDs(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, serverID string, channelIDs []string) ([]string, error) {
	if len(channelIDs) == 0 {
		return []string{}, nil
	}
	chatIDs, err := queryLinkedChatIDs(ctx, q, linkedChatIDsQuery, serverID, channelIDs)
	if err != nil {
		return nil, fmt.Errorf("list linked chats: %w", err)
	}
	return chatIDs, nil
}

// queryLinkedChatIDs runs one of the two linked-chat statements on a *sql.Tx
// or a *sql.DB.
func queryLinkedChatIDs(ctx context.Context, q channelViewerQueryer, query, serverID string, channelIDs []string) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, serverID, pq.Array(channelIDs))
	if err != nil {
		return nil, err
	}
	chatIDs := make([]string, 0, len(channelIDs))
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		chatIDs = append(chatIDs, id)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return chatIDs, nil
}

// canonicalSortedChannelIDs returns the distinct canonical spellings of
// channelIDs, sorted.
func canonicalSortedChannelIDs(channelIDs []string) ([]string, error) {
	seen := make(map[string]struct{}, len(channelIDs))
	out := make([]string, 0, len(channelIDs))
	for _, channelID := range channelIDs {
		canonicalID, err := requestid.Canonical(channelID)
		if err != nil {
			return nil, fmt.Errorf("invalid channel ID: %w", err)
		}
		if _, duplicate := seen[canonicalID]; duplicate {
			continue
		}
		seen[canonicalID] = struct{}{}
		out = append(out, canonicalID)
	}
	sort.Strings(out)
	return out, nil
}
