package erasurehistory

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/google/uuid"
)

const (
	contextKindChannel = "channel"
	contextKindDM      = "dm"
	contextKindServer  = "server"

	effectRetire   = "retire"
	effectSurvive  = "survive"
	effectTransfer = "transfer"

	maxContextMembers = 1024
)

// Snapshot is the bounded, read-only context inventory used to prepare an
// erasure review. Its revision is a canonical digest of the disclosed effects;
// admission also validates transactional writer revisions separately.
type Snapshot struct {
	Contexts []Context
	Blockers []string
	Revision string
}

// Context contains no names, message text, profile data, or transfer target.
// Members records current membership only. It is distinct from historical
// eligibility, which must be captured and validated at admission.
type Context struct {
	Kind     string
	ID       uuid.UUID
	Effect   string
	Revision string
	Epoch    int64

	Members                   []uuid.UUID
	CreatorID                 uuid.UUID
	OwnerID                   uuid.UUID
	ServerID                  uuid.UUID
	LinkedVoiceChannelID      uuid.UUID
	Group                     bool
	Personal                  bool
	IncompleteKeyDistribution bool
	SubjectMember             bool
	SubjectAuthored           bool
	ThirdPartyState           bool
}

// ResolveContexts inventories contexts the subject owns, currently belongs to,
// or has an identifiable authored/key/read-state relationship with. The caller
// supplies a read-only consistent transaction; locked admission owns writer and
// revision revalidation, so this function takes no locks.
func ResolveContexts(ctx context.Context, tx *sql.Tx, subject uuid.UUID) (Snapshot, error) {
	if tx == nil || subject == uuid.Nil {
		return Snapshot{}, fmt.Errorf("%w: missing transaction or subject", ErrUnavailable)
	}

	servers, serverMembers, serverBlockers, err := resolveServerContexts(ctx, tx, subject)
	if err != nil {
		return Snapshot{}, err
	}
	channels, channelBlockers, err := resolveChannelContexts(ctx, tx, subject, serverMembers)
	if err != nil {
		return Snapshot{}, err
	}
	dms, dmBlockers, err := resolveDMContexts(ctx, tx, subject)
	if err != nil {
		return Snapshot{}, err
	}

	obligated, err := AccountObligations(ctx, tx, subject)
	if err != nil {
		return Snapshot{}, err
	}

	contexts := make([]Context, 0, len(servers)+len(channels)+len(dms))
	contexts = append(contexts, servers...)
	contexts = append(contexts, channels...)
	contexts = append(contexts, dms...)
	if len(contexts) > MaxContexts {
		return Snapshot{}, fmt.Errorf("%w: context inventory exceeds %d entries", ErrUnavailable, MaxContexts)
	}
	for i := range contexts {
		sortUUIDs(contexts[i].Members)
		contexts[i].Revision = contextFingerprint(contexts[i])
	}
	sort.Slice(contexts, func(i, j int) bool {
		if contexts[i].Kind != contexts[j].Kind {
			return contexts[i].Kind < contexts[j].Kind
		}
		return contexts[i].ID.String() < contexts[j].ID.String()
	})

	blockers := append(serverBlockers, channelBlockers...)
	blockers = append(blockers, dmBlockers...)
	if obligated {
		blockers = append(blockers, blocker("account-obligation"))
	}
	blockers = uniqueSorted(blockers)
	snapshot := Snapshot{Contexts: contexts, Blockers: blockers}
	snapshot.Revision = snapshotFingerprint(snapshot)
	return snapshot, nil
}

// AccountObligations reports provider or billing state that erasure cannot hand
// over yet: open seats, boost slots, an enrolled account key and stored feedback
// screenshots. Such an account is refused before admission, because it could
// lose its content and then never finish. Final removal checks again.
func AccountObligations(ctx context.Context, tx *sql.Tx, subject uuid.UUID) (bool, error) {
	var found bool
	err := tx.QueryRowContext(ctx, `SELECT
 EXISTS(SELECT FROM subscription_seats WHERE (payer_user_id=$1 OR holder_user_id=$1) AND state IN ('pending','active','leaving'))
 OR EXISTS(SELECT FROM bundle_boost_slots WHERE owner_user_id=$1)
 OR EXISTS(SELECT FROM account_key_bindings WHERE user_id=$1 AND status<>'unenrolled')
 OR EXISTS(SELECT FROM feedback_screenshot_uploads WHERE user_id=$1 AND put_completed)`, subject).Scan(&found)
	if err != nil {
		return false, ErrUnavailable
	}
	return found, nil
}

func resolveServerContexts(ctx context.Context, tx *sql.Tx, subject uuid.UUID) ([]Context, map[uuid.UUID][]uuid.UUID, []string, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT s.id, s.owner_id,
			EXISTS (SELECT 1 FROM server_members sm WHERE sm.server_id = s.id AND sm.user_id = $1),
			EXISTS (SELECT 1 FROM server_members sm WHERE sm.server_id = s.id AND sm.user_id <> $1),
			EXISTS (SELECT 1 FROM messages m JOIN channels c ON c.id = m.channel_id WHERE c.server_id = s.id AND m.user_id IS DISTINCT FROM $1),
			EXISTS (SELECT 1 FROM media_files mf JOIN channels c ON c.id = mf.channel_id WHERE c.server_id = s.id AND mf.uploader_id IS DISTINCT FROM $1),
			EXISTS (SELECT 1 FROM channel_keys ck JOIN channels c ON c.id = ck.channel_id WHERE c.server_id = s.id AND ck.user_id <> $1),
			EXISTS (SELECT 1 FROM pending_key_requests pkr JOIN channels c ON c.id = pkr.channel_id WHERE c.server_id = s.id AND pkr.user_id <> $1),
			EXISTS (SELECT 1 FROM channel_read_states crs JOIN channels c ON c.id = crs.channel_id WHERE c.server_id = s.id AND crs.user_id <> $1),
			EXISTS (SELECT 1 FROM voice_participants vp JOIN channels c ON c.id = vp.channel_id WHERE c.server_id = s.id AND vp.user_id <> $1),
			EXISTS (SELECT 1 FROM message_reactions mr JOIN messages m ON m.id = mr.message_id JOIN channels c ON c.id = m.channel_id WHERE c.server_id = s.id AND mr.user_id <> $1),
			EXISTS (SELECT 1 FROM messages m JOIN channels c ON c.id = m.channel_id WHERE c.server_id = s.id AND m.pinned_by IS NOT NULL AND m.pinned_by <> $1),
			EXISTS (SELECT 1 FROM ownership_transfers ot WHERE ot.server_id = s.id AND ot.status = 'pending')
		FROM servers s
		WHERE s.owner_id = $1
			OR EXISTS (SELECT 1 FROM server_members sm WHERE sm.server_id = s.id AND sm.user_id = $1)
			OR EXISTS (SELECT 1 FROM messages m JOIN channels c ON c.id = m.channel_id WHERE c.server_id = s.id AND m.user_id = $1)
			OR EXISTS (SELECT 1 FROM media_files mf JOIN channels c ON c.id = mf.channel_id WHERE c.server_id = s.id AND mf.uploader_id = $1)
			OR EXISTS (SELECT 1 FROM channel_keys ck JOIN channels c ON c.id = ck.channel_id WHERE c.server_id = s.id AND ck.user_id = $1)
			OR EXISTS (SELECT 1 FROM pending_key_requests pkr JOIN channels c ON c.id = pkr.channel_id WHERE c.server_id = s.id AND pkr.user_id = $1)
			OR EXISTS (SELECT 1 FROM channel_read_states crs JOIN channels c ON c.id = crs.channel_id WHERE c.server_id = s.id AND crs.user_id = $1)
			OR EXISTS (SELECT 1 FROM voice_participants vp JOIN channels c ON c.id = vp.channel_id WHERE c.server_id = s.id AND vp.user_id = $1)
		ORDER BY s.id
		LIMIT $2`, subject, MaxContexts+1)
	if err != nil {
		return nil, nil, nil, unavailable("list server contexts", err)
	}
	type serverRow struct {
		id, ownerID                                                                                             uuid.UUID
		subjectMember, otherMember, messageContributor, mediaContributor, keyContributor, pendingKeyContributor bool
		readContributor, voiceContributor, reactionContributor, pinContributor, pendingTransfer                 bool
	}
	serverRows := make([]serverRow, 0)
	for rows.Next() {
		var row serverRow
		if err := rows.Scan(&row.id, &row.ownerID, &row.subjectMember, &row.otherMember, &row.messageContributor, &row.mediaContributor, &row.keyContributor, &row.pendingKeyContributor, &row.readContributor, &row.voiceContributor, &row.reactionContributor, &row.pinContributor, &row.pendingTransfer); err != nil {
			return nil, nil, nil, closeScanFailure(rows, "scan server context", err)
		}
		serverRows = append(serverRows, row)
	}
	if err := finishRows(rows, "iterate server contexts"); err != nil {
		return nil, nil, nil, err
	}

	serverMembers := make(map[uuid.UUID][]uuid.UUID, len(serverRows))
	contexts := make([]Context, 0, len(serverRows))
	blockers := make([]string, 0)
	for _, row := range serverRows {
		members, err := membersForServer(ctx, tx, row.id)
		if err != nil {
			return nil, nil, nil, err
		}
		serverMembers[row.id] = members
		thirdPartyState := row.otherMember || row.messageContributor || row.mediaContributor || row.keyContributor || row.pendingKeyContributor || row.readContributor || row.voiceContributor || row.reactionContributor || row.pinContributor
		item := Context{Kind: contextKindServer, ID: row.id, Effect: effectSurvive, Members: append([]uuid.UUID(nil), members...), OwnerID: row.ownerID, SubjectMember: row.subjectMember, ThirdPartyState: thirdPartyState}
		if row.ownerID == subject {
			// There is no membership-history ledger in the current schema. A
			// seemingly solo server is therefore never proof of private scope.
			item.Effect = effectTransfer
			switch {
			case row.pendingTransfer:
				blockers = append(blockers, blocker("transfer-pending"))
			case row.otherMember:
				blockers = append(blockers, blocker("transfer-required"))
			case thirdPartyState:
				blockers = append(blockers, blocker("third-party-state"))
			default:
				blockers = append(blockers, blocker("history-unproven"))
			}
		}
		contexts = append(contexts, item)
	}
	return contexts, serverMembers, blockers, nil
}

func resolveChannelContexts(ctx context.Context, tx *sql.Tx, subject uuid.UUID, serverMembers map[uuid.UUID][]uuid.UUID) ([]Context, []string, error) {
	rows, err := tx.QueryContext(ctx, `
		WITH direct_channels AS (
			SELECT c.id FROM channels c JOIN servers s ON s.id = c.server_id
			WHERE s.owner_id = $1
				OR EXISTS (SELECT 1 FROM server_members sm WHERE sm.server_id = s.id AND sm.user_id = $1)
				OR EXISTS (SELECT 1 FROM messages m WHERE m.channel_id = c.id AND m.user_id = $1)
				OR EXISTS (SELECT 1 FROM media_files mf WHERE mf.channel_id = c.id AND mf.uploader_id = $1)
				OR EXISTS (SELECT 1 FROM channel_keys ck WHERE ck.channel_id = c.id AND ck.user_id = $1)
				OR EXISTS (SELECT 1 FROM pending_key_requests pkr WHERE pkr.channel_id = c.id AND pkr.user_id = $1)
				OR EXISTS (SELECT 1 FROM channel_read_states crs WHERE crs.channel_id = c.id AND crs.user_id = $1)
				OR EXISTS (SELECT 1 FROM voice_participants vp WHERE vp.channel_id = c.id AND vp.user_id = $1)
		), selected_channels AS (
			SELECT id FROM direct_channels
			UNION SELECT c.linked_voice_channel_id FROM channels c JOIN direct_channels d ON d.id = c.id WHERE c.linked_voice_channel_id IS NOT NULL
			UNION SELECT c.id FROM channels c JOIN direct_channels d ON c.linked_voice_channel_id = d.id
		)
		SELECT c.id, c.server_id, c.linked_voice_channel_id,
			GREATEST(
				COALESCE((SELECT MAX(ck.key_version) FROM channel_keys ck WHERE ck.channel_id = c.id), 0),
				COALESCE((SELECT MAX(cid.key_version) FROM channel_initial_key_distributions cid WHERE cid.channel_id = c.id), 0),
				COALESCE((SELECT MAX(kr.successor_epoch) FROM key_revocations kr WHERE kr.channel_id = c.id), 0)
			),
			EXISTS (SELECT 1 FROM channel_initial_key_distributions cid WHERE cid.channel_id = c.id AND cid.creator_id = $1),
			EXISTS (SELECT 1 FROM server_members sm WHERE sm.server_id = c.server_id AND sm.user_id = $1),
			EXISTS (SELECT 1 FROM messages m WHERE m.channel_id = c.id AND m.user_id = $1) OR EXISTS (SELECT 1 FROM media_files mf WHERE mf.channel_id = c.id AND mf.uploader_id = $1)
		FROM channels c JOIN selected_channels sc ON sc.id = c.id
		ORDER BY c.id
		LIMIT $2`, subject, MaxContexts+1)
	if err != nil {
		return nil, nil, unavailable("list channel contexts", err)
	}
	contexts := make([]Context, 0)
	blockers := make([]string, 0)
	for rows.Next() {
		var item Context
		var serverID uuid.UUID
		var linkedVoiceChannelID uuid.NullUUID
		item.Kind, item.Effect = contextKindChannel, effectSurvive
		if err := rows.Scan(&item.ID, &serverID, &linkedVoiceChannelID, &item.Epoch, &item.IncompleteKeyDistribution, &item.SubjectMember, &item.SubjectAuthored); err != nil {
			return nil, nil, closeScanFailure(rows, "scan channel context", err)
		}
		if linkedVoiceChannelID.Valid {
			item.LinkedVoiceChannelID = linkedVoiceChannelID.UUID
		}
		item.ServerID = serverID
		item.Members = append([]uuid.UUID(nil), serverMembers[serverID]...)
		if item.IncompleteKeyDistribution {
			blockers = append(blockers, blocker("incomplete-initial-key-distribution"))
		}
		contexts = append(contexts, item)
	}
	if err := finishRows(rows, "iterate channel contexts"); err != nil {
		return nil, nil, err
	}
	return contexts, blockers, nil
}

func resolveDMContexts(ctx context.Context, tx *sql.Tx, subject uuid.UUID) ([]Context, []string, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT dc.id, dc.created_by, dc.is_group, dc.is_personal,
			EXISTS (SELECT 1 FROM dm_participants dp WHERE dp.conversation_id = dc.id AND dp.user_id = $1),
			EXISTS (SELECT 1 FROM dm_participants dp WHERE dp.conversation_id = dc.id AND dp.user_id <> $1),
			EXISTS (SELECT 1 FROM dm_messages dm WHERE dm.conversation_id = dc.id AND dm.user_id IS DISTINCT FROM $1),
			EXISTS (SELECT 1 FROM media_files mf WHERE mf.conversation_id = dc.id AND mf.uploader_id IS DISTINCT FROM $1),
			EXISTS (SELECT 1 FROM dm_channel_keys dck WHERE dck.conversation_id = dc.id AND dck.user_id <> $1),
			EXISTS (SELECT 1 FROM dm_pending_key_requests dpkr WHERE dpkr.conversation_id = dc.id AND dpkr.user_id <> $1),
			EXISTS (SELECT 1 FROM dm_read_states drs WHERE drs.conversation_id = dc.id AND drs.user_id <> $1),
			EXISTS (SELECT 1 FROM dm_message_hidden_ranges dmhr WHERE dmhr.conversation_id = dc.id AND dmhr.user_id <> $1),
			EXISTS (SELECT 1 FROM dm_voice_participants dvp WHERE dvp.conversation_id = dc.id AND dvp.user_id <> $1),
			EXISTS (SELECT 1 FROM dm_message_reactions dmr JOIN dm_messages dm ON dm.id = dmr.message_id WHERE dm.conversation_id = dc.id AND dmr.user_id <> $1),
			EXISTS (SELECT 1 FROM dm_messages dm WHERE dm.conversation_id = dc.id AND dm.pinned_by IS NOT NULL AND dm.pinned_by <> $1),
			COALESCE((SELECT MAX(dck.key_version) FROM dm_channel_keys dck WHERE dck.conversation_id = dc.id), 0),
			EXISTS (SELECT 1 FROM dm_messages dm WHERE dm.conversation_id = dc.id AND dm.user_id = $1) OR EXISTS (SELECT 1 FROM media_files mf WHERE mf.conversation_id = dc.id AND mf.uploader_id = $1)
		FROM dm_conversations dc
		WHERE dc.created_by = $1
			OR EXISTS (SELECT 1 FROM dm_participants dp WHERE dp.conversation_id = dc.id AND dp.user_id = $1)
			OR EXISTS (SELECT 1 FROM dm_messages dm WHERE dm.conversation_id = dc.id AND dm.user_id = $1)
			OR EXISTS (SELECT 1 FROM media_files mf WHERE mf.conversation_id = dc.id AND mf.uploader_id = $1)
			OR EXISTS (SELECT 1 FROM dm_channel_keys dck WHERE dck.conversation_id = dc.id AND dck.user_id = $1)
			OR EXISTS (SELECT 1 FROM dm_pending_key_requests dpkr WHERE dpkr.conversation_id = dc.id AND dpkr.user_id = $1)
			OR EXISTS (SELECT 1 FROM dm_read_states drs WHERE drs.conversation_id = dc.id AND drs.user_id = $1)
			OR EXISTS (SELECT 1 FROM dm_message_hidden_ranges dmhr WHERE dmhr.conversation_id = dc.id AND dmhr.user_id = $1)
			OR EXISTS (SELECT 1 FROM dm_voice_participants dvp WHERE dvp.conversation_id = dc.id AND dvp.user_id = $1)
		ORDER BY dc.id
		LIMIT $2`, subject, MaxContexts+1)
	if err != nil {
		return nil, nil, unavailable("list dm contexts", err)
	}
	type dmRow struct {
		id, creatorID                                                                                                            uuid.UUID
		group, personal, subjectMember, otherMember, messageContributor, mediaContributor, keyContributor, pendingKeyContributor bool
		readContributor, hiddenContributor, voiceContributor, reactionContributor, pinContributor                                bool
		epoch                                                                                                                    int64
		subjectAuthored                                                                                                          bool
	}
	dmRows := make([]dmRow, 0)
	for rows.Next() {
		var row dmRow
		if err := rows.Scan(&row.id, &row.creatorID, &row.group, &row.personal, &row.subjectMember, &row.otherMember, &row.messageContributor, &row.mediaContributor, &row.keyContributor, &row.pendingKeyContributor, &row.readContributor, &row.hiddenContributor, &row.voiceContributor, &row.reactionContributor, &row.pinContributor, &row.epoch, &row.subjectAuthored); err != nil {
			return nil, nil, closeScanFailure(rows, "scan dm context", err)
		}
		dmRows = append(dmRows, row)
	}
	if err := finishRows(rows, "iterate dm contexts"); err != nil {
		return nil, nil, err
	}

	contexts := make([]Context, 0, len(dmRows))
	blockers := make([]string, 0)
	for _, row := range dmRows {
		members, err := membersForDM(ctx, tx, row.id)
		if err != nil {
			return nil, nil, err
		}
		thirdPartyState := row.otherMember || row.messageContributor || row.mediaContributor || row.keyContributor || row.pendingKeyContributor || row.readContributor || row.hiddenContributor || row.voiceContributor || row.reactionContributor || row.pinContributor
		item := Context{Kind: contextKindDM, ID: row.id, Effect: effectSurvive, Epoch: row.epoch, Members: members, CreatorID: row.creatorID, Group: row.group, Personal: row.personal, SubjectMember: row.subjectMember, SubjectAuthored: row.subjectAuthored, ThirdPartyState: thirdPartyState}
		if provenPersonalDM(item, subject) {
			// This is only a separately authorizable candidate, never implicit loss.
			item.Effect = effectRetire
		} else if len(members) == 0 {
			blockers = append(blockers, blocker("empty-context"))
		} else if row.personal {
			blockers = append(blockers, blocker("private-unproven"))
		} else if row.subjectMember && len(members) == 1 {
			// A last participant does not establish an exclusively personal DM.
			blockers = append(blockers, blocker("last-participant"))
		} else if !row.subjectMember && row.creatorID == subject {
			// Detaching a former creator needs a separate authority proof.
			blockers = append(blockers, blocker("former-creator"))
		}
		contexts = append(contexts, item)
	}
	return contexts, blockers, nil
}

func membersForServer(ctx context.Context, tx *sql.Tx, serverID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.QueryContext(ctx, `SELECT user_id FROM server_members WHERE server_id = $1 ORDER BY user_id LIMIT 1025`, serverID)
	if err != nil {
		return nil, unavailable("list server members", err)
	}
	return scanUUIDRows(rows, "server members")
}

func membersForDM(ctx context.Context, tx *sql.Tx, conversationID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.QueryContext(ctx, `SELECT user_id FROM dm_participants WHERE conversation_id = $1 ORDER BY user_id LIMIT 1025`, conversationID)
	if err != nil {
		return nil, unavailable("list dm participants", err)
	}
	return scanUUIDRows(rows, "dm participants")
}

func scanUUIDRows(rows *sql.Rows, label string) ([]uuid.UUID, error) {
	members := make([]uuid.UUID, 0)
	for rows.Next() {
		var memberID uuid.UUID
		if err := rows.Scan(&memberID); err != nil {
			return nil, closeScanFailure(rows, "scan "+label, err)
		}
		members = append(members, memberID)
	}
	if err := finishRows(rows, "iterate "+label); err != nil {
		return nil, err
	}
	if len(members) > maxContextMembers {
		return nil, fmt.Errorf("%w: %s exceeds %d members", ErrUnavailable, label, maxContextMembers)
	}
	return members, nil
}

func provenPersonalDM(item Context, subject uuid.UUID) bool {
	return item.Personal && !item.Group && item.CreatorID == subject && item.SubjectMember && !item.ThirdPartyState && len(item.Members) == 1 && item.Members[0] == subject
}

func contextFingerprint(item Context) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "v1|kind=%s|id=%s|effect=%s|epoch=%d|creator=%s|owner=%s|server=%s|linked_voice=%s|group=%t|personal=%t|incomplete_key_distribution=%t|subject_member=%t|subject_authored=%t|third_party=%t|members=", item.Kind, item.ID, item.Effect, item.Epoch, item.CreatorID, item.OwnerID, item.ServerID, item.LinkedVoiceChannelID, item.Group, item.Personal, item.IncompleteKeyDistribution, item.SubjectMember, item.SubjectAuthored, item.ThirdPartyState)
	for _, memberID := range item.Members {
		builder.WriteString(memberID.String())
		builder.WriteByte(',')
	}
	return digest(builder.String())
}

func snapshotFingerprint(snapshot Snapshot) string {
	var builder strings.Builder
	builder.WriteString("v1|contexts=")
	for _, item := range snapshot.Contexts {
		builder.WriteString(item.Revision)
		builder.WriteByte(',')
	}
	builder.WriteString("|blockers=")
	for _, value := range snapshot.Blockers {
		builder.WriteString(value)
		builder.WriteByte(',')
	}
	return digest(builder.String())
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func blocker(reason string) string { return reason }

func sortUUIDs(ids []uuid.UUID) {
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
}

func uniqueSorted(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	sort.Strings(values)
	result := values[:0]
	for _, value := range values {
		if len(result) == 0 || result[len(result)-1] != value {
			result = append(result, value)
		}
	}
	return result
}

func closeScanFailure(rows *sql.Rows, operation string, scanErr error) error {
	if closeErr := rows.Close(); closeErr != nil {
		return fmt.Errorf("%w: %s: %v; close rows: %v", ErrUnavailable, operation, scanErr, closeErr)
	}
	return unavailable(operation, scanErr)
}

func finishRows(rows *sql.Rows, operation string) error {
	if iterErr := rows.Err(); iterErr != nil {
		if closeErr := rows.Close(); closeErr != nil {
			return fmt.Errorf("%w: %s: %v; close rows: %v", ErrUnavailable, operation, iterErr, closeErr)
		}
		return unavailable(operation, iterErr)
	}
	if closeErr := rows.Close(); closeErr != nil {
		return unavailable("close "+operation, closeErr)
	}
	return nil
}

func unavailable(operation string, err error) error {
	return fmt.Errorf("%w: %s: %v", ErrUnavailable, operation, err)
}
