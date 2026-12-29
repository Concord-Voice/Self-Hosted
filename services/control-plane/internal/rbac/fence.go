package rbac

import (
	"context"
	"errors"
)

// PermissionInputChange describes which cached permission scopes must be
// invalidated after a committed (or ambiguously committed) write.
// When Server is true, the server generation is bumped for every member.
// Otherwise each unique non-empty UserID in UserIDs has its user generation bumped.
type PermissionInputChange struct {
	ServerID string
	Server   bool
	UserIDs  []string
}

// ServerPermissionChange builds a server-scoped PermissionInputChange.
func ServerPermissionChange(serverID string) PermissionInputChange {
	return PermissionInputChange{ServerID: serverID, Server: true}
}

// UserPermissionChange builds a user-scoped PermissionInputChange.
func UserPermissionChange(serverID string, userIDs ...string) PermissionInputChange {
	return PermissionInputChange{ServerID: serverID, UserIDs: userIDs}
}

// PublishPermissionInputChange bumps the permission generation(s) described by
// ch on a detached context (context.WithoutCancel + permissionBumpTimeout),
// retrying once and falling back to unlinking the generation key(s).
// If all attempts fail, it engages the in-process local cache bypass for the
// affected scope(s) and logs ERROR with failure_class=permission_generation_bump_failed.
func (r *Resolver) PublishPermissionInputChange(ctx context.Context, ch PermissionInputChange) error {
	if r == nil || r.cache == nil {
		return nil
	}
	if ch.Server {
		if ch.ServerID == "" {
			return nil
		}
		err := bumpWithFallback(ctx, ch.ServerID, r.cache.BumpServer, r.cache.DropServerGeneration)
		if err != nil {
			r.engageServerBypass(ch.ServerID, err)
		}
		return err
	}
	seen := make(map[string]struct{}, len(ch.UserIDs))
	var errs []error
	for _, userID := range ch.UserIDs {
		if userID == "" {
			continue
		}
		if _, dup := seen[userID]; dup {
			continue
		}
		seen[userID] = struct{}{}
		if err := bumpWithFallback(ctx, userID, r.cache.BumpUser, r.cache.DropUserGeneration); err != nil {
			r.engageUserBypass(userID, err)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
