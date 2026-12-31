# Remove replaced images and the records they leave

[Self-Hosted #874](https://github.com/Concord-Voice/Self-Hosted/issues/874) · Part of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) · Status: implemented

## Problem

Each replaced avatar or banner left a storage key with the user ID in it, and a record of the image, for the life of the account or longer. Server icons and banners had the opposite problem: deleting a server left the images in storage.

## Findings

- The key block stops a late upload from reusing a retired key. An upload has ten seconds to store its bytes, and publishing needs an upload intent that retirement deletes.
- The reclaimer already repeats the deletion and records each success.
- No route reads the record of a retired image.
- The public routes serve server icons and banners by key, without a database read. The images of a deleted server stayed loadable, and a failed cleanup of a cleared icon was never retried.
- The orphan scan left server and group images alone, because the uploader's record can go while the image is in use. The server or group row does not have that problem.
- After 20 unfinished uploads an account could not change its picture again.
- The staged account-history erasure (#861) treats a retired picture without a key block as unfinished work, so it would refuse such an account.

## Decision

1. The reclaimer releases the block of a published picture at its first successful deletion, as before. The hourly pass releases every other block after a deletion that succeeded 24 hours or more after the block began. It keeps the block for an open upload, for a live record and for the one fixed key of an existing account.
2. The same pass deletes the records of retired images that have no block.
3. Deleting a server deletes its icon and banner after the commit.
4. The daily scan covers server and group images. It locks the server or group, which uploads also lock, and deletes the object only when the row is gone or shows no image. A record from the last 24 hours keeps the object, because the client sets the address after the upload.
5. The staged erasure accepts a retired picture whose block was released.
6. No schema change. The comments in migrations 118, 120 and 212 that call the blocks permanent describe the earlier design.

## Left alone

- Copies in a shared cache. Server images allow one hour. Avatars and profile banners are not stored in caches.
- Feedback screenshots, which have their own cleanup.
- Accounts whose stored deletion never succeeds. The block stays and the count reports it.

## Alternative

Delete blocks at a fixed age. A storage outage longer than that age would then free a key while its object still exists.

## Tests

`internal/media/retention_test.go`, `internal/media/orphan_reaper_test.go`, `internal/servers/server_id_spelling_test.go` and `internal/users/erasure_history_finalize_test.go`. The erasure test fails without the change in point 5.
