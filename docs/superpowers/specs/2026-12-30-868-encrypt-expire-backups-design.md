# Encrypt local backups and expire archives by capture time

[Self-Hosted #868](https://github.com/Concord-Voice/Self-Hosted/issues/868) · Part of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) · Status: implemented

## Problem

This table comes from reading the source at `55661251`. Nothing was run.

| Today | Consequence |
| --- | --- |
| The archive is a plain `.tar.gz` that holds the database, the object store and `.env`. | Anyone who gets one file gets every secret. |
| Backup refuses a 25th archive and never deletes one. | Old archives stay forever, and a full directory blocks `update`. |
| Staging holds readable copies. Only a normal exit removes them. | A kill or a power cut leaves the database and `.env` on disk. |
| Age is visible only in the file name. | A rename hides it, and nothing checks it. |

## Decision

| # | Question | Choice | Reason |
| --- | --- | --- | --- |
| 1 | Format | RSA-4096 wraps a random key for each archive. AES-256-CTR encrypts, then HMAC-SHA-384 authenticates. | A recovery host needs only `openssl` and `python3`, which it already has. |
| 2 | Key setup | `backup-key init`, then `backup-key confirm`. Without a confirmed key there is no backup. | A challenge proves that the operator holds the private key somewhere else. |
| 3 | Restore key | The operator unwraps the key of one archive on another machine and types it in. | The private key never returns to the server. |
| 4 | Capture time | It is in an authenticated header that anyone can read. The earliest known date wins. | A rename, a copy or a new file time changes nothing. |
| 5 | Expiry | An hourly systemd timer runs as the account that owns the install. | It works when nobody runs a backup, and root never runs a file that another user can edit. |
| 6 | Old plaintext archives | `confirm` seals them in place with their original capture time. | One explicit step ends plaintext storage. |
| 7 | Staging | It stays on disk, but encrypted with a key that exists only in memory. | A kill leaves nothing readable, even if cleanup never runs. |
| 8 | File name | `concord-backup-<UTC>.tar.gz.sealed` | Older releases ignore the name or refuse the file before they change anything. |
| 9 | Early deletion | After a new archive reads back correctly, keep the newest seven in that directory. | It is one count, and it never runs before a replacement exists. |

### Archive format

```text
CONCORD-BACKUP-1
{"captured_at":"…Z","expires_at":"…Z","key_id":"<SHA-256 of the public key>","wrapped_key":"<base64>"}
<HMAC-SHA-384 of the two lines above, in hex>
<openssl enc output>
<48-byte HMAC-SHA-384 of every byte above>
```

- The body is the same `.tar.gz` that backup writes today, so an archive can be opened for an older release.
- The archive key is 32 random bytes in hex. `openssl pkeyutl -encrypt -pubin` wraps it with `rsa_padding_mode:oaep`, `rsa_oaep_md:sha256` and `rsa_mgf1_md:sha256`.
- HMAC-SHA-384 with three fixed labels turns the archive key into separate encryption, header and archive keys.
- `openssl enc -aes-256-ctr -pbkdf2 -md sha384 -pass fd:3` encrypts the stream. Python's `hmac` module computes both tags. No key is ever an argument.
- Restore checks the whole-file tag before it decrypts anything. It then decrypts from the same open file and checks the tag again. A cut, reordered or edited file fails before the stack stops.

| Alternative | Why not |
| --- | --- |
| CMS AuthEnveloped messages in chunks | Each chunk is a separate message, so we would still design the order and end checks. It also needs a certificate. |
| A Go AES-256-GCM stream | The code would live in the control-plane image, which a new recovery host may not have before restore. |

### Backup

1. Refuse unless a confirmed key exists and the caller owns `infrastructure/deploy`. The refusal prints the exact command to run.
2. Record the capture time before the dump starts. Use it for the name, the header and the manifest.
3. Record the output directory in `/var/lib/concord-backup/locations.json`. This makes `--out DIR` known to the timer.
4. Lock the directory, remove old staging and apply today's space and count limits. Archives past their cutoff do not count toward 24.
5. Pipe each part directly into `openssl enc` under the memory-only staging key. Seal the parts into a `.partial` file.
6. Read the file back, check both tags and compare each part with the manifest. Only then rename it and delete archives beyond the newest seven.

Only archives sealed to the current confirmed key count as the newest seven or are deleted early. The read-back proves that the file is intact. It does not prove that the database restores, and the output says so.

### Key setup and rotation

- `sudo concord-selfhost backup-key init --export-dir DIR` creates an RSA-4096 key. It writes the private half only to `DIR`, encrypted with a passphrase typed twice, in the same way as `authority init`. The public half goes to `/etc/concord-backup`, which root owns.
- The operator moves the private file to another machine and runs `sudo concord-selfhost backup-key confirm`. This refuses while the exported file is still in `DIR`. It shows a wrapped random code, and the operator unwraps the code elsewhere and types it.
- `confirm` then takes a first backup, seals the old archives and turns on the timer. If the backup fails, the timer stays off and `confirm` can run again. This protects a server whose only archive is already older than 30 days.
- To rotate, run both commands again. Backups use the old key until the new one is confirmed. Keep the old private key for 30 days, until its last archive expires.
- The timer runs as the owner of `infrastructure/deploy` at the time of `confirm`. If that owner changes, run `confirm` again.
- Settings cannot go in `.env`, because restore requires the archived `.env` to match the current one.

### Restore

Restore prints the wrapped key and one command for the machine that holds the private key:

```bash
echo 'WRAPPED_KEY' | openssl base64 -d -A | openssl pkeyutl -decrypt -inkey concord-backup-<key>.pem \
  -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256
```

The operator types the result at a hidden prompt. It opens that archive only. The header tag rejects a wrong key or an edited date at once. Restore refuses an archive at or after its cutoff, and there is no override. Staging uses a memory-only key here too. The one readable temporary file is `.env.restore.tmp-*`, which sits beside `.env` and holds the same secrets. The next restore removes a leftover one, and so does a timer pass after 24 hours. All later checks and steps stay as they are.

**Admin Console.** The console has a field for this key. The host agent passes the value to restore through standard input and never writes it to an audit row, an alert or a log. The console and control plane see the key of one archive but cannot read the archive.

**Depends on #893.** The host agent requires a root-owned `infrastructure/deploy`, and restore refuses a root-owned one. [#893](https://github.com/Concord-Voice/Self-Hosted/issues/893) tracks this and [PR #902](https://github.com/Concord-Voice/Self-Hosted/pull/902) fixed it in the same script. This change builds on that fix, because expiry must not delete old archives on a host that cannot restore.

### Capture time and expiry

The cutoff is the earliest of these:

- 30 days after the time in the header or in the file name.
- The `expires_at` value in the header, which carries an earlier limit to every copy.
- The date recorded for the same wrapped key in `/var/lib/concord-backup/seen.json`. Only the first header seen for a key can set it, so a renamed or edited copy shortens its own life and no other.
- A limit in the optional root-owned file `/etc/concord-backup/cutoffs`. It holds a shorter maximum age, or a rule that archives captured before one time must be gone by another.

The timer runs at boot if a run was missed, and then every hour. It covers every recorded directory and never decrypts.

| It finds | It does |
| --- | --- |
| An archive with less than two hours left | Deletes it, even if it is the only one. In normal operation nothing reaches day 30. |
| A Concord archive with a damaged or future date | Uses the earliest other date it has. With none, it moves the file to `quarantine/`, reports it at once and deletes it seven days after it was first seen. |
| Staging that no running backup has locked | Deletes it. |
| A file it does not recognize | Counts it and leaves it alone, because operators keep other recovery files there. |
| A directory that held archives and is now missing | Fails, because those copies are unaccounted for. |
| A directory that another account owns or can write to | Fails and changes nothing in it, because its links could point root at other files. |
| A clock earlier than the last successful pass | Deletes nothing and fails. |

Each pass writes one record of counts and times to the journal and to `status.json`. The record holds no names, paths or keys:

```json
{"schema":1,"ok":true,"last_success":"…Z","archives":5,"plaintext":0,"past_cutoff":0,"oldest_overdue_seconds":0,"removed":1,"max_removal_lag_seconds":0,"quarantined":0,"unrecognized":0,"stale_staging":0,"missing_locations":0,"failures":0,"coverage_ending":false}
```

`past_cutoff` counts copies that restore already refuses but that are still on disk. `max_removal_lag_seconds` measures removal separately.

`health` adds the warnings `backup_key_missing`, `backup_expiry_failed`, `backup_review_needed` and `backup_coverage_ending`. The last one starts seven days before the newest usable archive expires. An archive sealed to a key that is no longer current is not usable. These are warnings only, because a failed `health` would make `update` and `restore` report failure. The timer's unit fails on any of them, so host monitoring can see it.

### Rollback to an older release

- The update that installs this release takes its backup with the old code, so that archive is plaintext and the old release can restore it. Run `confirm` only when you no longer expect to roll back.
- After that, run `concord-selfhost backup-open ARCHIVE` **before** you switch back. It asks for the archive key and writes the original `.tar.gz` beside the sealed file. The original cutoff still applies.
- An archive update moves the old release directory, including `backups/`. The runbook gains a step that moves `backups/` into the new one.

## What an operator must do

1. Run `init`, move the key file and run `confirm`, once, after the update. Until then backups and later updates are refused.
2. Keep the private key and its passphrase away from the server. Nobody can open an archive without them.
3. Run backups as the owner of `infrastructure/deploy`.
4. Have the key machine at hand for every restore. It needs OpenSSL 3; the `openssl` that comes with macOS cannot open the key file.
5. Expect at most seven recent archives in each directory, and none older than 30 days.

## Limits

- Encryption does not prove who made an archive. Anyone with the public key can make a valid one. Restore still requires a matching `.env`.
- Someone who can only edit an archive file can change its date. The timer catches this once it has seen the archive, and restore always catches it.
- Root, or the account that runs the stack, can copy an archive elsewhere, stop the timer or change the clock. No check on the same host prevents that.
- A clock set far ahead deletes archives early. After it is corrected, the timer refuses to run until the operator deletes `status.json`.
- An unmounted disk leaves an empty directory, which looks the same as archives that the operator deleted. No warning shows.
- Archives that `--out` wrote before this release are not known to the timer.
- Deleting a file does not erase it from flash storage or from disk snapshots. This applies to the plaintext files that `confirm` replaces.
- The timer cannot see off-host copies. The header tells the operator when each one must go.
- A server that never runs `confirm` keeps its old archives. `health` warns every time.
- [#862](https://github.com/Concord-Voice/Self-Hosted/issues/862) still owns erasure replay after a restore.

**Checked on OpenSSL 3.0.13.** A 4.5 GiB stream went through `openssl enc` and back unchanged, and each process stayed under 7 MB of memory. The RSA-4096 OAEP wrap and unwrap commands also round-trip. On macOS, LibreSSL 3.3.6 cannot open the key file, because its passphrase protection uses scrypt. scrypt stays, because the file leaves the server; the printed line and the runbook name the OpenSSL 3 requirement.

## Delivery

One pull request with two parts.

1. **Host change.** Everything above except the console. It changes only deployment scripts, tests and documents. An older agent still runs backups and updates, but it does not list sealed archives.
2. **Console change.** The agent, the admin API and the admin page. New archives go in new response fields, because the current page rejects a whole list that contains a name it does not know. The page also starts to show health warnings, which it drops today.

## Acceptance criteria

All tests use synthetic data, a test key and an injected clock.

| Evidence | Passing result |
| --- | --- |
| Backup, then restore into a real PostgreSQL | The data matches. No key appears in arguments, output or files on the host. |
| No key, an unconfirmed key, a wrong code or an exported key still in place | Refused before the dump, with the exact command. No plaintext archive exists. |
| A cut, reordered or edited body, an edited header, or a wrong archive key | Restore refuses before it stops the stack. |
| Kill during dump, seal, read-back and restore | No file contains the synthetic marker text, apart from `.env` and its temporary copy beside it. The next run removes the staging and that copy. |
| Day 29 and day 30, for a lone archive that was renamed, copied or given a new file time | Present on day 29. Gone on day 30, and restore refuses it. |
| An earlier limit, a missed run, a restart and a retry | The earliest cutoff holds and never moves later. |
| Damaged date, unknown date, and a key that is no longer current | Reported in the first pass. Not counted as usable. An archive with no known date stays for seven days. |
| A failed write or a failed read-back | No older archive is deleted. |
| An eighth good archive, and a directory with 24 archives | The oldest is deleted only after read-back. A full directory still refuses. |
| Sealing and `backup-open` | The capture time survives both. The previous release restores the opened file. |
| Pass record and `health` | Counts, oldest overdue age and last success are correct, with no identifiers. `health` still exits 0. |
| Documents | The [retention policy](../../policies/data-retention.md), [backup runbook](../../runbooks/selfhost-backup-restore.md), [quickstart](../../runbooks/selfhost-quickstart.md), [threat model](../../threat-model.md), [archive update](../../runbooks/selfhost-archive-update.md), [host agent](../../runbooks/selfhost-host-agent.md) and [machine output](../../runbooks/selfhost-machine-output.md) pages ship with the code. |
| Quality gate | No new blocker or critical issue and no new high-confidence security hotspot. New-code coverage is at least 80% for the console change. The host change adds no file that the gate measures. |
