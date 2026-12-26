Keeping servers' trust up to date
=================================

**Status: design. None of this is implemented yet.** It describes a server-side command
that keeps `TrustedUserCAKeys` and `RevokedKeys` up to date for any number of CAs, each
with its own revocation policy, from one configuration file.

Today a server runs `ssh-casign-client ca-keys` and `krl` from its own timers
([trust.md](trust.md), [revocation.md](revocation.md)). That works for one service, but
it can't express "this CA's certificates must stop working when its revocation list is
a day old", and when something goes wrong the server's logs say little about why.

Goals
-----

- **Access during outages comes first.** A server in trouble (out of memory, a stuck
  disk, a failed package update) keeps its last known good state, and administrators
  can still log in. Nothing runs per login by default, and no file is ever removed.
- **One policy per CA, not per user or group.** Each CA has a revocation policy: none,
  fail open or fail closed. The service suggests it; the local administrator can
  override it either way.
- **Fits an immutable root.** The only extra configuration is `/etc/ssh/ssh-casign.toml`
  (with optional fragments, also from the image in `/usr/lib/ssh-casign.d/`) and a
  static `sshd_config` drop-in. Everything that changes lives in `/var/lib/ssh-casign/`.
- **No long-running process.** A command that is safe to run every minute, does a quick
  check, and only does real work when something is due.
- **Clear diagnostics.** Every message names the CA. Status files for monitoring say
  what is wrong and since when.

Example profiles
----------------

The policies cover these uses. They can all be on one server at once, as separate CAs.

| Profile     | Certificate life     | Revocation                                                         |
|-------------|----------------------|--------------------------------------------------------------------|
| Short       | ≤ 1 hour             | none; set up by config management, no network needed               |
| Workday     | ≤ 24 h (mostly 12 h) | fail open; refresh every 10 min                                    |
| Token       | ≤ 1 year             | fail closed; the CA stops working after 1 day without a fresh KRL  |
| Break glass | ≤ 1.5 years          | plain `authorized_keys` from config management, outside ssh-casign |

Short-lived certificates need no revocation: they expire before a revocation would
arrive. Such a CA can be set up entirely by config management on an isolated server,
without this command, or as a static CA in its configuration (below).

Long-lived certificates (token, break glass) also have to stay findable at the
service: revoking a certificate by serial as its owner, `certificates`, and
`revoke --all` and `--where` go through the issuance index. Every profile needs a
`max_validity`, and the index must keep entries at least that long. The Azure
deployment's storage lifecycle rule deletes them after `issuedRetentionDays` (default
90), so there it must be at least the longest `max_validity` plus 7 days.

Break glass has to work when the normal way in is broken, so it should depend on as
little as possible. A plain key in `authorized_keys`, kept by configuration management,
depends on nothing of ssh-casign: not on the command, not on `user-ca.pub`, not on the
`sshd_config` drop-in, and not on a CA to sign a certificate when it is needed. That is
the recommended way. A break-glass CA with fail open is possible, but it shares those
dependencies with every other CA.

Files
-----

| Path                                                | Written by           | Contents                                            |
|-----------------------------------------------------|----------------------|-----------------------------------------------------|
| `/etc/ssh/ssh-casign.toml`                          | administrator        | the main configuration file                         |
| `/usr/lib/ssh-casign.d/*.toml`                      | packages, image      | configuration fragments, read after the main file   |
| `/etc/ssh/ssh-casign.d/*.toml`                      | administrator, tools | fragments; same name replaces one in `/usr/lib`     |
| `/etc/ssh/sshd_config.d/10-ssh-casign.conf`         | package, static      | points `sshd` at the two files below                |
| `/var/lib/ssh-casign/user-ca.pub`                   | the command          | every configured CA key, disabled ones included     |
| `/var/lib/ssh-casign/revoked.krl`                   | the command          | all CAs' KRLs merged, plus the keys of disabled CAs |
| `/var/lib/ssh-casign/status`                        | the command          | the worst state over all CAs                        |
| `/var/lib/ssh-casign/ca/<name>/`                    | the command          | per CA: keys, KRL, trust pin, status, schedule      |
| `/run/ssh-casign/last-check`                        | the command          | touched by every run, also when nothing was due     |
| `/run/systemd/system/ssh-casign-sync-dynamic.timer` | the command          | a timer at the interval the CAs need (systemd)      |

The drop-in never changes:

```text
# /etc/ssh/sshd_config.d/10-ssh-casign.conf
TrustedUserCAKeys /var/lib/ssh-casign/user-ca.pub
RevokedKeys /var/lib/ssh-casign/revoked.krl
```

For each keyword `sshd` uses the **first** value it reads, and the usual main
`sshd_config` includes `sshd_config.d/*.conf` at its top, in name order. A drop-in with
an earlier name that also sets `TrustedUserCAKeys` or `RevokedKeys` silently wins over
this one, and so does any line before the `Include` (tested). Hence the low number in
the name. The command checks the effective values with `sshd -T` on every full run and
sets the `sshd-config-mismatch` condition when they don't point at its files.

`sshd` reads both files on every connection, so it needs no reload. It follows
symlinks, and logs the path it was given: links such as
`/etc/ssh/ssh-casign/user-ca.pub → /var/lib/ssh-casign/user-ca.pub` work if an
administrator prefers to see the files under `/etc`.

Both files must always exist. A missing `RevokedKeys` file makes `sshd` refuse all
public key authentication; a missing or empty `TrustedUserCAKeys` file refuses every
certificate **without any error in the log**. The command writes both on its first
run, and a `tmpfiles.d` entry creates them on stateless systems before it has run:

```text
# /usr/lib/tmpfiles.d/ssh-casign.conf
d /var/lib/ssh-casign 0755 root root -
f /var/lib/ssh-casign/user-ca.pub 0644 root root -
f /var/lib/ssh-casign/revoked.krl 0644 root root -
```

An empty `RevokedKeys` file is accepted and revokes nothing (tested): besides a KRL,
`sshd` reads a plain list of public keys, and an empty list is valid.

Configuration
-------------

```toml
# /etc/ssh/ssh-casign.toml

[ca.corp]                                  # the name appears in every message and path
url = "https://ssh-ca.example.com/"
expect = ["SHA256:aaa...", "SHA256:bbb..."]  # trust pin on the first run (trust.md)
# revocation = "fail-closed"               # overrides the service: none, fail-open, fail-closed
# max_age = "1d"                           # fail-closed: how old the last fresh KRL may get
# refresh = "10m"                          # how often to fetch
# disabled = true                          # refuse this CA's certificates, by the KRL
# follow_service = false                   # require the values above locally; ignore the service's

[ca.isolated]                              # static: no service, nothing fetched
public_keys = ["ecdsa-sha2-nistp256 AAAA... isolated"]
revocation = "none"

[schedule]
# systemd_timer = "auto"                   # auto (default): write the dynamic timer; off: don't
# expected_interval = "1d"                 # warn when runs are further apart than this
```

- A CA with a `url` needs a trust pin (`expect`, or `tofu = true` deliberately): its
  revocation policy comes from the signed trust statement, and an unsigned one could be
  downgraded on the way.
- Static CAs (`public_keys`, no `url`) are configured here, and not with a line of
  their own in `sshd_config`, because `sshd` reads only one `TrustedUserCAKeys` file
  (tested): a second line is ignored, also from an included file (the first value
  wins); two files on one line are a configuration error that stops `sshd`; and a line
  in a `Match` block replaces the file for the connections that match. None of them adds
  to it. The command owns that file, so a CA that must be trusted next to the fetched
  ones has to come through this configuration. It then gets a name, a status
  and `disabled = true` like the others.
- Removing a CA from the configuration removes its keys from `user-ca.pub` on the next
  run, and its directory under `ca/`.
- An invalid configuration changes nothing: the command logs the error, sets the
  `config-invalid` condition, exits non-zero and leaves every file as it was.

### Fragments

Parts of the configuration often come from elsewhere: a package or image that ships the
company's CA, a provisioning tool that adds one, the local administrator who changes a
policy. Each can own a file of its own instead of editing one shared file. Fragments
live in two directories, as with systemd's `sysctl.d` and `tmpfiles.d`:

| Directory                | For                                                      |
|--------------------------|----------------------------------------------------------|
| `/usr/lib/ssh-casign.d/` | packages and images: read-only on an immutable root      |
| `/etc/ssh/ssh-casign.d/` | the administrator, configuration management, other tools |

```toml
# /usr/lib/ssh-casign.d/50-corp.toml        (from a package or the image)
[ca.corp]
url = "https://ssh-ca.example.com/"
expect = ["SHA256:aaa...", "SHA256:bbb..."]

# /etc/ssh/ssh-casign.d/90-local.toml       (the local administrator)
[ca.corp]
revocation = "fail-closed"
max_age = "12h"
```

- The main file `/etc/ssh/ssh-casign.toml` is read first, then the fragments of both
  directories together, in name order. The main file may be absent.
- A fragment in `/etc` with the **same name** as one in `/usr/lib` replaces it. A
  same-named empty file, or a link to `/dev/null`, switches it off:
  `ln -s /dev/null /etc/ssh/ssh-casign.d/50-corp.toml`.
- Only `*.toml` files count, so `.dpkg-dist`, `.rpmnew` and editor backups are ignored.
- A CA is **defined** (`url` with `expect`, or `public_keys`) in exactly one file. A CA
  defined twice is an error, so two sources can't quietly fight over one CA. A
  same-named file in `/etc` replaces the one in `/usr/lib`, so it may define the CA
  anew.
- Other files may set its **settings** (`revocation`, `max_age`, `refresh`, `disabled`,
  `follow_service`); a later file wins per setting, as with systemd drop-ins. The same
  holds for `[schedule]`. Settings for a CA that no file defines are an error.
- `ssh-casign-client status` and `sync --check-config` name the file each effective
  value comes from, for example `max_age 12h (/etc/ssh/ssh-casign.d/90-local.toml)`,
  and the fragments that were replaced or switched off.
- One invalid fragment makes the whole configuration invalid: nothing changes, and the
  error names the file. A partial configuration could drop a CA or loosen a policy.

A package that puts its fragment in `/usr/lib` can replace it on every update. In
`/etc` it would be a conffile: once the administrator changes it, every update asks
what to do, or leaves a `.dpkg-dist` or `.rpmnew` next to it. With `/usr/lib` the
administrator changes things with a fragment of their own instead.

Revocation policies
-------------------

| Policy        | Fetches the KRL | When it can't get a fresh one                                                           |
|---------------|-----------------|-----------------------------------------------------------------------------------------|
| `none`        | no              | not applicable                                                                          |
| `fail-open`   | yes             | keeps the last verified KRL; the CA stays trusted; `degraded`                           |
| `fail-closed` | yes             | as fail open, until the last fresh KRL is older than `max_age`: then the CA is disabled |

A disabled CA is enabled again as soon as a fresh KRL is verified.

### Where the policy comes from

1. The CA's section in `/etc/ssh/ssh-casign.toml`, if it sets one.
2. The service's signed trust statement, which gains a `revocation` member:

   ```json
   "revocation": { "policy": "fail-closed", "max_age": 86400, "refresh": 600 }
   ```

3. Otherwise: `fail-open`, refresh every hour.

`ssh-casign-client status` shows each value with its source (`local`, `service` or
`default`), so nobody has to guess why a CA behaves the way it does.

### A fresh KRL needs a signed time

Today `/revoked.krl.sig` signs only the KRL's bytes, and the KRL's date is the time of
the last revocation. An old KRL with its signature can be served again, by a cache or
an attacker, and looks just as valid. That makes `max_age` meaningless.

The service has to sign the time as well: for example an SSHSIG over
`ssh-casign-krl-v2\nsha256 <hex of the KRL>\nissued <unix seconds>\n`, re-signed when
older than half the shortest `refresh`. "Fresh" then means: the signature is valid, the
hash matches, and `issued` is no older than `max_age`. The command keeps accepting the
old signature for fail-open CAs.

Disabling a CA
--------------

A disabled CA **stays in `user-ca.pub`**, and its key is added to `revoked.krl`. A key
in a KRL revokes every certificate that CA signed.

The alternative, removing the CA from `user-ca.pub`, was tested and rejected (see
Tested, below). `sshd` logs only `Failed publickey … CA ECDSA SHA256:…`, exactly as for
an empty or missing file or an unknown CA. With the key in the KRL, `sshd` logs:

```text
Authentication key ED25519-CERT SHA256:… revoked by file /var/lib/ssh-casign/revoked.krl
```

That says "revoked" where the reason is "stale", so the command explains it in the
journal when it disables the CA, naming what `sshd` will log:

```text
CA corp disabled: last fresh KRL is 24h12m old, max_age 24h (fail-closed, from service).
Certificates from this CA are now refused; sshd logs them as "revoked by file /var/lib/ssh-casign/revoked.krl".
```

The client never sees a reason: the SSH protocol only says `Permission denied
(publickey)`. All diagnostics are on the server.

### Optional: `AuthorizedPrincipalsCommand`

Administrators who prefer a reason on every refused login can let `sshd` ask the
command for the principals:

```text
AuthorizedPrincipalsCommandUser nobody
AuthorizedPrincipalsCommand /usr/bin/ssh-casign-client principals %u %F %i %s
```

It reads only local files, and writes a reason to stderr, which `sshd` logs as is:

```text
ssh-casign: refused azure-trial:user:…:errtest (serial 3394834784421089291): CA corp is disabled: its KRL was last verified 26h ago, max_age is 24h
Certificate does not contain an authorized principal
```

Not the default: it runs code on every login, and when that code can't run (out of
memory, a broken update) no certificate login works. It only gets to run for CAs that
are trusted and not in the KRL, so the command then doesn't put disabled CAs in the KRL.

Merging KRLs
------------

`RevokedKeys` takes one file, so the command merges the CAs' KRLs and the keys of
disabled CAs into `revoked.krl`. That needs a KRL parser; today the code only encodes
them (`ssh-casign-core`). The merged file is written only when its contents change.

Running
-------

`ssh-casign-client sync` is safe to run every minute:

1. Take a lock (`/run/ssh-casign/lock`). If another run holds it, skip this run: log
   it and exit 0, without touching `last-check`.
2. Quick check, without network and without writing to disk: read the configuration's
   modification time and each CA's `next` file. If nothing is due, touch
   `/run/ssh-casign/last-check` and exit. This takes milliseconds.
3. For each CA that is due: fetch the trust statement, the CA keys and the KRL, verify
   them, update its directory and its conditions.
4. Rebuild `user-ca.pub` and `revoked.krl` if their contents changed; write `status`.
5. Write each CA's `next`: the next refresh, or for fail-closed the moment `max_age`
   runs out if that is sooner, plus a random delay of up to a tenth of the interval.

The random delay is chosen by the command, so the timer or cron job can fire at any
fixed rate.

### The lock never waits

A run that hangs (a stuck disk, an NFS mount, a network call that never returns) must
not pile up the runs after it. A process that waits for the lock is one more process in
memory every minute, until the server runs out of it. So by default a run that can't
get the lock gives up at once. `--lock=wait` makes it wait, for interactive use.

What keeps a hang visible and bounded:

- The lock file holds the holder's process ID and start time. A run that is skipped
  logs who holds the lock and since when; when that is longer than twice the interval
  it logs an error, with the `lock-held` condition in the top-level `conditions` file.
- A skipped run doesn't touch `last-check`, so its age shows the hang to monitoring.
- Every network request has a timeout, and the systemd service a `TimeoutStartSec`,
  so a hanging run is ended. Under systemd a timer doesn't start a service that is
  still running, so runs don't pile up there anyway; under cron they would without the
  non-blocking lock.

### Due work

A configuration change makes every CA due at once. `sync --now` does the same by hand;
`sync --ca <name>` limits a run to one CA.

Scheduling
----------

The administrator decides how often it runs. With a static setup that can be once a
day.

### Without systemd

```text
# /etc/cron.d/ssh-casign
* * * * * root /usr/bin/ssh-casign-client sync
```

Every minute costs little thanks to the quick check; a slower schedule is just as fine.

### With systemd

A default timer, once an hour:

```ini
# /usr/lib/systemd/system/ssh-casign-sync.timer
[Timer]
OnBootSec=1min
OnUnitActiveSec=1h
RandomizedDelaySec=5min

[Install]
WantedBy=timers.target
```

With `systemd_timer = "auto"`, the command works out how often it needs to run: the
greatest common divisor of the CAs' intervals (`refresh`, and for fail-closed CAs a
quarter of `max_age` if that is shorter), rounded down to 1, 5, 10, 15 or 30 minutes or
an hour. With 10 and 15 minutes that is 5, so both run on time; the shortest interval
alone (10) would make the 15-minute CA wait until minute 20. When that is more
often than the hour, it writes a **separate timer** in `/run` for the same service, runs
`systemctl daemon-reload` and starts it, only when the file changes:

```ini
# /run/systemd/system/ssh-casign-sync-dynamic.timer
[Unit]
Description=ssh-casign sync, interval set by ssh-casign-client sync

[Timer]
Unit=ssh-casign-sync.service
OnActiveSec=10min
OnUnitActiveSec=10min
```

Two timers for one service: it runs at the earliest of them, so the hourly default
stays as a floor. The command never touches the default timer.

An administrator who wants to decide alone blocks the dynamic timer:

```sh
systemctl mask --now ssh-casign-sync-dynamic.timer
```

The mask (a link to `/dev/null` in `/etc`) takes precedence over the unit in `/run`,
and the command can no longer start it; without `--now` a running timer keeps going
until the next reboot. The command sees the mask, leaves it alone and only logs it once.
The administrator's own schedule goes in the default timer, for example once a day:

```ini
# /etc/systemd/system/ssh-casign-sync.timer.d/override.conf
[Timer]
OnBootSec=
OnBootSec=5min
OnUnitActiveSec=1d
```

An empty assignment such as `OnBootSec=` resets **all** of the timer's triggers, so the
override restates every trigger it wants (tested). `/run` is empty after a reboot: the
default timer runs at boot, and that run writes the dynamic timer again.

### When runs are too far apart

A slow schedule weakens fail closed: the CA is disabled only when the command runs, so
it can stay trusted up to `max_age` plus the interval between runs. The command
measures the time since its previous run and sets the `runs-late` condition when that
exceeds twice the interval it needs, or `expected_interval` if the administrator set
one.

Provisioning with configuration management
------------------------------------------

Some sites set up the whole system with a configuration management tool (Ansible,
Puppet, Salt, NixOS) and want it to decide as much as possible. That fits this design;
what matters is that **every file has exactly one owner**. If both the tool and the
command write a file, they undo each other: a configuration run that restores an old
`revoked.krl` takes back a revocation without anyone noticing.

There are three ways to divide the work.

| Way     | Configuration management decides                  | The command decides                  |
|---------|---------------------------------------------------|--------------------------------------|
| Dynamic | which CAs, the trust pins                         | policies, schedule, keys, KRLs       |
| Pinned  | which CAs, trust pins, every policy, the schedule | keys and KRLs                        |
| Static  | everything                                        | nothing: the command isn't installed |

### Who owns which file

| File                                                 | Dynamic, pinned         | Static                            |
|------------------------------------------------------|-------------------------|-----------------------------------|
| `/etc/ssh/ssh-casign.toml`                           | configuration mgmt      | absent                            |
| `/etc/ssh/ssh-casign.d/<name>.toml`                  | whoever adds that part  | absent                            |
| `/usr/lib/ssh-casign.d/<name>.toml`                  | package or image        | absent                            |
| `/etc/ssh/sshd_config.d/10-ssh-casign.conf`          | package, or config mgmt | configuration mgmt                |
| `/var/lib/ssh-casign/user-ca.pub`                    | the command             | configuration mgmt                |
| `/var/lib/ssh-casign/revoked.krl`                    | the command             | configuration mgmt (may be empty) |
| `/var/lib/ssh-casign/ca/`, `status`                  | the command             | absent                            |
| `ssh-casign-sync.timer`, `.service`                  | package                 | not installed, or disabled        |
| `/etc/systemd/system/ssh-casign-sync.timer.d/*.conf` | pinned: config mgmt     | absent                            |
| mask on `ssh-casign-sync-dynamic.timer`              | pinned: config mgmt     | absent                            |
| `/etc/cron.d/ssh-casign` (without systemd)           | configuration mgmt      | absent                            |

Configuration management **never** writes the files the command owns, not even with
the same contents. It may make sure `/var/lib/ssh-casign/` exists. In a static setup it
may point the drop-in at files under `/etc/ssh/` instead, as long as both files exist.

### Dynamic

Configuration management writes `/etc/ssh/ssh-casign.toml`, or a fragment of its own
in `ssh-casign.d/`, with the CAs and their `expect` fingerprints, and enables the timer (or installs the cron job). Everything
else follows from the service.

- Check the configuration before putting it in place, as with `sshd -t`:
  `ssh-casign-client sync --check-config <file> [--as <path>]` checks the whole
  configuration as it would be with that file at `<path>`, without network or state.
  In Ansible: `validate: ssh-casign-client sync --check-config %s --as <dest>`.
- After a change, a handler can run `ssh-casign-client sync --now`; otherwise the next
  run picks it up, since a changed configuration makes every CA due.

### Pinned

As dynamic, but every value the service could set is set locally, and the schedule
belongs to configuration management:

```toml
[ca.corp]
url = "https://ssh-ca.example.com/"
expect = ["SHA256:aaa...", "SHA256:bbb..."]
follow_service = false        # every value below is required; the service's are ignored
revocation = "fail-closed"
max_age = "1d"
refresh = "1h"

[schedule]
systemd_timer = "off"         # never write the dynamic timer
expected_interval = "1h"
```

```sh
systemctl mask --now ssh-casign-sync-dynamic.timer
```

```ini
# /etc/systemd/system/ssh-casign-sync.timer.d/override.conf
[Timer]
OnBootSec=
OnBootSec=5min
OnUnitActiveSec=1h
```

`follow_service = false` makes a missing local value an error instead of a silent fall
back to the service. `ssh-casign-client status` then shows `local` for every value. The
service's suggestions are still read and shown, so a difference can be spotted.

### Static

Without the command, configuration management writes the two files `sshd` reads:

- `user-ca.pub`: the CA public keys, one per line.
- `revoked.krl`: an empty file, or a KRL made centrally (`ssh-keygen -k`, or the
  service's `/revoked.krl`, verified before it is distributed).

This is the short-session profile on an isolated server. Revocations then take as long
as a configuration run, and fail closed isn't possible: nothing on the server knows how
old the KRL is. Monitoring has no status files; it checks that the files exist and are
not empty where they shouldn't be.

Status for monitoring
---------------------

Per CA, in `/var/lib/ssh-casign/ca/<name>/`:

- `status`: one word.
- `conditions`: zero or more active conditions, one per line.

`/var/lib/ssh-casign/status` holds the worst state over all CAs.

| `status`   | Meaning                                                          | Monitoring |
|------------|------------------------------------------------------------------|------------|
| `healthy`  | configuration and KRL current, CA trusted                        | OK         |
| `degraded` | CA still trusted, but something is wrong                         | WARNING    |
| `disabled` | CA's key is in the KRL: fail closed ran out, or disabled locally | CRITICAL   |
| `unknown`  | never fetched successfully                                       | UNKNOWN    |

Each line in `conditions` has a severity, a fixed code, when it started and a free
text:

```text
warning unreachable 2026-12-25T08:12:03Z GET https://ssh-ca.example.com/revoked.krl: connection timed out
error krl-outdated 2026-12-26T08:12:03Z last fresh KRL is 24h12m old, max_age 24h (fail-closed, from service)
```

| Code                    | Severity | Meaning                                                      |
|-------------------------|----------|--------------------------------------------------------------|
| `unreachable`           | warning  | the service could not be reached                             |
| `http-error`            | warning  | the service answered with an error                           |
| `krl-signature-invalid` | error    | a KRL whose signature did not verify; the old one stays      |
| `trust-mismatch`        | error    | a trust statement the pin did not accept                     |
| `krl-outdated`          | error    | fail closed: the last fresh KRL is older than `max_age`      |
| `disabled-by-admin`     | warning  | `disabled = true` in the configuration                       |
| `runs-late`             | warning  | runs are further apart than needed or expected               |
| `config-invalid`        | error    | in the top-level file only                                   |
| `sshd-config-mismatch`  | error    | in the top-level file only: `sshd -T` shows other files      |
| `lock-held`             | error    | in the top-level file only: a run has held the lock too long |

- One file with a severity column, not separate files for errors and warnings: it is
  replaced atomically, so monitoring always reads a consistent picture.
- The start time stays the same while a condition lasts, so "unreachable for three
  days" is told apart from flapping.
- The files are rewritten on every full evaluation of the CA, also when nothing changed.

### Modification times

| File                             | Modification time                                          |
|----------------------------------|------------------------------------------------------------|
| `ca/<name>/krl`                  | last fresh KRL verified for this CA, changed or not        |
| `ca/<name>/status`, `conditions` | last full evaluation of this CA                            |
| `revoked.krl`, `status`          | last run that evaluated any CA                             |
| `/run/ssh-casign/last-check`     | last run, quick checks included (on tmpfs: no disk writes) |

Monitoring should check **both the contents and the age**. When the command no longer
runs at all, the contents can still say `healthy`; only the age of `last-check` shows
it. For example: `find /run/ssh-casign/last-check -mmin -120`.

Logging
-------

The command logs to the journal (stderr under cron), only on transitions: a condition
appears or clears, or a status changes. While a CA is disabled it repeats that once an
hour. Messages carry structured fields, so they can be filtered:

```sh
journalctl SSH_CASIGN_CA=corp
journalctl SSH_CASIGN_CONDITION=krl-outdated
```

The priority follows the severity: `err` for errors, `warning` for warnings, `notice`
for a CA that recovers.

When things go wrong
--------------------

| Situation                                | `sshd` uses                        | Status                                      |
|------------------------------------------|------------------------------------|---------------------------------------------|
| command doesn't run (OOM, broken update) | the last files                     | unchanged; `last-check` gets old            |
| disk full or read-only                   | the last files                     | unchanged; error in the journal             |
| service unreachable, fail open           | the last verified KRL              | `degraded`, `unreachable`                   |
| service unreachable, fail closed         | the last KRL, then the CA disabled | `degraded`, then `disabled`, `krl-outdated` |
| KRL with a bad signature                 | the last verified KRL              | `degraded`, `krl-signature-invalid`         |
| trust statement not accepted             | the last CA keys                   | `degraded`, `trust-mismatch`                |
| invalid configuration                    | the last files                     | `config-invalid`; nothing changed           |

Fail closed is therefore enforced as long as the command runs. The only limit that
holds without it is the certificate's own validity.

Work needed
-----------

- Service: sign the KRL with a time (`ssh-casign-krl-v2`); add `revocation` to the
  trust statement and its configuration.
- Core: a KRL parser, to merge KRLs.
- Client: `sync` (with `--check-config` and `--lock=wait`, fragments from `/usr/lib`
  and `/etc`, the `sshd -T` check), `status` with CA names and the source of each
  setting, and optionally `principals`.
- Packaging: the drop-in, the timer and service units, the `tmpfiles.d` entry, a cron
  example.

Open questions
--------------

- The name: a subcommand of `ssh-casign-client`, or a separate `ssh-casign` binary for
  servers?
- Host certificates: the same mechanism for clients (`@cert-authority` lines and
  `RevokedHostKeys`), or servers only at first?
- A Prometheus textfile export from the same data?

Tested
------

In a throwaway container (Debian 13, OpenSSH 10.0) with a certificate from the Azure
trial:

| Scenario                              | Client                          | `sshd` log                                                                        |
|---------------------------------------|---------------------------------|-----------------------------------------------------------------------------------|
| normal                                | logged in                       | `Accepted certificate ID … signed by … CA … via <file>`                           |
| CA not in the list                    | `Permission denied (publickey)` | only `Failed publickey … CA ECDSA SHA256:…`                                       |
| CA key in the KRL                     | `Permission denied (publickey)` | `… revoked by file <krl>`                                                         |
| serial in the KRL                     | `Permission denied (publickey)` | `… revoked by file <krl>`                                                         |
| KRL missing                           | `Permission denied (publickey)` | `Error checking … in revoked keys file …: No such file`                           |
| CA list empty                         | `Permission denied (publickey)` | only `Failed publickey …`                                                         |
| CA list missing                       | `Permission denied (publickey)` | only `Failed publickey …`, no file error                                          |
| files through symlinks                | logged in                       | as normal, with the symlink's path                                                |
| `AuthorizedPrincipalsCommand` refuses | `Permission denied (publickey)` | the command's stderr, then `Certificate does not contain an authorized principal` |

An empty `RevokedKeys` file let a plain key log in; the same file with that key in it
refused it (`revoked by file …`).

`TrustedUserCAKeys`, with two test CAs A and B and a certificate from each:

| Configuration                             | `sshd -T`                                              | A         | B         |
|-------------------------------------------|--------------------------------------------------------|-----------|-----------|
| two lines: A, then B                      | A                                                      | logged in | refused   |
| A and B on one line                       | `sshd` doesn't start: "extra arguments at end of line" | –         | –         |
| A, and `Match User tester` with B         | B for tester, A for others                             | refused   | logged in |
| `Include` with B, then A in the main file | B                                                      | refused   | logged in |

And with systemd 257 (Debian 13) in a container:

- a second timer in `/run` with `Unit=ssh-casign-sync.service` runs next to the
  default timer; `systemctl mask` blocks it, and starting it then fails with "Unit … is
  masked";
- an empty assignment in a drop-in resets all of a timer's triggers, `OnBootSec`
  included;
- a changed timer interval applies after `daemon-reload`, without restarting the timer;
- drop-ins apply in file name order across `/usr/lib`, `/run` and `/etc`; a same-named
  one in `/etc` replaces the one in `/run`.
