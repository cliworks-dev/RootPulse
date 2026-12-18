# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

RootPulse is a Linux MDM for Debian/Ubuntu and RHEL-family (dnf) hosts, managed over SSH. It is a single FastAPI process with a server-rendered UI (Jinja2 + Tailwind + vanilla JS) and SQLite, shipped as one Docker image. The UI text and log messages are in German.

## Commands

```bash
# Tests: plain asserts, runnable without pytest
python tests/test_ssh_parse.py
python tests/test_access.py    # roles/permissions + LDAP against ldap3's MOCK_SYNC server
pytest tests/test_ssh_parse.py::test_split_marker      # single test, if pytest is installed

# Run locally (ROOTPULSE_SECRET is required at import time, min. 16 chars)
ROOTPULSE_SECRET=devsecret1234567890 ROOTPULSE_DB=./dev.db ROOTPULSE_ADMIN_PASSWORD=adminadmin \
  uvicorn app.main:app --reload

# CSS: Tailwind v4 standalone CLI. The Docker build does this itself. Locally, app.css and the
# Inter font are gitignored, so you must build them before the UI looks right.
tailwindcss -i app/static/input.css -o app/static/app.css --minify

# Docker dev: docker-compose.override.yml is auto-merged; it builds locally and adds a Debian and a Rocky Linux test host
docker compose --profile test up -d --build   # test hosts: "testdevice" (Debian), "testdevice-rhel" (Rocky 9); admin/admin, root/rootpw

# Release: a tag triggers .github/workflows/release.yml
# (tests → multi-arch image to ghcr.io/cliworks-dev/rootpulse:<ver>+latest → GitHub release)
git tag vX.Y.Z && git push origin vX.Y.Z
```

Commit messages are German. After a finished change with passing tests: commit on `main`, tag the next semver (fix → patch, feature → minor), push branch and tag.

There is no linter configured.

## Architecture

**Single event loop, single SQLite connection.** `app/db.py` opens one module-level connection with `check_same_thread=False`. This is safe only because every route and dependency is `async def`, so nothing runs in the threadpool. Keep new routes and dependencies async, or move DB access off this connection.

**Root execution flow (`app/ssh.py`, `run_as_root`).** The steps are:
1. Connect with asyncssh as the normal user. If the device has no `username` (stored as `''`, with `password_enc=''`), connect directly as `root_username`/`root_password`, open an interactive PTY shell and skip steps 2–3. If `devices.use_sudo` is set, step 2 is `sudo -k -i` instead of `su`, and step 3 sends the SSH user's password; a missing prompt within 5 s is treated as NOPASSWD. Form validation for the three modes lives in `main._device_fields`. Schema changes for existing DBs go into `db.init()` as small `ALTER TABLE` migrations.
2. Exec `su - <root_user>` with a PTY.
3. Wait for the password prompt and send the root password.
4. Send an init line (`stty -echo`, empty `PS1`, `DEBIAN_FRONTEND=readline`) and wait for the `__RP_READY_n__` marker. This is retried because some PAM versions flush typeahead.
5. Run the command as `bash -c '<cmd>'; echo "__RP_""END_$?__"`.

The markers are split by `""` so the echoed input never matches the real output. `split_marker` holds back partial markers across chunks.

**Prompt detection.** If there is no output for `IDLE_SECONDS` and the last line is unterminated, `set_waiting(True)` fires. This is a heuristic: silent progress lines can trigger it briefly. Answers from the UI arrive through an `asyncio.Queue` and are written to the PTY.

**Secrets.** Device passwords are Fernet-encrypted in the DB (`app/crypto.py`; the key is derived from `ROOTPULSE_SECRET`). They must never reach the log:
- `su` input is logged as `***`.
- All output passes through `mask()`.

**Host keys.** Host keys use trust-on-first-use. `devices.host_key` stores the OpenSSH public key, and later connects pass it as asyncssh `known_hosts`. A mismatch is a hard failure.

**Jobs and live events (`app/jobs.py`).**
- `start()` inserts an `actions` row and spawns `_run()` as an asyncio task.
- `running` maps action_id → (task, input queue). It lives in memory only; on startup, `main.lifespan` marks leftover running actions as `interrupted`.
- Every log line goes through `log()`. That writes to `action_log` (the audit log of commands, output, user inputs and system messages) and broadcasts to WebSocket clients.
- Status events go to all clients; they drive the sidebar "waiting" badge, pills and toasts. Log events go only to clients subscribed to that action (`/ws?action=ID`).
- On connect the WS handler registers the client before reading the backlog, then drops queued events with `id <= last` to avoid gaps or duplicates.

**Device list filter.** `/devices?filter=<key>` shows only the devices matching a `main.TARGETS` predicate (`updates`, `security`, `reboot`, `failed`); the dashboard tile "Neustart nötig" links to `?filter=reboot`. The mass-action dialog still counts over all visible devices. The dashboard shows only the warning for pending security updates; open vulnerabilities without a fix are deliberately left to the device pages and `/packages?pending=open`.

**Mass actions.** `POST /actions` takes either `device_ids` or a `target` key from `main.TARGETS`, a predicate on `devices_view()` entries. With more than one device it skips devices that already have an active action and gives all actions a shared `actions.batch_id`; the progress view is `/actions?batch=<id>`, and JS keeps `RP.batch` (action_id → status) in sync from WS status events. Actions start as `queued`; `jobs._run` holds the `_slots` semaphore (`ROOTPULSE_PARALLEL`) only around the SSH session. Use `jobs.ACTIVE` / `jobs.ACTIVE_SQL` for "still running" checks, because `queued` counts as active.

**Permissions (`app/rbac.py`).** Roles hold a JSON list of permission keys from `rbac.PERMISSIONS` plus a scope: all devices or the devices in their `role_device_groups`. Device-scoped permissions follow the scope; global ones (management) ignore it, and any device permission implies `device.view` on those devices. The built-in Administrator role (`builtin=1`) always has every permission. `main.current_user` returns a dict with `acc` (`rbac.Access`); guard routes with `Depends(require(perm))` or `check(user, perm, device_id)`, filter lists with `devices_view(acc)` / `acc.sql_filter()`. Templates get `has(perm)` / `can(perm, device_id)`; macros in `_ui.html` need `import ... with context` to see them. WS clients carry their visible device set, so status events and the waiting count are filtered per user. `admin_guard()` rolls back user changes that would leave no enabled local Administrator.

**LDAP (`app/ldap_auth.py`).** Optional, configured in the UI and stored as JSON in `settings` (bind password Fernet-encrypted). ldap3 is blocking, so `main.ldap_login` calls it via `asyncio.to_thread`; these functions must not touch the DB. Login is allowed if a directory group maps to a role (`ldap_group_roles`, DN compared case-insensitively) or the LDAP user was released with direct roles. Group roles are cached in `users.ldap_role_ids` at login. Local users win on a name clash; switching LDAP off ends LDAP sessions.

**Two-factor login (TOTP).** Local users only; RFC 6238 in `crypto.totp_*` (stdlib). The secret is Fernet-encrypted in `users.totp_enc`, `users.totp_last` holds the last accepted time step so a code cannot be replayed. After the password, `login` stores only `mfa_uid`/`mfa_at` in the session (no `uid`), and `/login/totp` finishes via `_finish_login`. Failed codes are rate-limited in memory (`_mfa_fails`). Users set it up on `/account` (the pending secret waits in the session until confirmed); admins reset it with `reset_totp` in the user modal.

**Trusted CAs (`app/trust.py`).** Extra CA certificates (TLS-inspecting proxies) live in `trusted_cas` and are added on top of certifi via `trust.ssl_context()` (cached, reset on change). Pass it as `verify=` to every outbound httpx client. On a verify failure `updater.check` fetches the presented chain unverified (`trust.fetch_chain`, private `_sslobj.get_unverified_chain` before Python 3.13) into `updater.latest["chain"]`; `/system` offers it for import. The context sets `VERIFY_X509_PARTIAL_CHAIN` so a trusted intermediate suffices. `updater` imports `trust` lazily because the self-update helper imports `updater` without a database. Image pulls go through the host's Docker daemon, which needs the CA in the host trust store.

**Schedules (`app/scheduler.py`).** Own 5-field cron parser (`next_run`, `build`, `describe`), evaluated in `ROOTPULSE_TZ`. `scheduler.loop` (started in `lifespan`) checks every 30 s for `next_run <= now` and calls `main.run_schedule`, which goes through the same `main.launch()` as the UI with the owner's current `rbac.Access`, `skip_busy=True`, and the actor name `Zeitplan „…“`. Saving a schedule makes the saver its owner. On startup all `next_run` values are recomputed, so missed runs are skipped. One-time schedules store `@once YYYY-MM-DDTHH:MM` in the `cron` column (`scheduler.ONCE`); `next_run` returns None once it is past. Schedules can also target a single device (`device:<id>` in `all_targets`, shown as "Einzelnes Gerät" in `action_fields`; `mass_ctx` leaves these out). The form posts `target=device` plus `target_device`, which `_schedule_form` joins; `_save_schedule` checks the device is visible to the saver. Past one-time schedules show "erledigt" (ran) or "verpasst" (RootPulse was down). The device page has a "Neustart planen" modal (needs `schedules.manage` and `action.reboot` on the device) that posts such a one-time reboot schedule directly. Templates get the time zone as global `TZ`.

**Services.** The inventory reads `systemctl list-units` and `list-unit-files` into `facts.services` and `facts.services_failed`. The `service` action takes `"<op> <unit>"`; `inventory.service_command` whitelists the op and the unit-name pattern, so `action.service` never allows arbitrary commands. The command ends with a `systemctl show` block after `==svc==`; `jobs.update_service` writes that single unit back into the facts without running a full inventory.

**Local accounts.** The inventory section `accounts` (`inventory.ACCOUNTS`, also appended after `==acct==` to every account action) prints `u\t…` lines for root and uid ≥ 1000 plus `k\t<authorized_keys line>`; only the first char of the shadow hash leaves the host. The `account` action takes `"<op> <user> [arg]"`; `inventory.account_command` validates op, user name (`USER_RE`) and key (`key_line`: no options, blob must match its type) and shell-quotes everything. Home-directory file work runs as the account owner via `setpriv` (`asu`), so root never follows a planted symlink. `jobs.patch_facts` writes the refreshed list back. The device-page modals send `acct_op`/`acct_user`/`acct_arg`, which `action_start` joins into the command. In templates use `a["keys"]`, not `a.keys`.

**Command templates (`command_templates`, `/templates`).** Every template is its own device-scoped permission `tpl:<id>` (`rbac.template_key`). Ids use AUTOINCREMENT so a deleted template's grants never pass to a new one. The built-in Administrator role gets all `tpl:` keys. `main.resolve_action(kind, command, params)` is the single place that maps a UI or schedule kind (`tpl:<id>`, `service`, built-ins) to the stored kind, label, permission and final command, and both `launch` and `_save_schedule` go through it. Placeholders are `{{name}}`, every value is `shlex.quote`d, and form fields are named `param.<id>.<name>`. A schedule stores the params as JSON in `schedules.command`. Templates and their placeholder inputs render through the `template_fields` macro; `app.js` shows only the inputs of the checked template (`data-tpl-for`).

**Package search (`/packages`).** It queries `device_packages` joined with `devices` under `acc.sql_filter("device.view", "p.device_id")`. The LIKE escape character is `!`. The version filter uses `inventory.vercmp` (dpkg ordering). A query version without an epoch is compared against the package version with its epoch stripped. Pending updates come from each device's `facts.upgradable`. With `pending=all|security|open|obsolete` (the dashboard tiles and warnings link there) the page instead lists the pending updates of all visible devices, grouped by package; `q` is optional there and also matches CVE ids. The row key is `pending`, not `update`, because Jinja resolves `r.update` to `dict.update`.

**Backup/restore (`main.backup_download`, `main.restore_db`).** The download is a `conn.backup()` snapshot of the whole DB. A restore validates the upload (quick_check, core tables, one device password must decrypt with the current secret), copies it over the live connection with `src.backup(db.conn)`, then runs `prepare_db()` (the same startup steps as `lifespan`) and writes a new `settings.session_epoch`. Sessions carry the epoch from login, and `session_user()` rejects a mismatch, because user ids from before the restore may belong to someone else.

**Inventory.** `app/inventory.py` holds a shell script that prints `==section==` headers plus a parser. `SCRIPT` is built by concatenating string literals around `ACCOUNTS`; keep the whole expression in parentheses before `.strip()`, otherwise only the last literal is stripped and lines run together (`doneif`). `test_inventory_script_syntax` runs `bash -n` on it (POSIX hosts only). The parsed facts are stored as JSON in `devices.facts_json`. That includes the upgradable packages from `apt-get -s dist-upgrade`, held packages, and the reboot reasons: the reboot-required flag and its `.pkgs` file, running vs. newest kernel in `/boot`, and `needrestart -b`. The full `dpkg-query` package list (only status `installed`; removed packages with leftover config files, `rc`, are filtered out) is popped from the facts and stored in the `device_packages` table inside one explicit transaction, because the connection is in autocommit mode. A successful `upgrade` and every non-cancelled `reboot` trigger `jobs.follow_up`: it waits on the SSH port by TCP only (reboot: first until it closes, max. 3 min; then until it opens, max. 15 min; plus `SETTLE` seconds), then starts an `inventory` unless the device is busy, so the device is not left marked as failed while it restarts.

Obsolete packages (`facts.obsolete`, None = not collected): installed versions no configured repository offers any more – apt `apt list --installed` entries marked `[installed,local]` (only if `/var/lib/apt/lists` has package lists, else every package would count), dnf `repoquery --extras`. Shown in the device tab "Veraltet", on `/packages?pending=obsolete` as a dashboard tile and as a count chip in the device list's Updates column.

Package history: in the same transaction `jobs` diffs the stored list against the new one (`inventory.package_changes`) into `package_changes` (old/new version NULL = installed/removed); the first inventory is only the baseline. CVEs are collected on the host, so no package data leaves for a third party: apt runs `apt-get changelog` once per source package of each security update and keeps the CVE ids from entries newer than the installed `${source:Version}` (section `cves`, `p`/`c` lines; stops at the first `timeout`); dnf uses `updateinfo list --security --with-cve` (`rpm_cves`, with Red Hat severity). `_attach_cves` sets `u["cves"]` and `u["severity"]` on the upgradable entries; templates render them with the `cves` macro.

**Open vulnerabilities without a fix (`app/secdata.py`).** For Debian, Ubuntu and RHEL 8–10 (also used for Rocky and Alma, which ship the same package names), `secdata.loop` (first run after 90 s, then every 10 min) downloads the distro's data once per release (`feed_key` = `os_id/os_codename`, or `rhel/<major>` from `os_version`): Debian's debsecan feed (`parse_debian`; flag [3] `F` = fixed in the release, then it is a pending update and skipped) and Ubuntu's CVE OVAL (`parse_ubuntu`; only criteria whose dpkginfo test has no version state, i.e. "might be affected") and Red Hat's OVAL "including unpatched" (`parse_rhel`; binary names under `<resolution>`; RHEL 10 has no such file, see below). OVAL files are 300–750 MB of XML: `_oval_items` streams them and frees each entry. Only the release name leaves RootPulse. A feed is refetched after a day, or earlier when one of its devices was never checked (`devices.vulns_checked`); failures retry after an hour. `match` compares against `device_packages` (Debian by source package and `source_version`, as debsecan's `is_vulnerable`) and writes `device_vulns`, one row per source package and CVE with the first affected binary and its version. `open_vulns` joins on that binary's current version, so an upgraded package drops out until the next match. It returns update-like dicts (`name`, `from`, `cves`, `severity`, per-CVE `urgency`), so the `cves` macro, `cvss.level` and `severe_cves` work on them unchanged. Shown on `/packages?pending=open` (filter `level`, default HIGH) and the device tab "Lücken ohne Update" (deliberately not on the dashboard). `cvss._wanted` rates these CVEs after the pending-update ones.

RHEL 10 (`rh_loop`, every 6 h, only while such a device exists): `rh_sync` mirrors Red Hat's security data API into `rh_cves` (source package names with an open `fix_state` for RHEL 10, from each CVE record; only CVE ids leave). The first run queues every CVE the API lists for RHEL 10 (~25,000 requests, `RH_DELAY` apart, a few hours); later runs queue the CVEs from the VEX `changes.csv` newer than `settings.rh10_changes`. Queued = `fetched IS NULL`, so an interrupted sync resumes. `rh10_feed()` returns None until the queue is empty; `refresh` then treats `rhel/10` like a downloaded feed. `match` looks up both the binary and the source name for non-Debian feeds.

**CVSS (`app/cvss.py`).** `cvss.loop` (started in `lifespan`, first run after 60 s) fetches the NVD rating for every CVE id in the devices' pending updates into `cve_scores` (only CVE ids leave RootPulse); rated entries are refreshed after 30 days, unrated ones after 1 day. Rate limit: `DELAY` between requests, faster with `ROOTPULSE_NVD_API_KEY`. `cvss.SCORES` is the in-memory copy (reloaded in `prepare_db`), exposed to templates as `CVSS`. `cvss.cve_level(c, u)` rates one CVE: the distro rating via `DISTRO` first (per CVE from `u["urgency"]` for open vulnerabilities, else the advisory's `u["severity"]`), NVD only where the distro has none, because distros rate for their own build and config; `cvss.level(u)` is the worst of an entry; `main.severe_cves` builds the dashboard warning for HIGH/CRITICAL, including how many of them are kernel CVEs (`KERNEL_RE` on the source names).

RHEL family: the script branches on `command -v apt-get`, else `dnf`. The dnf branch runs with `LC_ALL=C` and emits `rpm_*` sections: `dnf check-update` (with `rc=`, since exit 1 means unknown rather than zero updates; wrapped long names are joined), `updateinfo --security`, `versionlock`, and `needs-restarting -r/-s`. `pkg_manager` in the facts says which branch ran. The `update`/`upgrade` commands in `jobs.COMMANDS` branch the same way at runtime.

**Audit log survives device deletion.** `actions` stores `device_name` and `username` as text, and `device_id` is `ON DELETE SET NULL`.

**Self-update (`app/updater.py` + `app/selfupdate.py`).** `apply()` passes the image to switch to as the helper's second argument (`python -m app.selfupdate <old-id> <image>`). This requires `/var/run/docker.sock` mounted into the container, and the container runs as root for that reason.
1. `updater.check()` polls GitHub `releases/latest` anonymously; repo and image must be public.
2. `apply()` inspects its own container via `socket.gethostname()` and pulls the new image anonymously.
3. It starts a `rootpulse-updater` helper container from the *new* image, running `python -m app.selfupdate <old-id>`.
4. The helper stops, renames and recreates the container with the same config. It strips env, labels and CMD values that came from the old image, so the new `ROOTPULSE_VERSION` takes effect. If the new container is not running after 10 s, it rolls back.

This deliberately avoids `docker compose`, because Portainer web-editor stacks have no compose files on the host. The helper container is kept after it exits so `/system` can show its logs. The version shown in the UI comes from the `VERSION` build arg → `ROOTPULSE_VERSION`.

**Frontend.**
- Templates share macros from `templates/_ui.html`: inline Lucide icons, `pill`, `modal`, `device_form`.
- `static/app.js` handles theme, toasts, `<dialog>` modals, `data-confirm` forms (custom dialog, never native `confirm()`), bulk selection, the WebSocket, and the terminal renderer (handles `\r` and ANSI SGR colors).
- Tailwind scans the templates and `app.js` (`@source` in `input.css`), so class names built in JS must appear as literal strings there.
- Times are rendered client-side from `<time data-ts>`.
- CSRF protection relies on the `SameSite=Strict` session cookie plus POST-only mutations; the WebSocket also checks Origin.
