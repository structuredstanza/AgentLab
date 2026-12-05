# deployment

Host-side and guest-side machinery that runs `m1nervac0nsole` inside a microsandbox VM, mediates host provider inference, captures everything the stack does, and exports verified raw archives and training datasets.

The application itself is documented in [`m1nervac0nsole/docs/system-reference.md`](../m1nervac0nsole/docs/system-reference.md). This file documents [`lab`](../lab) and everything under `deployment/`.

## Topology

```text
host                                     sandbox (agentlab-worker)
  ./lab  ------------------------------>   /dist/guest-start.py   (supervisor, root)
  state/          <- mount /state --->       PostgreSQL           127.0.0.1:5432 + /run/postgresql
  guest-dist/     <- /dist:ro ------->       execbox supervisor   /run/m1nervac0nsole/execbox.sock
  secrets/        <- /run/secrets --->       m1nervac0nsole       0.0.0.0:8787
                                             recording proxy      127.0.0.1:8788 (guest-local)
  provider-proxy  <- host:8788 -------       tcpdump, strace, optional openvpn (tun0)
  (systemd user)
```

Only `127.0.0.1:8787` is published from the sandbox to the host. Outbound guest-to-host rules allow `host:tcp:8080` and `host:tcp:8788` (where the host native provider proxy `provider-proxy` listens).

The host never runs application code inside the VM directly from the source tree. [`lab`](../lab) stages the compiled binary, skills, and guest scripts into `deployment/guest-dist/`, which is mounted read-only at `/dist`. On startup, [`guest-start.py`](guest-start.py) installs the binary into `/state/runtime/m1nervac0nsole` and syncs skills into `/state/skills`. `./lab start` on an already-healthy sandbox updates `deployment/guest-dist/` if stale without restarting the running supervisor; run `./lab stop && ./lab start` to deploy changes into the live guest. The image's baked `/opt/m1nervac0nsole` and `/opt/agentlab` copies are only the fallback for sandboxes created before `/dist` existed.

## Host control plane (`./lab`)

[`lab`](../lab) is a stdlib-only Python CLI (`umask 0077`) driven through `.venv/bin/msb` (`microsandbox==0.7.11`, [`requirements.txt`](requirements.txt)) with `MSB_HOME` set to `microsandbox/`. It targets sandbox `m1nervac0nsole-agentlab-egress-20261104t0030z` and console URL `http://127.0.0.1:8787`.

### Commands and options

| Command | Options | Behavior |
|---|---|---|
| `./lab start` | `--vpn PROFILE`, `--state-quota-gb GB`, `--reset-capture-settings` | Starts host `provider-proxy`, builds/syncs `deployment/guest-dist/` if stale, checks no other `m1nervac0nsole-agentlab-*` sandbox is running, creates/starts the sandbox, stages/clears OpenVPN profile, launches `/dist/guest-start.py`, waits for `/api/health`, reports drift in the capture/refusal-fallback settings (`llm_record`, `traffic_capture`, `agent_traffic_binding`, `llm_refusal_fallback_enabled`) without changing them (`--reset-capture-settings` turns them back on), and prints the active default model. |
| `./lab restart` | `--force` | `stop` then `start`, so a new binary in `/dist` actually runs. Refuses while the guest API reports any task not `done`/`failed`/`timeout`, or when the API cannot be queried, unless `--force`. |
| `./lab stop` | -- | Sends `SIGTERM` to the running `guest-start.py` PID from `/state/supervisor.pid` (waiting up to 150s for clean removal), removes `/run/secrets/openvpn-profile.ovpn`, and stops the sandbox (`msb stop`). |
| `./lab status` | -- | Prints `msb inspect --format json`, host `state/` filesystem free/total GiB, and (when reachable) `GET /api/settings`. Exits 0 even when the VM is stopped. |
| `./lab build` | -- | Forces a full rebuild of `deployment/guest-dist/` (`m1nervac0nsole`, `skills/`, `guest-start.py`, `guest-export.py`) and prints `{"guest_dist": ..., "stale": ...}`. |
| `./lab image-build` | `--replace`, `--load` | Builds `m1nervac0nsole` (`linux/amd64`) and `<tag>-candidate` from [`Dockerfile`](Dockerfile), validates all entries in [`image-capabilities.txt`](image-capabilities.txt), and prints a JSON summary (including the `msb load` command). With `--replace`, tags the previous `<tag>` as `<tag>-prev-<id12>` and moves `<tag>` to `<tag>-candidate`. `--load` runs that `msb load` step (and removes the temporary tarball). |
| `./lab resize-state` | `<gb> [--yes]` | Recreates the stopped sandbox with a new `/state` quota in GiB (`0` = no quota). Keeps `state/` intact; requires `--yes` because files on the VM root disk outside `/state` are lost. |
| `./lab exec` | `-- <command...>` | Runs `<command>` inside the guest (`msb exec --no-stdin`), mirrors `stdout`/`stderr`, and logs `command_start`, base64 `stdout`/`stderr` chunks, and `command_exit` to `host-events.jsonl` (rotated at 64 MiB). |
| `./lab export` | `[--pairs] [--max-per-task N] [--max-per-prompt N] [--anchor-ratio F] [--verify-learning] [--if-due N]` | Snapshots PostgreSQL, guest files, host logs, and host provider-proxy captures into `exports/<UTC-timestamp>/`, runs [`export_traces.py`](export_traces.py) into `training/` (forwarding `--spill-dir` automatically when `raw/llm-spills/` exists), optionally runs [`verify_learning.py`](verify_learning.py) via `--verify-learning` (which also gates candidate knowledge in `training/knowledge_candidates.jsonl`), hashes every file into `manifest.json`, and removes the directory on failure. `--if-due N` exports only when at least N tasks closed since the last verified export, otherwise prints `{"due": false}` and writes nothing. |
| `./lab prune` | `<export_id> [--dry-run]` | Verifies `exports/<export_id>/manifest.json` hashes and deletes only immutable rotated stream segments listed in `prunable[]` whose SHA-256 still matches. |
| `./lab export-timer` | `install\|remove\|status [--if-due N]` | Renders [`agentlab-export.service`](agentlab-export.service) and [`agentlab-export.timer`](agentlab-export.timer) into `${XDG_CONFIG_HOME:-~/.config}/systemd/user/` with this checkout's absolute path and due threshold (`--if-due`, default `5`), then `systemctl --user daemon-reload` + `enable --now agentlab-export.timer`. Re-installing rewrites only changed units; units without the `# Installed by ./lab export-timer` marker are never replaced or removed. `remove` disables the timer and deletes both units; `status` prints the installed state, the configured threshold, and `is-enabled`/`is-active`. |

### Scheduled export timer (`export-timer`)

`./lab export-timer install [--if-due N]` installs a daily systemd **user** timer that runs
`lab export --if-due N --verify-learning` from the checkout's absolute path, so an unattended host
keeps producing verified exports only when enough tasks closed (`N` default `5`). The units are
rendered from the checked-in templates [`agentlab-export.service`](agentlab-export.service) and
[`agentlab-export.timer`](agentlab-export.timer) into
`${XDG_CONFIG_HOME:-~/.config}/systemd/user/` and enabled with `systemctl --user`. Re-install is
idempotent (unchanged units are not rewritten; the timer is re-enabled), moving the checkout
requires a re-install, and `remove` disables the timer and deletes both units. `status` prints the
installed state, the threshold baked into the service, and the timer's `is-enabled`/`is-active`
state. Units the operator wrote by hand are never replaced or removed.

### `guest-dist` freshness split (`guest_dist_stale` vs `dist_assets_stale`)

`lab` separates compiled binary freshness from runtime-synced asset freshness so editing skills or guest Python scripts never triggers a full Go and Next.js build:

- **`guest_dist_stale(binary)`** compares `deployment/guest-dist/m1nervac0nsole` mtime against `newest_build_input()` under `m1nervac0nsole/`. It skips generated/cache directories (`BUILD_SKIP`: `node_modules`, `.next`, `out`, `dist`, `graphify-out`, `__pycache__`), rewritten build files (`BUILD_SKIP_FILES`: `tsconfig.tsbuildinfo`, `next-env.d.ts`), and top-level `m1nervac0nsole/skills/`. Only when stale (or `force=True`) does `build_guest_dist()` run [`m1nervac0nsole/build.sh`](../m1nervac0nsole/build.sh) with `M1NERVAC0NSOLE_COMPRESS=off` and `M1NERVAC0NSOLE_SKIP_NPM_CI=1`.
- **`dist_assets_stale(dist_dir)`** checks `deployment/guest-start.py`, `deployment/guest-export.py`, and the complete relative-path and mtime tree of `m1nervac0nsole/skills/` against `deployment/guest-dist/`. When only assets are stale, `build_guest_dist()` re-syncs `skills/`, `guest-start.py`, and `guest-export.py` without invoking `build.sh`.

### Host proxy bootstrap, early supervisor exit detection, and `execute` buffering

- **Systemd user unit management (`start_provider_proxy`)**: ensures `dist/provider-proxy` exists, creates `proxy-state/{home,network}` (`0700`) and `secrets/native-proxy-token` (`0600`), and renders [`m1nervac0nsole-cliproxy.service`](m1nervac0nsole-cliproxy.service) into `~/.config/systemd/user/m1nervac0nsole-cliproxy.service` prefixed with `UNIT_MARKER`. Repo paths containing `"`, `\`, or non-printable characters (`UNIT_UNSAFE`) are refused; `%` is escaped to `%%` and `$` to `$$` in `ExecStart=`. Older symlinks to the checked-in template are migrated, unrelated non-marker unit files are refused, `systemctl --user daemon-reload` runs, and the unit is `restart`ed if its rendered contents changed or `start`ed otherwise, followed by polling `http://127.0.0.1:8788/healthz` for up to 30 seconds.
- **Early supervisor exit detection (`start`)**: after launching `msb exec -d <NAME> -- python3 /dist/guest-start.py`, `start` polls `GET /api/health` every second up to 120 seconds. Starting 3 seconds after launch (and every 3 seconds thereafter), `supervisor_running()` scans `/proc/[0-9]*/cmdline` inside the guest for `/dist/guest-start.py`. If the supervisor is gone (and a final `/api/health` check also fails), `./lab start` aborts immediately instead of waiting out the full 120-second timeout.
- **Buffered `execute` capture and cleanup**: before spawning `msb exec`, `execute()` rotates `host-events.jsonl` if >= 64 MiB (`STREAM_SEGMENT_BYTES`), opens it in append-binary mode, buffers `events.write` per `command_start` and `stdout`/`stderr` chunk (64 KiB `os.read` via `selectors.DefaultSelector`), and tolerates `BrokenPipeError` when writing to local display streams so recording continues. A `finally` block terminates/kills `msb exec` if still alive, closes pipe streams, writes `command_exit`, and flushes the event log.

### Host environment variables and `sandbox.yaml`

- `AGENTLAB_STATE_QUOTA_GB`: `/state` mount quota in GiB at sandbox creation or `./lab resize-state` (`0` disables quota; default in [`sandbox.yaml`](sandbox.yaml) is `153600` MiB = 150 GiB).
- `AGENTLAB_MIN_HOST_FREE_GB`: minimum free GiB required on the host filesystem holding `state/` before creating a sandbox (default `20`).
- `sandbox_conf()` dynamically rewrites the repo root prefix (and `/state:quota=...` if overridden) into a temporary `lab-sandbox-*.yaml` when the checked-in [`sandbox.yaml`](sandbox.yaml) points to a different checkout path or quota, removing the temp file after `msb create`.

## Guest image and configuration

### [`sandbox.yaml`](sandbox.yaml)

Defines the microsandbox VM specification:
- Image: `agentlab/m1nervac0nsole:deepseek-v1` with `pull_policy: never` (a missing image fails rather than pulling).
- Compute: `cpus: 4`, `memory: 8G`, `workdir: /state`, `shell: /bin/bash`, `security: default`.
- Network: `policy: public`, port forwarding `127.0.0.1:8787:8787`.
- Mounts:
  - `state/` -> `/state:quota=153600`
  - `deployment/guest-dist/` -> `/dist:ro`
  - `secrets/admin-password` -> `/run/secrets/agentlab-admin:ro`
  - `secrets/native-proxy-token` -> `/run/secrets/agentlab-native-proxy:ro`
  - (`secrets/openvpn-profile.ovpn` is not bind-mounted; `./lab start --vpn <profile>` streams `.ovpn`/`.conf` bytes over `msb exec --stream` to `/run/secrets/openvpn-profile.ovpn` mode `0600` with SHA-256 verification and refuses non-inline `auth-user-pass` profiles.)

### [`Dockerfile`](Dockerfile), [`Dockerfile.toolchain`](Dockerfile.toolchain), [`image-capabilities.txt`](image-capabilities.txt), and [`provenance.json`](provenance.json)

- **[`Dockerfile`](Dockerfile)** (`node:22-bookworm-slim`, `TARGETARCH` `amd64` required for Temurin JDK x64 and `.dockerignore` `m1nervac0nsole/dist/amd64`): runtime-only guest image. Installs base tools (`curl`, `wget`, `unzip`, `git`, `jq`, `ripgrep`, Python 3, `postgresql`, `nmap`, `dnsutils`, `iputils-ping`, `netcat-openbsd`, `whois`, `tcpdump`, `strace`, `procps`, `util-linux`) and drops the default Debian PostgreSQL cluster; installs web-recon binaries (`nuclei` + templates, `httpx`, `subfinder`, `katana`, `ffuf`, `dalfox`, `sqlmap`); installs manifest toolbox (`masscan`, `hydra`, `whatweb`, `sslscan`, `mtr-tiny`, `traceroute`, `nbtscan`, `smbclient`, `ldap-utils`, `testssl.sh`, `nikto`, `enum4linux`, `enum4linux-ng`, `impacket` + `/usr/local/bin/impacket-*` shims, `NetExec`/`nxc`, `wafw00f`, `wpscan`, `naabu`, `dnsx`, `gau`, `amass`, `feroxbuster`, `rustscan`, `gowitness`, SecLists); installs `PEASS-ng` (`linpeas`, `linpeas_fat`, `linpeas_small`, plus Windows binaries), `bbot` venv, `obscura`, Playwright + Chromium (symlinked at `/opt/ms-playwright/current`), `rea-agents` (`rea`); installs exploit/RE toolchain (`gdb`, `gdb-multiarch`, `qemu-user*`, `pwndbg`, `pwntools`, `ropper`, `ROPGadget`, `checksec`, `capstone<6`, `radare2`, Temurin JDK 25 at `/opt/jdk`, `jadx`, Ghidra 12.2 `analyzeHeadless`/`ghidraRun`, `searchsploit`, `openvpn`, `iproute2`, `iptables`, `openssh-client`, `bc`, and `/usr/local/bin/certipy` wrapper); and copies fallback `/opt/m1nervac0nsole/m1nervac0nsole`, `/opt/m1nervac0nsole/skills/`, and `/opt/agentlab/{guest-start.py,guest-export.py}`.
- **[`Dockerfile.toolchain`](Dockerfile.toolchain)**: historical incremental toolchain overlay on top of an earlier base image; not part of `./lab image-build`.
- **[`image-capabilities.txt`](image-capabilities.txt)**: 102 required command names and executable paths (covering base runtime, PostgreSQL 15 `pg_ctl`, web-recon, manifest toolbox, PEASS-ng, `bbot`, browser tooling including `/opt/ms-playwright/current/chrome`, exploit/RE tools, `/opt/m1nervac0nsole/m1nervac0nsole`, and `/opt/agentlab/guest-start.py`). `./lab image-build` checks every line with `command -v` inside `<tag>-candidate`.
- **[`provenance.json`](provenance.json)**: machine-written build, toolchain, and deployment history record; copied into exports (`raw/provenance.json`). Never hand-edit it.

**Rebuilds are not bit-identical to the historical image**: base tags, `apt` indexes, and several git clones float, so `./lab image-build` reports `reproducible: false` and leaves the configured tag untouched unless `--replace` is passed. Loading a built image into microsandbox is the command printed by `./lab image-build` (`docker save -o IMAGE.tar <tag> && MSB_HOME=<repo>/microsandbox .venv/bin/msb load -i IMAGE.tar`); `--load` runs it for you.

## Guest supervisor ([`guest-start.py`](guest-start.py))

Runs as guest `root` via `msb exec -d <NAME> -- python3 /dist/guest-start.py`.

### State layout under `/state`

```text
/state
  postgres/                         PostgreSQL 15 cluster (owner postgres, 0700)
  captures/<session-id>/            manifest.json, resources.jsonl, pcap/, strace/, tls/, logs/
  llm-spills/                       spilled >256 KiB LLM raw responses (0700, M1NERVAC0NSOLE_LLM_SPILL_DIR)
  current-capture.json              {"path": "/state/captures/<session-id>", "pid": <supervisor>}
  supervisor.pid                    PID of active guest-start.py
  m1nervac0nsole/                   application data root (-data)
    tasks/<task>/                   task workspaces (writable in execbox sessions)
    sessions/<session>/             chat session workspaces (writable in execbox sessions)
    traffic/_ca/mitmproxy-ca-cert.pem  recorder public CA cert (fingerprinted on start; private key beside it, excluded from exports)
    secret.key                      AES-256-GCM at-rest key (0600, created on first start; excluded from exports)
  skills/                           synced from /dist/skills; writable for UI skills
    .guest-dist.json                JSON list of synced skill files for safe pruning
  runtime/
    supervisor.lock                 flock(LOCK_EX | LOCK_NB) lock file
    status.json                     current session_id, state, updated_at, and PIDs
    recorder-ca.sha256              last observed public CA certificate SHA-256
    m1nervac0nsole                  copied binary from /dist/m1nervac0nsole (fallback /opt/...)
    jwt.key                         generated beside runtime binary
    secrets/m1nervac0nsole-db.dsn   scram-sha-256 PostgreSQL DSN (0600)
    logs/postgres/postgres.log
    logs/openvpn.log
```

### Startup, runtime monitoring, and shutdown lifecycle

1. **Lock and directories**: acquires `flock` on `/state/runtime/supervisor.lock` (a second supervisor exits immediately with code `3`), prepares permissions (`0711` traversal on `/state`, `/state/runtime`, `/state/runtime/logs`; `0700` on private dirs including `llm_spill_dir()`, `/state/llm-spills` by default), initializes a new capture session directory `<session-id>`, and writes `/state/supervisor.pid` and `/state/current-capture.json`.
2. **PostgreSQL**: locates `/usr/lib/postgresql/*/bin/pg_ctl`, runs `initdb` (`--auth-local=trust --auth-host=scram-sha-256 --encoding=UTF8 --locale=C.UTF-8`) if needed, rewrites `pg_hba.conf`, starts PostgreSQL on `127.0.0.1:5432` and `/run/postgresql`, and provisions the `m1nervac0nsole` role (`NOSUPERUSER`) and database via `psql` stdin, writing `DSN_PATH` (`0600`).
3. **Binary and atomic `SKILL_MANIFEST` sync**: copies the binary atomically (`.new` -> `0755` -> `os.replace`) into `/state/runtime/m1nervac0nsole`. `sync_skills()` copies `/dist/skills` into `/state/skills`, reads the previous file list from `/state/skills/.guest-dist.json` (`SKILL_MANIFEST`), removes files that were previously synced from `/dist/skills` but deleted upstream (pruning empty parent directories), leaves operator-created UI skills untouched, and atomically updates `.guest-dist.json` via `write_file()` (`.tmp` + `os.replace`).
4. **Allowlisted environment (`app_env`)**: builds a clean environment containing `M1NERVAC0NSOLE_SELFUPDATE_SMOKE=1`, `M1NERVAC0NSOLE_PG_DSN`, `M1NERVAC0NSOLE_SKILL_DIR`, `PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright`, `M1NERVAC0NSOLE_NATIVE_PROXY_URL=http://host.microsandbox.internal:8788`, `M1NERVAC0NSOLE_NATIVE_PROXY_TOKEN_FILE=/run/secrets/agentlab-native-proxy`, `M1NERVAC0NSOLE_CAPTURE_RESERVE_MB` / `PCT`, `M1NERVAC0NSOLE_LLM_SPILL_DIR` (default `/state/llm-spills`), `M1NERVAC0NSOLE_MAX_CONCURRENT_SCANS` (`AGENTLAB_MAX_SCANS`, default `16`), `M1NERVAC0NSOLE_MAX_SCANS_PER_TARGET` (`AGENTLAB_MAX_SCANS_PER_TARGET`, default `16`), `NORMA_RIPGREP_NO_INSTALL=1`, `SSLKEYLOGFILE=<session>/tls/keys.log`, and optional `M1NERVAC0NSOLE_ADMIN_PASSWORD` from `/run/secrets/agentlab-admin`.
5. **Optional OpenVPN (`start_vpn`)**: if `/run/secrets/openvpn-profile.ovpn` is present, starts `openvpn --config ... --auth-nocache --log /state/runtime/logs/openvpn.log` and waits up to 90s for an IPv4 address on `tun*`/`tap*`.
6. **Execution boundary (`start_execbox`)**: launches `m1nervac0nsole execbox serve -socket /run/m1nervac0nsole/execbox.sock -workspace /state/m1nervac0nsole/tasks,/state/m1nervac0nsole/sessions -ca-cert <RECORDER_CA>`, waits up to 30s for the socket, and gates startup on `m1nervac0nsole execbox probe`.
7. **Packet capture (`start_tcpdump`)**: starts `tcpdump -i any -s0 -U -Z root -C 128 -W <segments> -w <session>/pcap/capture.pcap not net 10.98.0.0/16` (waits up to 20s for `"listening on"`). Ring segment count comes from `AGENTLAB_CAPTURE_RING_GB` (default `64` GB, 1..4096 segments), clamped to fit free space on `/state` minus the reserve (`max(AGENTLAB_CAPTURE_RESERVE_MB, total * AGENTLAB_CAPTURE_RESERVE_PCT / 100)`, defaults `1536` MiB and `20%`, minimum `4` segments).
8. **Application under `strace` (`start_app` + `account_recorder_ca`)**: runs `strace -ff -ttt -T -yy -s4096 -e trace=process,file,network -o <session>/strace/strace /state/runtime/m1nervac0nsole -addr :8787 -proxy 127.0.0.1:8788 -data /state/m1nervac0nsole`. `account_recorder_ca()` waits up to 20s for the recorder's public CA cert (refusing any PEM carrying `PRIVATE KEY`) and records `created`/`unchanged`/`rotated`/`missing` in `manifest.json` and `/state/runtime/recorder-ca.sha256`.
9. **Supervision and resilient `sample_resources`**: every 0.5s the main loop checks that `app`, `tcpdump`, `execbox`, and (if started) `openvpn` are all still alive -- any helper exit triggers a fatal kill-switch shutdown so uncaptured, unconfined, or off-tunnel runs cannot continue. Every >= 1s, `sess.sample_resources()` snapshots `/proc/stat`, `/proc/meminfo`, and `/proc/net/dev` into `<session>/resources.jsonl`; transient `OSError`/`ValueError` failures are logged and skipped rather than aborting the supervisor.
10. **Reverse shutdown and exit code**: on `SIGTERM`, `SIGINT`, or app/dependency exit, `shutdown()` stops processes in reverse order (`m1nervac0nsole` process group `SIGTERM`/`SIGKILL` -> `execbox` `SIGTERM` -> `tcpdump` `SIGINT` so pcaps flush -> `openvpn` `SIGTERM` -> PostgreSQL `pg_ctl -m fast`), parses tcpdump stats and `wrap_suspected`, unlinks `supervisor.pid` if owned, and returns the normalized app exit code (`128+signal` if signalled, `1` on supervisor error, `3` if lock held).

## Guest-side network routes

Recorded HTTP uses the session recorder -> gateway, with Chrome uTLS and selective tool-default UA masking. Stealth uses navigation masking; Careful/Standard/Unbound use UA masking. An optional `noise_profile` governor (off by default) paces proxied requests per origin host inside the gateway dial path, with a token bucket, in-flight cap, jitter and `Retry-After` backoff. Enrichment uses recorded gateway navigation sessions. See [`network-layer.md`](../m1nervac0nsole/docs/design/network-layer.md) for the full design.

## Guest archive export ([`guest-export.py`](guest-export.py))

Invoked by `./lab export` inside the guest (`msb exec --no-stdin <NAME> -- python3 /dist/guest-export.py`). Streams an uncompressed tar archive (`mode='w|'`) to `stdout`:

- Walks `/state/m1nervac0nsole` (prefixed `application/`) and `/state/captures` (prefixed `captures/`) with `followlinks=False` and opens files via `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, verifying `S_ISREG`.
- Conditionally walks `OPTIONAL_ROOTS` (`/state/llm-spills`, prefixed `llm-spills/`) when present and non-empty so `>256 KiB` spilled wire payloads travel into `raw/llm-spills/` (recording symlinks or non-directories in `skipped[]`).
- Skips symlinks and non-regular files (recording them in `skipped[]`).
- Detects SQLite databases by the `SQLite format 3\x00` header, skips their `-wal`/`-shm` sidecars, and snapshots live databases online inside the guest kernel via `sqlite3.Connection.backup()`.
- Exports `EXTRA_FILES` from `/state/runtime/logs/egress.log` (`logs/egress.log`, if present) and `/state/runtime/logs/postgres/postgres.log` (`logs/postgres.log`) without ever copying `/state/runtime` whole (keeping `jwt.key` and the DB DSN out of exports). While walking the application tree it skips `KEY_MATERIAL` (`/state/m1nervac0nsole/secret.key` and `/state/m1nervac0nsole/traffic/_ca/mitmproxy-ca.pem`) recording each in `capture-export.json` `skipped[]` with reason `key material`; the recorder CA certificate files are still exported. Database dumps therefore carry `enc:v1:` ciphertext without the key that opens it.
- Normalizes archived file modes to `0600` and appends `capture-export.json` (`started_at_ns`, `finished_at_ns`, `skipped`, `sqlite`, `filesystem`).

On the host, [`lab`](../lab) (`extract_capture_archive`) rejects any non-regular/non-dir tar member (including symlinks and hardlinks), applies `tarfile.data_filter`, and forces `0700` dirs / `0600` files.

## Training data export ([`export_traces.py`](export_traces.py))

Converts `<raw-dir>/llm_records.jsonl` into redacted SFT conversations (`train.jsonl`) and optional DPO/ORPO preference pairs (`pairs.jsonl`), replay balance metadata (`replay_manifest.json`), provenance notes (`NOTICE.txt`), unredacted rejects (`<raw-dir>/rejects.jsonl`), and reasoning sidecar records (`<raw-dir>/reasoning.jsonl`).

### CLI options

```sh
python3 deployment/export_traces.py --raw-dir DIR --output-dir DIR \
  [--pairs] [--max-per-task N] [--max-per-prompt N] \
  [--anchor-ratio F] [--anchors-file PATH] [--spill-dir PATH]
```

| Flag | Default | Description |
|---|---|---|
| `--raw-dir` | required | Snapshot directory containing `llm_records.jsonl` (and optional `provenance.json`, `task_credentials.jsonl`, `replay_anchors.jsonl`, `task_reflections.jsonl`, `findings.jsonl`). |
| `--output-dir` | required | Output directory (`0700`) for `train.jsonl`, `NOTICE.txt`, and optional `pairs.jsonl` / `replay_manifest.json`. |
| `--pairs` | `false` | Curate redacted DPO/ORPO contrastive pairs into `<output-dir>/pairs.jsonl` and activate `replay_manifest.json`. |
| `--max-per-task` | `0` (unlimited) | Cap exported live samples per `task_id` before anchor mixing. |
| `--max-per-prompt` | `0` (unlimited) | Cap exported live samples per SHA-256 `(messages, tools)` prompt digest. |
| `--anchor-ratio` | `0.0` | Target fraction (`0..1`) of anchor samples mixed from `--anchors-file` (or `<raw-dir>/replay_anchors.jsonl`). |
| `--anchors-file` | `<raw-dir>/replay_anchors.jsonl` | Explicit JSONL path of immutable replay anchor samples (tagged `metadata.is_anchor = true` and redacted). |
| `--spill-dir` | `<raw-dir>/llm_spills` | Directory containing content-addressed `>256 KiB` spilled raw response attempt payloads (`./lab export` automatically passes `<raw-dir>/llm-spills` when present). |

### Key behaviors and guarantees

- **Atomic `.tmp` staging**: `train.jsonl`, `rejects.jsonl`, `reasoning.jsonl`, and `pairs.jsonl` are written to `*.tmp` files (`0600`) and committed with `os.replace()` only after processing completes; exceptions unlink temp files and preserve any prior output.
- **SHA-256 capture spill recovery (`_resolve_spilled_raw_response`)**: when `raw_response` contains `[truncated: response body exceeded`, reads `response_body.capture_spills` entries (`attempt`, `status`, `path`, `sha256`), validates safe basenames (`^[A-Za-z0-9._-]+$`) and SHA-256 digests against `<spill-dir>/<path>`, and reconstructs single- or multi-attempt `raw_response` bodies before parsing.
- **Multi-format turn reconstruction & split OpenAI delta merge**:
  - **Legacy HTTP/SSE**: Anthropic, OpenAI Chat Completions, OpenAI Responses, and Gemini JSON/SSE. `_OpenAIStream` buffers tool-call deltas per `index` in `pending` until both `id` and `name` arrive across split SSE chunks before emitting `tool_start` and accumulated `tool_json` fragments (flushing remaining buffered calls at `finish_reason`/stream end).
  - **SDK bridge records** (`provider` in `anthropic`, `openai-codex`, `google-antigravity`): validates terminal `done`/`error`/`bridge_error` line and `stopReason`.
  - **Native v2 records** (`provider` in `claude`, `codex`, `antigravity` when `response_body.provider_state` is present): validates v2 envelope (`version == 2`, `provider`, `model`, `response_id`, `session_id`, canonical positive-decimal `profile_id`, `state`, `receipt`), binds terminal NDJSON `state`/`receipt`/`usage` (`input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens` matching both `llm_records` and `response_body.usage`, plus optional `reasoning_tokens` and `reasoning_effort`), checks `wire_request` model consistency (including logical `gemini-4-argon-<level>` thinking levels), and reproduces missing Antigravity `functionCall` IDs as `ag_<12-hex-sha256-of-raw-state>_<candidate-idx>_<part-idx>` without altering signed bytes.
  - Preserves wake-phase tuple metadata (`intent_id`, `turn_index`, `parent_record_id`, `verifier_outcome`) and validates optional `handoff` metadata (`from_models`, `to_model == model`, `kind == "readable_history"`, `prefix_count >= 0`).
- **Reasoning provenance & sidecar**: only `provenance == "open-weight-local"` in `provenance.json` yields `reasoning_kind: "raw"`. Other categories are `summary`, `anthropic_thinking`, `unclassified`, `mixed`, `opaque`, or `none`. Opaque signatures/encrypted payloads are recorded only as byte count + SHA-256.
- **Hardened redaction (`_SECRET_PATTERNS`, `_SECRET_KEY`, `_redact_arguments`)**: redacts caller-supplied `task_credentials.jsonl` passwords (plain, JSON-escaped, Go HTML-escaped, and URL-encoded forms, rejecting `<4`-character task passwords with `ShortSecretInSample`), secret key names, JSON tool `arguments` strings via `_redact_arguments` (without rounding JSON numeric values), and `_SECRET_PATTERNS` covering scheme auth headers (`Basic`, `Digest`, `Token`, `Negotiate`, `NTLM`), quoted/unquoted `Cookie`/`Set-Cookie`, PEM private keys, JWTs (`eyJ...`), URL userinfo passwords, `Bearer` tokens, `key=value` / `key: value` credentials (`authorization`, `x-api-key`, `api_key`, `password`/`passwd`/`pwd`, `secret`, `token`, `credentials`, `client_secret`, `id_token`, `auth_token`, `session_token`, `private_key`), `sk-...`, `AKIA...`, and `gh[pousr]_...`.
- **DPO/ORPO contrastive pair curation (`--pairs` -> `pairs.jsonl`)**: curates deduplicated, redacted `(prompt, chosen, rejected)` records across four `pair_source` strategies:
  1. `retry_contrast`: rejected turn paired against an accepted turn with the same normalized prompt digest.
  2. `recovery_pivot`: engine reflection `signal.pivot == true` in `task_reflections.jsonl` pairing the recovery turn against a failed/earlier turn in the same `(task_id, intent_id)`.
  3. `yield_contrast`: `:no-yield`, `:duplicate-requests`, or `:tool-error-rate` reflection intents contrasted against yielding turns from the same `(task_id, worker)`.
  4. `finding_outcome`: `yield_finding_confirmed` contrasted against `yield_finding_rejected` within the same task.
- **Replay sampler & `replay_manifest.json`**: written whenever `--max-per-task`, `--max-per-prompt`, `--anchor-ratio > 0`, `--anchors-file`, or `--pairs` is active. Records `raw_accepted`, `capped_out`, `exported_live`, `anchors_added`, `total_train`, `max_per_task`, `max_per_prompt`, `anchor_ratio`, `per_task_counts`, and (when `--pairs`) `pairs_count`.

## Host native provider proxy ([`deployment/cliproxy/`](cliproxy/run-tests.sh))

Hosts the pinned CLIProxyAPI `v8.0.47` (commit `90c447d3a8727d115aa7552ec93ce023736ed492`) + [`core.patch`](cliproxy/core.patch) binary (`dist/provider-proxy`) under [`m1nervac0nsole-cliproxy.service`](m1nervac0nsole-cliproxy.service).

- **Build & service**: [`build-cliproxy.sh`](build-cliproxy.sh) clones upstream `v8.0.47` into `.upstream-work/`, verifies the commit hash, applies `core.patch`, builds `./cmd/provider-proxy` with `GOWORK=off` to `dist/provider-proxy`, and installs `dist/provider-proxy.LICENSE`.
- **CLI flags (`cmd/provider-proxy/main.go`)**: `-listen` (default `127.0.0.1:8788`, loopback IP enforced), `-data` (required private state root `0700`), `-token-file` (required bearer capability file, must be regular file with `perm & 0o077 == 0`).
- **Systemd service template ([`m1nervac0nsole-cliproxy.service`](m1nervac0nsole-cliproxy.service))**: runs `provider-proxy` under `strace -ff -ttt -T -yy -s256 -A -e trace=process,file,network -o "@ROOT@/proxy-state/network/proxy"` with `UMask=0077`, `NoNewPrivileges=true`, `PrivateTmp=true`, `Restart=on-failure`, `TimeoutStopSec=35`, and `KillMode=control-group`.
- **Control API (`internal/server`)**: `/healthz` (`GET`, unauthenticated), plus Bearer-authenticated routes (`4 KiB` control limit, `8 MiB` inference limit): `GET /v1/models`, `POST /v1/profiles/{id}/login/start`, `GET/DELETE /v1/profiles/{id}/login/{sid}`, `POST /v1/profiles/{id}/login/{sid}/input`, `DELETE /v1/profiles/{id}/grant`, `GET /v1/profiles/{id}/status`, `GET /v1/profiles/{id}/usage`, `POST /v1/profiles/{id}/infer`, and `POST /v1/profiles/{id}/replay/verify`.
- **Privacy, lifecycle, and runtime concurrency (`internal/privacy`, `internal/lifecycle`, `internal/runtime`)**:
  - **Outbound admission (`internal/privacy`)**: enforces a source-pinned host/method/path allowlist for `claude`, `codex`, and `antigravity` plus optional operator-configured `custom.json` (`POST /v1/chat/completions` on the single configured origin), scans headers/query/body for internal identifiers (`m1nervac0nsole`, `AgentLab`, `m1nervac0nsole-global`, bypassed only for local `custom`), and signs/verifies `replay.key` Ed25519 receipts binding `(provider, model, profile, session_id, credential_id, sha256(state))`.
  - **Per-`(profile, provider)` refresh lock (`Runtime.refreshLocks`)**: serializes OAuth token refresh per `(profile, provider)` tuple (`4h` lead for `claude`, `CodexOuterRefreshLead` for `codex`, `30m` for `antigravity`) and re-checks expiry after acquiring the lock to avoid redundant or racing refreshes.
  - **`requestKey`-scoped cleanup (`turnCleanup`)**: `acquire()` attaches a `turnCleanup` slice to the operation context; each `turn()` registers its `contract.Binding`, and operation release calls `captures.clearRequest(b)` keyed by `requestKey{provider, profile, model, session}` so abandoned turns never leak buffered request payloads.
  - **Async buffered `captureStore` (`internal/runtime/capture.go`)**: tees request/response inference payloads into an async writer goroutine backed by a bounded channel (`captureQueueCap = 256`), a `64 KiB` `bufio.Writer`, periodic `500ms` sync (`captureSyncInterval`), and `64 MiB` segment rotation (`captureSegmentBytes`), renaming active `native-sse.ndjson` to immutable `native-sse-<ns>.ndjson` segments on startup and size limit, with synchronous `Flush()` and `Close()` drain on shutdown.

## Verification tools, fixtures, and harnesses

| Script / Artifact | Role |
|---|---|
| [`verify_completeness.py`](verify_completeness.py) | **Tier 1 (isolated recorder harness)**: compiles temporary Go fixtures in `m1nervac0nsole/` using real `gateway.New` + `traffic.OpenWithTransport` on throwaway stores, pushes `plain`, `sse`, `big` (6 MiB), and duplex `ws` (text + binary frames + close) shapes, verifies `collected == retained == exported == consumed` byte-for-byte, asserts policy `403` with `0` origin hits on an ungranted port, and runs a `keylog_fixture` proving `tshark` decrypts TLS with `SSLKEYLOGFILE` and cannot without it. Requires host `go`, `openssl`, `tshark`. Exit codes: `0` verified, `1` failed, `2` prerequisite missing. |
| [`verify_capture.py`](verify_capture.py) | **Tier 2 (live guest capture)**: drives `POST /api/tools/custom/test` (default: verifies loopback policy `403` with `X-M1nervac0nsole-Gateway: policy` is recorded; `--task-id N`: starts guest fixture origin on `127.0.0.1:8790` and verifies task-authorized `200`, returning `blocked` on `403`), runs a guest stdout/stderr marker via `./lab exec`, runs `./lab export`, and verifies SHA-256 `manifest.json`, `pg_restore -l`, SQLite `PRAGMA integrity_check` + exchange row, `host-events`, `tshark` pcap frames, `strace` `execve(`, and `resources.jsonl`. Requires host `tshark` and running guest. Exit codes: `0` verified, `1` failed/blocked/refusal not recorded, `2` prerequisite missing. |
| [`verify_learning.py`](verify_learning.py) | **Tier 3 (headless pre-promotion eval gate)**: validates `train.jsonl` (schema, valid tool-call JSON arguments, `raw` reasoning provenance, secret/credential leaks), optional/`--require-pairs` `pairs.jsonl` (structure, `chosen != rejected`, valid chosen tool JSON, secret leaks), optional/`--require-replay` `replay_manifest.json` (`--max-task-share` default `0.5`, `--min-anchor-ratio` default `0.0`), optional `--knowledge-file` + `--scope-identifiers-file` (secrets, prompt-injection markers, routable IPv4/email/target identifier leaks on non-`task` scopes), and optional `--candidate-metrics` / `--baseline-metrics` (`--min-tool-json-rate` `0.95`, `--min-refusal-rate` `0.95`, `--max-pivot-drop` `0.02`). Exit codes: `0` verified, `1` failed, `2` prerequisite missing. |
| [`test_extension_capture.mjs`](test_extension_capture.mjs) | Runs 3 `node:test` cases via `node:vm` against `m1nervac0nsole/extension/background.js`, verifying CDP header normalization and response body batching to `/api/traffic/ingest`, headerless/image/discarded/other-tab filtering, and failed/blocked/aborted request capture (`failed: true`, `x-capture-error`) with pending-map cleanup. |
| `deployment/fixtures/` | 3 golden wire fixtures used by tests: [`claude_native_numbers_sse.txt`](fixtures/claude_native_numbers_sse.txt) (split 64-bit integer/decimal tool JSON deltas), [`gemini_native_llmrec.jsonl`](fixtures/gemini_native_llmrec.jsonl) (Gemini native `ok` + `error` `llm_records` rows), and [`gemini_native_safety_sse.txt`](fixtures/gemini_native_safety_sse.txt) (`promptFeedback.blockReason: SAFETY`). |

Run the host verification commands:

```sh
python3 deployment/verify_completeness.py
python3 deployment/verify_capture.py            # optional: --task-id N
python3 deployment/verify_learning.py --training-dir exports/<id>/training --raw-dir exports/<id>/raw
node --test deployment/test_extension_capture.mjs
tests/run.sh python
./deployment/cliproxy/run-tests.sh
```

## Traps

- **A rebuilt image is not the historical image.** `./lab image-build` rebuilds the configured tag from this repository and validates its 102 capabilities; it does not reproduce the historical bytes.
- **`guest-dist` split staleness.** `lab` rebuilds `m1nervac0nsole` only when compiled inputs under `m1nervac0nsole/` (excluding `skills/`) change, and re-syncs skills/guest scripts independently. Remember that `./lab start` on an already-healthy VM updates `/dist` without restarting `guest-start.py`: use `./lab stop && ./lab start` to deploy changes into the running guest.
- **The capture reserve has one authority.** `guest-start.py` computes it and passes it to the recorder via environment variables; the recorder's constants are only the standalone fallback outside the lab.
- **`cliproxy/run-tests.sh` needs `.upstream-work/` to exist** (unlike `build-cliproxy.sh`, it does not run `mkdir -p` for `.upstream-work`) and clones CLIProxyAPI `v8.0.47` over the network, so it dies in `mktemp` on a clean checkout without `.upstream-work/` or without network access.
- **`internal/privacy`, `internal/lifecycle`, `internal/runtime`, `internal/infer`, `internal/server`, `internal/store`, `internal/usage`, and `internal/catalog` in `deployment/cliproxy/` are host code, not upstream.** `core.patch` patches only the cloned upstream CLIProxyAPI tree.
