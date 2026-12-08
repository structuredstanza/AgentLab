#!/usr/bin/python3
"""AgentLab guest supervisor (stdlib only; runs as guest root via `msb exec`).

Start order: lock -> PostgreSQL (/state/postgres, loopback TCP + /run/postgresql socket)
-> m1nervac0nsole DB role/database -> tcpdump (must report "listening on")
-> execbox supervisor (privileged, must pass its own session probe)
-> m1nervac0nsole under strace.
Stop order on SIGTERM/SIGINT or m1nervac0nsole exit: m1nervac0nsole group -> execbox (SIGTERM)
-> tcpdump (SIGINT, flushes pcap) -> PostgreSQL (pg_ctl -m fast).

The execbox supervisor owns every namespace, cgroup and firewall change for tool
processes; the backend only talks to it over /run/m1nervac0nsole/execbox.sock and
never runs inside a session itself.
Exit: m1nervac0nsole's exit code (128+signal if killed), 1 on any failure, 3 if another supervisor holds the lock.
Outputs: /state/runtime/{m1nervac0nsole,jwt.key,status.json,secrets/m1nervac0nsole-db.dsn,logs/...}
         /state/captures/<session-id>/{manifest.json,pcap/,strace/,logs/}
"""
import datetime as dt
import fcntl
import glob
import hashlib
import json
import os
import pwd
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time
import traceback
import urllib.parse

STATE = "/state"
RUNTIME = f"{STATE}/runtime"
LOCK_PATH = f"{RUNTIME}/supervisor.lock"
STATUS_PATH = f"{RUNTIME}/status.json"
SUPERVISOR_PID = f"{STATE}/supervisor.pid"
CURRENT_CAPTURE = f"{STATE}/current-capture.json"
DSN_PATH = f"{RUNTIME}/secrets/m1nervac0nsole-db.dsn"
PGDATA = f"{STATE}/postgres"
PG_LOGDIR = f"{RUNTIME}/logs/postgres"
PG_LOG = f"{PG_LOGDIR}/postgres.log"
PG_SOCKDIR = "/run/postgresql"
PG_PORT = 5432
PG_OPTS = f"-c listen_addresses=127.0.0.1 -c port={PG_PORT} -c unix_socket_directories={PG_SOCKDIR}"
PG_HBA = """# managed by guest-start.py; rewritten on every start
local   all   all                 trust
host    all   all   127.0.0.1/32  scram-sha-256
"""
M1NERVAC0NSOLE_DATA = f"{STATE}/m1nervac0nsole"
CAPTURES = f"{STATE}/captures"
LLM_SPILL_DIR = f"{STATE}/llm-spills"
ADMIN_SECRET = "/run/secrets/agentlab-admin"
DIST = "/dist"
# ./lab build stages the host build here (read-only mount). The image's baked
# copies are only the fallback for a sandbox created before the mount existed.
DIST_BIN = f"{DIST}/m1nervac0nsole"
IMAGE_BIN = DIST_BIN if os.path.exists(DIST_BIN) else "/opt/m1nervac0nsole/m1nervac0nsole"
# Skills must stay writable (create_skill, upload), so the build is synced into
# /state at every start instead of being read from the mount.
SKILLS_DIR = f"{STATE}/skills" if os.path.isdir(f"{DIST}/skills") else "/opt/m1nervac0nsole/skills"
SKILL_MANIFEST = f"{STATE}/skills/.guest-dist.json"
BROWSERS_DIR = "/opt/ms-playwright"
# Guest-local capture proxy; not the host native provider proxy, which also listens on 8788.
M1NERVAC0NSOLE_ARGS = ["-addr", ":8787", "-proxy", "127.0.0.1:8788", "-data", M1NERVAC0NSOLE_DATA]
# Decoded string arguments per syscall. 256 cut real paths, argv elements and
# payload fragments mid-value, so a trace could not be read back as evidence.
STRACE_STRING_LIMIT = 4096
STRACE_ARGS = ["-ff", "-ttt", "-T", "-yy", f"-s{STRACE_STRING_LIMIT}", "-e", "trace=process,file,network"]


def now_iso():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="microseconds")


def log(msg):
    print(f"[guest-start {now_iso()}] {msg}", flush=True)


SEGMENT_MB = 128   # tcpdump -C counts millions of bytes
MIN_SEGMENTS = 4
# Ring ceiling in GB, before the free-space cap below; tcpdump -W takes the
# segment count derived from it. Raise it for long engagements.
RING_GB_DEFAULT = 64
# Headroom left on /state for Postgres, the binary, the DB WAL, exports and the
# next session's early writes: 20% of the volume, never less than this floor.
# Without it the ring can fill the volume - a live engagement reached 100% on a
# 5.8 GB filesystem and took the whole stack down with it.
#
# This is the single definition of the capture reserve in the deployed lab: the
# packet ring below and the recording proxy's stream/WebSocket capture both stop
# at it. The proxy gets the same numbers through app_env, so the two cannot
# drift; its own constants are only the standalone default for a run outside the
# lab.
CAPTURE_RESERVE_MB_DEFAULT = 1536
CAPTURE_RESERVE_PCT_DEFAULT = 20


def capture_reserve():
    """(floor_mb, pct) for the capture filesystem reserve, from the environment."""
    floor_mb = CAPTURE_RESERVE_MB_DEFAULT
    raw = os.environ.get("AGENTLAB_CAPTURE_RESERVE_MB", "").strip()
    try:
        if raw:
            floor_mb = int(raw)
            if floor_mb <= 0:
                raise ValueError(raw)
    except ValueError:
        log(f"AGENTLAB_CAPTURE_RESERVE_MB={raw!r} is not a positive integer; using {CAPTURE_RESERVE_MB_DEFAULT}")
        floor_mb = CAPTURE_RESERVE_MB_DEFAULT
    pct = CAPTURE_RESERVE_PCT_DEFAULT
    raw = os.environ.get("AGENTLAB_CAPTURE_RESERVE_PCT", "").strip()
    try:
        if raw:
            pct = int(raw)
            if not 1 <= pct < 100:
                raise ValueError(raw)
    except ValueError:
        log(f"AGENTLAB_CAPTURE_RESERVE_PCT={raw!r} is not a percentage in 1..99; using {CAPTURE_RESERVE_PCT_DEFAULT}")
        pct = CAPTURE_RESERVE_PCT_DEFAULT
    return floor_mb, pct


CAPTURE_RESERVE_MB, CAPTURE_RESERVE_PCT = capture_reserve()


def ring_reserve_mb(st):
    """Free space to keep on the capture filesystem: CAPTURE_RESERVE_PCT of it, floor CAPTURE_RESERVE_MB."""
    total_mb = st.f_blocks * st.f_frsize // (1024 * 1024)
    return max(CAPTURE_RESERVE_MB, total_mb * CAPTURE_RESERVE_PCT // 100)


def ring_ceiling_segments():
    """AGENTLAB_CAPTURE_RING_GB (default 64) worth of SEGMENT_MB segments, 1..4096."""
    raw = os.environ.get("AGENTLAB_CAPTURE_RING_GB", "").strip()
    try:
        gb = int(raw) if raw else RING_GB_DEFAULT
        if gb <= 0:
            raise ValueError(raw)
    except ValueError:
        log(f"AGENTLAB_CAPTURE_RING_GB={raw!r} is not a positive integer; using {RING_GB_DEFAULT}")
        gb = RING_GB_DEFAULT
    return max(1, min(4096, gb * 1000 // SEGMENT_MB))


MAX_SEGMENTS = ring_ceiling_segments()


def ring_segments():
    """Segments that fit on /state with ring_reserve_mb() still free.

    MAX_SEGMENTS is only an upper bound. Sizing it from the actual filesystem
    means a small volume degrades to a shorter capture instead of filling the
    disk and killing the engagement.
    """
    try:
        st = os.statvfs(M1NERVAC0NSOLE_DATA)
        free_mb = st.f_bavail * st.f_frsize // (1024 * 1024)
        reserve_mb = ring_reserve_mb(st)
    except OSError:
        return MAX_SEGMENTS
    fits = (free_mb - reserve_mb) // SEGMENT_MB
    return max(MIN_SEGMENTS, min(MAX_SEGMENTS, int(fits)))

# Optional OpenVPN profile, streamed in by `lab start --vpn <file>` before the
# supervisor launches. Absent means no VPN, which is the default.
VPN_PROFILE = "/run/secrets/openvpn-profile.ovpn"
VPN_LOG = f"{RUNTIME}/logs/openvpn.log"
VPN_TIMEOUT = 90  # seconds to reach an address on the tunnel interface
# Simultaneous scans: across the engagement, and against one host. This bounds
# resources, not request rate. An operator can change them without rebuilding.
MAX_SCANS = int(os.environ.get("AGENTLAB_MAX_SCANS", "16"))
MAX_SCANS_PER_TARGET = int(os.environ.get("AGENTLAB_MAX_SCANS_PER_TARGET", "16"))
# A session's forwarded packets cross its veth (source in this /16, see
# execbox/netns.go randomSubnet) and again on tun0 after MASQUERADE with the
# tunnel address as source. Excluding the /16 keeps the tun0/eth copy once; the
# session-to-gateway leg (DNAT to loopback) is the recorder's evidence, and
# gateway, recorder and backend loopback traffic uses 127.0.0.1 sources, so it stays.
SESSION_NET = "10.98.0.0/16"
CAPTURE_FILTER = f"not net {SESSION_NET}"
# Unprivileged execution boundary. The supervisor is a privileged process of its
# own: it owns every namespace, cgroup and firewall change, and the backend only
# asks it over a Unix socket. It must be up before the backend starts, because the
# backend installs its client at startup, and its socket lives under /run so a
# session's mount namespace cannot see it. The backend itself never runs inside a
# session: it is the controller, not a tool.
EXECBOX_SOCKET_DIR = "/run/m1nervac0nsole"
EXECBOX_SOCKET = f"{EXECBOX_SOCKET_DIR}/execbox.sock"
EXECBOX_TIMEOUT = 30
# The only directories a tool process may write that outlive it: task workspaces
# (worker, planner, main agent, browser profiles and downloads) and chat session
# workspaces. A session also gets a private tmpfs at /tmp, which no other process
# can see and which dies with the session. Everything else is read-only or
# absent, and the app's data root, keys and database socket are never mounted.
EXECBOX_WORKSPACES = f"{M1NERVAC0NSOLE_DATA}/tasks,{M1NERVAC0NSOLE_DATA}/sessions"
# The recorder's public CA certificate, created by the backend at its first start.
# The supervisor mounts a copy of this file alone, read-only, at this same path in
# every tool session, because the backend hands that path to every client as its
# trust anchor. The directory also holds the signing key and is never mounted.
RECORDER_CA = f"{M1NERVAC0NSOLE_DATA}/traffic/_ca/mitmproxy-ca-cert.pem"
CAPTURE_LIMITS = {
    "tool": "tcpdump",
    "interface": "any",
    "filter": CAPTURE_FILTER,
    "snaplen": "-s0 (full packets)",
    "flush": "-U (per packet)",
    "rotation": f"-C {SEGMENT_MB} (~{SEGMENT_MB} million bytes per segment) -W {MAX_SEGMENTS}",
    "max_segments": MAX_SEGMENTS,
    "approx_max_bytes": SEGMENT_MB * 1_000_000 * MAX_SEGMENTS,
    "reserve_mb": CAPTURE_RESERVE_MB,
    "reserve_pct": CAPTURE_RESERVE_PCT,
    "reserve": f"the packet ring and the recording proxy keep max({CAPTURE_RESERVE_MB} MiB, {CAPTURE_RESERVE_PCT}%) free on {M1NERVAC0NSOLE_DATA}; the proxy stops spooling at that floor (labelled partial) and keeps forwarding",
    "overflow": "ring: after max_segments the oldest segment is overwritten; wrap_suspected=true when all slots are in use",
    "privileges": "-Z root (no privilege drop; output directory is root-only)",
    "strace": f"m1nervac0nsole under strace: process/file/network syscalls, string arguments up to {STRACE_STRING_LIMIT} bytes",
    "not_captured": "HTTPS/TLS payloads are ciphertext in the pcap; the gateway's origin TLS keys are in tls/keys.log inside this session, so the pcap decrypts with them",
    "tamper": "guest root can modify or delete captures and this manifest",
    "native_transport": "Provider sockets run in the host native provider proxy; guest PCAP captures the host API and task traffic. Host provider-proxy network syscalls are exported separately.",
}
START_TIMEOUT = 20
APP_STOP_TIMEOUT = 30
TCPDUMP_STOP_TIMEOUT = 20
PG_TIMEOUT = 60

STOP = {"signal": None}


class Fatal(Exception):
    pass


def write_file(path, data, mode=0o644):
    if isinstance(data, str):
        data = data.encode()
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def chown_postgres(path):
    pw = pwd.getpwnam("postgres")
    os.chown(path, pw.pw_uid, pw.pw_gid)


def as_postgres(argv):
    return ["runuser", "-u", "postgres", "--", *argv]


def run(cmd, what, input_=None, redact=()):
    r = subprocess.run(cmd, input=input_, capture_output=True)
    if r.returncode != 0:
        text = (r.stdout + r.stderr).decode(errors="replace")
        for s in redact:
            text = text.replace(s, "***")
        raise Fatal(f"{what} failed (rc={r.returncode}): {text.strip()[-1500:]}")
    return r


def proc_info(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            cmdline = f.read().replace(b"\0", b" ").decode(errors="replace").strip()
        with open(f"/proc/{pid}/stat") as f:
            starttime = int(f.read().rsplit(")", 1)[1].split()[19])
    except OSError:
        return {"pid": pid, "alive": False}
    return {"pid": pid, "cmdline": cmdline, "starttime_ticks": starttime}


def signal_group(pgid, sig):
    try:
        os.killpg(pgid, sig)
        return True
    except ProcessLookupError:
        return False


def wait_group_gone(pgid, timeout):
    deadline = time.monotonic() + timeout
    while signal_group(pgid, 0):
        if time.monotonic() > deadline:
            return False
        time.sleep(0.2)
    return True


def exit_code(rc):
    return 128 - rc if rc < 0 else rc


def on_signal(signum, _frame):
    STOP["signal"] = signal.Signals(signum).name


def acquire_lock():
    os.makedirs(RUNTIME, exist_ok=True)
    fd = os.open(LOCK_PATH, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        log(f"another guest supervisor holds {LOCK_PATH}; refusing to start a duplicate")
        sys.exit(3)
    os.ftruncate(fd, 0)
    os.write(fd, f"{os.getpid()}\n".encode())
    return fd  # kept open by the caller for the process lifetime


def llm_spill_dir():
    return os.environ.get("M1NERVAC0NSOLE_LLM_SPILL_DIR", "").strip() or LLM_SPILL_DIR


def prepare_dirs():
    pw = pwd.getpwnam("postgres")
    spill_dir = llm_spill_dir()
    for d in (RUNTIME, f"{RUNTIME}/secrets", PG_LOGDIR, M1NERVAC0NSOLE_DATA, CAPTURES, spill_dir, PG_SOCKDIR, PGDATA):
        os.makedirs(d, exist_ok=True)
    for parent in (STATE, RUNTIME, f"{RUNTIME}/logs"):
        os.chmod(parent, 0o711)  # PostgreSQL needs traversal; host AgentLab remains private.
    os.chmod(PG_LOGDIR, 0o700)
    os.chmod(f"{RUNTIME}/secrets", 0o700)
    os.chmod(CAPTURES, 0o700)
    os.chmod(spill_dir, 0o700)
    for d in (PG_LOGDIR, PG_SOCKDIR, PGDATA):
        os.chown(d, pw.pw_uid, pw.pw_gid)
    os.chmod(PG_SOCKDIR, 0o775)
    os.chmod(PGDATA, 0o700)


class Session:
    def __init__(self):
        self.id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + secrets.token_hex(4)
        self.dir = os.path.join(CAPTURES, self.id)
        self.logs = os.path.join(self.dir, "logs")
        self.pcap = os.path.join(self.dir, "pcap")
        self.strace = os.path.join(self.dir, "strace")
        self.tls = os.path.join(self.dir, "tls")
        for d in (self.dir, self.logs, self.pcap, self.strace, self.tls):
            os.makedirs(d, mode=0o700, exist_ok=True)
        self.m = {
            "schema": "agentlab.capture-session/1",
            "session_id": self.id,
            "state": "starting",
            "started_at": now_iso(),
            "ended_at": None,
            "exit_code": None,
            "supervisor": proc_info(os.getpid()),
            "postgres": {"status": "not_started"},
            "capture": {"status": "not_started", "limits": CAPTURE_LIMITS},
            # The gateway's origin TLS secrets, so the captured pcap can be
            # decrypted. crypto/tls writes the file 0600; it lives inside the
            # session, so it is exported with the capture and never stored in
            # the database.
            "tls": {"keylog": "tls/keys.log", "status": "enabled"},
            "m1nervac0nsole": {"status": "not_started", "strace_args": STRACE_ARGS,
                      "strace_notes": f"process/file/network syscalls; decoded string arguments limited to {STRACE_STRING_LIMIT} bytes"},
            "errors": [],
        }
        self.save()

    def save(self):
        self.m["updated_at"] = now_iso()
        write_file(os.path.join(self.dir, "manifest.json"),
                   json.dumps(self.m, indent=2, sort_keys=True) + "\n", 0o600)
        pids = {"supervisor": os.getpid(), "postgres": self.m["postgres"].get("pid"),
                "tcpdump": self.m["capture"].get("pid"), "m1nervac0nsole_strace": self.m["m1nervac0nsole"].get("strace_pid")}
        write_file(STATUS_PATH, json.dumps({"session_id": self.id, "state": self.m["state"],
                                            "updated_at": self.m["updated_at"], "pids": pids}, indent=2) + "\n")

    def set_state(self, state):
        self.m["state"] = state
        self.save()

    def error(self, msg):
        self.m["errors"].append({"at": now_iso(), "message": msg})
        self.m["state"] = "failed"
        if not self.m.get("exit_code"):
            self.m["exit_code"] = 1
        # Diagnostics must never prevent process cleanup or hide its failure.
        for label, action in (("log", lambda: log(f"ERROR {msg}")), ("manifest", self.save)):
            try:
                action()
            except Exception as error:
                self.m["errors"].append({"at": now_iso(), "message": f"{label} failed: {error}"})

    def sample_resources(self):
        with open("/proc/stat") as stream:
            cpu_ticks = [int(value) for value in stream.readline().split()[1:]]
        with open("/proc/meminfo") as stream:
            memory_kib = {parts[0].rstrip(":"): int(parts[1]) for line in stream
                          if (parts := line.split())[0] in ("MemTotal:", "MemAvailable:", "MemFree:", "Cached:")}
        with open("/proc/net/dev") as stream:
            network = {}
            for line in stream:
                if ":" in line:
                    interface, counters = line.split(":", 1)
                    values = counters.split()
                    network[interface.strip()] = {"rx_bytes": int(values[0]), "rx_packets": int(values[1]),
                                                  "tx_bytes": int(values[8]), "tx_packets": int(values[9])}
        with open(os.path.join(self.dir, "resources.jsonl"), "a") as stream:
            stream.write(json.dumps({"timestamp": now_iso(), "monotonic_ns": time.monotonic_ns(),
                                     "cpu_ticks": cpu_ticks, "memory_kib": memory_kib, "network": network}) + "\n")


# ---------- PostgreSQL ----------

def pg_bindir():
    found = sorted(glob.glob("/usr/lib/postgresql/*/bin/pg_ctl"))
    if not found:
        raise Fatal("no PostgreSQL server binaries under /usr/lib/postgresql/*/bin")
    return os.path.dirname(found[-1])


def pg_init(bindir):
    if os.path.exists(os.path.join(PGDATA, "PG_VERSION")):
        return
    if os.listdir(PGDATA):
        raise Fatal(f"{PGDATA} is not empty and has no PG_VERSION; refusing to initdb over it")
    log(f"initdb {PGDATA}")
    run(as_postgres([f"{bindir}/initdb", "-D", PGDATA, "-U", "postgres", "--auth-local=trust",
                     "--auth-host=scram-sha-256", "--encoding=UTF8", "--locale=C.UTF-8"]), "initdb")


def pg_write_hba():
    path = os.path.join(PGDATA, "pg_hba.conf")
    write_file(path, PG_HBA, 0o600)
    chown_postgres(path)


def pg_start(sess, bindir):
    ctl = f"{bindir}/pg_ctl"
    st = subprocess.run(as_postgres([ctl, "-D", PGDATA, "status"]), capture_output=True).returncode
    if st == 0:
        raise Fatal(f"PostgreSQL already running on {PGDATA}; refusing to start a second server")
    if st != 3:
        raise Fatal(f"pg_ctl status returned {st} for {PGDATA}")
    pid_file = os.path.join(PGDATA, "postmaster.pid")
    if os.path.exists(pid_file):
        os.remove(pid_file)  # stale: pg_ctl status reported no live server
    log("starting PostgreSQL on 127.0.0.1:5432 and " + PG_SOCKDIR)
    sess.m["postgres"].update(status="starting", bindir=bindir)
    run(as_postgres([ctl, "-D", PGDATA, "-l", PG_LOG, "-o", PG_OPTS, "-w", "-t", str(PG_TIMEOUT), "start"]),
        "pg_ctl start")
    with open(pid_file) as f:
        return int(f.readline())


def pg_stop(bindir):
    r = subprocess.run(as_postgres([f"{bindir}/pg_ctl", "-D", PGDATA, "-m", "fast", "-w",
                                    "-t", str(PG_TIMEOUT), "stop"]), capture_output=True)
    return r.returncode, (r.stdout + r.stderr).decode(errors="replace").strip()[-1000:]


def pg_provision(bindir):
    pw = None
    if os.path.exists(DSN_PATH):
        with open(DSN_PATH) as f:
            pw = urllib.parse.urlsplit(f.read().strip()).password
    if not pw or not re.fullmatch(r"[A-Za-z0-9_-]+", pw):
        pw = secrets.token_urlsafe(32)  # urlsafe alphabet: no quoting issues in the psql script
    # Password travels on psql stdin only (never argv); ALTER runs every start so the DSN file stays authoritative.
    script = (
        "\\set ON_ERROR_STOP 1\n"
        f"\\set pw '{pw}'\n"
        "SELECT format('CREATE ROLE m1nervac0nsole LOGIN PASSWORD %L', :'pw') "
        "WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'm1nervac0nsole')\\gexec\n"
        "SELECT format('ALTER ROLE m1nervac0nsole LOGIN NOSUPERUSER PASSWORD %L', :'pw')\\gexec\n"
        "SELECT 'CREATE DATABASE m1nervac0nsole OWNER m1nervac0nsole' "
        "WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'm1nervac0nsole')\\gexec\n"
    )
    run(as_postgres([f"{bindir}/psql", "-X", "-q", "-h", PG_SOCKDIR, "-p", str(PG_PORT),
                     "-U", "postgres", "-d", "postgres", "-f", "-"]),
        "m1nervac0nsole role/database provisioning", input_=script.encode(), redact=(pw,))
    dsn = f"postgres://m1nervac0nsole:{pw}@127.0.0.1:{PG_PORT}/m1nervac0nsole?sslmode=disable"
    write_file(DSN_PATH, dsn + "\n", 0o600)
    return dsn


# ---------- app / inputs ----------

def admin_password():
    try:
        with open(ADMIN_SECRET, "rb") as f:
            raw = f.read()
    except FileNotFoundError:
        log(f"{ADMIN_SECRET} not mounted: M1NERVAC0NSOLE_ADMIN_PASSWORD not set (use the setup-token flow)")
        return None
    pw = raw.rstrip(b"\r\n").decode()
    if not pw:
        raise Fatal(f"{ADMIN_SECRET} is empty")
    return pw


def app_env(dsn, admin_pw, keylog=None):
    # Explicit allowlist: no model/provider variables and no inherited supervisor environment.
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root",
        "LANG": "C.UTF-8",
        "M1NERVAC0NSOLE_SELFUPDATE_SMOKE": "1",
        "M1NERVAC0NSOLE_PG_DSN": dsn,
        "M1NERVAC0NSOLE_SKILL_DIR": SKILLS_DIR,
        "PLAYWRIGHT_BROWSERS_PATH": BROWSERS_DIR,
        "M1NERVAC0NSOLE_NATIVE_PROXY_URL": "http://host.microsandbox.internal:8788",
        "M1NERVAC0NSOLE_NATIVE_PROXY_TOKEN_FILE": "/run/secrets/agentlab-native-proxy",
        # The capture reserve, from the one definition above: the recording proxy
        # stops spooling at the same floor the packet ring keeps free.
        "M1NERVAC0NSOLE_CAPTURE_RESERVE_MB": str(CAPTURE_RESERVE_MB),
        "M1NERVAC0NSOLE_CAPTURE_RESERVE_PCT": str(CAPTURE_RESERVE_PCT),
        "M1NERVAC0NSOLE_LLM_SPILL_DIR": llm_spill_dir(),
        # The guest image ships rg; a tool-time download would be unsandboxed egress.
        "NORMA_RIPGREP_NO_INSTALL": "1",
    }
    env.update({
        "M1NERVAC0NSOLE_MAX_CONCURRENT_SCANS": str(MAX_SCANS),
        "M1NERVAC0NSOLE_MAX_SCANS_PER_TARGET": str(MAX_SCANS_PER_TARGET),
    })
    if keylog:
        # The gateway reads this once at startup and appends each origin
        # handshake's secrets to it, which is what makes the captured pcap
        # decryptable. The path is inside the capture session.
        env["SSLKEYLOGFILE"] = keylog
    if admin_pw is not None:
        env["M1NERVAC0NSOLE_ADMIN_PASSWORD"] = admin_pw
    return env


def sync_skills(src=f"{DIST}/skills", dst=SKILLS_DIR, manifest=SKILL_MANIFEST):
    """Copy the staged build's skills into the writable skill directory.

    Files the previous sync wrote and the build no longer has are removed, so a
    renamed or deleted skill cannot linger. Skills created in the UI are absent
    from the manifest and are left alone.
    """
    if not os.path.isdir(src):
        return 0
    os.makedirs(dst, exist_ok=True)
    try:
        with open(manifest) as f:
            previous = set(json.load(f))
    except (OSError, ValueError):
        previous = set()
    current = set()
    for root, _, files in os.walk(src):
        for name in files:
            rel = os.path.relpath(os.path.join(root, name), src)
            current.add(rel)
            src_path = os.path.join(src, rel)
            target = os.path.join(dst, rel)
            try:
                src_st = os.stat(src_path)
                dst_st = os.stat(target)
                if dst_st.st_size == src_st.st_size and dst_st.st_mtime_ns == src_st.st_mtime_ns:
                    continue
            except OSError:
                pass
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copy2(src_path, target)
    for rel in previous - current:
        path = os.path.join(dst, rel)
        if os.path.isfile(path):
            os.remove(path)
        parent = os.path.dirname(path)
        while parent.startswith(dst + os.sep):
            try:
                os.rmdir(parent)
            except OSError:
                break
            parent = os.path.dirname(parent)
    write_file(manifest, json.dumps(sorted(current)))
    return len(current)


def install_binary():
    if not os.path.exists(IMAGE_BIN):
        raise Fatal(f"{IMAGE_BIN} missing: run ./lab build and recreate the sandbox with ./lab resize-state")
    dst = f"{RUNTIME}/m1nervac0nsole"
    shutil.copyfile(IMAGE_BIN, dst + ".new")
    os.chmod(dst + ".new", 0o755)
    os.replace(dst + ".new", dst)  # jwt.key is generated beside this binary (config.BaseDir) and persists in RUNTIME
    with open(dst, "rb") as f:
        return dst, hashlib.file_digest(f, "sha256").hexdigest()


# ---------- capture ----------

STAT_KEYS = {"packets captured": "captured", "packets received by filter": "received_by_filter",
             "packets dropped by kernel": "dropped_by_kernel"}


def parse_stats(text):
    stats = {}
    for line in text.splitlines():
        for needle, key in STAT_KEYS.items():
            m = re.match(r"\s*(\d+) " + re.escape(needle), line)
            if m:
                stats[key] = int(m.group(1))
    return stats


def list_segments(d):
    segs = []
    for path in sorted(glob.glob(os.path.join(d, "capture.pcap*")), key=os.path.getmtime):
        st = os.stat(path)
        segs.append({"name": os.path.basename(path), "bytes": st.st_size,
                     "mtime": dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).isoformat(timespec="seconds")})
    return segs


def start_execbox(sess, binary):
    """Start the unprivileged execution boundary and prove it can enforce.

    The supervisor runs as root in a session of its own, before the backend: the
    backend installs its client at startup and refuses to spawn a tool process
    without it. The probe is the gate, not a formality - it runs one real session
    through every namespace, the firewall, the cgroup and the uid drop - so a
    configured but unexercised boundary never reaches a task. A supervisor that
    cannot isolate stops the start instead of degrading to unconfined execution.

    The probe runs before the backend because the backend installs its execution
    client at startup: the boundary must be proven before the first task, not
    after it. The probe works in state and cgroup directories of its own, so it
    leaves a running supervisor's sessions and staging alone.
    """
    os.makedirs(EXECBOX_SOCKET_DIR, mode=0o700, exist_ok=True)
    workspaces = EXECBOX_WORKSPACES.split(",")
    for root in workspaces:
        os.makedirs(root, exist_ok=True)
    log_path = os.path.join(sess.logs, "execbox.log")
    cmd = [binary, "execbox", "serve", "-socket", EXECBOX_SOCKET, "-workspace", EXECBOX_WORKSPACES, "-ca-cert", RECORDER_CA]
    with open(log_path, "ab") as logf:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=logf, stderr=logf,
                             start_new_session=True)
    try:
        sess.m["execbox"] = {"status": "starting", "pid": p.pid, "socket": EXECBOX_SOCKET,
                             "workspaces": workspaces, "ca_cert": RECORDER_CA, "log": log_path, "argv": cmd,
                             "started_at": now_iso()}
        sess.save()
        deadline = time.monotonic() + EXECBOX_TIMEOUT
        while not os.path.exists(EXECBOX_SOCKET):
            if p.poll() is not None:
                raise Fatal(f"execbox supervisor exited during start (rc={p.returncode}); see {log_path}")
            if time.monotonic() > deadline:
                raise Fatal(f"execbox supervisor did not create {EXECBOX_SOCKET} within {EXECBOX_TIMEOUT}s")
            time.sleep(0.2)
        probe = subprocess.run([binary, "execbox", "probe", "-workspace", EXECBOX_WORKSPACES],
                               capture_output=True, timeout=EXECBOX_TIMEOUT)
        report = (probe.stdout + probe.stderr).decode(errors="replace").strip()
        if probe.returncode != 0:
            raise Fatal(f"execbox probe failed (rc={probe.returncode}): {report}")
        sess.m["execbox"].update(status="running", process=proc_info(p.pid), probe=report)
        sess.save()
    except BaseException:
        try:
            stop_execbox(sess, p)
        except Exception as error:
            sess.error(f"execbox startup cleanup failed: {error}")
        raise
    log(f"execbox supervisor up on {EXECBOX_SOCKET}")
    return p


def account_recorder_ca(sess, app, watch=(), timeout=START_TIMEOUT):
    """Prove the recorder created its CA and record whether it is new or rotated.

    The supervisor starts before the backend, so the CA does not exist yet when
    the boundary comes up; each tool session looks again. This runs after the
    backend starts. A backend that exits before writing one is fatal; an absent
    CA is recorded and logged instead, because recording can legitimately be off
    and the supervisor already refuses to expose a certificate it cannot read,
    so sessions fail closed with a named cause rather than the VM failing to
    start (and the kill switch below must keep watching the tunnel). A file that
    carries a private key is refused here too, since the supervisor would refuse
    to expose it. The fingerprint is kept across starts so a rotation is visible
    in the manifest.
    """
    deadline = time.monotonic() + timeout
    while not os.path.isfile(RECORDER_CA):
        # Leave dependency failures and shutdown to the main monitoring loop.
        if STOP["signal"] is not None or any(p is not None and p.poll() is not None for p in watch):
            return
        if app.poll() is not None:
            raise Fatal(f"m1nervac0nsole exited (rc={app.returncode}) before creating the recorder CA {RECORDER_CA}")
        if time.monotonic() > deadline:
            sess.m["recorder_ca"] = {"path": RECORDER_CA, "change": "missing",
                                     "exposed": "nothing: no certificate to mount"}
            log(f"recorder CA {RECORDER_CA} did not appear within {timeout}s of the backend start; "
                "HTTPS through the recorder cannot be verified in tool sessions")
            sess.save()
            return
        time.sleep(0.2)
    with open(RECORDER_CA, "rb") as stream:
        data = stream.read()
    if b"PRIVATE KEY" in data or b"BEGIN CERTIFICATE" not in data:
        raise Fatal(f"{RECORDER_CA} is not a public-certificate-only PEM; the execution boundary would refuse to expose it")
    digest = hashlib.sha256(data).hexdigest()
    state = f"{RUNTIME}/recorder-ca.sha256"
    try:
        with open(state) as stream:
            previous = stream.read().strip()
    except FileNotFoundError:
        previous = ""
    change = "created" if not previous else "unchanged" if previous == digest else "rotated"
    write_file(state, digest + "\n")
    sess.m["recorder_ca"] = {"path": RECORDER_CA, "sha256": digest, "previous_sha256": previous or None,
                             "change": change, "exposed": "public certificate only, read-only, at the same path"}
    if change == "rotated":
        log(f"recorder CA rotated: {previous} -> {digest}")
    sess.save()


def stop_execbox(sess, p):
    """Stop the supervisor with SIGTERM so it tears down every live session."""
    if p is None:
        return
    box = sess.m.setdefault("execbox", {})
    if p.poll() is None:
        p.send_signal(signal.SIGTERM)
        try:
            p.wait(EXECBOX_TIMEOUT)
        except subprocess.TimeoutExpired:
            sess.error(f"execbox supervisor ignored SIGTERM for {EXECBOX_TIMEOUT}s; killed, live sessions may leak")
            p.kill()
            p.wait()
    box.update(status="stopped" if p.returncode == 0 else "exited", exit_code=p.returncode,
               stopped_at=now_iso())


def start_vpn(sess):
    """Bring up the OpenVPN tunnel an operator supplied, and prove it carries traffic.

    The profile is streamed into VPN_PROFILE by `lab start --vpn`; without it this
    returns None and nothing changes. Bringing the tunnel up before tcpdump means
    the capture sees the encrypted egress on the real interface, which is the point:
    an engagement's traffic must be attributable and the pcap must show what left.
    """
    if not os.path.exists(VPN_PROFILE):
        return None
    openvpn = shutil.which("openvpn")
    if openvpn is None:
        raise Fatal("an OpenVPN profile was supplied but openvpn is not installed")
    os.makedirs(os.path.dirname(VPN_LOG), exist_ok=True)
    # --auth-nocache keeps credentials out of the process list; --config-file is
    # explicit so a stray /etc/openvpn default cannot be picked up instead.
    cmd = [openvpn, "--config", VPN_PROFILE, "--auth-nocache", "--log", VPN_LOG]
    with open(VPN_LOG, "ab") as logf:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=logf, stderr=logf, start_new_session=True)
    with open(VPN_PROFILE, "rb") as profile:
        profile_digest = hashlib.sha256(profile.read()).hexdigest()
    sess.m["vpn"] = {"status": "starting", "pid": p.pid, "argv": cmd[:2] + ["<profile>"],
                     "profile_sha256": profile_digest,
                     "log": VPN_LOG, "started_at": now_iso()}
    sess.save()
    try:
        deadline = time.monotonic() + VPN_TIMEOUT
        address = ""
        while True:
            if p.poll() is not None:
                raise Fatal(f"openvpn exited during start (rc={p.returncode}); see {VPN_LOG}")
            address = vpn_address()
            if address:
                break
            if time.monotonic() > deadline:
                raise Fatal(f"openvpn did not bring up a tunnel address within {VPN_TIMEOUT}s; see {VPN_LOG}")
            time.sleep(0.5)
        sess.m["vpn"].update(status="running", address=address, interface=vpn_interface(address))
        sess.save()
        log(f"openvpn tunnel up: {address}")
    except BaseException:
        try:
            stop_vpn(sess, p)
        except Exception as error:
            sess.error(f"openvpn startup cleanup failed: {error}")
        raise
    return p

def vpn_interface(address):
    """Name of the interface holding the tunnel address, or '' when it is not up."""
    try:
        out = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return ""
    for line in out.splitlines():
        parts = line.split()
        if len(parts) > 3 and parts[3].split("/")[0] == address:
            return parts[1]
    return ""

def vpn_address():
    """The first non-loopback IPv4 on a tun/tap interface, or '' if none yet."""
    try:
        out = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return ""
    for line in out.splitlines():
        parts = line.split()
        if len(parts) > 3 and parts[1].startswith(("tun", "tap")):
            return parts[3].split("/")[0]
    return ""

def stop_vpn(sess, p):
    vpn = sess.m.get("vpn") or {}
    if p.poll() is None:
        p.send_signal(signal.SIGTERM)
        try:
            p.wait(timeout=15)
        except subprocess.TimeoutExpired:
            signal_group(p.pid, signal.SIGKILL)
            p.wait(timeout=5)
    vpn.update(status="stopped", stopped_at=now_iso(), exit_code=p.returncode)
    sess.m["vpn"] = vpn
    sess.save()

def start_tcpdump(sess):
    tcpdump = shutil.which("tcpdump")
    if tcpdump is None:
        raise Fatal("tcpdump not installed")
    pcap = os.path.join(sess.pcap, "capture.pcap")
    err_path = os.path.join(sess.logs, "tcpdump.stderr.log")
    segments = ring_segments()
    cmd = [tcpdump, "-i", "any", "-s0", "-U", "-Z", "root", "-C", str(SEGMENT_MB),
           "-W", str(segments), "-w", pcap, CAPTURE_FILTER]
    # Record what was actually used, so the manifest never claims a larger ring
    # than the disk allowed — in the declared limits as well as the live values.
    cap = sess.m["capture"]
    cap["rotation"] = f"-C {SEGMENT_MB} (~{SEGMENT_MB} million bytes per segment) -W {segments}"
    cap["max_segments"] = segments
    cap["approx_max_bytes"] = SEGMENT_MB * 1_000_000 * segments
    cap["limits"] = dict(cap.get("limits") or CAPTURE_LIMITS,
                         rotation=cap["rotation"],
                         max_segments=segments,
                         approx_max_bytes=cap["approx_max_bytes"])
    with open(err_path, "wb") as errf:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=errf, stderr=errf, start_new_session=True)
    try:
        sess.m["capture"].update(status="starting", pid=p.pid, process=proc_info(p.pid), argv=cmd,
                                 dir=sess.pcap, stderr_log=err_path, started_at=now_iso())
        sess.save()
        deadline = time.monotonic() + START_TIMEOUT
        while True:
            if p.poll() is not None:
                raise Fatal(f"tcpdump exited during start (rc={p.returncode}); see {err_path}")
            with open(err_path, "rb") as f:
                if b"listening on" in f.read():
                    break
            if time.monotonic() > deadline:
                p.kill()
                p.wait()
                raise Fatal(f"tcpdump did not report 'listening on' within {START_TIMEOUT}s; see {err_path}")
            time.sleep(0.2)
        sess.m["capture"]["status"] = "running"
        sess.save()
    except BaseException:
        try:
            stop_tcpdump(sess, p)
        except Exception as error:
            sess.error(f"tcpdump startup cleanup failed: {error}")
        raise
    return p


def stop_tcpdump(sess, p):
    cap = sess.m["capture"]
    if p.poll() is None:
        p.send_signal(signal.SIGINT)
        try:
            p.wait(TCPDUMP_STOP_TIMEOUT)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            sess.error(f"tcpdump ignored SIGINT for {TCPDUMP_STOP_TIMEOUT}s; killed, last segment may be incomplete")
    cap["exit_code"] = p.returncode
    cap["stopped_at"] = now_iso()
    cap["status"] = "stopped" if p.returncode == 0 else "failed"
    with open(cap["stderr_log"], "rb") as f:
        cap["stats"] = parse_stats(f.read().decode(errors="replace"))
    cap["segments"] = list_segments(sess.pcap)
    cap["wrap_suspected"] = len(cap["segments"]) >= cap.get("max_segments", MAX_SEGMENTS)
    if p.returncode != 0:
        sess.error(f"tcpdump exit code {p.returncode}")


# ---------- app ----------

def start_app(sess, binary, env):
    strace = shutil.which("strace")
    if strace is None:
        raise Fatal("strace not installed")
    out_path = os.path.join(sess.logs, "m1nervac0nsole.stdout.log")
    err_path = os.path.join(sess.logs, "m1nervac0nsole.stderr.log")
    cmd = [strace, *STRACE_ARGS, "-o", os.path.join(sess.strace, "strace"), binary, *M1NERVAC0NSOLE_ARGS]
    with open(out_path, "ab") as out, open(err_path, "ab") as err:
        p = subprocess.Popen(cmd, cwd=RUNTIME, env=env, stdin=subprocess.DEVNULL,
                             stdout=out, stderr=err, start_new_session=True)
    try:
        sess.m["m1nervac0nsole"].update(status="running", started_at=now_iso(), strace_pid=p.pid,
                               strace_process=proc_info(p.pid), argv=cmd, binary=binary,
                               sha256=sess.m["m1nervac0nsole"].get("sha256"), stdout_log=out_path, stderr_log=err_path,
                               env_keys=sorted(env), skills_dir=SKILLS_DIR, data_dir=M1NERVAC0NSOLE_DATA)
        sess.save()
    except BaseException:
        try:
            stop_app(sess, p)
        except Exception as error:
            sess.error(f"m1nervac0nsole startup cleanup failed: {error}")
        raise
    return p


def stop_app(sess, p):
    pgid = p.pid  # start_new_session: strace is the group leader; m1nervac0nsole runs in its group
    if p.poll() is None:
        signal_group(pgid, signal.SIGTERM)
        try:
            p.wait(APP_STOP_TIMEOUT)
        except subprocess.TimeoutExpired:
            sess.error(f"m1nervac0nsole did not exit within {APP_STOP_TIMEOUT}s of SIGTERM; SIGKILL to group {pgid}")
            signal_group(pgid, signal.SIGKILL)
            p.wait()
    if signal_group(pgid, 0):  # members outlived the leader (e.g. browsers spawned by m1nervac0nsole)
        signal_group(pgid, signal.SIGTERM)
        if not wait_group_gone(pgid, APP_STOP_TIMEOUT):
            sess.error(f"process group {pgid} still alive after SIGTERM; SIGKILL")
            signal_group(pgid, signal.SIGKILL)
    traced = []
    for path in glob.glob(os.path.join(sess.strace, "strace.*")):
        suffix = path.rsplit(".", 1)[1]
        if suffix.isdigit():
            traced.append(int(suffix))
    sess.m["m1nervac0nsole"].update(status="stopped" if p.returncode == 0 else "exited", exit_code=p.returncode,
                           exit_code_normalized=exit_code(p.returncode), ended_at=now_iso(),
                           pids=sorted(traced))


# ---------- lifecycle ----------

def shutdown(sess, app, tcpd, bindir, vpn=None, execbox=None):
    try:
        sess.set_state("stopping")
    except Exception as error:
        sess.error(f"could not persist stopping state: {error}")
    # The app goes first: it is the only client of the supervisor, so stopping the
    # boundary before the app would leave it unable to start or stop a tool.
    for name, process, stop in (("m1nervac0nsole", app, stop_app), ("execbox", execbox, stop_execbox),
                                ("capture", tcpd, stop_tcpdump), ("vpn", vpn, stop_vpn)):
        if process is not None:
            try:
                stop(sess, process)
            except Exception as error:
                if name in sess.m:
                    sess.m[name]["status"] = "failed"
                sess.error(f"{name} cleanup failed: {error}")
    if bindir is not None:
        try:
            rc, out = pg_stop(bindir)
            sess.m["postgres"].update(status="stopped" if rc == 0 else "failed",
                                      stop={"rc": rc, "output": out, "at": now_iso()})
            if rc != 0:
                sess.error(f"pg_ctl stop -m fast failed rc={rc}: {out}")
        except Exception as error:
            sess.m["postgres"]["status"] = "failed"
            sess.error(f"PostgreSQL cleanup failed: {error}")
    try:
        sess.save()
    except Exception as error:
        sess.error(f"could not persist cleanup state: {error}")


def clear_stale_vpn_profile():
    """Remove any leftover OpenVPN profile before starting without --vpn."""
    try:
        os.unlink(VPN_PROFILE)
    except FileNotFoundError:
        pass


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    clear_vpn = "--clear-vpn" in args
    global_lock = acquire_lock()  # noqa: F841 - held for process lifetime
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    prepare_dirs()
    sess = Session()
    bindir = None
    tcpd = None
    app = None
    vpn = None
    execbox = None
    rc = 0
    try:
        log(f"session {sess.id} -> {sess.dir}")
        write_file(SUPERVISOR_PID, f"{os.getpid()}\n")
        write_file(CURRENT_CAPTURE, json.dumps({"path": str(sess.dir), "pid": os.getpid()}) + "\n")
        bindir = pg_bindir()
        pg_init(bindir)
        pg_write_hba()
        pg_pid = pg_start(sess, bindir)
        sess.m["postgres"].update(status="running", pid=pg_pid, process=proc_info(pg_pid), bindir=bindir,
                                  listen="127.0.0.1:%d" % PG_PORT, socket=PG_SOCKDIR, log=PG_LOG,
                                  auth={"local": "trust", "host": "scram-sha-256"})
        sess.save()
        dsn = pg_provision(bindir)
        binary, digest = install_binary()
        sess.m["m1nervac0nsole"]["sha256"] = digest
        if synced := sync_skills():
            log(f"skills: {synced} files synced from {DIST}/skills into {SKILLS_DIR}")
        env = app_env(dsn, admin_password(), os.path.join(sess.tls, "keys.log"))
        if clear_vpn:
            clear_stale_vpn_profile()
        vpn = start_vpn(sess)
        execbox = start_execbox(sess, binary)
        tcpd = start_tcpdump(sess)
        if STOP["signal"] is None:
            app = start_app(sess, binary, env)
            account_recorder_ca(sess, app, watch=(vpn, tcpd, execbox))
            sess.set_state("running")
        last_sample = 0.0
        while app is not None and app.poll() is None and STOP["signal"] is None:
            if tcpd.poll() is not None:
                raise Fatal(f"tcpdump exited while m1nervac0nsole was running (rc={tcpd.returncode}); m1nervac0nsole stopped to avoid uncaptured runs")
            # Kill switch: without the supervisor no new tool process can be
            # isolated, and a live session's namespaces outlive it. Stop the app
            # rather than let it keep running with a boundary it cannot enforce.
            if execbox.poll() is not None:
                raise Fatal(f"execbox supervisor exited while m1nervac0nsole was running (rc={execbox.returncode}); m1nervac0nsole stopped so no tool process runs outside the boundary")
            if vpn is not None and vpn.poll() is not None:
                raise Fatal(f"openvpn exited while m1nervac0nsole was running (rc={vpn.returncode}); m1nervac0nsole stopped to avoid traffic leaving outside the tunnel")
            if time.monotonic() - last_sample >= 1:
                try:
                    sess.sample_resources()
                except (OSError, ValueError) as error:
                    log(f"resource sample failed: {error}")
                last_sample = time.monotonic()
            time.sleep(0.5)
        if STOP["signal"] is not None:
            log(f"received {STOP['signal']}; stopping")
    except Exception as e:  # noqa: BLE001 - every failure must land in the manifest
        rc = 1
        msg = str(e) if isinstance(e, Fatal) else "unexpected: " + traceback.format_exc()
        sess.error(msg)
        if sess.m["capture"]["status"] == "starting":
            sess.m["capture"]["status"] = "failed"
    finally:
        owned_pg = bindir if sess.m["postgres"]["status"] in ("starting", "running") else None
        shutdown(sess, app, tcpd, owned_pg, vpn, execbox)
        try:
            with open(SUPERVISOR_PID) as stream:
                owned_pid = stream.read().strip() == str(os.getpid())
            if owned_pid:
                os.unlink(SUPERVISOR_PID)
        except FileNotFoundError:
            pass
        except Exception as error:
            sess.error(f"could not remove owned supervisor PID: {error}")
    if app is not None and rc == 0 and app.returncode is not None:
        rc = exit_code(app.returncode)
    if rc == 0 and sess.m["errors"]:
        rc = 1
    sess.m["exit_code"] = rc
    sess.m["ended_at"] = now_iso()
    try:
        sess.set_state("failed" if rc else "stopped")
    except Exception as error:
        sess.error(f"could not persist final state: {error}")
    try:
        log(f"session {sess.id} finished rc={sess.m['exit_code']}")
    except Exception as error:
        sess.error(f"could not log final state: {error}")
    return 1 if (rc == 0 and sess.m["errors"]) else rc


if __name__ == "__main__":
    sys.exit(main())
