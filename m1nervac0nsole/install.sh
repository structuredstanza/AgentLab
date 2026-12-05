#!/usr/bin/env bash
# m1nervac0nsole install script: ① all via Docker  ② local compile and run
set -euo pipefail
# Sourcing the script (tests) defines the helpers without running the installer.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  cd "$(cd "$(dirname "$0")" && pwd)"
fi

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }
rand(){ head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }
# A sed replacement value: the delimiter, backslash and & are literal characters,
# so a password holding them must be escaped rather than corrupting the .env line.
sed_escape(){ local s="$1"; s="${s//\\/\\\\}"; s="${s//&/\\&}"; s="${s//|/\\|}"; printf '%s' "$s"; }
# A JSON string body: quotes and backslashes must not end the value early.
json_escape(){ local s="$1"; s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; s="${s//$'\n'/\\n}"; s="${s//$'\r'/\\r}"; s="${s//$'\t'/\\t}"; printf '%s' "$s"; }
valid_port(){ [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
# Replace KEY=... in a dotenv file; the value goes through sed_escape so no
# password character can end the substitution early.
set_env_value(){ local file="$1" key="$2" value; value="$(sed_escape "$3")"; sed -i.bak "s|^${key}=.*|${key}=${value}|" "$file"; }

# ── Docker environment detection / automatic installation ──────────────────
ensure_docker(){
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    ok "docker and docker compose found"; return
  fi
  warn "docker / docker compose not found"
  case "$(uname -s)" in
    Linux)
      if [ "$(ask 'Install Docker automatically? (y/n)' y)" = y ]; then
        curl -fsSL https://get.docker.com | sh
        sudo usermod -aG docker "$USER" || true
        ok "Docker installed (group changes take effect after logging in again, so sudo is not needed)"
      else
        die "Install docker manually, then run this script again"
      fi ;;
    Darwin) die "On macOS, please install Docker Desktop: https://www.docker.com/products/docker-desktop/" ;;
    *)      die "Install docker manually, then run this script again" ;;
  esac
}

# ── ① All via Docker ──────────────────────────────
install_docker(){
  ensure_docker
  if [ ! -f .env ]; then
    cp .env.example .env 2>/dev/null || true
    local pw key
    pw="$(ask 'Postgres password (press Enter to generate a random one)' "$(rand)")"
    key="$(ask 'ANTHROPIC_API_KEY (may be left empty; set later in the UI)' '')"
    set_env_value .env POSTGRES_PASSWORD "$pw"
    set_env_value .env ANTHROPIC_API_KEY "$key"
    rm -f .env.bak
    ok "Created the .env file (POSTGRES_PASSWORD set)"
  else
    info "Using the existing .env file as is"
  fi
  info "Building the custom fork locally; no stock application image is pulled."
  ./build.sh
  docker compose build m1nervac0nsole
  docker compose up -d
  ok "Started → http://localhost:8787"
  info "On first visit, enter the setup token from logs at /setup."
  info "View logs: docker compose logs -f m1nervac0nsole"
}

# ── ② Local compile and run ────────────────────────────
install_local(){
  echo "Database setup method:"
  echo "  1) Connect to an existing PostgreSQL"
  echo "  2) Start one PostgreSQL with Docker (requires docker)"
  case "$(ask 'Choice' 1)" in
    2)
      ensure_docker
      local pw; pw="$(ask 'Postgres password (press Enter for a random one)' "$(rand)")"
      docker run -d --name m1nervac0nsole-pg -p 5432:5432 \
        -e POSTGRES_USER=m1nervac0nsole -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=m1nervac0nsole \
        -v m1nervac0nsole-pg:/var/lib/postgresql/data postgres:16-alpine
      DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=m1nervac0nsole DB_PASS="$pw" DB_NAME=m1nervac0nsole DB_SSL=disable ;;
    *)
      DB_HOST="$(ask 'Database host' 127.0.0.1)"
      while :; do
        DB_PORT="$(ask 'Port' 5432)"
        valid_port "$DB_PORT" && break
        warn 'Port must be a number between 1 and 65535'
      done
      DB_USER="$(ask 'User' m1nervac0nsole)"
      DB_PASS="$(ask 'Password' '')"
      DB_NAME="$(ask 'Database name' m1nervac0nsole)"
      DB_SSL="$(ask 'sslmode (disable/require)' disable)" ;;
  esac

  # Generate config.json
  cat > config.json <<JSON
{
  "database": {
    "host": "$(json_escape "$DB_HOST")",
    "port": ${DB_PORT},
    "user": "$(json_escape "$DB_USER")",
    "password": "$(json_escape "$DB_PASS")",
    "dbname": "$(json_escape "$DB_NAME")",
    "sslmode": "$(json_escape "$DB_SSL")"
  }
}
JSON
  ok "Created config.json"

  # Check go environment
  command -v go >/dev/null 2>&1 || die "Go not found. Please install Go (>=1.26) first: https://go.dev/dl/"
  ok "Go: $(go version)"

  # build.sh owns the frontend export, the embed copy and the version stamp
  if command -v npm >/dev/null 2>&1; then
    M1NERVAC0NSOLE_OUTPUT="$PWD/m1nervac0nsole" ./build.sh
  else
    warn "npm not found: compiling the backend only, without the embedded frontend (run the frontend separately with npm run dev)"
    CGO_ENABLED=0 go build -o m1nervac0nsole ./cmd/m1nervac0nsole
  fi
  ok "Compilation complete → ./m1nervac0nsole"

  info "Starting… (Ctrl-C to stop). The default binding is 127.0.0.1:8787. On first visit, enter the [auth] setup token from the log below on the /setup page"
  ./m1nervac0nsole
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  echo "=============================="
  echo "  m1nervac0nsole installation"
  echo "  1) Install everything with Docker"
  echo "  2) Run locally (compile with go)"
  echo "=============================="
  case "$(ask 'Choice' 1)" in
    1) install_docker ;;
    2) install_local ;;
    *) die "Invalid choice" ;;
  esac
fi
