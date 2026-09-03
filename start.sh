#!/usr/bin/env bash
# Start the Cloudera Security Check API (FastAPI + web UI).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

VENV_DIR="${SEC_SCORE_VENV:-$ROOT_DIR/.venv}"
PYTHON="${VENV_DIR}/bin/python"

load_env_file() {
  local env_file="$1"
  if [[ -f "$env_file" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "$env_file"
    set +a
  fi
}

ensure_venv() {
  if [[ ! -x "$PYTHON" ]] || ! "$PYTHON" -m pip --version >/dev/null 2>&1; then
    echo "Creating virtual environment at $VENV_DIR"
    rm -rf "$VENV_DIR"
    python3 -m venv "$VENV_DIR"
  fi
}

install_dependencies() {
  ensure_venv
  "$PYTHON" -m pip install -q --upgrade pip
  "$PYTHON" -m pip install -q -r requirements.txt
  "$PYTHON" -m pip install -q -e .
}

require_dependencies() {
  ensure_venv
  if ! "$PYTHON" -c "import sec_score" >/dev/null 2>&1; then
    echo "Installing dependencies (first run)..."
    install_dependencies
  fi
}

wait_for_health() {
  local host="${SEC_SCORE_API_HOST:-127.0.0.1}"
  local port="${SEC_SCORE_API_PORT:-8765}"
  local url="http://${host}:${port}/api/v1/health"
  local attempts="${SEC_SCORE_STARTUP_WAIT_ATTEMPTS:-30}"

  if [[ "$host" == "0.0.0.0" ]]; then
    url="http://127.0.0.1:${port}/api/v1/health"
  fi

  for ((i = 1; i <= attempts; i++)); do
    if curl -sf "$url" >/dev/null 2>&1; then
      echo "Service healthy: $url"
      return 0
    fi
    sleep 1
  done
  echo "Timed out waiting for health check at $url" >&2
  return 1
}

usage() {
  cat <<'EOF'
Usage: ./start.sh [command]

Commands:
  api       Start the API server (default)
  cli       Show CLI help (sec-score-py)
  install   Install / refresh dependencies only
  health    Wait until /api/v1/health responds

Environment:
  Copy .env.example to .env and edit as needed.
  Key variables: SEC_SCORE_API_HOST, SEC_SCORE_API_PORT, SEC_SCORE_ENV,
                 SEC_SCORE_LOG_LEVEL, SEC_SCORE_LOG_FORMAT

Examples:
  ./start.sh
  ./start.sh api
  SEC_SCORE_API_RELOAD=true ./start.sh api
  ./start.sh health
EOF
}

run_api() {
  export PYTHONPATH="${PYTHONPATH:-$ROOT_DIR/src}"
  exec "$PYTHON" -m sec_score.api
}

run_cli_help() {
  export PYTHONPATH="${PYTHONPATH:-$ROOT_DIR/src}"
  exec "$PYTHON" -m sec_score.cli --help
}

main() {
  local command="${1:-api}"
  load_env_file "$ROOT_DIR/.env"

  case "$command" in
    api)
      require_dependencies
      echo "Starting Cloudera Security Check API on ${SEC_SCORE_API_HOST:-0.0.0.0}:${SEC_SCORE_API_PORT:-8765}"
      run_api
      ;;
    cli)
      require_dependencies
      run_cli_help
      ;;
    install)
      install_dependencies
      echo "Dependencies installed in $VENV_DIR"
      ;;
    health)
      wait_for_health
      ;;
    -h|--help|help)
      usage
      ;;
    *)
      echo "Unknown command: $command" >&2
      usage
      exit 1
      ;;
  esac
}

main "$@"
