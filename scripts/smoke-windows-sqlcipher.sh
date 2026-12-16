#!/usr/bin/env bash
# Runs a built sinesync.exe and proves its SQLCipher works: creates an encrypted
# database, writes to it, closes it, reopens it in a new process with the stored
# key, and reads the write back.
#
# usage: smoke-windows-sqlcipher.sh path/to/sinesync.exe
#
# Linking proves nothing about the RNG and cipher paths of a statically linked
# OpenSSL, so this executes them.
#
# No single command does all of that, so it goes through the daemon, which owns
# the database: daemon start, capture, daemon stop, daemon start, context.
# capture and context are hook commands that exit 0 even when the daemon is
# unreachable, so their exit codes prove nothing. Only the marker coming back
# does.
set -euo pipefail

die() { echo "::error::sqlcipher smoke: $*"; exit 1; }

# The profile below is isolated, but the port and the Windows Credential Manager
# entry are not: on a workstation this would meet the user's own daemon and key.
[ "${GITHUB_ACTIONS:-}" = "true" ] || { echo "refusing to run outside CI"; exit 2; }

EXE="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
[ -f "${EXE}" ] || die "no binary at ${EXE}"

WORK="$(mktemp -d "$(cygpath -u "${RUNNER_TEMP}")/sqlcipher-smoke.XXXXXX")"
DATA="${WORK}/.sinesync/data"
DB="${DATA}/memory.db"
HEALTH="http://127.0.0.1:5741/api/health"
MARKER="smoke-$(date +%s)-${RANDOM}${RANDOM}"

USERPROFILE="$(cygpath -w "${WORK}")"
export USERPROFILE
# A new profile makes the daemon download its embedding model before it answers,
# which can outlast the startup timeout and would let someone else's outage fail
# a build. A file where the models directory belongs makes that fail at once, and
# the daemon then runs without embeddings, which this does not need.
mkdir "${WORK}/.sinesync"
: > "${WORK}/.sinesync/models"

healthy() { curl -fsS --max-time 3 "${HEALTH}" >/dev/null 2>&1; }
daemon_pid() { sed -n 's/.*"pid": *\([0-9][0-9]*\).*/\1/p' "${DATA}/daemon.pid"; }
read_back() {
  printf '{"cwd":"%s"}' "$(cygpath -m "${WORK}")" | "${EXE}" context 2>/dev/null
}

cleanup() {
  status=$?
  trap - EXIT
  set +e
  if [ "${status}" -ne 0 ]; then
    echo "--- data directory"; ls -l "${DATA}"
    echo "--- daemon log"; tail -n 60 "${DATA}"/logs/*.log
  fi
  "${EXE}" daemon stop
  # A release signs this file next, so no process may still hold it open, even a
  # daemon too broken to answer stop.
  taskkill //F //IM "$(basename "${EXE}")" >/dev/null 2>&1
  rm -rf "${WORK}"
  exit "${status}"
}
trap cleanup EXIT

if healthy; then die "something already answers on ${HEALTH}"; fi

echo "== create the database and write to it"
"${EXE}" --version
"${EXE}" daemon start
first_pid="$(daemon_pid)"
printf '{"session_id":"smoke","cwd":"%s","tool_name":"Bash","tool_input":{"command":"true","description":"%s"},"tool_response":"ok"}' \
  "$(cygpath -m "${WORK}")" "${MARKER}" | "${EXE}" capture

# capture is acknowledged before it is saved.
saved=""
for _ in $(seq 1 30); do
  out="$(read_back)"
  if [[ "${out}" == *"${MARKER}"* ]]; then saved=1; break; fi
  sleep 1
done
[ -n "${saved}" ] || die "the write never became readable"

echo "== close it"
"${EXE}" daemon stop
if healthy; then die "the daemon is still answering after stop"; fi
[ ! -e "${DATA}/daemon.pid" ] || die "the daemon left its PID file behind"

echo "== check it is encrypted on disk"
[ -s "${DB}" ] || die "no database at ${DB}"
ls -l "${DATA}"
if [ "$(head -c 15 "${DB}" | tr -d '\0')" = "SQLite format 3" ]; then
  die "memory.db has a plaintext SQLite header"
fi
for f in "${DB}"*; do
  if grep -aqF "${MARKER}" "${f}"; then die "$(basename "${f}") holds the marker in plaintext"; fi
done

echo "== reopen it and read the write back"
"${EXE}" daemon start
second_pid="$(daemon_pid)"
[ "${second_pid}" != "${first_pid}" ] || die "the daemon was not restarted"
out="$(read_back)"
[[ "${out}" == *"${MARKER}"* ]] || die "the reopened database does not return what was written"

echo "sqlcipher smoke passed: ${MARKER} survived a close and reopen (pid ${first_pid} -> ${second_pid})"
