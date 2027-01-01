#!/usr/bin/env bash
# Tests .github/actions/windows-cgo/resolve-sqlcipher.sh: first with the real go
# and an empty module cache, which is what a changed go.sum gives CI, then with
# a stub go for what that run cannot show on every platform. Needs the network.
#
# usage: scripts/test-windows-cgo-sqlcipher.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RESOLVE="${ROOT}/.github/actions/windows-cgo/resolve-sqlcipher.sh"
MODULE=github.com/mutecomm/go-sqlcipher/v4
cd "${ROOT}"
T="$(mktemp -d)"
# Go makes the module cache read-only.
trap 'chmod -R u+w "${T}"; rm -rf "${T}"' EXIT

failures=0
# expect <label> <ok|fail> <pattern stdout must match> <text stderr must contain>
expect() {
  local status=ok out
  out="$(bash "${RESOLVE}" 2> "${T}/err")" || status=fail
  # $3 is unquoted on purpose: it is a pattern.
  # shellcheck disable=SC2053
  if [ "${status}" = "$2" ] && [[ "${out}" == $3 ]] && [[ "$(cat "${T}/err")" == *"$4"* ]]; then
    echo "ok    $1"
  else
    echo "FAIL  $1: got ${status} with '${out}', want $2 with '$3' and '$4'"
    sed 's/^/        /' "${T}/err"
    failures=$((failures + 1))
  fi
}

# --- the real go, with nothing in the module cache.
want="$(go list -m -f '{{with .Replace}}{{.Path}}@{{.Version}}{{end}}' "${MODULE}")"
[ -n "${want}" ] || { echo "FAIL  go.mod no longer replaces ${MODULE}; update this test"; exit 1; }
# Run the toolchain go.mod selects directly. A go that had to switch to it would
# download it again into the empty cache.
goroot="$(go env GOROOT)"
if command -v cygpath > /dev/null; then goroot="$(cygpath -u "${goroot}")"; fi
export PATH="${goroot}/bin:${PATH}"
mkdir "${T}/modcache"
export GOMODCACHE="${T}/modcache"
# Without this the test could pass on a cache that was not empty after all.
before="$(go list -m -f '{{.Dir}}' "${MODULE}")"
[ -z "${before}" ] || { echo "FAIL  the module cache is not empty: ${before}"; exit 1; }
expect "an empty module cache resolves to the replacement" ok "*/${want}" ""
if [ -f "${T}/modcache/${want}/sqlite3.h" ]; then
  echo "ok    it was downloaded into that cache"
else
  echo "FAIL  ${want} is not in the test's module cache"; failures=$((failures + 1))
fi
# GOPROXY=off: a warm cache must be enough on its own.
GOPROXY=off expect "a warm module cache resolves without the network" ok "*/${want}" ""

# --- a stub go, answering from variables.
mkdir "${T}/bin" "${T}/src" "${T}/no-header"
touch "${T}/src/sqlite3.h"
cat > "${T}/bin/go" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  mod) exit "${DOWNLOAD_STATUS:-0}" ;;
  list) printf '%s\n' "${STUB_DIR}" ;;
esac
STUB
chmod +x "${T}/bin/go"
export PATH="${T}/bin:${PATH}"
native() { printf '%s' "${1//\//\\}"; }

STUB_DIR="$(native "${T}/src")" expect "backslashes become slashes" ok "${T}/src" ""
STUB_DIR="${T}/no-header" expect "a missing header fails" fail "" "sqlite3.h not found under ${T}/no-header"
STUB_DIR="" expect "an empty directory fails" fail "" "has no directory"
DOWNLOAD_STATUS=1 STUB_DIR="${T}/src" expect "a failed download fails" fail "" "could not download"

[ "${failures}" -eq 0 ] || { echo "${failures} failed"; exit 1; }
