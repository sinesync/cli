#!/usr/bin/env bash
# Tests .github/actions/windows-cgo/install-packages.sh against stub curl and
# pacman, so its refusals are seen to fire without a Windows runner. Also checks
# the real manifest parses and pins gcc and openssl, and that
# check-windows-cgo-drift.sh notices a stale pin. No network.
#
# usage: scripts/test-windows-cgo-packages.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ACTION="${ROOT}/.github/actions/windows-cgo"
T="$(mktemp -d)"
trap 'rm -rf "${T}"' EXIT
mkdir "${T}/bin"

# "Downloads" a file whose content is its own name.
cat > "${T}/bin/curl" <<'STUB'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do
  case "$1" in -o) out="$2"; shift ;; https://*) url="$1" ;; esac
  shift
done
[ -z "${CURL_FAILS:-}" ] || exit 22
printf '%s' "${url##*/}" > "${out}"
STUB
# Records -U, and answers -Q from a file the test writes.
cat > "${T}/bin/pacman" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  -U) echo "$@" > "${T}/installed"; exit "${PACMAN_STATUS:-0}" ;;
  -Q) cat "${T}/query" ;;
esac
STUB
chmod +x "${T}/bin/curl" "${T}/bin/pacman"
export T PATH="${T}/bin:${PATH}"

P=mingw-w64-x86_64
line() { # line <name> <version> [sha256]
  local file="$1-$2-any.pkg.tar.zst"
  echo "$1 $2 ${3:-$(printf '%s' "${file}" | sha256sum | cut -d' ' -f1)} https://example.invalid/${file}"
}
good() { line "${P}-gcc" 2.0-1; line "${P}-openssl" 3.0-1; }
fresh() {
  rm -f "${T}/installed"
  printf '%s\n' "bash 5.3-1" "${P}-gcc 2.0-1" "${P}-openssl 3.0-1" > "${T}/query"
  good > "${T}/manifest"
}

failures=0
# expect <label> <ok|fail> <installs|untouched> <text the output must contain>
expect() {
  local status=ok touched=untouched out
  out="$(bash "${ACTION}/install-packages.sh" "${MANIFEST:-${T}/manifest}" 2>&1)" || status=fail
  [ ! -e "${T}/installed" ] || touched=installs
  if [ "${status}" = "$2" ] && [ "${touched}" = "$3" ] && [[ "${out}" == *"$4"* ]]; then
    echo "ok    $1"
  else
    echo "FAIL  $1: got ${status}/${touched}, want $2/$3 with '$4'"
    printf '%s\n' "${out}" | sed 's/^/        /'
    failures=$((failures + 1))
  fi
  fresh
}

fresh
expect "an exact match passes" ok installs "all 2 packages match"
{ line "${P}-gcc" 2.0-1 "$(printf '0%.0s' {1..64})"; line "${P}-openssl" 3.0-1; } > "${T}/manifest"
expect "a wrong checksum installs nothing" fail untouched "checksum mismatch"
CURL_FAILS=1 expect "a failed download installs nothing" fail untouched "could not download"
PACMAN_STATUS=1 expect "a failed install fails" fail installs "pacman could not install"
printf '%s\n' "${P}-gcc 2.0-2" "${P}-openssl 3.0-1" > "${T}/query"
expect "a different installed version fails" fail installs "not in the manifest:
${P}-gcc 2.0-2"
printf '%s\n' "${P}-gcc 2.0-1" > "${T}/query"
expect "a missing package fails" fail installs "not installed:
${P}-openssl 3.0-1"
echo "${P}-zlib 1-1" >> "${T}/query"
expect "an unlisted mingw package fails" fail installs "not in the manifest:
${P}-zlib 1-1"
good | sed 's/gcc 2.0-1/gcc 2.0-2/' > "${T}/manifest"
expect "a version that disagrees with its URL fails" fail untouched "does not name"
good | sed 's/https:/http:/' > "${T}/manifest"
expect "a plain http URL fails" fail untouched "does not name"
line "${P}-gcc" 2.0-1 abc > "${T}/manifest"
expect "a malformed checksum fails" fail untouched "not a SHA-256"
good | sed 's/$/ x/' > "${T}/manifest"
expect "an extra field fails" fail untouched "fifth field"
{ good; good; } > "${T}/manifest"
expect "a duplicate fails" fail untouched "more than once"
echo "# nothing" > "${T}/manifest"
expect "an empty manifest fails" fail untouched "lists no packages"

# The stub's content cannot match real checksums, so reaching the checksum step
# is what shows every line of the real manifest parsed.
MANIFEST="${ACTION}/packages.txt" expect "the real manifest parses" fail untouched "checksum mismatch"
for name in gcc openssl; do
  if grep -q "^${P}-${name} " "${ACTION}/packages.txt"; then
    echo "ok    the real manifest pins ${name}"
  else
    echo "FAIL  the real manifest does not pin ${name}"; failures=$((failures + 1))
  fi
done

# --- check-windows-cgo-drift.sh, against a repository database made here.
db() { # db <name version>...
  rm -rf "${T}/repo"; mkdir "${T}/repo"
  local entry
  for entry in "$@"; do
    mkdir "${T}/repo/${entry/ /-}"
    printf '%%NAME%%\n%s\n\n%%VERSION%%\n%s\n\n' "${entry% *}" "${entry#* }" > "${T}/repo/${entry/ /-}/desc"
  done
  tar -cf "${T}/live.db" -C "${T}/repo" .
}
drift() { # drift <label> <exit status> <text the output must contain>
  local status=0 out
  out="$(bash "${ROOT}/scripts/check-windows-cgo-drift.sh" "${T}/manifest" "${T}/live.db" 2>&1)" || status=$?
  if [ "${status}" = "$2" ] && [[ "${out}" == *"$3"* ]]; then
    echo "ok    drift: $1"
  else
    echo "FAIL  drift: $1: got ${status}, want $2 with '$3'"
    printf '%s\n' "${out}" | sed 's/^/        /'
    failures=$((failures + 1))
  fi
  fresh
}
db "${P}-gcc 2.0-1" "${P}-openssl 3.0-1" "${P}-other 9-9"
drift "current pins pass" 0 "all 2 pins"
db "${P}-gcc 2.0-1" "${P}-openssl 3.0-2"
drift "a newer upstream version fails" 1 "line=2,title=Windows pin is behind::${P}-openssl is pinned at 3.0-1, MSYS2 has 3.0-2"
db "${P}-gcc 2.0-1"
drift "a package gone from upstream fails" 1 "no such package"
db
drift "an empty database is an error, not a pass" 2 "lists no packages"
echo "not a database" > "${T}/live.db"
drift "an unreadable database is an error, not a pass" 2 "could not read"
db "${P}-gcc 2.0-1"; echo "# nothing" > "${T}/manifest"
drift "an empty manifest is an error, not a pass" 2 "manifest lists no packages"

[ "${failures}" -eq 0 ] || { echo "${failures} failed"; exit 1; }
