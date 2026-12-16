#!/usr/bin/env bash
# Fails when the live MINGW64 repository no longer has the versions pinned in
# .github/actions/windows-cgo/packages.txt, with one annotation per package.
#
# usage: check-windows-cgo-drift.sh [manifest] [mingw64.db]
#
# The second argument is a local repository database, for the tests; without it
# the live one is downloaded.
#
# Exit status: 0 all current, 1 at least one differs, 2 the check could not run.
# A database that cannot be read must never look like "all current".
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PINS=.github/actions/windows-cgo/packages.txt
MANIFEST="${1:-${ROOT}/${PINS}}"
DB="${2:-}"
URL=https://repo.msys2.org/mingw/mingw64/mingw64.db

die() { echo "::error::windows-cgo drift: $*"; exit 2; }

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

[ -f "${MANIFEST}" ] || die "no manifest at ${MANIFEST}"
if [ -z "${DB}" ]; then
  DB="${WORK}/mingw64.db"
  curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 20 \
    --retry 5 --retry-all-errors -o "${DB}" "${URL}" || die "could not download ${URL}"
fi

# One desc file per package, each a %NAME% line and a %VERSION% line followed by
# their values.
mkdir "${WORK}/db"
tar -xf "${DB}" -C "${WORK}/db" || die "could not read the repository database"
find "${WORK}/db" -name desc -exec cat {} + > "${WORK}/desc"
awk '$0 == "%NAME%" { getline name } $0 == "%VERSION%" { getline v; print name, v }' \
  "${WORK}/desc" > "${WORK}/live"
[ -s "${WORK}/live" ] || die "the repository database lists no packages"

pins=0
behind=0
lineno=0
while read -r name version _ || [ -n "${name}" ]; do
  lineno=$((lineno + 1))
  case "${name}" in ''|'#'*) continue ;; esac
  pins=$((pins + 1))
  live="$(awk -v n="${name}" '$1 == n { print $2 }' "${WORK}/live")"
  if [ "${live}" = "${version}" ]; then
    echo "current  ${name} ${version}"
    continue
  fi
  behind=$((behind + 1))
  note=""
  if [ "${name}" = mingw-w64-x86_64-openssl ]; then
    note=" This is the OpenSSL linked into the released sinesync.exe: check for security fixes."
  fi
  echo "::error file=${PINS},line=${lineno},title=Windows pin is behind::${name} is pinned at ${version}, MSYS2 has ${live:-no such package}.${note}"
done < "${MANIFEST}"
[ "${pins}" -gt 0 ] || die "the manifest lists no packages"

if [ "${behind}" -gt 0 ]; then
  echo "${behind} of ${pins} pins differ from MSYS2. The upgrade steps are at the top of ${PINS}."
  exit 1
fi
echo "all ${pins} pins are what MSYS2 currently ships"
