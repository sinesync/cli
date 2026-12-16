#!/usr/bin/env bash
# Installs exactly the packages in a manifest, and proves that it did.
#
# usage: install-packages.sh path/to/packages.txt   (inside an MSYS2 shell)
#
# Every artifact is downloaded and checked before pacman sees any of them, so a
# bad checksum installs nothing. Afterwards the installed mingw packages must
# equal the manifest in both directions: a wrong or missing version fails, and
# so does a package the manifest does not name, which is how a dependency pulled
# from the live repository would show up.
set -euo pipefail

die() { echo "::error::windows-cgo packages: $*"; exit 1; }

PREFIX="mingw-w64-x86_64-"
MANIFEST="${1:?usage: install-packages.sh path/to/packages.txt}"
[ -f "${MANIFEST}" ] || die "no manifest at ${MANIFEST}"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

files=()
: > "${WORK}/want"
: > "${WORK}/sums"
: > "${WORK}/urls"
while read -r name version sha256 url extra || [ -n "${name}" ]; do
  case "${name}" in ''|'#'*) continue ;; esac
  file="${name}-${version}-any.pkg.tar.zst"
  [[ "${name}" == "${PREFIX}"?* ]] || die "${name}: not a ${PREFIX} package"
  [ -z "${extra}" ] || die "${name}: unexpected fifth field"
  [[ "${sha256}" =~ ^[0-9a-f]{64}$ ]] || die "${name}: not a SHA-256: '${sha256}'"
  # Ties the URL to the version beside it, so a half-edited line cannot pass.
  [[ "${url}" == https://*/"${file}" ]] || die "${name}: the URL does not name ${file}"
  echo "${name} ${version}" >> "${WORK}/want"
  echo "${sha256}  ${file}" >> "${WORK}/sums"
  echo "${url}" >> "${WORK}/urls"
  files+=("${WORK}/${file}")
done < "${MANIFEST}"
[ "${#files[@]}" -gt 0 ] || die "the manifest lists no packages"
duplicate="$(cut -d' ' -f1 "${WORK}/want" | LC_ALL=C sort | uniq -d)"
[ -z "${duplicate}" ] || die "listed more than once: ${duplicate}"

echo "== download ${#files[@]} packages"
while read -r url; do
  curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 20 \
    --retry 5 --retry-all-errors -o "${WORK}/${url##*/}" "${url}" \
    || die "could not download ${url}"
done < "${WORK}/urls"

echo "== verify checksums"
(cd "${WORK}" && sha256sum -c sums) || die "checksum mismatch, nothing was installed"

echo "== install"
pacman -U --noconfirm "${files[@]}" || die "pacman could not install the manifest"

echo "== compare what is installed with the manifest"
pacman -Q > "${WORK}/all" || die "could not query pacman"
awk -v p="${PREFIX}" 'index($1, p) == 1 { print $1, $2 }' "${WORK}/all" | LC_ALL=C sort > "${WORK}/have"
LC_ALL=C sort -o "${WORK}/want" "${WORK}/want"
# comm rather than diff: MSYS2's base install has coreutils, not diffutils.
missing="$(LC_ALL=C comm -23 "${WORK}/want" "${WORK}/have")"
unexpected="$(LC_ALL=C comm -13 "${WORK}/want" "${WORK}/have")"
if [ -n "${missing}${unexpected}" ]; then
  printf 'in the manifest, not installed:\n%s\n' "${missing:-(none)}"
  printf 'installed, not in the manifest:\n%s\n' "${unexpected:-(none)}"
  die "the installed packages are not the ones in the manifest"
fi
cat "${WORK}/have"
echo "all ${#files[@]} packages match the manifest"
