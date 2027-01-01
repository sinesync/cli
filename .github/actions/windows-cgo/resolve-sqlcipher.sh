#!/usr/bin/env bash
# Prints the directory holding go-sqlcipher's source and sqlite3.h, with forward
# slashes. Diagnostics go to stderr, so stdout is only ever the path.
#
# usage: resolve-sqlcipher.sh   (from anywhere in the module)
set -euo pipefail

die() { echo "::error::$*" >&2; exit 1; }

MODULE=github.com/mutecomm/go-sqlcipher/v4

# `go list -m` does not download. For a module missing from the cache it prints
# an empty .Dir and still exits 0, so without this the action worked only when
# setup-go had restored a cache, and failed whenever go.sum changed. Given the
# original path, this downloads whatever go.mod replaces it with.
go mod download "${MODULE}" >&2 || die "could not download ${MODULE}"

# Resolved from the module graph, never written out. A hardcoded copy of this
# path carrying the pinned pseudo-version is what broke v0.3.9: go.mod's replace
# directive moved and the copy did not.
dir="$(go list -m -f '{{.Dir}}' "${MODULE}")"
[ -n "${dir}" ] || die "${MODULE} has no directory in the module cache"

# .Dir is a NATIVE path on Windows -- C:\Users\...\go\pkg\mod\... -- and
# backslashes reaching gcc through bash are escape sequences, not separators.
# The first attempt at this action passed that straight into -I and the include
# silently resolved to nothing.
dir="${dir//\\//}"
[ -f "${dir}/sqlite3.h" ] || die "sqlite3.h not found under ${dir}"
printf '%s\n' "${dir}"
