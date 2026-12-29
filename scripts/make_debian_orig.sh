#!/usr/bin/env bash
# YUME - Yume Universal Multiprotocol Engine
# Copyright (C) 2020-2026  FixCraft Inc.
# Licensed under the GNU Affero General Public License v3.0 or later.
#
# Create the Debian source archives beside the checkout. Without an option it
# writes yume_<version>.orig.tar.xz. --openssl writes the additional
# yume_<version>.orig-openssl.tar.gz, which holds the pinned OpenSSL release
# archive that debian/rules builds.
set -euo pipefail

component="${1:-}"
if [[ $# -gt 1 || ( -n "${component}" && "${component}" != --openssl ) ]]
then
  echo "usage: make_debian_orig.sh [--openssl]" >&2
  exit 1
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
version="$(
  sed -nE 's/.*kVersion\[\] = "([^"]+)".*/\1/p' "${repo_root}/src/common/version.hpp" | head -n1
)"

if [[ -z "${version}" ]]; then
  echo "failed to read YUME version from src/common/version.hpp" >&2
  exit 1
fi

# Debian sorts a development snapshot or release candidate before its eventual
# stable release by spelling upstream's "-devN" or "-rcN" suffix with "~".
archive_version="${version/-/"~"}"
out="${repo_root}/../yume_${archive_version}.orig.tar.xz"
if [[ -n "${component}" ]]
then
  out="${repo_root}/../yume_${archive_version}.orig-openssl.tar.gz"
fi
prefix="yume-${archive_version}"

if [[ -e "${out}" || -L "${out}" ]]; then
  echo "refusing to overwrite existing source archive: ${out}" >&2
  exit 2
fi

if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
  if git -C "${repo_root}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    SOURCE_DATE_EPOCH="$(git -C "${repo_root}" log -1 --format=%ct)"
  else
    SOURCE_DATE_EPOCH="$(date +%s)"
  fi
fi

cd "${repo_root}"

# scripts/check_source_archive_listing.py owns the list of excluded paths and
# validates the finished archive. This filter and the fallback's pruning below
# are an independent copy of it, which tests/test_project_metadata.py checks
# against that owner, so a gap here fails validation instead of shipping.
archive_path_is_public() {
  local path="${1#./}"
  local root="${path%%/*}"

  if [[ -z "${path}" || "${path}" == /* ||
        "${path}" == *$'\n'* || "${path}" == *$'\r'* ]]; then
    return 1
  fi

  case "${root}" in
    .agents|.ai|.cache|.claude|.codex|.private|.pytest_cache|.secrets|.wrangler|\
    basefwx|bins|debian|DEV_services|third_party|vendor|yume-bench-results|\
    yume-lan-kit|build|build-?*|obj-?*)
      return 1
      ;;
  esac
  case "${path}" in
    AGENTS.md|AI_NOTES.md|opencode.json|website/_site|website/_site/*|\
    website/_includes/diagrams|website/_includes/diagrams/*|\
    *.log|*.trace|*.out|*.pyc|*.tar.xz)
      return 1
      ;;
  esac
  case "/${path}/" in
    */.git/*|*/.agents/*|*/.ai/*|*/.cache/*|*/.claude/*|*/.codex/*|\
    */.private/*|*/.pytest_cache/*|*/.secrets/*|*/.wrangler/*|\
    */.jekyll-cache/*|*/__pycache__/*|*/.DS_Store/*)
      return 1
      ;;
  esac
  return 0
}

emit_archive_path() {
  local path="${1#./}"
  if archive_path_is_public "${path}" &&
     [[ -e "${path}" || -L "${path}" ]]; then
    printf './%s\0' "${path}"
  fi
}

archive_paths() {
  if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    # Package the live candidate rather than every filesystem entry. This
    # includes intentional untracked source files. Repository and checkout
    # excludes still protect local overlays, while a developer-global ignore
    # must not silently remove public candidate files. The explicit public-path
    # filter remains authoritative for tracked and untracked overlays.
    git -c core.excludesFile=/dev/null \
      ls-files --cached --others --exclude-standard -z -- . \
      | while IFS= read -r -d '' path; do
          emit_archive_path "${path}"
        done
    return
  fi

  # A repacked source tree may not carry .git. Retain an explicit fallback
  # with the same local/private/generated boundary.
  find . -mindepth 1 \
    \( -path './.git' \
       -o -path './.agents' \
       -o -path './.ai' \
       -o -path './.cache' \
       -o -path './.claude' \
       -o -path './.codex' \
       -o -path './.private' \
       -o -path './.pytest_cache' \
       -o -path './.secrets' \
       -o -path './.wrangler' \
       -o -path './AGENTS.md' \
       -o -path './AI_NOTES.md' \
       -o -path './opencode.json' \
       -o -path './basefwx' \
       -o -path './bins' \
       -o -path './build' \
       -o -path './build-*' \
       -o -path './debian' \
       -o -path './DEV_services' \
       -o -path './obj-*' \
       -o -path './third_party' \
       -o -path './vendor' \
       -o -path './yume-bench-results' \
       -o -path './yume-lan-kit' \
       -o -path './website/.jekyll-cache' \
       -o -path './website/_site' \
       -o -path './website/_includes/diagrams' \
       -o -path './scripts/__pycache__' \) -prune \
    -o \( -name '*.pyc' \
          -o -name '*.log' \
          -o -name '*.trace' \
          -o -name '*.out' \
          -o -name '*.tar.xz' \
          -o -name '.DS_Store' \) -prune \
    -o -print0 \
    | while IFS= read -r -d '' path; do
        # Root pruning keeps large local trees cheap to skip. This second
        # filter also catches nested private/secret/cache directories.
        emit_archive_path "${path}"
      done
}

archive_tmp=""
listing=""
cleanup_temporary_files() {
  if [[ -n "${archive_tmp}" ]]; then
    rm -f -- "${archive_tmp}"
  fi
  if [[ -n "${listing}" ]]; then
    rm -f -- "${listing}"
  fi
}
trap cleanup_temporary_files EXIT
archive_tmp="$(mktemp "${out}.tmp.XXXXXX")"

publish_archive() {
  # The same-directory hard link is atomic and refuses a concurrent creator
  # instead of replacing its output.
  chmod 0644 "${archive_tmp}"
  if ! ln -T -- "${archive_tmp}" "${out}"
  then
    echo "failed to publish source archive without overwriting: ${out}" >&2
    exit 5
  fi
  echo "${out}"
}

# The component keeps the release archive whole, so the package build checks
# the same published checksum as every other build of the pinned OpenSSL.
if [[ -n "${component}" ]]
then
  source scripts/ensure-openssl.sh
  name="openssl-${YUME_OPENSSL_SOURCE_VERSION}.tar.gz"
  release="${YUME_CACHE_ROOT:-${HOME}/.cache/yume}/downloads/${name}"
  if [[ ! -f "${release}" ]]
  then
    listing="$(mktemp "${out}.release.XXXXXX")"
    release="${listing}"
    yume_openssl_download "${release}" \
      "https://github.com/openssl/openssl/releases/download/openssl-${YUME_OPENSSL_SOURCE_VERSION}/${name}"
  fi
  if [[ "$(yume_openssl_hash_file "${release}")" != "${YUME_OPENSSL_SOURCE_SHA256}" ]]
  then
    echo "the OpenSSL release archive does not match its pinned checksum" >&2
    exit 3
  fi
  tar --absolute-names --transform "s#.*#openssl/${name}#" \
      --owner=0 --group=0 --numeric-owner --mode=0644 \
      --mtime="@${SOURCE_DATE_EPOCH}" -cf - "${release}" | gzip -n >"${archive_tmp}"
  publish_archive
  exit 0
fi

if ! archive_paths \
    | LC_ALL=C sort -z \
    | tar --null --no-recursion --files-from - \
          --transform "s#^\\./#${prefix}/#" \
          --sort=name \
          --owner=0 --group=0 --numeric-owner \
          --mtime="@${SOURCE_DATE_EPOCH}" \
          -cJf "${archive_tmp}"; then
  exit 3
fi

# Creation itself is fail closed. The Debian wrapper repeats this validation,
# but calling this helper directly must never publish an archive that violates
# the same private/generated path boundary.
# Keep validation scratch space outside the repository even when TMPDIR points
# into it, so concurrent archive creators cannot enumerate one another's files.
listing="$(mktemp "${out}.listing.XXXXXX")"
if ! tar -tf "${archive_tmp}" >"${listing}" ||
   ! python3 "${repo_root}/scripts/check_source_archive_listing.py" \
       --listing "${listing}" --prefix "${prefix}"; then
  exit 4
fi

# Publish only a complete, validated archive.
publish_archive
