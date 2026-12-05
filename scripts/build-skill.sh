#!/usr/bin/env bash
# Purpose: builds the Agent Skill package (ZIP + SHA-256 file) from skill/SKILL.md, security.md
#          and security-docs/, and checks it against the documented upload rules of the apps.
# Team:    coding-security-guidelines maintainers, 2026-12-05
# Ref:     security.md Section 3.6 (supply chain: reproducible, checksummed artifacts)
#
# Usage:   scripts/build-skill.sh VERSION OUTPUT_DIR      e.g. scripts/build-skill.sh v2026.12.05 dist
#
# Why these checks: upload limits differ between apps (checked December 2026). The strictest
# documented values are used, so one package works everywhere:
#   - name: lowercase letters, digits, single hyphens, equal to the folder name (Agent Skills spec)
#   - description: at most 200 characters (Claude); other apps allow 1024
#   - frontmatter keys: only name, description, license (other keys are rejected by some apps)
#   - text files only, no hidden files (Gemini rejects other types and dot files)
set -euo pipefail

readonly SKILL_NAME="coding-security-guidelines"
readonly MAX_DESCRIPTION=200
readonly MAX_FILES=200

fail() { printf 'build-skill: %s\n' "$1" >&2; exit 1; }

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi
}

version="${1:-}"
out_arg="${2:-}"
[[ -n "$version" && -n "$out_arg" ]] || fail "usage: build-skill.sh VERSION OUTPUT_DIR"
# Allowlist for the version: it becomes part of a file name and of the package
[[ "$version" =~ ^v[0-9]{4}\.[0-9]{2}\.[0-9]{2}(\.[0-9]{1,3})?$ ]] \
  || fail "version must look like v2026.12.05 or v2026.12.05.1"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$out_arg"
out_dir="$(cd "$out_arg" && pwd)"

# --- Check SKILL.md frontmatter -------------------------------------------------------------
skill_md="$root/skill/SKILL.md"
[[ -f "$skill_md" ]] || fail "skill/SKILL.md not found"
[[ "$(head -n 1 "$skill_md")" == "---" ]] || fail "SKILL.md must start with '---'"

frontmatter="$(awk 'NR == 1 { next } /^---$/ { exit } { print }' "$skill_md")"
[[ -n "$frontmatter" ]] || fail "SKILL.md frontmatter is empty or not closed"

while IFS= read -r line; do
  key="${line%%:*}"
  case "$key" in
    name|description|license) ;;
    *) fail "frontmatter key not allowed (only name, description, license): $key" ;;
  esac
done <<< "$frontmatter"

name="$(sed -n 's/^name: *//p' <<< "$frontmatter")"
description="$(sed -n 's/^description: *//p' <<< "$frontmatter")"
[[ "$name" == "$SKILL_NAME" ]] || fail "name must be $SKILL_NAME, found: $name"
[[ "$name" =~ ^[a-z0-9]+(-[a-z0-9]+)*$ ]] || fail "name must be lowercase words joined by single hyphens"
(( ${#name} <= 64 )) || fail "name longer than 64 characters"
(( ${#description} >= 1 )) || fail "description is empty"
(( ${#description} <= MAX_DESCRIPTION )) \
  || fail "description has ${#description} characters, at most $MAX_DESCRIPTION allowed"

# --- Assemble the skill folder --------------------------------------------------------------
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
dest="$work/$SKILL_NAME"
mkdir -p "$dest/security-docs"

cp "$skill_md" "$root/security.md" "$dest/"
cp "$root"/security-docs/*.md "$dest/security-docs/"
# .txt extension: some apps accept only files with a known text extension
cp "$root/LICENSE" "$dest/LICENSE.txt"
cp "$root/LICENSE-CODE" "$dest/LICENSE-CODE.txt"
printf '%s\n' "$version" > "$dest/VERSION.txt"

# --- Check the contents ---------------------------------------------------------------------
if find "$dest" -name '.*' | grep -q .; then fail "hidden files in the package"; fi
if find "$dest" -type f ! -name '*.md' ! -name '*.txt' | grep -q .; then
  fail "only .md and .txt files are allowed in the package"
fi
file_count="$(find "$dest" -type f | wc -l | tr -d ' ')"
(( file_count <= MAX_FILES )) || fail "$file_count files, at most $MAX_FILES allowed"

# --- Build a reproducible ZIP: fixed timestamps, sorted entries, no extra attributes ---------
export TZ=UTC
find "$dest" -exec touch -h -t 198001010000 {} +
zip_name="$SKILL_NAME-$version.zip"
rm -f "$out_dir/$zip_name" "$out_dir/$zip_name.sha256"
(cd "$work" && find "$SKILL_NAME" | LC_ALL=C sort | zip -X -q "$out_dir/$zip_name" -@)

(cd "$out_dir" && sha256 "$zip_name" > "$zip_name.sha256")
printf 'build-skill: %s (%s files, description %s characters)\n' \
  "$out_dir/$zip_name" "$file_count" "${#description}"
