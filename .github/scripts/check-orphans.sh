#!/usr/bin/env bash
#
# check-orphans.sh
# Finds Markdown files that are not linked from any other Markdown file.
# This check is non-blocking (always exits 0) and serves as an advisory
# report during CI.

set -euo pipefail

# ---------------------------------------------------------------------------
# Colors and symbols
# ---------------------------------------------------------------------------
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
NC='\033[0m'
CHECK="${GREEN}✓${NC}"
WARN="${YELLOW}⚠${NC}"

echo ""
echo "======================================"
echo " Orphaned Markdown File Checker"
echo "======================================"
echo ""

# Collect all markdown files (relative paths)
mapfile -t ALL_MD < <(find . -name "*.md" -not -path "./node_modules/*" -not -path "./.git/*" | sed 's|^\./||' | sort)

ORPHANS=()

for md_file in "${ALL_MD[@]}"; do
  basename_file=$(basename "$md_file")

  # Skip entry-point files that are not expected to be linked from others
  if [[ "$basename_file" == "README.md" ]]; then
    continue
  fi
  if [[ "$basename_file" == *"CHEATSHEET"* ]]; then
    continue
  fi

  # Check whether any other markdown file contains a link to this file.
  # We search for the filename or relative path in all .md files.
  linked=false

  # Search by full relative path
  if grep -rql --include="*.md" "$md_file" . 2>/dev/null; then
    linked=true
  fi

  # Search by basename (catches shorthand links)
  if [[ "$linked" == false ]]; then
    if grep -rql --include="*.md" "$basename_file" . 2>/dev/null; then
      linked=true
    fi
  fi

  if [[ "$linked" == false ]]; then
    ORPHANS+=("$md_file")
  fi
done

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
if [[ ${#ORPHANS[@]} -eq 0 ]]; then
  echo -e "  ${CHECK} No orphaned Markdown files detected."
else
  echo -e "  ${WARN} Found ${#ORPHANS[@]} potentially orphaned Markdown file(s):"
  echo ""
  for orphan in "${ORPHANS[@]}"; do
    echo "     - ${orphan}"
  done
  echo ""
  echo "  These files are not linked from any other Markdown file."
  echo "  Consider adding links or removing unused content."
fi

echo ""
echo "======================================"
echo -e " ${CHECK}  Orphan check complete (non-blocking)."
echo "======================================"
echo ""

# Always exit successfully -- this check is advisory only.
exit 0
