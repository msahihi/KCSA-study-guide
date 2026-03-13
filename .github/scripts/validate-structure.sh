#!/usr/bin/env bash
#
# validate-structure.sh
# Validates the expected directory structure and required files for the
# KCSA Study Guide repository.

set -euo pipefail

# ---------------------------------------------------------------------------
# Colors and symbols
# ---------------------------------------------------------------------------
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color
CHECK="${GREEN}✓${NC}"
CROSS="${RED}✗${NC}"
WARN="${YELLOW}⚠${NC}"

ERRORS=0

# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------
pass() {
  echo -e "  ${CHECK} $1"
}

fail() {
  echo -e "  ${CROSS} $1"
  ERRORS=$((ERRORS + 1))
}

warn() {
  echo -e "  ${WARN} $1"
}

check_dir() {
  if [[ -d "$1" ]]; then
    pass "Directory exists: $1"
  else
    fail "Missing directory: $1"
  fi
}

check_file() {
  if [[ -f "$1" ]]; then
    pass "File exists: $1"
  else
    fail "Missing file: $1"
  fi
}

# ---------------------------------------------------------------------------
# Domain directories
# ---------------------------------------------------------------------------
DOMAINS=(
  "domains/01-cloud-native-security"
  "domains/02-cluster-component-security"
  "domains/03-kubernetes-security-fundamentals"
  "domains/04-kubernetes-threat-model"
  "domains/05-platform-security"
  "domains/06-compliance-and-security-frameworks"
)

echo ""
echo "======================================"
echo " KCSA Study Guide Structure Validator"
echo "======================================"
echo ""

echo "--- Domain Directories ---"
for domain in "${DOMAINS[@]}"; do
  check_dir "$domain"
  check_file "${domain}/README.md"
done

# ---------------------------------------------------------------------------
# Lab directories
# ---------------------------------------------------------------------------
LABS=(
  "labs/01-cloud-native-security"
  "labs/02-cluster-component-security"
  "labs/03-kubernetes-security-fundamentals"
  "labs/04-kubernetes-threat-model"
  "labs/05-platform-security"
  "labs/06-compliance-and-security-frameworks"
)

echo ""
echo "--- Lab Directories ---"
for lab in "${LABS[@]}"; do
  check_dir "$lab"
done

# ---------------------------------------------------------------------------
# Required root files
# ---------------------------------------------------------------------------
echo ""
echo "--- Required Root Files ---"
check_file "README.md"
check_file "KCSA_CHEATSHEET.md"

# ---------------------------------------------------------------------------
# Mock questions
# ---------------------------------------------------------------------------
echo ""
echo "--- Mock Questions ---"
check_dir "mock-questions"

MOCK_COUNT=$(find mock-questions -maxdepth 1 -name "mock-exam-*.md" 2>/dev/null | wc -l | tr -d ' ')
if [[ "$MOCK_COUNT" -gt 0 ]]; then
  pass "Found ${MOCK_COUNT} mock exam file(s) in mock-questions/"
else
  fail "No mock-exam-*.md files found in mock-questions/"
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo ""
echo "======================================"
if [[ "$ERRORS" -eq 0 ]]; then
  echo -e " ${CHECK}  ${GREEN}All structure checks passed!${NC}"
else
  echo -e " ${CROSS}  ${RED}${ERRORS} error(s) found.${NC}"
fi
echo "======================================"
echo ""

exit "$ERRORS"
