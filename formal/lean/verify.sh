#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

# Ensure elan shims are on PATH when installed in the default location
if [ -d "$HOME/.elan/bin" ]; then
  export PATH="$HOME/.elan/bin:$PATH"
fi

echo "==> Checking for custom axiom declarations in SupabaseFormal/"
if grep -rnE '^\s*axiom\b' SupabaseFormal/ SupabaseFormal.lean; then
  echo "ERROR: found forbidden custom axiom!" >&2
  exit 1
fi

echo "==> Building all Lean 4 proofs and supabase-oracle binary"
lake build

THEOREM_COUNT="$(grep -c '^#print axioms ' check_axioms.lean)"
echo "==> Auditing axioms of all ${THEOREM_COUNT} headline theorems"
AXIOM_OUT="$(lake env lean check_axioms.lean 2>&1)"
echo "$AXIOM_OUT"

if echo "$AXIOM_OUT" | grep -qE 'sorryAx|unknown'; then
  echo "ERROR: axiom audit detected sorryAx or unknown axiom!" >&2
  exit 1
fi

# Verify every listed axiom is in Lean 4's standard trusted set (handles wrapped lines)
BAD_AXIOMS="$(printf '%s\n' "$AXIOM_OUT" \
  | awk '/depends on axioms:/{in_ax=1} in_ax{print} /\]/{in_ax=0}' \
  | tr '\n' ' ' \
  | grep -oE '\[[^]]*\]' \
  | tr -d '[] ' \
  | tr ',' '\n' \
  | grep -v '^$' \
  | grep -vE '^(propext|Quot\.sound|Classical\.choice|Lean\.ofReduceBool|Lean\.trustCompiler)$' || true)"
if [ -n "$BAD_AXIOMS" ]; then
  echo "ERROR: unexpected axioms found: $BAD_AXIOMS" >&2
  exit 1
fi

echo "==> Lean 4 verification & axiom audit PASSED (${THEOREM_COUNT} theorems, 0 sorry, 0 custom axioms)"
