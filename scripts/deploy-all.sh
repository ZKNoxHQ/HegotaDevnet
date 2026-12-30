#!/usr/bin/env bash
# Deploys everything the front and the e2e scripts use on a fresh chain (hegota-devnet-1), in order. Run it again after a
# failure: a step whose keys are already in contracts/deployments/<chainid>.json is skipped.
#   npm run deploy:all            RPC_URL and PRIVATE_KEY from .env (or the environment)
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -f .env ]; then set -a; . ./.env; set +a; fi
: "${RPC_URL:?RPC_URL missing (.env)}" "${PRIVATE_KEY:?PRIVATE_KEY missing (.env)}"
cd contracts
ID=$(cast chain-id --rpc-url "$RPC_URL")
[ -z "${CHAIN_ID:-}" ] || [ "$CHAIN_ID" = "$ID" ] || { echo "chain id $ID, expected CHAIN_ID=$CHAIN_ID: nothing deployed" >&2; exit 1; }
FILE=deployments/$ID.json
echo "chain id $ID, deployer $(cast wallet address --private-key "$PRIVATE_KEY"), $FILE"
has() { [ -f "$FILE" ] && grep -q "\"$1\"" "$FILE"; }
step() { # script, key written by the script, extra forge flags
  if has "$2"; then echo "== $1: already done ($2)"; return; fi
  echo "== $1"
  forge script "script/$1.s.sol" --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY" --broadcast --slow --skip-simulation "${@:3}"
}
step Deploy hss_7913
step DeployShrincs shrincs_7913
step DeployEthShrincs ethshrincs_7913
step DeployMldsaMain mldsa65pHinted_7913 --disable-code-size-limit
step DeployGasGate pqGasGate
echo "== done: $FILE"
