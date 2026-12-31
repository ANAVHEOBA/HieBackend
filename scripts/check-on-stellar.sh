#!/usr/bin/env bash
# Runs Family access, Split Pay and the ML-DSA check on Stellar's test network.
# Needs no keys: it makes a throwaway account, funded with play money.
#
#   ./scripts/check-on-stellar.sh
#
# Needs Rust, the Stellar CLI, curl, and either Docker or a PostgreSQL whose
# user may create databases (put its address in DATABASE_URL).
set -euo pipefail
cd "$(dirname "$0")/.."

RPC=https://soroban-testnet.stellar.org
PASSPHRASE="Test SDF Network ; September 2015"

for tool in cargo stellar curl; do
  command -v "$tool" >/dev/null || { echo "Please install $tool first." >&2; exit 1; }
done

work=$(mktemp -d)
container=""
finish() {
  [ -z "$container" ] || docker rm -f "$container" >/dev/null
  rm -rf "$work"
}
trap finish EXIT

if [ -z "${DATABASE_URL:-}" ]; then
  command -v docker >/dev/null || { echo "Start Docker, or set DATABASE_URL to a PostgreSQL." >&2; exit 1; }
  echo "Starting a temporary PostgreSQL..."
  container=$(docker run -d -e POSTGRES_PASSWORD=play -p 127.0.0.1::5432 postgres:17-alpine)
  export DATABASE_URL="postgres://postgres:play@$(docker port "$container" 5432/tcp | head -1)/postgres"
  until docker exec "$container" pg_isready -q -h 127.0.0.1 -U postgres; do sleep 1; done
fi

echo "Making a test account with play money..."
stellar keys generate play --config-dir "$work" >/dev/null 2>&1
HIE_STELLAR_SOURCE_ACCOUNT=$(stellar keys public-key play --config-dir "$work" 2>/dev/null)
HIE_STELLAR_SOURCE_SECRET=$(stellar keys secret play --config-dir "$work" 2>/dev/null)
export HIE_STELLAR_SOURCE_ACCOUNT HIE_STELLAR_SOURCE_SECRET
export HIE_TEST_NETWORK=testnet HIE_DISABLE_WORKERS=1
curl -sf --retry 3 --retry-all-errors "https://friendbot.stellar.org/?addr=$HIE_STELLAR_SOURCE_ACCOUNT" >/dev/null
stellar contract asset deploy --asset "USDC:$HIE_STELLAR_SOURCE_ACCOUNT" --source-account play \
  --config-dir "$work" --rpc-url "$RPC" --network-passphrase "$PASSPHRASE" >/dev/null 2>"$work/deploy.log" \
  || { cat "$work/deploy.log" >&2; exit 1; }

echo "Running the features on Stellar. The first build takes a few minutes..."
# Earn is left out: it needs a Blend pool set up for this account's play USDC.
cargo test --locked --lib the_test_network -- --ignored --test-threads=1 --skip earn

echo
echo "Every transaction this run sent:"
echo "https://stellar.expert/explorer/testnet/account/$HIE_STELLAR_SOURCE_ACCOUNT"
