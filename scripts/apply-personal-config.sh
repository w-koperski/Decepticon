#!/usr/bin/env bash
# Apply the personal-configuration branch to a Decepticon instance dir.
#
# - Backs up docker-compose.yml / config/litellm.yaml / .env into
#   $DEST/patches/private-backups-600/ (dir 700, files 600), timestamped.
# - Syncs docker-compose.yml, config/litellm.yaml, and the recursion-limit
#   patched agent module into $DEST.
# - Fixes the .env overlay idempotently: LANGSMITH off + blank key,
#   DECEPTICON_VERSION pin, generated BHCE_* secrets when absent.
#   Existing values are never overwritten; .env mode forced to 600.
#
# Does NOT recreate containers. Recreate langgraph/litellm/skillogy
# afterwards with the launcher invocation (see docs/personal-configuration.md).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${DECEPTICON_HOME:-$HOME/.decepticon}"
BK="$DEST/patches/private-backups-600"
STAMP="$(date +%Y%m%d-%H%M%S)"

[ -f "$DEST/.env" ] || { echo "error: $DEST/.env not found — run 'decepticon onboard' first" >&2; exit 1; }
[ -f "$REPO_DIR/docker-compose.yml" ] || { echo "error: $REPO_DIR/docker-compose.yml missing" >&2; exit 1; }

mkdir -p "$DEST/patches" "$DEST/config" "$BK/config"
chmod 700 "$BK"

for f in docker-compose.yml .env config/litellm.yaml; do
  if [ -f "$DEST/$f" ]; then
    cp -p "$DEST/$f" "$BK/$f.bak-$STAMP"
    chmod 600 "$BK/$f.bak-$STAMP"
    echo "backup: $BK/$f.bak-$STAMP"
  fi
done

cp -p "$REPO_DIR/docker-compose.yml" "$DEST/docker-compose.yml"
cp -p "$REPO_DIR/config/litellm.yaml" "$DEST/config/litellm.yaml"
cp -p "$REPO_DIR/patches/decepticon.py.patched-10000" "$DEST/patches/decepticon.py.patched-10000"
mkdir -p "$DEST/patches/kg-slot"
cp -p "$REPO_DIR/patches/kg-slot/"* "$DEST/patches/kg-slot/"
echo "synced: docker-compose.yml, config/litellm.yaml, patches/decepticon.py.patched-10000, patches/kg-slot/* -> $DEST"

python3 - "$DEST/.env" <<'PY'
import os, re, secrets, sys
path = sys.argv[1]
text = open(path).read()
text = re.sub(r"^LANGSMITH_TRACING=.*$", "LANGSMITH_TRACING=false", text, flags=re.M)
text = re.sub(r"^LANGSMITH_API_KEY=.*$", "LANGSMITH_API_KEY=", text, flags=re.M)

def ensure(key, value):
    global text
    if re.search(rf"^{key}=", text, flags=re.M):
        print(f".env: {key} already set, left unchanged")
    else:
        if text and not text.endswith("\n"):
            text += "\n"
        text += f"{key}={value}\n"
        print(f".env: {key} added")

ensure("DECEPTICON_VERSION", "2.2.2")
ensure("BHCE_POSTGRES_PASSWORD", secrets.token_hex(24))
ensure("BHCE_NEO4J_PASSWORD", secrets.token_hex(24))
ensure("BHCE_DEFAULT_ADMIN_PASSWORD", "Aa1!" + secrets.token_hex(14))
ensure("BHCE_JWT_SIGNING_KEY", secrets.token_hex(32))
open(path, "w").write(text)
os.chmod(path, 0o600)
print(".env: LANGSMITH_TRACING=false, LANGSMITH_API_KEY blanked, mode 600")
PY

echo
echo "Done. Next (idle window only): recreate langgraph, litellm, skillogy —"
echo "see the compose command in docs/personal-configuration.md."
echo "Do not recreate web casually (fresh thread needs artifact_registry seeding)."
