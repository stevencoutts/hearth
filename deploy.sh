#!/usr/bin/env bash
# Update this checkout from git and restart Hearth: ./deploy.sh
# Run it where Hearth lives (e.g. ~/Docker/hearth on osiris). Settings (.env, data/) are never touched.
set -euo pipefail
cd "$(dirname "$0")"

before=$(git rev-parse HEAD)
git pull --ff-only
after=$(git rev-parse HEAD)

# A changed compose file can alter the network. `up -d` alone then leaves containers without DNS
# aliases ("postgres" stops resolving), so take the stack down first. Volumes are kept.
# Edits to an untracked docker-compose.override.yml are not seen here: run `docker compose down` yourself.
if [ "$before" != "$after" ] && git diff --name-only "$before" "$after" | grep -q '^docker-compose'; then
  echo "compose file changed: taking the stack down first"
  docker compose down
fi

docker compose up -d --build

echo -n "waiting for health"
for _ in $(seq 1 40); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q hearth)" 2>/dev/null)" = healthy ] && break
  echo -n .; sleep 2
done
echo

# The first poll takes a few seconds; the header then reads All quiet, Degraded, ...
sleep 15
curl -fsS http://127.0.0.1:8123/api/status | python3 -c 'import sys,json; d=json.load(sys.stdin); print("status:", d["summary"]["label"]); [print(" ", k, v.get("tone")) for k, v in d["sources"].items() if isinstance(v, dict) and "tone" in v]'
echo "deployed $(git rev-parse --short HEAD)"
