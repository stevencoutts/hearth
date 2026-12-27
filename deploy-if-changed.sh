#!/usr/bin/env bash
# Fetch origin/main and run ./deploy.sh only when this checkout is behind.
# Cron-safe: exclusive lock, skip rebuild when already current.
# Override paths with HEARTH_CHECKOUT / HEARTH_DEPLOY_LOG / HEARTH_DEPLOY_LOCK.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
if [ -n "${HEARTH_CHECKOUT:-}" ]; then
  CHECKOUT="$HEARTH_CHECKOUT"
elif [ -x "$here/deploy.sh" ]; then
  CHECKOUT="$here"
else
  CHECKOUT="$HOME/Docker/hearth"
fi

LOG="${HEARTH_DEPLOY_LOG:-$HOME/Docker/hearth-deploy.log}"
LOCK="${HEARTH_DEPLOY_LOCK:-$HOME/Docker/hearth-deploy.lock}"

log() {
  printf '%s %s\n' "$(date -Is)" "$*" >>"$LOG"
}

exec 9>"$LOCK"
if ! flock -n 9; then
  exit 0
fi

cd "$CHECKOUT"

branch="$(git rev-parse --abbrev-ref HEAD)"
if [ "$branch" != "main" ]; then
  log "refuse: checkout is on $branch, not main"
  echo "refuse: checkout is on $branch, not main" >&2
  exit 1
fi

if ! git diff --quiet || ! git diff --cached --quiet; then
  log "refuse: tracked files have local modifications"
  echo "refuse: tracked files have local modifications" >&2
  exit 1
fi

git fetch origin

head="$(git rev-parse HEAD)"
remote="$(git rev-parse origin/main)"
if [ "$head" = "$remote" ]; then
  echo "already at origin/main ($(git rev-parse --short HEAD)); skip deploy"
  exit 0
fi

log "origin/main moved $(git rev-parse --short HEAD) -> $(git rev-parse --short origin/main); deploying"
echo "origin/main moved; running ./deploy.sh"
./deploy.sh
log "deployed $(git rev-parse --short HEAD)"
