#!/usr/bin/env bash
# Apply the reviewed CVE correction to the existing local installation.
# No credentials, Cloudflare settings, or remote scans are changed here.
set -Eeuo pipefail

SOURCE_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
APP_ROOT=/opt/northharv
SERVICE=northharv.service
APP_USER=northharv
BACKUP_ROOT="$APP_ROOT/repair-backups/$(date -u +%Y%m%dT%H%M%S)-cve"
FILES=(engine/core.py northharv/web.py ui/templates/discover.html ui/templates/host.html refresh_cve_matches.py)

[[ "$EUID" -eq 0 ]] || { echo "Run: sudo bash $SOURCE_ROOT/deploy_cve_fix.sh" >&2; exit 1; }
[[ -x "$APP_ROOT/.venv/bin/python" && -f "$APP_ROOT/cyberscan.db" ]] || {
    echo "Existing NorthHarv installation was not found at $APP_ROOT." >&2; exit 1;
}
for file in "${FILES[@]}"; do
    [[ -f "$SOURCE_ROOT/$file" ]] || { echo "Missing source file: $file" >&2; exit 1; }
done

# Parse source without importing it or starting the application.
python3 - "$SOURCE_ROOT" <<'PY'
import ast, sys
from pathlib import Path
root = Path(sys.argv[1])
for name in ('engine/core.py', 'northharv/web.py', 'refresh_cve_matches.py'):
    ast.parse((root / name).read_text(), filename=name)
PY

install -d -m 0750 -o "$APP_USER" -g "$APP_USER" "$BACKUP_ROOT"
trap 'echo "CVE deployment failed. Backups: $BACKUP_ROOT. Check: journalctl -u $SERVICE -n 50 --no-pager" >&2' ERR
systemctl stop "$SERVICE"

echo "Backing up the existing SQLite database and application files to $BACKUP_ROOT"
runuser -u "$APP_USER" -- "$APP_ROOT/.venv/bin/python" - "$APP_ROOT/cyberscan.db" "$BACKUP_ROOT/cyberscan.db" <<'PY'
import sqlite3, sys
from pathlib import Path
with sqlite3.connect(Path(sys.argv[1]).as_uri() + '?mode=ro', uri=True) as source:
    with sqlite3.connect(sys.argv[2]) as backup:
        source.backup(backup)
PY
for file in "${FILES[@]}"; do
    if [[ -f "$APP_ROOT/$file" ]]; then
        install -D -m 0640 -o "$APP_USER" -g "$APP_USER" "$APP_ROOT/$file" "$BACKUP_ROOT/$file"
    fi
    install -D -m 0644 -o "$APP_USER" -g "$APP_USER" "$SOURCE_ROOT/$file" "$APP_ROOT/$file"
done

cd -- "$APP_ROOT"
echo "Rechecking stored associations against the local vendor/product/version data"
runuser -u "$APP_USER" -- env NORTHHARV_NO_SIG_REFRESH=1 PYTHONDONTWRITEBYTECODE=1 \
    "$APP_ROOT/.venv/bin/python" refresh_cve_matches.py --db "$APP_ROOT/cyberscan.db" --apply

systemctl reset-failed "$SERVICE"
systemctl start "$SERVICE"
for ((attempt=0; attempt<45; attempt++)); do
    main_pid="$(systemctl show "$SERVICE" --property=MainPID --value)"
    listeners="$(ss -ltnp 'sport = :8081')"
    if [[ "$main_pid" != 0 && "$listeners" == *"pid=${main_pid},"* ]] \
        && systemctl is-active --quiet "$SERVICE" \
        && curl --fail --silent --max-time 2 --output /dev/null http://127.0.0.1:8081/login; then
        echo "NorthHarv is answering on port 8081. Open /discover and reload."
        echo "Previous associations are retained in cve_match_audit; full backup: $BACKUP_ROOT"
        exit 0
    fi
    sleep 1
done
echo "Health check failed. Check: journalctl -u $SERVICE -n 50 --no-pager" >&2
exit 1
