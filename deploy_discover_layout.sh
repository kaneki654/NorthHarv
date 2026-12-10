#!/usr/bin/env bash
set -Eeuo pipefail
SOURCE_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
APP_ROOT=/opt/northharv
TEMPLATE=ui/templates/discover.html
BACKUP="$APP_ROOT/repair-backups/$(date -u +%Y%m%dT%H%M%S)-list/discover.html"

[[ "$EUID" -eq 0 ]] || { echo "Run: sudo bash $SOURCE_ROOT/deploy_discover_layout.sh" >&2; exit 1; }
[[ -f "$SOURCE_ROOT/$TEMPLATE" && -f "$APP_ROOT/$TEMPLATE" ]] || {
    echo 'Discover source or installed template is missing.' >&2; exit 1;
}
install -D -m 0640 -o northharv -g northharv "$APP_ROOT/$TEMPLATE" "$BACKUP"
install -m 0644 -o northharv -g northharv "$SOURCE_ROOT/$TEMPLATE" "$APP_ROOT/$TEMPLATE.next"
mv -- "$APP_ROOT/$TEMPLATE.next" "$APP_ROOT/$TEMPLATE"
cmp --silent "$SOURCE_ROOT/$TEMPLATE" "$APP_ROOT/$TEMPLATE"
echo "Discover list installed. Refresh http://127.0.0.1:8081/discover"
echo "Previous layout saved at $BACKUP"
