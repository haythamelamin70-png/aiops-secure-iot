#!/usr/bin/env bash
# Daily database backup on the OCI VM (deploy.sh installs it in build mode).
#   sudo /opt/aiops/backup.sh            make a backup now
#   sudo /opt/aiops/backup.sh --install  run it every night with a systemd timer
#
# Keeps the newest 7 daily-*.dump files in /opt/aiops/backups and never touches other files there.
# The backups are on the same disk as the database: copy one elsewhere now and then.
# Restore (replaces the live data!): stop backend and simulator, then
#   docker exec -i <db container> pg_restore --clean --if-exists -U aiops -d <database> < file.dump
set -euo pipefail
umask 077
DIR=/opt/aiops/backups
KEEP=7

if [[ "${1:-}" == "--install" ]]; then
  cat > /etc/systemd/system/aiops-backup.service <<'EOF'
[Unit]
Description=Back up the AIOps database
After=docker.service

[Service]
Type=oneshot
Nice=15
ExecStart=/opt/aiops/backup.sh
EOF
  cat > /etc/systemd/system/aiops-backup.timer <<'EOF'
[Unit]
Description=Back up the AIOps database every night

[Timer]
OnCalendar=*-*-* 02:20:00 UTC
Persistent=true

[Install]
WantedBy=timers.target
EOF
  chmod 644 /etc/systemd/system/aiops-backup.service /etc/systemd/system/aiops-backup.timer
  systemctl daemon-reload
  systemctl enable --quiet --now aiops-backup.timer
  echo "Nightly backup installed."
  exit 0
fi

mkdir -p "$DIR"
DB="$(docker ps -q --filter label=com.docker.compose.project=aiops-iot --filter label=com.docker.compose.service=db)"
[[ -n "$DB" ]] || { echo "The database container is not running." >&2; exit 1; }
FREE_MB="$(df --output=avail -m "$DIR" | tail -n 1)"
(( FREE_MB > 3072 )) || { echo "Less than 3 GB free: no backup made." >&2; exit 1; }

OUT="$DIR/daily-$(date -u +%F).dump"
trap 'rm -f "$OUT.part"' EXIT
docker exec "$DB" sh -c 'exec pg_dump -Fc -U "$POSTGRES_USER" -d "$POSTGRES_DB"' > "$OUT.part"
docker exec -i "$DB" pg_restore -l < "$OUT.part" > /dev/null   # readable archive, or the script stops here
mv "$OUT.part" "$OUT"

find "$DIR" -maxdepth 1 -name 'daily-*.dump' | sort -r | tail -n +$((KEEP + 1)) | xargs -r rm -f --
echo "Backup written: $OUT ($(du -h "$OUT" | cut -f1))"
