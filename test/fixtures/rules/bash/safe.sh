#!/usr/bin/env bash
# Deploy helper for the reporting service, written safely.
set -euo pipefail

: "${AWS_SECRET_ACCESS_KEY:?set it from the secret store}"
DB_PASSWORD="$(aws secretsmanager get-secret-value --secret-id reports/db --query SecretString --output text)"
API_TOKEN="${API_TOKEN:-}"
PLACEHOLDER_PASSWORD="changeme"

APP_DIR="/srv/app"
UPLOADS="/srv/uploads"
ACTION="${1:-}"
REPORT="${2:-}"

eval "$(ssh-agent -s)"
eval 'set -o noclobber'

run_hook() {
  notify --channel "$CHANNEL"
}

install_tools() {
  INSTALLER="$(mktemp)"
  curl -fsSL -o "$INSTALLER" https://get.example.com/install.sh
  echo "${INSTALL_SHA256}  ${INSTALLER}" | sha256sum -c -
  bash "$INSTALLER"
  curl -sS --cacert /etc/ssl/certs/internal-ca.pem -o /opt/agent.tgz https://downloads.example.com/agent.tgz
  wget --ca-certificate=/etc/ssl/certs/internal-ca.pem https://downloads.example.com/plugin.zip
  git clone https://git.example.com/tools.git
  kubectl apply -f deploy.yaml
}

compress_logs() {
  sh -c 'gzip -- "$1"' _ "$REPORT"
  find "$APP_DIR/logs" -name '*.log' -exec gzip -- {} +
  bash -c 'echo cleanup done'
}

dispatch() {
  case "$1" in
    node|python3) output=$(command -v "$1") ;;
    *) echo "unsupported" >&2; return 1 ;;
  esac
  echo "$output"
}

backup_db() {
  mysqldump --defaults-extra-file=/etc/reports/backup.cnf reports > "$APP_DIR/backup.sql"
  curl --netrc-file /etc/reports/netrc https://ci.example.com/hooks/backup
  mysql -u reports -p reports < "$APP_DIR/migrate.sql"
}

make_user() {
  TEMP_PASSWORD="$(openssl rand -base64 24)"
  htpasswd -cB /etc/nginx/.htpasswd admin
  openssl passwd -6 "$TEMP_PASSWORD"
  RETRY_DELAY=$((RANDOM % 10))
  sleep "$RETRY_DELAY"
}

verify_download() {
  echo "$EXPECTED_SHA256  /opt/agent.tgz" | sha256sum -c -
  shasum -a 256 -c plugin.sha256
  md5sum /opt/agent.tgz
}

encrypt_backup() {
  openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -in backup.sql -out backup.enc -pass env:BACKUP_KEY
  openssl genrsa -out server.key 4096
  ssh-keygen -t ed25519 -f deploy_key -N ""
}

lookup_user() {
  psql -h db -v name="$1" -c "SELECT * FROM users WHERE name = :'name'"
  mysql -u reports -e "SELECT COUNT(*) FROM users" reports
  ldapsearch -x -b "dc=example,dc=com" "(objectClass=person)" mail
  xmllint --xpath "//user/email/text()" users.xml
  xmllint --nonet "$UPLOADS/import.xml"
}

clean_report() {
  rm -f "$UPLOADS/$(basename -- "$2")"
  cat "/srv/reports/terms.txt"
  rm -rf "${BUILD_ROOT:?}/"*
}

write_state() {
  STATE_FILE="$(mktemp)"
  trap 'rm -f "$STATE_FILE"' EXIT
  echo "$ACTION" > "$STATE_FILE"
}

publish() {
  chmod -R 0750 "$UPLOADS"
  chmod 0644 "$APP_DIR/config.yml"
  chmod u+x "$APP_DIR/bin/run"
  umask 027
}

case "$ACTION" in
  install) install_tools ;;
  backup) backup_db ;;
  *) echo "usage: $0 install|backup" ;;
esac
