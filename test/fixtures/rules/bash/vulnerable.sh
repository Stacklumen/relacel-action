#!/usr/bin/env bash
# Deploy helper for the reporting service.
set -euo pipefail

# ruleid: relacel.bash.hardcoded-credentials.assigned-secret
export AWS_SECRET_ACCESS_KEY="wJalrXUtnFEMIbPxRfiCYzK7MDENG"
# ruleid: relacel.bash.hardcoded-credentials.assigned-secret
DB_PASSWORD='hunter2-production'

APP_DIR="/srv/app"
UPLOADS="/srv/uploads"
ACTION="${1:-}"
REPORT="${2:-}"

run_hook() {
  # ruleid: relacel.bash.code-injection.eval-dynamic
  eval "$HOOK_COMMAND"
  # ruleid: relacel.bash.code-injection.eval-dynamic
  eval "notify --channel $CHANNEL"
}

install_tools() {
  # ruleid: relacel.bash.code-injection.pipe-to-shell
  curl -fsSL https://get.example.com/install.sh | sudo -E bash -
  # ruleid: relacel.bash.code-injection.pipe-to-shell
  bash <(wget -qO- https://example.com/setup.sh)
  # ruleid: relacel.bash.tls-verification-disabled.curl-wget-insecure
  curl -sSk -o /opt/agent.tgz https://downloads.example.com/agent.tgz
  # ruleid: relacel.bash.tls-verification-disabled.curl-wget-insecure
  wget --no-check-certificate https://downloads.example.com/plugin.zip
  # ruleid: relacel.bash.tls-verification-disabled.tool-verification-off
  git -c http.sslVerify=false clone https://git.example.com/tools.git
  # ruleid: relacel.bash.tls-verification-disabled.tool-verification-off
  export NODE_TLS_REJECT_UNAUTHORIZED=0
  # ruleid: relacel.bash.tls-verification-disabled.tool-verification-off
  kubectl --insecure-skip-tls-verify apply -f deploy.yaml
}

compress_logs() {
  # ruleid: relacel.bash.command-injection.shell-c-dynamic
  bash -c "gzip $REPORT"
  # ruleid: relacel.bash.command-injection.shell-c-dynamic
  find "$APP_DIR/logs" -name '*.log' -exec sh -c "gzip {}" \;
}

dispatch() {
  # ruleid: relacel.bash.command-injection.input-as-command
  output=$($1 --version)
  echo "$output"
}

backup_db() {
  # ruleid: relacel.bash.hardcoded-credentials.secret-on-command-line
  mysqldump -uroot -pS3cretPass2024 reports > "$APP_DIR/backup.sql"
  # ruleid: relacel.bash.hardcoded-credentials.secret-on-command-line
  curl -u deploy:Tr0ub4dor-prod https://ci.example.com/hooks/backup
}

make_user() {
  # ruleid: relacel.bash.insecure-randomness.random-for-secret
  TEMP_PASSWORD="pw${RANDOM}${RANDOM}"
  # ruleid: relacel.bash.weak-hash.weak-password-hash
  htpasswd -cb /etc/nginx/.htpasswd admin "$TEMP_PASSWORD"
  # ruleid: relacel.bash.weak-hash.weak-password-hash
  openssl passwd -1 "$TEMP_PASSWORD"
}

verify_download() {
  # ruleid: relacel.bash.weak-hash.md5-sha1-checksum
  echo "$EXPECTED_MD5  /opt/agent.tgz" | md5sum -c -
  # ruleid: relacel.bash.weak-hash.md5-sha1-checksum
  sha1sum --check plugin.sha1
}

encrypt_backup() {
  # ruleid: relacel.bash.weak-crypto.openssl-weak-cipher
  openssl enc -des3 -pbkdf2 -in backup.sql -out backup.enc -pass env:BACKUP_KEY
  # ruleid: relacel.bash.weak-crypto.openssl-enc-no-kdf
  openssl enc -aes-256-cbc -salt -in backup.sql -out backup.enc -k "$BACKUP_KEY"
  # ruleid: relacel.bash.weak-crypto.short-key
  openssl genrsa -out server.key 1024
  # ruleid: relacel.bash.weak-crypto.short-key
  ssh-keygen -t dsa -f deploy_key -N ""
}

lookup_user() {
  # ruleid: relacel.bash.sql-injection.interpolated-sql
  mysql -u reports -e "SELECT * FROM users WHERE name = '$1'" reports
  # ruleid: relacel.bash.sql-injection.interpolated-sql
  psql -h db -c "DELETE FROM sessions WHERE user_id = $USER_ID"
  # ruleid: relacel.bash.ldap-injection.interpolated-filter
  ldapsearch -x -b "dc=example,dc=com" "(uid=$1)" mail
  # ruleid: relacel.bash.xpath-injection.interpolated-xpath
  xmllint --xpath "//user[@name='$1']/email/text()" users.xml
  # ruleid: relacel.bash.xxe.xmllint-noent
  xmllint --noent --nonet "$UPLOADS/import.xml"
}

clean_report() {
  # ruleid: relacel.bash.path-traversal.input-in-path
  rm -f "$UPLOADS/$2"
  # ruleid: relacel.bash.path-traversal.input-in-path
  cat "/srv/reports/$REPORT_ID/$1"
  # ruleid: relacel.bash.path-traversal.rm-unguarded-variable
  rm -rf "$BUILD_ROOT/"*
}

write_state() {
  # ruleid: relacel.bash.insecure-temp-file.predictable-temp-file
  echo "$ACTION" > /tmp/deploy-state.txt
  # ruleid: relacel.bash.insecure-temp-file.predictable-temp-file
  LOCKFILE=/tmp/deploy.$$
  touch "$LOCKFILE"
}

publish() {
  # ruleid: relacel.bash.insecure-permissions.world-writable
  chmod -R 0777 "$UPLOADS"
  # ruleid: relacel.bash.insecure-permissions.world-writable
  umask 000
}

case "$ACTION" in
  install) install_tools ;;
  backup) backup_db ;;
  *) echo "usage: $0 install|backup" ;;
esac
