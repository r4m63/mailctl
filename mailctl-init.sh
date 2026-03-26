#!/usr/bin/env bash
set -Eeuo pipefail

INTERACTIVE="${INTERACTIVE:-1}"

MAILCTL_CONFIG_DIR="${MAILCTL_CONFIG_DIR:-/etc/mailctl}"
MAILCTL_CONFIG_FILE="${MAILCTL_CONFIG_FILE:-$MAILCTL_CONFIG_DIR/mailctl.conf}"

MAIL_DB_HOST="${MAIL_DB_HOST:-127.0.0.1}"
MAIL_DB_PORT="${MAIL_DB_PORT:-5432}"
MAIL_DB_NAME="${MAIL_DB_NAME:-mailserver}"
MAIL_DB_USER="${MAIL_DB_USER:-mailuser}"
MAIL_DB_PASSWORD="${MAIL_DB_PASSWORD:-}"

MAIL_VMAIL_ROOT="${MAIL_VMAIL_ROOT:-/var/vmail}"
MAIL_VMAIL_USER="${MAIL_VMAIL_USER:-vmail}"
MAIL_VMAIL_GROUP="${MAIL_VMAIL_GROUP:-vmail}"
MAIL_VMAIL_UID="${MAIL_VMAIL_UID:-5000}"
MAIL_VMAIL_GID="${MAIL_VMAIL_GID:-5000}"

MAIL_MX_HOST="${MAIL_MX_HOST:-}"
MAIL_DKIM_SELECTOR="${MAIL_DKIM_SELECTOR:-mail2026}"
MAIL_DKIM_BITS="${MAIL_DKIM_BITS:-2048}"
MAIL_DKIM_KEYS_ROOT="${MAIL_DKIM_KEYS_ROOT:-/etc/opendkim/keys}"
MAIL_DKIM_KEY_TABLE="${MAIL_DKIM_KEY_TABLE:-/etc/opendkim/KeyTable}"
MAIL_DKIM_SIGNING_TABLE="${MAIL_DKIM_SIGNING_TABLE:-/etc/opendkim/SigningTable}"
MAIL_DKIM_TRUSTED_HOSTS_FILE="${MAIL_DKIM_TRUSTED_HOSTS_FILE:-/etc/opendkim/TrustedHosts}"
MAIL_DKIM_USER="${MAIL_DKIM_USER:-opendkim}"
MAIL_DKIM_GROUP="${MAIL_DKIM_GROUP:-opendkim}"
MAIL_DKIM_RELOAD_CMD="${MAIL_DKIM_RELOAD_CMD:-systemctl reload opendkim}"
MAIL_DNS_SPF="${MAIL_DNS_SPF:-v=spf1 mx -all}"
MAIL_DNS_DMARC="${MAIL_DNS_DMARC:-v=DMARC1; p=reject; adkim=s; aspf=s}"

FIREWALL_ENABLE="${FIREWALL_ENABLE:-1}"
ENABLE_IPV6="${ENABLE_IPV6:-1}"
TLS_ENABLE="${TLS_ENABLE:-0}"
SERVICE_MANAGER="${SERVICE_MANAGER:-auto}"

TLS_CERT_FILE="${TLS_CERT_FILE:-}"
TLS_KEY_FILE="${TLS_KEY_FILE:-}"

POSTFIX_SQL_DIR="/etc/postfix/sql"
POSTFIX_SQL_DOMAINS_CF="${POSTFIX_SQL_DIR}/virtual_domains.cf"
POSTFIX_SQL_USERS_CF="${POSTFIX_SQL_DIR}/virtual_users.cf"
POSTFIX_SQL_ALIASES_CF="${POSTFIX_SQL_DIR}/virtual_aliases.cf"

DOVECOT_MAIN_CF="/etc/dovecot/dovecot.conf"
DOVECOT_SQL_CF="/etc/dovecot/dovecot-sql.conf.ext"
OPENDKIM_CONF="/etc/opendkim.conf"

POSTGRES_DATA_DIR="/var/lib/pgsql/data"
POSTGRES_HBA_FILE="${POSTGRES_DATA_DIR}/pg_hba.conf"
POSTGRES_CONF_FILE="${POSTGRES_DATA_DIR}/postgresql.conf"
log() {
  printf '[mailctl-init] %s\n' "$*"
}

warn() {
  printf '[mailctl-init][warn] %s\n' "$*" >&2
}

die() {
  printf '[mailctl-init][error] %s\n' "$*" >&2
  exit 1
}

is_tty() {
  [[ -t 0 && -t 1 ]]
}

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    die "run this script as root"
  fi
}

require_cmd() {
  local cmd="$1"
  command -v "$cmd" >/dev/null 2>&1 || die "required command not found: ${cmd}"
}

detect_service_manager() {
  if [[ "$SERVICE_MANAGER" == "systemd" || "$SERVICE_MANAGER" == "direct" ]]; then
    return
  fi

  require_cmd systemctl
  if systemctl is-system-running >/dev/null 2>&1 || systemctl list-units >/dev/null 2>&1; then
    SERVICE_MANAGER="systemd"
  else
    SERVICE_MANAGER="direct"
    warn "systemd/dbus недоступен, переключаюсь в direct-режим запуска сервисов"
  fi
}

service_enable_now() {
  local service="$1"
  if [[ "$SERVICE_MANAGER" == "systemd" ]]; then
    systemctl enable --now "$service"
    return
  fi

  case "$service" in
    postgresql)
      mkdir -p /var/log/postgresql
      touch /var/log/postgresql/postgresql.log
      chown postgres:postgres /var/log/postgresql/postgresql.log
      runuser -u postgres -- pg_ctl -D "$POSTGRES_DATA_DIR" -l /var/log/postgresql/postgresql.log start
      wait_for_postgres
      ;;
    opendkim)
      mkdir -p /run/opendkim
      chown "$MAIL_DKIM_USER:$MAIL_DKIM_GROUP" /run/opendkim
      opendkim -x "$OPENDKIM_CONF"
      ;;
    dovecot)
      dovecot
      ;;
    postfix)
      postfix start
      ;;
    firewalld)
      warn "firewalld skipped in direct mode"
      ;;
    *)
      die "unsupported service in direct mode: ${service}"
      ;;
  esac
}

service_restart() {
  local service="$1"
  if [[ "$SERVICE_MANAGER" == "systemd" ]]; then
    systemctl restart "$service"
    return
  fi

  case "$service" in
    postgresql)
      runuser -u postgres -- pg_ctl -D "$POSTGRES_DATA_DIR" restart -m fast
      wait_for_postgres
      ;;
    *)
      die "unsupported restart in direct mode: ${service}"
      ;;
  esac
}

service_reload() {
  local service="$1"
  if [[ "$SERVICE_MANAGER" == "systemd" ]]; then
    systemctl reload "$service" || true
    return
  fi

  case "$service" in
    postfix)
      postfix reload || true
      ;;
    dovecot)
      doveadm reload || true
      ;;
    opendkim)
      pkill -HUP -x opendkim || true
      ;;
  esac
}

service_assert_active() {
  local service="$1"
  if [[ "$SERVICE_MANAGER" == "systemd" ]]; then
    systemctl is-active --quiet "$service" || die "${service} failed to start"
    return
  fi

  case "$service" in
    postgresql)
      pg_isready -h 127.0.0.1 -p "$MAIL_DB_PORT" >/dev/null 2>&1 || die "postgresql failed to start"
      ;;
    opendkim)
      pgrep -x opendkim >/dev/null 2>&1 || die "opendkim failed to start"
      ;;
    dovecot)
      pgrep -x dovecot >/dev/null 2>&1 || die "dovecot failed to start"
      ;;
    postfix)
      pgrep -x master >/dev/null 2>&1 || die "postfix failed to start"
      ;;
  esac
}

backup_if_exists() {
  local path="$1"
  if [[ -e "$path" ]]; then
    cp -a "$path" "${path}.bak.$(date +%Y%m%d%H%M%S)"
  fi
}

write_file() {
  local path="$1"
  local mode="$2"
  local owner="$3"
  local group="$4"
  local tmp
  tmp="$(mktemp)"
  cat >"$tmp"

  if [[ -e "$path" ]] && ! cmp -s "$tmp" "$path"; then
    backup_if_exists "$path"
  fi

  install -D -m "$mode" -o "$owner" -g "$group" "$tmp" "$path"
  rm -f "$tmp"
}

append_line_if_missing() {
  local path="$1"
  local line="$2"
  grep -Fqx "$line" "$path" 2>/dev/null || printf '%s\n' "$line" >>"$path"
}

wait_for_postgres() {
  local i
  for i in $(seq 1 30); do
    if pg_isready -h 127.0.0.1 -p "$MAIL_DB_PORT" >/dev/null 2>&1; then
      return
    fi
    sleep 1
  done
  die "postgresql did not become ready in time"
}

set_postgres_conf() {
  local key="$1"
  local value="$2"
  if grep -Eq "^[#[:space:]]*${key}[[:space:]]*=" "$POSTGRES_CONF_FILE"; then
    sed -ri "s|^[#[:space:]]*${key}[[:space:]]*=.*|${key} = ${value}|" "$POSTGRES_CONF_FILE"
  else
    printf '\n%s = %s\n' "$key" "$value" >>"$POSTGRES_CONF_FILE"
  fi
}

pg_escape_literal() {
  printf "%s" "$1" | sed "s/'/''/g"
}

psql_super() {
  runuser -u postgres -- psql -v ON_ERROR_STOP=1 "$@"
}

prompt_value() {
  local var_name="$1"
  local label="$2"
  local current="$3"
  local required="${4:-0}"
  local answer

  while true; do
    if [[ -n "$current" ]]; then
      read -r -p "${label} [${current}]: " answer
    else
      read -r -p "${label}: " answer
    fi

    if [[ -z "$answer" ]]; then
      answer="$current"
    fi

    if [[ "$required" == "1" && -z "$answer" ]]; then
      warn "${label} is required"
      continue
    fi

    printf -v "$var_name" '%s' "$answer"
    return
  done
}

prompt_secret() {
  local var_name="$1"
  local label="$2"
  local current="$3"
  local required="${4:-0}"
  local allow_empty_hint="${5:-}"
  local answer

  while true; do
    if [[ -n "$current" ]]; then
      printf '%s [hidden, press Enter to keep current%s]: ' "$label" "$allow_empty_hint"
    else
      printf '%s%s: ' "$label" "$allow_empty_hint"
    fi
    read -r -s answer
    printf '\n'

    if [[ -z "$answer" && -n "$current" ]]; then
      answer="$current"
    fi

    if [[ "$required" == "1" && -z "$answer" ]]; then
      warn "${label} is required"
      continue
    fi

    printf -v "$var_name" '%s' "$answer"
    return
  done
}

prompt_bool() {
  local var_name="$1"
  local label="$2"
  local current="$3"
  local answer default_hint normalized

  if [[ "$current" == "1" ]]; then
    default_hint="Y/n"
  else
    default_hint="y/N"
  fi

  while true; do
    read -r -p "${label} [${default_hint}]: " answer
    answer="${answer,,}"

    if [[ -z "$answer" ]]; then
      normalized="$current"
    elif [[ "$answer" == "y" || "$answer" == "yes" || "$answer" == "1" ]]; then
      normalized="1"
    elif [[ "$answer" == "n" || "$answer" == "no" || "$answer" == "0" ]]; then
      normalized="0"
    else
      warn "please answer yes or no"
      continue
    fi

    printf -v "$var_name" '%s' "$normalized"
    return
  done
}

collect_interactive_inputs() {
  if [[ "$INTERACTIVE" != "1" ]]; then
    return
  fi
  if ! is_tty; then
    return
  fi

  log "interactive setup mode"
  log "press Enter to accept defaults shown in brackets"
  cat <<'EOF'

Что такое "Mail server hostname (FQDN)":
  Это hostname именно почтового сервера.
  Он будет использоваться как myhostname в Postfix и как имя сервера для SMTP/IMAP.
  Обычно это что-то вроде: mail.example.com

Важно:
  Это НЕ домен почты пользователя (не просто example.com),
  а именно доменное имя самого почтового сервера.

После настройки сервера обычно нужны такие DNS-записи:
  A-запись:  mail.example.com -> IP_ВАШЕГО_СЕРВЕРА
  MX-запись: example.com MX 10 mail.example.com.

По TLS:
  - на этапе первичной инициализации можно пока пропустить сертификат
  - потом можно отдельно выпустить реальный cert/key и прописать их в конфиг
  - если cert/key уже есть, можно сразу указать пути к ним

EOF

  prompt_value MAIL_MX_HOST "Введите hostname почтового сервера (FQDN, пример: mail.example.com)" "$MAIL_MX_HOST" 1
  if [[ -z "$TLS_CERT_FILE" ]]; then
    TLS_CERT_FILE="/etc/ssl/mail/${MAIL_MX_HOST}.crt"
  fi
  if [[ -z "$TLS_KEY_FILE" ]]; then
    TLS_KEY_FILE="/etc/ssl/mail/${MAIL_MX_HOST}.key"
  fi

  prompt_value MAIL_DB_HOST "PostgreSQL host" "$MAIL_DB_HOST" 1
  prompt_value MAIL_DB_PORT "PostgreSQL port" "$MAIL_DB_PORT" 1
  prompt_value MAIL_DB_NAME "PostgreSQL database name" "$MAIL_DB_NAME" 1
  prompt_value MAIL_DB_USER "PostgreSQL user" "$MAIL_DB_USER" 1
  prompt_secret MAIL_DB_PASSWORD "PostgreSQL password" "$MAIL_DB_PASSWORD" 0 " or leave empty to auto-generate"

  prompt_value MAIL_VMAIL_ROOT "Mail storage root" "$MAIL_VMAIL_ROOT" 1
  prompt_value MAIL_VMAIL_USER "Virtual mail user" "$MAIL_VMAIL_USER" 1
  prompt_value MAIL_VMAIL_GROUP "Virtual mail group" "$MAIL_VMAIL_GROUP" 1
  prompt_value MAIL_VMAIL_UID "Virtual mail UID" "$MAIL_VMAIL_UID" 1
  prompt_value MAIL_VMAIL_GID "Virtual mail GID" "$MAIL_VMAIL_GID" 1

  prompt_value MAIL_DKIM_SELECTOR "DKIM selector" "$MAIL_DKIM_SELECTOR" 1
  prompt_value MAIL_DKIM_BITS "DKIM key size" "$MAIL_DKIM_BITS" 1
  prompt_value MAIL_DKIM_KEYS_ROOT "OpenDKIM keys root" "$MAIL_DKIM_KEYS_ROOT" 1
  prompt_value MAIL_DKIM_KEY_TABLE "OpenDKIM KeyTable path" "$MAIL_DKIM_KEY_TABLE" 1
  prompt_value MAIL_DKIM_SIGNING_TABLE "OpenDKIM SigningTable path" "$MAIL_DKIM_SIGNING_TABLE" 1
  prompt_value MAIL_DKIM_TRUSTED_HOSTS_FILE "OpenDKIM TrustedHosts path" "$MAIL_DKIM_TRUSTED_HOSTS_FILE" 1
  prompt_value MAIL_DKIM_USER "OpenDKIM user" "$MAIL_DKIM_USER" 1
  prompt_value MAIL_DKIM_GROUP "OpenDKIM group" "$MAIL_DKIM_GROUP" 1
  prompt_value MAIL_DKIM_RELOAD_CMD "OpenDKIM reload command" "$MAIL_DKIM_RELOAD_CMD" 1

  prompt_value MAIL_DNS_SPF "Default SPF record value" "$MAIL_DNS_SPF" 1
  prompt_value MAIL_DNS_DMARC "Default DMARC record value" "$MAIL_DNS_DMARC" 1

  prompt_bool TLS_ENABLE "Сразу включить TLS в Postfix/Dovecot, если у вас уже есть cert/key" "$TLS_ENABLE"
  if [[ "$TLS_ENABLE" == "1" ]]; then
    prompt_value TLS_CERT_FILE "Путь к TLS-сертификату для Postfix/Dovecot" "$TLS_CERT_FILE" 1
    prompt_value TLS_KEY_FILE "Путь к TLS-ключу для Postfix/Dovecot" "$TLS_KEY_FILE" 1
  fi

  prompt_bool FIREWALL_ENABLE "Configure firewalld and open ports 25/587/993" "$FIREWALL_ENABLE"
  prompt_bool ENABLE_IPV6 "Enable IPv6 listeners" "$ENABLE_IPV6"
}

detect_os() {
  [[ -r /etc/os-release ]] || die "cannot read /etc/os-release"
  # shellcheck source=/dev/null
  . /etc/os-release

  [[ "${ID:-}" == "rocky" ]] || die "this script supports Rocky Linux only"
  [[ "${VERSION_ID:-}" == 10* ]] || die "this script is written for Rocky Linux 10"
}

normalize_inputs() {
  [[ -n "$MAIL_MX_HOST" ]] || die "MAIL_MX_HOST is required, example: MAIL_MX_HOST=mail.example.com"
  [[ "$MAIL_MX_HOST" == *.* ]] || die "MAIL_MX_HOST must be an FQDN"

  if [[ -z "$MAIL_DB_PASSWORD" ]]; then
    require_cmd openssl
    MAIL_DB_PASSWORD="$(openssl rand -base64 36 | tr -d '\n' | tr '+/' 'AZ' | cut -c1-32)"
    log "generated MAIL_DB_PASSWORD automatically"
  fi

  if [[ -z "$TLS_CERT_FILE" ]]; then
    TLS_CERT_FILE="/etc/ssl/mail/${MAIL_MX_HOST}.crt"
  fi
  if [[ -z "$TLS_KEY_FILE" ]]; then
    TLS_KEY_FILE="/etc/ssl/mail/${MAIL_MX_HOST}.key"
  fi
}

enable_epel() {
  if ! rpm -q epel-release >/dev/null 2>&1; then
    log "installing EPEL repository"
    dnf install -y epel-release
  fi
}

enable_crb_if_available() {
  if dnf repolist all 2>/dev/null | awk '{print $1}' | grep -qx 'crb'; then
    log "enabling CRB repository"
    dnf config-manager --set-enabled crb >/dev/null
  fi
}

install_packages() {
  log "installing required packages"
  dnf install -y dnf-plugins-core
  enable_crb_if_available
  enable_epel

  dnf install -y \
    ca-certificates \
    curl \
    firewalld \
    openssl \
    policycoreutils \
    policycoreutils-python-utils \
    postfix \
    postfix-pgsql \
    cyrus-sasl \
    cyrus-sasl-plain \
    dovecot \
    dovecot-pgsql \
    opendkim \
    postgresql \
    postgresql-server
}

ensure_vmail_account() {
  if getent group "$MAIL_VMAIL_GROUP" >/dev/null 2>&1; then
    local existing_gid
    existing_gid="$(getent group "$MAIL_VMAIL_GROUP" | cut -d: -f3)"
    [[ "$existing_gid" == "$MAIL_VMAIL_GID" ]] || warn "group ${MAIL_VMAIL_GROUP} already exists with gid ${existing_gid}, expected ${MAIL_VMAIL_GID}"
  else
    if (( MAIL_VMAIL_GID <= 999 )); then
      groupadd -r -g "$MAIL_VMAIL_GID" "$MAIL_VMAIL_GROUP"
    else
      groupadd -g "$MAIL_VMAIL_GID" "$MAIL_VMAIL_GROUP"
    fi
  fi

  if id -u "$MAIL_VMAIL_USER" >/dev/null 2>&1; then
    local existing_uid
    existing_uid="$(id -u "$MAIL_VMAIL_USER")"
    [[ "$existing_uid" == "$MAIL_VMAIL_UID" ]] || warn "user ${MAIL_VMAIL_USER} already exists with uid ${existing_uid}, expected ${MAIL_VMAIL_UID}"
  else
    if (( MAIL_VMAIL_UID <= 999 )); then
      useradd -r -u "$MAIL_VMAIL_UID" -g "$MAIL_VMAIL_GROUP" -d "$MAIL_VMAIL_ROOT" -s /sbin/nologin "$MAIL_VMAIL_USER"
    else
      useradd -u "$MAIL_VMAIL_UID" -g "$MAIL_VMAIL_GROUP" -d "$MAIL_VMAIL_ROOT" -s /sbin/nologin "$MAIL_VMAIL_USER"
    fi
  fi

  mkdir -p "$MAIL_VMAIL_ROOT"
  chown "$MAIL_VMAIL_USER:$MAIL_VMAIL_GROUP" "$MAIL_VMAIL_ROOT"
  chmod 0700 "$MAIL_VMAIL_ROOT"
}

ensure_config_dir() {
  mkdir -p "$MAILCTL_CONFIG_DIR"
  chmod 0755 "$MAILCTL_CONFIG_DIR"
}

configure_postgresql() {
  log "configuring PostgreSQL"

  if [[ ! -s "${POSTGRES_DATA_DIR}/PG_VERSION" ]]; then
    require_cmd postgresql-setup
    postgresql-setup --initdb --unit postgresql
  fi

  set_postgres_conf "listen_addresses" "'localhost'"

  append_line_if_missing "$POSTGRES_HBA_FILE" "host    all             all             127.0.0.1/32            scram-sha-256"
  append_line_if_missing "$POSTGRES_HBA_FILE" "host    all             all             ::1/128                 scram-sha-256"

  service_enable_now postgresql
  wait_for_postgres

  local db_user_esc db_name_esc db_pass_esc
  db_user_esc="$(pg_escape_literal "$MAIL_DB_USER")"
  db_name_esc="$(pg_escape_literal "$MAIL_DB_NAME")"
  db_pass_esc="$(pg_escape_literal "$MAIL_DB_PASSWORD")"

  if [[ "$(psql_super -d postgres -Atqc "SELECT 1 FROM pg_roles WHERE rolname = '${db_user_esc}'")" != "1" ]]; then
    psql_super -d postgres -c "CREATE ROLE \"${MAIL_DB_USER}\" LOGIN PASSWORD '${db_pass_esc}'"
  else
    psql_super -d postgres -c "ALTER ROLE \"${MAIL_DB_USER}\" WITH LOGIN PASSWORD '${db_pass_esc}'"
  fi

  if [[ "$(psql_super -d postgres -Atqc "SELECT 1 FROM pg_database WHERE datname = '${db_name_esc}'")" != "1" ]]; then
    psql_super -d postgres -c "CREATE DATABASE \"${MAIL_DB_NAME}\" OWNER \"${MAIL_DB_USER}\""
  else
    psql_super -d postgres -c "ALTER DATABASE \"${MAIL_DB_NAME}\" OWNER TO \"${MAIL_DB_USER}\""
  fi

  psql_super -d "$MAIL_DB_NAME" <<SQL
CREATE TABLE IF NOT EXISTS virtual_domains (
    id SERIAL PRIMARY KEY,
    name VARCHAR(255) NOT NULL UNIQUE,
    active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS virtual_users (
    id SERIAL PRIMARY KEY,
    domain_id INTEGER NOT NULL REFERENCES virtual_domains(id) ON DELETE CASCADE,
    email VARCHAR(255) NOT NULL UNIQUE,
    password TEXT NOT NULL,
    mailbox VARCHAR(255) NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS virtual_aliases (
    id SERIAL PRIMARY KEY,
    domain_id INTEGER NOT NULL REFERENCES virtual_domains(id) ON DELETE CASCADE,
    source VARCHAR(255) NOT NULL UNIQUE,
    destination VARCHAR(255) NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE INDEX IF NOT EXISTS idx_virtual_users_domain_id ON virtual_users(domain_id);
CREATE INDEX IF NOT EXISTS idx_virtual_users_email_active ON virtual_users(email, active);
CREATE INDEX IF NOT EXISTS idx_virtual_aliases_domain_id ON virtual_aliases(domain_id);
CREATE INDEX IF NOT EXISTS idx_virtual_aliases_source_active ON virtual_aliases(source, active);
CREATE INDEX IF NOT EXISTS idx_virtual_domains_name_active ON virtual_domains(name, active);

GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO "${MAIL_DB_USER}";
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO "${MAIL_DB_USER}";
SQL

  service_restart postgresql
}

configure_postfix_sql_maps() {
  mkdir -p "$POSTFIX_SQL_DIR"

  write_file "$POSTFIX_SQL_DOMAINS_CF" 0640 root postfix <<EOF
hosts = ${MAIL_DB_HOST}
dbname = ${MAIL_DB_NAME}
user = ${MAIL_DB_USER}
password = ${MAIL_DB_PASSWORD}
query = SELECT 1 FROM virtual_domains WHERE name='%s' AND active = true
EOF

  write_file "$POSTFIX_SQL_USERS_CF" 0640 root postfix <<EOF
hosts = ${MAIL_DB_HOST}
dbname = ${MAIL_DB_NAME}
user = ${MAIL_DB_USER}
password = ${MAIL_DB_PASSWORD}
query = SELECT mailbox || '/Maildir/' FROM virtual_users WHERE email='%s' AND active = true
EOF

  write_file "$POSTFIX_SQL_ALIASES_CF" 0640 root postfix <<EOF
hosts = ${MAIL_DB_HOST}
dbname = ${MAIL_DB_NAME}
user = ${MAIL_DB_USER}
password = ${MAIL_DB_PASSWORD}
query = SELECT destination FROM virtual_aliases WHERE source='%s' AND active = true UNION ALL SELECT destination FROM virtual_aliases WHERE source='@' || split_part('%s', '@', 2) AND active = true AND NOT EXISTS (SELECT 1 FROM virtual_aliases WHERE source='%s' AND active = true)
EOF
}

configure_postfix() {
  log "configuring Postfix"
  configure_postfix_sql_maps

  local inet_protocols="ipv4"
  if [[ "$ENABLE_IPV6" == "1" ]]; then
    inet_protocols="all"
  fi

  postconf -e "compatibility_level = 3.6"
  postconf -e "myhostname = ${MAIL_MX_HOST}"
  postconf -e "myorigin = ${MAIL_MX_HOST}"
  postconf -e "mydestination = localhost"
  postconf -e "inet_interfaces = all"
  postconf -e "inet_protocols = ${inet_protocols}"
  postconf -e "mynetworks_style = host"
  postconf -e "append_dot_mydomain = no"
  postconf -e "biff = no"
  postconf -e "readme_directory = no"
  postconf -e "mailbox_size_limit = 0"
  postconf -e "message_size_limit = 26214400"
  postconf -e "recipient_delimiter = +"
  postconf -e "smtpd_banner = \$myhostname ESMTP"
  postconf -e "smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination"
  postconf -e "smtpd_recipient_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination"
  postconf -e "virtual_mailbox_domains = proxy:pgsql:${POSTFIX_SQL_DOMAINS_CF}"
  postconf -e "virtual_mailbox_maps = proxy:pgsql:${POSTFIX_SQL_USERS_CF}"
  postconf -e "virtual_alias_maps = proxy:pgsql:${POSTFIX_SQL_ALIASES_CF}"
  postconf -e "virtual_transport = virtual"
  postconf -e "virtual_mailbox_base = ${MAIL_VMAIL_ROOT}"
  postconf -e "virtual_uid_maps = static:${MAIL_VMAIL_UID}"
  postconf -e "virtual_gid_maps = static:${MAIL_VMAIL_GID}"
  postconf -e "virtual_minimum_uid = ${MAIL_VMAIL_UID}"
  postconf -e "local_transport = error:local delivery is disabled"
  postconf -e "smtpd_sasl_auth_enable = yes"
  postconf -e "smtpd_sasl_type = dovecot"
  postconf -e "smtpd_sasl_path = private/auth"
  postconf -e "smtpd_sasl_security_options = noanonymous"
  postconf -e "smtpd_sasl_tls_security_options = noanonymous"
  if [[ "$TLS_ENABLE" == "1" ]]; then
    postconf -e "smtpd_tls_auth_only = yes"
    postconf -e "smtpd_tls_security_level = may"
    postconf -e "smtp_tls_security_level = may"
    postconf -e "smtpd_tls_cert_file = ${TLS_CERT_FILE}"
    postconf -e "smtpd_tls_key_file = ${TLS_KEY_FILE}"
  else
    postconf -e "smtpd_tls_auth_only = no"
    postconf -e "smtpd_tls_security_level = none"
    postconf -e "smtp_tls_security_level = none"
    postconf -X "smtpd_tls_cert_file" || true
    postconf -X "smtpd_tls_key_file" || true
  fi
  postconf -e "milter_default_action = accept"
  postconf -e "milter_protocol = 6"
  postconf -e "smtpd_milters = unix:/run/opendkim/opendkim.sock"
  postconf -e "non_smtpd_milters = \$smtpd_milters"

  postconf -M "submission/inet=submission inet n       -       n       -       -       smtpd"
  postconf -P "submission/inet/syslog_name=postfix/submission"
  if [[ "$TLS_ENABLE" == "1" ]]; then
    postconf -P "submission/inet/smtpd_tls_security_level=encrypt"
  else
    postconf -P "submission/inet/smtpd_tls_security_level=none"
  fi
  postconf -P "submission/inet/smtpd_sasl_auth_enable=yes"
  postconf -P "submission/inet/smtpd_sasl_type=dovecot"
  postconf -P "submission/inet/smtpd_sasl_path=private/auth"
  postconf -P "submission/inet/smtpd_sasl_security_options=noanonymous"
  postconf -P "submission/inet/smtpd_sasl_tls_security_options=noanonymous"
  postconf -P "submission/inet/smtpd_client_restrictions=permit_sasl_authenticated,reject"
  postconf -P "submission/inet/smtpd_recipient_restrictions=permit_sasl_authenticated,reject"
  postconf -P "submission/inet/milter_macro_daemon_name=ORIGINATING"
}

configure_dovecot() {
  log "configuring Dovecot"

  local dovecot_listen="*"
  local dovecot_ssl="no"
  local dovecot_ssl_lines=""
  if [[ "$ENABLE_IPV6" == "1" ]]; then
    dovecot_listen="*, ::"
  fi
  if [[ "$TLS_ENABLE" == "1" ]]; then
    dovecot_ssl="required"
    dovecot_ssl_lines=$(cat <<EOF
ssl_cert = <${TLS_CERT_FILE}
ssl_key = <${TLS_KEY_FILE}
EOF
)
  fi

  write_file "$DOVECOT_SQL_CF" 0640 root dovecot <<EOF
driver = pgsql
connect = host=${MAIL_DB_HOST} dbname=${MAIL_DB_NAME} user=${MAIL_DB_USER} password=${MAIL_DB_PASSWORD}
default_pass_scheme = SHA512-CRYPT
password_query = SELECT email AS user, password FROM virtual_users WHERE email='%u' AND active = true
user_query = SELECT '${MAIL_VMAIL_UID}' AS uid, '${MAIL_VMAIL_GID}' AS gid, '${MAIL_VMAIL_ROOT}/' || mailbox AS home FROM virtual_users WHERE email='%u' AND active = true
iterate_query = SELECT email AS user FROM virtual_users WHERE active = true
EOF

  write_file "$DOVECOT_MAIN_CF" 0644 root root <<EOF
protocols = imap
listen = ${dovecot_listen}
disable_plaintext_auth = yes
auth_mechanisms = plain login
mail_location = maildir:~/Maildir
first_valid_uid = ${MAIL_VMAIL_UID}
last_valid_uid = ${MAIL_VMAIL_UID}
ssl = ${dovecot_ssl}
ssl_min_protocol = TLSv1.2
${dovecot_ssl_lines}

passdb {
  driver = sql
  args = ${DOVECOT_SQL_CF}
}

userdb {
  driver = sql
  args = ${DOVECOT_SQL_CF}
}

namespace inbox {
  inbox = yes
  mailbox Drafts {
    special_use = \\Drafts
    auto = subscribe
  }
  mailbox Sent {
    special_use = \\Sent
    auto = subscribe
  }
  mailbox Junk {
    special_use = \\Junk
    auto = subscribe
  }
  mailbox Trash {
    special_use = \\Trash
    auto = subscribe
  }
}

service imap-login {
  inet_listener imap {
    port = 0
  }
  inet_listener imaps {
    port = 993
    ssl = yes
  }
}

service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
EOF
}

configure_opendkim() {
  log "configuring OpenDKIM"

  mkdir -p "$MAIL_DKIM_KEYS_ROOT"
  touch "$MAIL_DKIM_KEY_TABLE" "$MAIL_DKIM_SIGNING_TABLE" "$MAIL_DKIM_TRUSTED_HOSTS_FILE"
  chown root:"$MAIL_DKIM_GROUP" "$MAIL_DKIM_KEYS_ROOT" "$MAIL_DKIM_KEY_TABLE" "$MAIL_DKIM_SIGNING_TABLE" "$MAIL_DKIM_TRUSTED_HOSTS_FILE"
  chmod 0750 "$MAIL_DKIM_KEYS_ROOT"
  chmod 0644 "$MAIL_DKIM_KEY_TABLE" "$MAIL_DKIM_SIGNING_TABLE" "$MAIL_DKIM_TRUSTED_HOSTS_FILE"

  write_file "$MAIL_DKIM_TRUSTED_HOSTS_FILE" 0644 root "$MAIL_DKIM_GROUP" <<EOF
127.0.0.1
localhost
${MAIL_MX_HOST}
EOF

  write_file "$OPENDKIM_CONF" 0644 root root <<EOF
Syslog                  yes
SyslogSuccess           yes
Canonicalization        relaxed/simple
Mode                    sv
SubDomains              no
OversignHeaders         From
AutoRestart             yes
AutoRestartRate         10/1h
Background              yes
DNSTimeout              5
UMask                   002
UserID                  ${MAIL_DKIM_USER}:${MAIL_DKIM_GROUP}
Socket                  local:/run/opendkim/opendkim.sock
PidFile                 /run/opendkim/opendkim.pid
KeyTable                ${MAIL_DKIM_KEY_TABLE}
SigningTable            refile:${MAIL_DKIM_SIGNING_TABLE}
ExternalIgnoreList      refile:${MAIL_DKIM_TRUSTED_HOSTS_FILE}
InternalHosts           refile:${MAIL_DKIM_TRUSTED_HOSTS_FILE}
EOF

  if id postfix >/dev/null 2>&1; then
    usermod -aG "$MAIL_DKIM_GROUP" postfix || true
  fi
}

ensure_tls_material() {
  if [[ "$TLS_ENABLE" != "1" ]]; then
    log "TLS skipped for now. You can configure certificates later and then update /etc/mailctl/mailctl.conf."
    return
  fi

  [[ -f "$TLS_CERT_FILE" ]] || die "TLS is enabled, but certificate file was not found: ${TLS_CERT_FILE}"
  [[ -f "$TLS_KEY_FILE" ]] || die "TLS is enabled, but key file was not found: ${TLS_KEY_FILE}"
}

configure_selinux() {
  if ! command -v getenforce >/dev/null 2>&1; then
    return
  fi

  local mode
  mode="$(getenforce)"
  if [[ "$mode" == "Disabled" ]]; then
    warn "SELinux is disabled; skipping SELinux setup"
    return
  fi

  log "configuring SELinux contexts"
  semanage fcontext -a -t mail_spool_t "${MAIL_VMAIL_ROOT}(/.*)?" 2>/dev/null || semanage fcontext -m -t mail_spool_t "${MAIL_VMAIL_ROOT}(/.*)?"
  restorecon -Rv "$MAIL_VMAIL_ROOT"

  local postfix_bool
  postfix_bool="$(getsebool -a | awk '/postfix.*mail_spool/ {print $1; exit}')"
  if [[ -n "$postfix_bool" ]]; then
    setsebool -P "$postfix_bool" on
  fi
}

configure_firewall() {
  [[ "$FIREWALL_ENABLE" == "1" ]] || return
  if [[ "$SERVICE_MANAGER" != "systemd" ]]; then
    warn "firewalld skipped because direct service mode is active"
    return
  fi

  log "configuring firewalld"
  service_enable_now firewalld
  firewall-cmd --permanent --add-port=25/tcp
  firewall-cmd --permanent --add-port=587/tcp
  firewall-cmd --permanent --add-port=993/tcp
  firewall-cmd --reload
}

write_mailctl_config() {
  log "writing application config to ${MAILCTL_CONFIG_FILE}"
  write_file "$MAILCTL_CONFIG_FILE" 0600 root root <<EOF
MAIL_DB_HOST=${MAIL_DB_HOST}
MAIL_DB_PORT=${MAIL_DB_PORT}
MAIL_DB_NAME=${MAIL_DB_NAME}
MAIL_DB_USER=${MAIL_DB_USER}
MAIL_DB_PASSWORD='${MAIL_DB_PASSWORD}'
MAIL_VMAIL_ROOT=${MAIL_VMAIL_ROOT}
MAIL_VMAIL_UID=${MAIL_VMAIL_UID}
MAIL_VMAIL_GID=${MAIL_VMAIL_GID}
MAIL_MX_HOST=${MAIL_MX_HOST}
MAIL_DKIM_SELECTOR=${MAIL_DKIM_SELECTOR}
MAIL_DKIM_BITS=${MAIL_DKIM_BITS}
MAIL_DKIM_KEYS_ROOT=${MAIL_DKIM_KEYS_ROOT}
MAIL_DKIM_KEY_TABLE=${MAIL_DKIM_KEY_TABLE}
MAIL_DKIM_SIGNING_TABLE=${MAIL_DKIM_SIGNING_TABLE}
MAIL_DKIM_TRUSTED_HOSTS_FILE=${MAIL_DKIM_TRUSTED_HOSTS_FILE}
MAIL_DKIM_USER=${MAIL_DKIM_USER}
MAIL_DKIM_GROUP=${MAIL_DKIM_GROUP}
MAIL_DKIM_RELOAD_CMD='${MAIL_DKIM_RELOAD_CMD}'
MAIL_DNS_SPF='${MAIL_DNS_SPF}'
MAIL_DNS_DMARC='${MAIL_DNS_DMARC}'
EOF
}

restart_services() {
  log "restarting services"
  service_enable_now postgresql
  service_enable_now opendkim
  service_enable_now dovecot
  service_enable_now postfix

  postfix check
  doveconf -n >/dev/null

  service_assert_active postgresql
  service_assert_active opendkim
  service_assert_active dovecot
  service_assert_active postfix
}

print_summary() {
  cat <<EOF

Инициализация завершена.

Подготовлено:
  - PostgreSQL база '${MAIL_DB_NAME}' и пользователь '${MAIL_DB_USER}'
  - Postfix с PostgreSQL lookup-файлами
  - Dovecot IMAPS (порт 993) с auth/userdb через PostgreSQL
  - OpenDKIM с ключами в ${MAIL_DKIM_KEYS_ROOT}
  - Хранилище виртуальной почты: ${MAIL_VMAIL_ROOT}
  - Конфиг приложения: ${MAILCTL_CONFIG_FILE}

Важно:
  - Скрипт рассчитан на чистый Rocky Linux 10.
  - Ваше Go-приложение лучше запускать от root или через sudo, потому что оно создаёт Maildir, пишет DKIM-ключи в /etc/opendkim и делает reload OpenDKIM.
  - Значение MAIL_MX_HOST (${MAIL_MX_HOST}) это hostname именно почтового сервера.
    Это myhostname для Postfix и имя сервера для SMTP/IMAP.
    Обычно это что-то вроде mail.example.com, а не просто example.com.
  - TLS на этапе initial setup можно не включать.
  - Если TLS включён, используются такие файлы:
      cert: ${TLS_CERT_FILE}
      key : ${TLS_KEY_FILE}
  - Если firewalld был включён, открыты порты: 25/tcp, 587/tcp, 993/tcp

Что нужно сделать дальше:
  1. Установить бинарник mailctl/mailadmin туда, где вам удобно, например в /usr/bin/mailctl
  2. Приложение будет автоматически читать конфиг ${MAILCTL_CONFIG_FILE}
  3. Добавить домены, ящики и алиасы через TUI
  4. Опубликовать DNS-записи, которые покажет приложение
  5. При необходимости позже выпустить TLS-сертификат, прописать пути к cert/key в ${MAILCTL_CONFIG_FILE} и включить TLS
  6. Проверить внешне 25/587/993 и реальную отправку/приём почты

Напоминание по DNS:
  - A-запись для почтового сервера:
      ${MAIL_MX_HOST} -> IP_ВАШЕГО_СЕРВЕРА
  - MX-запись для почтового домена:
      example.com MX 10 ${MAIL_MX_HOST}.

EOF
}

main() {
  require_root
  detect_os
  collect_interactive_inputs
  normalize_inputs

  install_packages
  require_cmd postconf
  require_cmd doveconf
  require_cmd psql
  require_cmd runuser
  ensure_systemd_ready
  if [[ "$FIREWALL_ENABLE" == "1" ]]; then
    require_cmd firewall-cmd
  fi

  ensure_config_dir
  ensure_vmail_account
  ensure_tls_material
  configure_postgresql
  configure_postfix
  configure_dovecot
  configure_opendkim
  configure_selinux
  configure_firewall
  write_mailctl_config
  restart_services

  print_summary
}

main "$@"
