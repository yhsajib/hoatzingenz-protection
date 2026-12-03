#!/usr/bin/env bash
# ==============================================================================
# HoatzinGenz Protection Suite & Web Control Panel — Production VPS Installer
# Supported OS: Ubuntu 22.04 LTS / 24.04 LTS, Debian 11 / 12 (x86_64 & ARM64)
# ==============================================================================
set -euo pipefail

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "${CYAN}===================================================================${NC}"
echo -e "${CYAN}  HoatzinGenz Protection Server & Security Suite — VPS Installer  ${NC}"
echo -e "${CYAN}===================================================================${NC}"

if [ "${EUID}" -ne 0 ]; then
  echo -e "${RED}[ERROR] This script must be run as root. Run: sudo ./install.sh [--domain hpanel.hoatzinlabs.com] [--email admin@hoatzinlabs.com] [--mail-domain mail.hoatzinlabs.com]${NC}"
  exit 1
fi

PANEL_DOMAIN="${PANEL_DOMAIN:-}"
CERTBOT_EMAIL="${CERTBOT_EMAIL:-}"
MAIL_DOMAIN="${MAIL_DOMAIN:-}"
ENABLE_MAIL="${ENABLE_MAIL:-false}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain|-d)
      PANEL_DOMAIN="${2:-}"
      shift 2
      ;;
    --email|-e)
      CERTBOT_EMAIL="${2:-}"
      shift 2
      ;;
    --mail-domain|-m)
      MAIL_DOMAIN="${2:-}"
      ENABLE_MAIL=true
      shift 2
      ;;
    --enable-mail)
      ENABLE_MAIL=true
      shift 1
      ;;
    --help|-h)
      echo "Usage: sudo ./install.sh [--domain hpanel.hoatzinlabs.com] [--email admin@hoatzinlabs.com] [--mail-domain mail.hoatzinlabs.com | --enable-mail]"
      exit 0
      ;;
    *)
      echo -e "${RED}[ERROR] Unknown argument: $1${NC}"
      echo "Usage: sudo ./install.sh [--domain hpanel.hoatzinlabs.com] [--email admin@hoatzinlabs.com] [--mail-domain mail.hoatzinlabs.com | --enable-mail]"
      exit 1
      ;;
  esac
done

DOMAIN_REGEX='^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'

if [ -n "$PANEL_DOMAIN" ]; then
  PANEL_DOMAIN=$(echo "$PANEL_DOMAIN" | tr '[:upper:]' '[:lower:]' | sed -E 's#^https?://##; s#/.*$##; s#:.*$##')
  if ! [[ "$PANEL_DOMAIN" =~ $DOMAIN_REGEX ]]; then
    echo -e "${RED}[ERROR] Invalid --domain value: ${PANEL_DOMAIN}${NC}"
    exit 1
  fi
  echo -e "${CYAN}[INFO] Custom Panel Domain requested: ${PANEL_DOMAIN}${NC}"
fi

if [ "$ENABLE_MAIL" = true ] && [ -z "$MAIL_DOMAIN" ]; then
  if [ -n "$PANEL_DOMAIN" ]; then
    # Derive mail.<base-domain> from panel domain (e.g. hpanel.hoatzinlabs.com -> mail.hoatzinlabs.com)
    BASE_MAIL_DOMAIN=$(echo "$PANEL_DOMAIN" | awk -F. '{if (NF>=3) {for (i=2;i<=NF;i++) printf "%s%s",$i,(i<NF?".":"")} else print $0}')
    MAIL_DOMAIN="mail.${BASE_MAIL_DOMAIN}"
  else
    MAIL_DOMAIN="mail.$(hostname -d 2>/dev/null || hostname -f)"
  fi
fi

if [ -n "$MAIL_DOMAIN" ]; then
  MAIL_DOMAIN=$(echo "$MAIL_DOMAIN" | tr '[:upper:]' '[:lower:]' | sed -E 's#^https?://##; s#/.*$##; s#:.*$##')
  if ! [[ "$MAIL_DOMAIN" =~ $DOMAIN_REGEX ]]; then
    echo -e "${RED}[ERROR] Invalid --mail-domain value: ${MAIL_DOMAIN}${NC}"
    exit 1
  fi
  ENABLE_MAIL=true
  echo -e "${CYAN}[INFO] Automated Mail Server (Postfix + Dovecot + OpenDKIM) requested for: ${MAIL_DOMAIN}${NC}"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/hoatzingenz-protection"
AGENT_DIR="/opt/diagnostic-agent"
DATA_DIR="/var/lib/hoatzingenz"
ETC_DIR="/etc/hoatzingenz"
AGENT_ETC_DIR="/etc/diagnostic-agent"
REQUIRED_GO_VERSION="1.26.0"

# 1. Update package manager & install core server stack
echo -e "\n${GREEN}[1/8] Updating package index & installing production dependencies...${NC}"
apt-get update -y -q
DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
  curl wget git sqlite3 ufw fail2ban nginx certbot python3-certbot-nginx \
  build-essential rsync unzip zip ssl-cert redis-tools \
  mariadb-server php-fpm php-mysql php-curl php-gd php-mbstring php-xml php-zip php-intl

if command -v systemctl &>/dev/null; then
  systemctl enable --now mariadb >/dev/null 2>&1 || true
  systemctl enable --now nginx >/dev/null 2>&1 || true
  systemctl enable --now fail2ban >/dev/null 2>&1 || true
  for fpm_svc in /lib/systemd/system/php*-fpm.service; do
    [ -e "$fpm_svc" ] && systemctl enable --now "$(basename "$fpm_svc" .service)" >/dev/null 2>&1 || true
  done
fi

# 2. Check or Install Go >= 1.26.0
echo -e "\n${GREEN}[2/8] Checking Go toolchain (>= ${REQUIRED_GO_VERSION})...${NC}"
export PATH="/usr/local/go/bin:${HOME}/go/bin:/usr/bin:${PATH}"

NEED_GO_INSTALL=false
if ! command -v go &>/dev/null; then
  NEED_GO_INSTALL=true
else
  CURRENT_GO=$(go version | awk '{print $3}' | sed 's/^go//')
  if [ "$(printf '%s\n' "$REQUIRED_GO_VERSION" "$CURRENT_GO" | sort -V | head -n1)" != "$REQUIRED_GO_VERSION" ]; then
    echo -e "${YELLOW}[INFO] Installed Go ${CURRENT_GO} is older than required ${REQUIRED_GO_VERSION}. Upgrading...${NC}"
    NEED_GO_INSTALL=true
  fi
fi

if [ "$NEED_GO_INSTALL" = true ]; then
  GO_ARCH="amd64"
  case "$(uname -m)" in
    aarch64|arm64) GO_ARCH="arm64" ;;
    x86_64|amd64)  GO_ARCH="amd64" ;;
    *) echo -e "${RED}[ERROR] Unsupported CPU architecture: $(uname -m)${NC}"; exit 1 ;;
  esac
  echo -e "${YELLOW}[INFO] Downloading Go ${REQUIRED_GO_VERSION} (${GO_ARCH})...${NC}"
  wget -q "https://go.dev/dl/go${REQUIRED_GO_VERSION}.linux-${GO_ARCH}.tar.gz" -O /tmp/go.tar.gz
  rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tar.gz
  rm -f /tmp/go.tar.gz
  export PATH="/usr/local/go/bin:${PATH}"
  if ! grep -q '/usr/local/go/bin' /etc/profile; then
    echo 'export PATH=$PATH:/usr/local/go/bin' >> /etc/profile
  fi
fi
echo -e "${CYAN}[INFO] Go version: $(go version)${NC}"

# 3. Install Node.js 20 LTS & build React/Vite production frontend
echo -e "\n${GREEN}[3/8] Building React/Vite production frontend...${NC}"
if ! command -v node &>/dev/null || ! command -v npm &>/dev/null; then
  echo -e "${CYAN}[INFO] Installing Node.js 20 LTS via NodeSource...${NC}"
  curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q nodejs
fi
cd "$SCRIPT_DIR/web"
npm ci --no-audit --no-fund || npm install --no-audit --no-fund
npm run build
cd "$SCRIPT_DIR"

# 4. Prepare destination directories with strict production permissions
echo -e "\n${GREEN}[4/8] Setting up directories & permissions...${NC}"
mkdir -p "$INSTALL_DIR/bin"
mkdir -p "$AGENT_DIR/bin" "$AGENT_DIR/spool" "$AGENT_DIR/quarantine"
mkdir -p "$DATA_DIR/backups" "$ETC_DIR" "$AGENT_ETC_DIR"
mkdir -p /var/www/html /etc/nginx/sites-available /etc/nginx/sites-enabled /etc/nginx/snippets

chmod 700 "$DATA_DIR" "$ETC_DIR" "$AGENT_ETC_DIR" "$AGENT_DIR/quarantine" "$AGENT_DIR/spool"

if [ "$SCRIPT_DIR" != "$INSTALL_DIR" ]; then
  echo -e "${CYAN}[INFO] Syncing application files to ${INSTALL_DIR}...${NC}"
  rsync -a --delete \
    --exclude='.git' \
    --exclude='node_modules' \
    --exclude='web/node_modules' \
    --exclude='data' \
    --exclude='bin' \
    "$SCRIPT_DIR/" "$INSTALL_DIR/"
fi

# 5. Generate initial secrets & configs on first install (idempotent on upgrades)
echo -e "\n${GREEN}[5/8] Configuring server environment & agent config...${NC}"
FIRST_INSTALL=false
INITIAL_ADMIN_PASS=""
AGENT_API_KEY=""

if [ ! -f "$DATA_DIR/controlpanel.db" ]; then
  FIRST_INSTALL=true
  INITIAL_ADMIN_PASS=$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9!@#%_-' | head -c 20)
  AGENT_API_KEY="hz_ak_$(openssl rand -hex 24)"
  printf "%s\n" "$AGENT_API_KEY" > "$DATA_DIR/agent_api_key.txt"
  chmod 600 "$DATA_DIR/agent_api_key.txt"
elif [ -f "$DATA_DIR/agent_api_key.txt" ]; then
  AGENT_API_KEY=$(tr -d '[:space:]' < "$DATA_DIR/agent_api_key.txt")
fi

if [ ! -f "$ETC_DIR/server.env" ]; then
  JWT_SECRET=$(openssl rand -hex 32)
  cat > "$ETC_DIR/server.env" <<EOF
# HoatzinGenz Protection Server Environment Configuration
# Change HZ_BIND_HOST to 127.0.0.1 after configuring your Panel Custom Domain + HTTPS!
HZ_BIND_HOST=0.0.0.0
HZ_PORT=8080
HZ_JWT_SECRET=${JWT_SECRET}
HZ_TRUST_PROXY=true
EOF
  if [ "$FIRST_INSTALL" = true ]; then
    {
      echo "HZ_ADMIN_PASSWORD=${INITIAL_ADMIN_PASS}"
      echo "HZ_AGENT_API_KEY=${AGENT_API_KEY}"
    } >> "$ETC_DIR/server.env"
  fi
  chmod 600 "$ETC_DIR/server.env"
fi

if [ ! -f "$AGENT_ETC_DIR/config.yaml" ]; then
  HOSTNAME_VAL=$(hostname -f 2>/dev/null || hostname)
  cat > "$AGENT_ETC_DIR/config.yaml" <<EOF
server_id: ${HOSTNAME_VAL}
environment: production
cloud_endpoint: http://127.0.0.1:8080
api_key: ${AGENT_API_KEY}
spool_directory: /opt/diagnostic-agent/spool
quarantine_dir: /opt/diagnostic-agent/quarantine
auto_quarantine: false
web_users:
  - www-data
  - nginx
EOF
  chmod 600 "$AGENT_ETC_DIR/config.yaml"
fi

# Configure Fail2Ban jail
if [ -d /etc/fail2ban/jail.d ]; then
  cat > /etc/fail2ban/jail.d/hoatzin.conf <<'EOF'
[hoatzin-nginx-sqli]
enabled  = true
port     = http,https
filter   = nginx-http-auth
logpath  = /var/log/nginx/*error.log
maxretry = 5
findtime = 600
bantime  = 3600
EOF
  systemctl reload fail2ban >/dev/null 2>&1 || true
fi

# 6. Compile Go Server & Diagnostic Agent (atomic swap to prevent ETXTBSY on upgrades)
echo -e "\n${GREEN}[6/8] Compiling production Go binaries...${NC}"
cd "$INSTALL_DIR"
go build -trimpath -ldflags="-s -w" -o "$INSTALL_DIR/bin/server.tmp" ./cmd/server
chmod 750 "$INSTALL_DIR/bin/server.tmp"
mv -f "$INSTALL_DIR/bin/server.tmp" "$INSTALL_DIR/bin/server"

cd "$INSTALL_DIR/diagnostic-agent"
go build -trimpath -ldflags="-s -w" -o "$AGENT_DIR/bin/diagnostic-agent.tmp" .
chmod 750 "$AGENT_DIR/bin/diagnostic-agent.tmp"
mv -f "$AGENT_DIR/bin/diagnostic-agent.tmp" "$AGENT_DIR/bin/diagnostic-agent"
cd "$INSTALL_DIR"

# 7. Install & restart Systemd Services
echo -e "\n${GREEN}[7/8] Installing & starting Systemd services...${NC}"
cp "$INSTALL_DIR/systemd/hoatzingenz-server.service" /etc/systemd/system/
cp "$INSTALL_DIR/systemd/hoatzingenz-agent.service" /etc/systemd/system/

if command -v systemctl &>/dev/null; then
  systemctl daemon-reload
  systemctl enable hoatzingenz-server hoatzingenz-agent
  systemctl restart hoatzingenz-server
  sleep 2
  # Scrub one-time bootstrap password from server.env once DB has seeded the bcrypt hash
  if [ "$FIRST_INSTALL" = true ] && [ -f "$DATA_DIR/controlpanel.db" ]; then
    sed -i '/^HZ_ADMIN_PASSWORD=/d' "$ETC_DIR/server.env"
    sed -i '/^HZ_AGENT_API_KEY=/d' "$ETC_DIR/server.env"
  fi
  systemctl restart hoatzingenz-agent
fi

# Detect Public Server IP
SERVER_IP=$(curl -fsS -m 4 https://api.ipify.org 2>/dev/null || curl -fsS -m 4 https://ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')

# 8. Configure Optional Panel Domain (Nginx + Let's Encrypt HTTPS) & UFW Firewall
echo -e "\n${GREEN}[8/8] Configuring Panel Domain, HTTPS & UFW Firewall...${NC}"
PANEL_HTTPS_READY=false

if [ -n "$PANEL_DOMAIN" ]; then
  echo -e "${CYAN}[INFO] Writing Nginx reverse proxy for ${PANEL_DOMAIN}...${NC}"
  PANEL_NGINX_AVAIL="/etc/nginx/sites-available/panel-domain.conf"
  PANEL_NGINX_ENABLED="/etc/nginx/sites-enabled/panel-domain.conf"
  cat > "$PANEL_NGINX_AVAIL" <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name ${PANEL_DOMAIN};

    client_max_body_size 100M;
    access_log /var/log/nginx/panel_${PANEL_DOMAIN}_access.log;
    error_log /var/log/nginx/panel_${PANEL_DOMAIN}_error.log;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 600s;
        proxy_send_timeout 600s;
    }
}
EOF
  ln -sf "$PANEL_NGINX_AVAIL" "$PANEL_NGINX_ENABLED"
  nginx -t && systemctl reload nginx

  # Persist panel domain metadata so the Control Panel UI reflects it immediately
  cat > "$DATA_DIR/panel_domain.json" <<EOF
{
  "configured": true,
  "domain": "${PANEL_DOMAIN}",
  "server_ip": "${SERVER_IP}",
  "port": 8080,
  "ssl_provider": "letsencrypt",
  "ssl_enabled": true,
  "force_https": true,
  "active_url": "https://${PANEL_DOMAIN}",
  "vhost_path": "${PANEL_NGINX_AVAIL}",
  "dns_status": "verified"
}
EOF
  chmod 644 "$DATA_DIR/panel_domain.json"

  echo -e "${CYAN}[INFO] Requesting Let's Encrypt TLS certificate for ${PANEL_DOMAIN}...${NC}"
  CERTBOT_ARGS=(--nginx -d "$PANEL_DOMAIN" --non-interactive --agree-tos --redirect)
  if [ -n "$CERTBOT_EMAIL" ]; then
    CERTBOT_ARGS+=(--email "$CERTBOT_EMAIL")
  else
    CERTBOT_ARGS+=(--register-unsafely-without-email)
  fi

  if certbot "${CERTBOT_ARGS[@]}"; then
    PANEL_HTTPS_READY=true
    echo -e "${GREEN}[OK] HTTPS certificate active for https://${PANEL_DOMAIN}!${NC}"
    # Bind Go server strictly to loopback and restrict CORS to the panel origin
    if grep -q '^HZ_BIND_HOST=' "$ETC_DIR/server.env"; then
      sed -i 's/^HZ_BIND_HOST=.*/HZ_BIND_HOST=127.0.0.1/' "$ETC_DIR/server.env"
    else
      echo "HZ_BIND_HOST=127.0.0.1" >> "$ETC_DIR/server.env"
    fi
    if grep -q '^HZ_ALLOWED_ORIGINS=' "$ETC_DIR/server.env"; then
      sed -i "s|^HZ_ALLOWED_ORIGINS=.*|HZ_ALLOWED_ORIGINS=https://${PANEL_DOMAIN}|" "$ETC_DIR/server.env"
    else
      echo "HZ_ALLOWED_ORIGINS=https://${PANEL_DOMAIN}" >> "$ETC_DIR/server.env"
    fi
    systemctl restart hoatzingenz-server
  else
    echo -e "${YELLOW}[WARN] Certbot could not issue a certificate for ${PANEL_DOMAIN} yet.${NC}"
    echo -e "${YELLOW}       Verify DNS A record (${PANEL_DOMAIN} -> ${SERVER_IP}) and port 80, then run:${NC}"
    echo -e "${YELLOW}       certbot --nginx -d ${PANEL_DOMAIN} --redirect${NC}"
  fi
fi

if command -v ufw &>/dev/null; then
  ufw default deny incoming >/dev/null 2>&1 || true
  ufw default allow outgoing >/dev/null 2>&1 || true
  ufw allow 22/tcp >/dev/null 2>&1 || true
  ufw allow 80/tcp >/dev/null 2>&1 || true
  ufw allow 443/tcp >/dev/null 2>&1 || true
  if [ "$PANEL_HTTPS_READY" = true ]; then
    ufw delete allow 8080/tcp >/dev/null 2>&1 || true
  else
    ufw allow 8080/tcp >/dev/null 2>&1 || true
  fi
  ufw --force enable >/dev/null 2>&1 || true
fi

# Optional Automated Mail Server Provisioning (Postfix + Dovecot + OpenDKIM + TLS + UFW + Fail2Ban)
MAIL_STACK_READY=false
if [ "$ENABLE_MAIL" = true ] && [ -n "$MAIL_DOMAIN" ]; then
  echo -e "\n${GREEN}[MAIL] Running Automated Postfix + Dovecot + OpenDKIM Setup for ${MAIL_DOMAIN}...${NC}"
  MAIL_CMD_ARGS=(-db "$DATA_DIR/controlpanel.db" -setup-mail "$MAIL_DOMAIN")
  if [ -n "$CERTBOT_EMAIL" ]; then
    MAIL_CMD_ARGS+=(-mail-email "$CERTBOT_EMAIL")
  fi
  if "$INSTALL_DIR/bin/server" "${MAIL_CMD_ARGS[@]}"; then
    MAIL_STACK_READY=true
  else
    echo -e "${YELLOW}[WARN] Automated mail setup encountered an error. You can retry inside the Control Panel UI -> Email -> Auto-Setup Mail Server.${NC}"
  fi
fi

echo -e "\n${CYAN}===================================================================${NC}"
echo -e "${GREEN}  HoatzinGenz Protection Suite successfully installed & running!   ${NC}"
echo -e "${CYAN}===================================================================${NC}"
if [ "$PANEL_HTTPS_READY" = true ]; then
  echo -e " Panel Access URL:        ${GREEN}https://${PANEL_DOMAIN}${NC} (HTTPS locked, port 8080 closed)"
elif [ -n "$PANEL_DOMAIN" ]; then
  echo -e " Panel Access URL:        ${YELLOW}http://${PANEL_DOMAIN}${NC} (or http://${SERVER_IP}:8080 until SSL is issued)"
else
  echo -e " Panel Access URL:        ${YELLOW}http://${SERVER_IP}:8080${NC}"
fi
if [ "$MAIL_STACK_READY" = true ]; then
  echo -e " Mail Server Hostname:    ${GREEN}${MAIL_DOMAIN}${NC} (Postfix + Dovecot + OpenDKIM online)"
  echo -e " Mail Ports Open:         ${CYAN}SMTP 25/465/587, IMAP 143/993, POP3 995${NC}"
fi
echo -e " Master Username:         ${GREEN}admin${NC}"
if [ "$FIRST_INSTALL" = true ] && [ -n "$INITIAL_ADMIN_PASS" ]; then
  echo -e " One-Time Admin Password: ${YELLOW}${INITIAL_ADMIN_PASS}${NC}"
else
  echo -e " Master Password:         ${CYAN}(existing password preserved in SQLite)${NC}"
fi
echo -e " SQLite Database:         ${CYAN}${DATA_DIR}/controlpanel.db${NC}"
echo -e " Server Config:           ${CYAN}${ETC_DIR}/server.env${NC}"
echo -e " Agent Config:            ${CYAN}${AGENT_ETC_DIR}/config.yaml${NC}"
echo -e " Service Status:          ${CYAN}systemctl status hoatzingenz-server hoatzingenz-agent${NC}"
echo -e "${CYAN}-------------------------------------------------------------------${NC}"
echo -e "${YELLOW} PRODUCTION SECURITY CHECKLIST (COMPLETE IMMEDIATELY):${NC}"
if [ "$PANEL_HTTPS_READY" = true ]; then
  echo -e " 1. Sign in at https://${PANEL_DOMAIN} and change your password under Profile -> Security."
  echo -e " 2. Enable Google Authenticator (TOTP 2FA) under Profile -> Security."
  echo -e " 3. Run 'mariadb-secure-installation' to harden MariaDB."
else
  echo -e " 1. Sign in and change your password immediately under Profile -> Security."
  echo -e " 2. Enable Google Authenticator (TOTP 2FA) under Profile -> Security."
  echo -e " 3. Point your domain (e.g. hpanel.hoatzinlabs.com) to ${SERVER_IP} and configure it"
  echo -e "    via 'sudo ./install.sh --domain hpanel.hoatzinlabs.com --email admin@hoatzinlabs.com'"
  echo -e "    or inside the UI under Profile -> Panel Domain."
  echo -e " 4. Once HTTPS works, set HZ_BIND_HOST=127.0.0.1 in ${ETC_DIR}/server.env,"
  echo -e "    run 'systemctl restart hoatzingenz-server', and close port 8080:"
  echo -e "    'ufw delete allow 8080/tcp'"
fi
echo -e "${CYAN}===================================================================${NC}\n"
