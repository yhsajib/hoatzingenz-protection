# HoatzinGenz Protection Suite & Web Control Panel — VPS Deployment Guide

This guide covers deploying **HoatzinGenz Protection Suite & Web Control Panel** on any clean Linux VPS (Hetzner Cloud, DigitalOcean, Linode, AWS EC2, Vultr, or bare-metal Ubuntu/Debian).

> **Using Hetzner Cloud?** See the dedicated step-by-step guide: **[HETZNER_VPS_HOSTING.md](HETZNER_VPS_HOSTING.md)** (includes Hetzner Cloud Firewall rules, Object Storage S3 & Storage Box SFTP backups, ARM64/x86_64 sizing, and rDNS/port 25 guidance).

---

## 1. System Requirements

| Specification | Minimum | Recommended |
|---|---|---|
| **Operating System** | Ubuntu 22.04 LTS / 24.04 LTS or Debian 11 / 12 | Ubuntu 24.04 LTS |
| **CPU Architecture** | 1 vCPU (`x86_64` or `arm64`) | 2–4+ vCPUs |
| **RAM** | 2 GB (with 2 GB swap) | 4–8 GB+ |
| **Disk Space** | 20 GB SSD / NVMe | 40 GB+ NVMe |
| **Privileges** | Root / sudo access | Root access |

### Required Firewall Ports
- **`22` (TCP):** SSH administration
- **`80` (TCP):** HTTP traffic & Let's Encrypt ACME verification
- **`443` (TCP):** HTTPS traffic & Control Panel reverse proxy
- **`8080` (TCP):** Temporary initial access before enabling Panel Domain HTTPS (close after setup!)

---

## 2. Automated Production Installation

Connect to your VPS via SSH as `root`, place the repository in `/opt/hoatzingenz-protection`, point your panel subdomain's DNS `A` record (e.g., `hpanel.hoatzinlabs.com → <YOUR-VPS-IP>`), and run `install.sh`:

```bash
cd /opt/hoatzingenz-protection
chmod +x install.sh
sudo ./install.sh \
  --domain hpanel.hoatzinlabs.com \
  --mail-domain mail.hoatzinlabs.com \
  --email admin@hoatzinlabs.com
```

*(Omit `--mail-domain` if you don't need an email server yet — you can also click **Auto-Setup Mail Server** inside the UI **Email** tab anytime later.)*

### What `install.sh` Does Automatically
1. Installs core production packages (`nginx`, `mariadb-server`, `php-fpm` + PHP extensions, `certbot`, `python3-certbot-nginx`, `sqlite3`, `ufw`, `fail2ban`, `redis-tools`, `rsync`, `unzip`, `zip`, `ssl-cert`).
2. Installs **Go 1.26.0** (matching `go.mod`) and **Node.js 20 LTS** if missing or outdated.
3. Builds the React/Vite production UI bundle (`web/dist`).
4. Compiles the Go server (`/opt/hoatzingenz-protection/bin/server`) and Diagnostic Agent (`/opt/diagnostic-agent/bin/diagnostic-agent`) using atomic binary replacement.
5. Generates unique CSPRNG secrets on first install (`/etc/hoatzingenz/server.env` and `/etc/diagnostic-agent/config.yaml`, `chmod 600`) including a **one-time random initial `admin` password** (never hardcoded).
6. Installs, enables, and restarts hardened systemd services (`hoatzingenz-server` and `hoatzingenz-agent`).
7. Configures Fail2Ban (`/etc/fail2ban/jail.d/hoatzin.conf`) and enables UFW (`default deny incoming`).

---

## 3. Post-Installation Security Checklist

1. **Sign In:** Open `https://hpanel.hoatzinlabs.com` *(or `http://<YOUR-VPS-IP>:8080` if installed without `--domain`)* and sign in as `admin` with the one-time password printed by `install.sh`.
2. **Rotate Master Password:** Go to **Profile → Security & API Key** and set a new strong password.
3. **Enable 2FA (TOTP):** Under **Profile → Security & API Key**, click **Set Up Google Authenticator** and scan the locally generated QR code.
4. **Configure Panel Domain + HTTPS *(if not passed via `--domain`)*:** Point an `A` record (`hpanel.hoatzinlabs.com → <YOUR-VPS-IP>`), then either re-run `sudo ./install.sh --domain hpanel.hoatzinlabs.com --email admin@hoatzinlabs.com` or configure it under **Profile → Panel Domain**.
5. **Lock Down Port 8080 *(done automatically when `--domain` SSL succeeds)*:** Restrict the panel server to loopback and close port 8080:
   ```bash
   sed -i 's/^HZ_BIND_HOST=.*/HZ_BIND_HOST=127.0.0.1/' /etc/hoatzingenz/server.env
   systemctl restart hoatzingenz-server
   ufw delete allow 8080/tcp
   ```

---

## 4. Managing Services & Upgrading

```bash
# Check service status
systemctl status hoatzingenz-server hoatzingenz-agent

# Stream live logs
journalctl -u hoatzingenz-server -f
journalctl -u hoatzingenz-agent -f

# Upgrade cleanly (preserves SQLite DB & configs, rebuilds UI + binaries, restarts services)
cd /opt/hoatzingenz-protection
git pull
sudo ./install.sh
```
