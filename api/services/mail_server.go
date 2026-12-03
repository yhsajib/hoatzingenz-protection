package services

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	MailVHostsRoot     = "/var/mail/vhosts"
	DovecotUsersFile   = "/etc/dovecot/users"
	DovecotDropInFile  = "/etc/dovecot/conf.d/99-hoatzingenz-mail.conf"
	PostfixVDomains    = "/etc/postfix/vdomains"
	PostfixVMailbox    = "/etc/postfix/vmailbox"
	PostfixVAlias      = "/etc/postfix/valias"
	OpenDKIMDir        = "/etc/opendkim"
	OpenDKIMKeysDir    = "/etc/opendkim/keys"
	OpenDKIMKeyTable   = "/etc/opendkim/KeyTable"
	OpenDKIMSignTable  = "/etc/opendkim/SigningTable"
	OpenDKIMTrusted    = "/etc/opendkim/TrustedHosts"
	MailConfigPath     = "/var/lib/hoatzingenz/mail_config.json"
	Fail2BanMailJail   = "/etc/fail2ban/jail.d/hoatzin-mail.conf"
	CertbotMailHook    = "/etc/letsencrypt/renewal-hooks/deploy/reload-mail.sh"
	SnakeoilCertPath   = "/etc/ssl/certs/ssl-cert-snakeoil.pem"
	SnakeoilKeyPath    = "/etc/ssl/private/ssl-cert-snakeoil.key"
	VmailUID           = 5000
	VmailGID           = 5000
)

var (
	mailSyncMu       sync.Mutex
	mailLocalPartRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]{0,63}$`)
	dkimQuotedPartRe = regexp.MustCompile(`"([^"]*)"`)
)

// MailStackConfig persists the host-level automated mail server configuration.
type MailStackConfig struct {
	Configured   bool      `json:"configured"`
	MailHostname string    `json:"mail_hostname"`
	BaseDomain   string    `json:"base_domain"`
	AdminEmail   string    `json:"admin_email,omitempty"`
	WebmailURL   string    `json:"webmail_url,omitempty"`
	TLSCertPath  string    `json:"tls_cert_path,omitempty"`
	TLSKeyPath   string    `json:"tls_key_path,omitempty"`
	TLSMode      string    `json:"tls_mode"` // letsencrypt, selfsigned, none
	UpdatedAt    time.Time `json:"updated_at"`
}

// MailStackStatus represents live mail daemon, TLS, port, and queue health.
type MailStackStatus struct {
	Configured   bool            `json:"configured"`
	MailHostname string          `json:"mail_hostname"`
	BaseDomain   string          `json:"base_domain"`
	Postfix      string          `json:"postfix"`
	Dovecot      string          `json:"dovecot"`
	OpenDKIM     string          `json:"opendkim"`
	VmailReady   bool            `json:"vmail_ready"`
	TLSMode      string          `json:"tls_mode"`
	TLSIssuer    string          `json:"tls_issuer,omitempty"`
	TLSExpiresAt string          `json:"tls_expires_at,omitempty"`
	TLSDaysLeft  int             `json:"tls_days_left"`
	QueueCount   int             `json:"queue_count"`
	Ports        map[string]bool `json:"ports"`
}

// MailSetupResult captures every automated step performed during setup.
type MailSetupResult struct {
	Success      bool            `json:"success"`
	MailHostname string          `json:"mail_hostname"`
	TLSMode      string          `json:"tls_mode"`
	Steps        []string        `json:"steps"`
	Warnings     []string        `json:"warnings,omitempty"`
	Status       MailStackStatus `json:"status"`
}

// MailDomainDNSCheck holds live DNS verification results for a mail domain.
type MailDomainDNSCheck struct {
	Domain       string   `json:"domain"`
	MailHostname string   `json:"mail_hostname"`
	ServerIP     string   `json:"server_ip"`
	MXExpected   string   `json:"mx_expected"`
	SPFExpected  string   `json:"spf_expected"`
	DMARCExpected string  `json:"dmarc_expected"`
	DKIMHost     string   `json:"dkim_host"`
	DKIMValue    string   `json:"dkim_value"`
	DKIMReady    bool     `json:"dkim_ready"`
	MXVerified   bool     `json:"mx_verified"`
	SPFVerified  bool     `json:"spf_verified"`
	DKIMVerified bool     `json:"dkim_verified"`
	DMARCVerified bool    `json:"dmarc_verified"`
	MXRecords    []string `json:"mx_records,omitempty"`
}

// MailServerManager automates Postfix, Dovecot, OpenDKIM, TLS, and virtual mailbox provisioning.
type MailServerManager struct {
	ConfigPath string
}

func NewMailServerManager() *MailServerManager {
	return &MailServerManager{ConfigPath: MailConfigPath}
}

func (m *MailServerManager) LoadConfig() MailStackConfig {
	cfg := MailStackConfig{
		TLSMode: "none",
	}
	path := m.ConfigPath
	if path == "" {
		path = MailConfigPath
	}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &cfg)
	}
	if cfg.MailHostname == "" {
		if b, err := os.ReadFile("/etc/mailname"); err == nil {
			h := strings.TrimSpace(string(b))
			if ValidDomain(h) {
				cfg.MailHostname = h
			}
		}
	}
	if cfg.BaseDomain == "" && cfg.MailHostname != "" {
		cfg.BaseDomain = deriveBaseDomain(cfg.MailHostname)
	}
	return cfg
}

func (m *MailServerManager) SaveConfig(cfg MailStackConfig) error {
	path := m.ConfigPath
	if path == "" {
		path = MailConfigPath
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	cfg.UpdatedAt = time.Now()
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

func deriveBaseDomain(hostname string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if len(parts) >= 3 && (parts[0] == "mail" || parts[0] == "mx" || parts[0] == "smtp" || parts[0] == "imap") {
		return strings.Join(parts[1:], ".")
	}
	return strings.ToLower(strings.TrimSpace(hostname))
}

func runMailCmd(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func runMailCmdWithEnv(timeout time.Duration, env []string, stdin string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func checkServiceActive(name string) string {
	if out, err := exec.Command("systemctl", "is-active", name).Output(); err == nil {
		state := strings.TrimSpace(string(out))
		if state != "" {
			return state
		}
	}
	return "inactive"
}

func checkTCPPortLocal(port int) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// GetStatus inspects live Postfix, Dovecot, OpenDKIM, TLS, listeners, and mail queue.
func (m *MailServerManager) GetStatus() MailStackStatus {
	cfg := m.LoadConfig()
	postfix := checkServiceActive("postfix")
	dovecot := checkServiceActive("dovecot")
	opendkim := checkServiceActive("opendkim")

	_, vmailErr := user.Lookup("vmail")

	status := MailStackStatus{
		Configured:   cfg.Configured || (postfix == "active" && dovecot == "active"),
		MailHostname: cfg.MailHostname,
		BaseDomain:   cfg.BaseDomain,
		Postfix:      postfix,
		Dovecot:      dovecot,
		OpenDKIM:     opendkim,
		VmailReady:   vmailErr == nil,
		TLSMode:      cfg.TLSMode,
		Ports: map[string]bool{
			"25":  checkTCPPortLocal(25),
			"465": checkTCPPortLocal(465),
			"587": checkTCPPortLocal(587),
			"993": checkTCPPortLocal(993),
		},
	}

	certPath := cfg.TLSCertPath
	if certPath == "" && cfg.MailHostname != "" {
		le := fmt.Sprintf("/etc/letsencrypt/live/%s/fullchain.pem", cfg.MailHostname)
		if _, err := os.Stat(le); err == nil {
			certPath = le
			status.TLSMode = "letsencrypt"
		} else if _, err := os.Stat(SnakeoilCertPath); err == nil {
			certPath = SnakeoilCertPath
			if status.TLSMode == "" || status.TLSMode == "none" {
				status.TLSMode = "selfsigned"
			}
		}
	}
	if certPath != "" {
		if issuer, expStr, days, ok := inspectCertFile(certPath); ok {
			status.TLSIssuer = issuer
			status.TLSExpiresAt = expStr
			status.TLSDaysLeft = days
			if strings.Contains(certPath, "/etc/letsencrypt/") {
				status.TLSMode = "letsencrypt"
			}
		}
	}

	// Count queued messages via postqueue -p (non-blocking)
	if _, err := exec.LookPath("postqueue"); err == nil {
		if out, err := runMailCmd(4*time.Second, "postqueue", "-p"); err == nil {
			if strings.Contains(out, "Mail queue is empty") {
				status.QueueCount = 0
			} else {
				// Last line of postqueue -p is "-- X Kbytes in N Request(s)."
				for _, line := range strings.Split(out, "\n") {
					if strings.HasPrefix(line, "-- ") && strings.Contains(line, " Request") {
						var kb, cnt int
						if _, err := fmt.Sscanf(line, "-- %d Kbytes in %d", &kb, &cnt); err == nil {
							status.QueueCount = cnt
						}
					}
				}
			}
		}
	}

	return status
}

func inspectCertFile(certPath string) (issuer string, expiresAt string, daysLeft int, ok bool) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return "", "", 0, false
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return "", "", 0, false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", "", 0, false
	}
	iss := cert.Issuer.CommonName
	if iss == "" && len(cert.Issuer.Organization) > 0 {
		iss = cert.Issuer.Organization[0]
	}
	days := int(time.Until(cert.NotAfter).Hours() / 24)
	return iss, cert.NotAfter.Format("2006-01-02"), days, true
}

// SetupMailStack performs a full automated Postfix + Dovecot + OpenDKIM + TLS + Fail2Ban + UFW setup on Ubuntu/Debian.
func (m *MailServerManager) SetupMailStack(mailHostname, adminEmail string, initialDomains []string) (*MailSetupResult, error) {
	mailSyncMu.Lock()
	defer mailSyncMu.Unlock()

	mailHostname = strings.ToLower(strings.TrimSpace(mailHostname))
	mailHostname = strings.TrimPrefix(mailHostname, "https://")
	mailHostname = strings.TrimPrefix(mailHostname, "http://")
	mailHostname = strings.Split(mailHostname, "/")[0]
	mailHostname = strings.Split(mailHostname, ":")[0]

	if !ValidDomain(mailHostname) {
		return nil, fmt.Errorf("valid mail server hostname is required (e.g. mail.hoatzinlabs.com)")
	}
	if os.Geteuid() != 0 {
		return nil, fmt.Errorf("automated mail stack provisioning requires root privileges")
	}

	baseDomain := deriveBaseDomain(mailHostname)
	res := &MailSetupResult{
		MailHostname: mailHostname,
		TLSMode:      "selfsigned",
		Steps:        []string{},
		Warnings:     []string{},
	}

	// 1. Preseed debconf and install Postfix, Dovecot, OpenDKIM packages non-interactively
	if _, err := exec.LookPath("apt-get"); err != nil {
		return nil, fmt.Errorf("apt-get not found; automated mail setup supports Ubuntu/Debian")
	}

	preseed := fmt.Sprintf(
		"postfix postfix/mailname string %s\npostfix postfix/main_mailer_type string 'Internet Site'\n",
		mailHostname,
	)
	if _, err := exec.LookPath("debconf-set-selections"); err == nil {
		_, _ = runMailCmdWithEnv(20*time.Second, nil, preseed, "debconf-set-selections")
	}

	if out, err := runMailCmdWithEnv(5*time.Minute, []string{"DEBIAN_FRONTEND=noninteractive"}, "",
		"apt-get", "install", "-y", "-q",
		"postfix", "dovecot-core", "dovecot-imapd", "dovecot-pop3d", "dovecot-lmtpd",
		"opendkim", "opendkim-tools", "openssl", "ssl-cert",
	); err != nil {
		return nil, fmt.Errorf("failed to install mail packages: %v (%s)", err, out)
	}
	res.Steps = append(res.Steps, "Installed Postfix, Dovecot (IMAP/POP3/LMTP), and OpenDKIM packages")

	// 2. Create vmail user/group (UID/GID 5000) and /var/mail/vhosts
	if err := ensureVmailUser(); err != nil {
		return nil, err
	}
	res.Steps = append(res.Steps, "Created vmail system user (UID 5000) and /var/mail/vhosts storage")

	// 3. Determine / issue TLS certificate for mailHostname
	certPath, keyPath, tlsMode, tlsWarn := m.resolveOrIssueMailTLS(mailHostname, adminEmail)
	res.TLSMode = tlsMode
	if tlsWarn != "" {
		res.Warnings = append(res.Warnings, tlsWarn)
	} else {
		res.Steps = append(res.Steps, fmt.Sprintf("Configured TLS certificate (%s) for %s", tlsMode, mailHostname))
	}

	// Ensure postfix & dovecot users can read snakeoil/ssl-cert keys if needed
	_, _ = runMailCmd(10*time.Second, "usermod", "-aG", "ssl-cert", "postfix")
	_, _ = runMailCmd(10*time.Second, "usermod", "-aG", "ssl-cert", "dovecot")
	_, _ = runMailCmd(10*time.Second, "usermod", "-aG", "opendkim", "postfix")

	// 4. Write /etc/mailname and configure Postfix (main.cf + master.cf + virtual maps)
	if err := configurePostfix(mailHostname, baseDomain, certPath, keyPath); err != nil {
		return nil, err
	}
	res.Steps = append(res.Steps, "Configured Postfix MTA (ports 25, 465 SMTPS, 587 Submission, Dovecot SASL & LMTP, OpenDKIM milter)")

	// 5. Configure Dovecot (virtual passwd-file, Maildir, LMTP, SASL socket, TLS, Quota, Auto-folders)
	if err := configureDovecot(certPath, keyPath); err != nil {
		return nil, err
	}
	res.Steps = append(res.Steps, "Configured Dovecot IMAP/POP3/LMTP with SHA512-CRYPT auth, Maildir quotas & auto-subscribed folders")

	// 6. Configure OpenDKIM
	if err := configureOpenDKIMBase(mailHostname); err != nil {
		return nil, err
	}
	res.Steps = append(res.Steps, "Configured OpenDKIM signing daemon (inet:127.0.0.1:8891)")

	// 7. Install Certbot renewal deploy hook so renewed certs reload Postfix + Dovecot automatically
	installCertbotMailHook()

	// 8. Configure Fail2Ban jails for Postfix + Dovecot
	if configureFail2BanMail() {
		res.Steps = append(res.Steps, "Enabled Fail2Ban brute-force jails for Postfix SASL and Dovecot")
	}

	// 9. Open Mail Firewall Ports in UFW
	if openMailPortsUFW() {
		res.Steps = append(res.Steps, "Opened UFW firewall ports (25, 143, 465, 587, 993, 995)")
	}

	// 10. Sync baseDomain + any existing DB domains (including generating DKIM keys)
	seen := map[string]bool{}
	domainsToSync := append([]string{baseDomain}, initialDomains...)
	for _, d := range domainsToSync {
		d = strings.ToLower(strings.TrimSpace(d))
		if !ValidDomain(d) || seen[d] {
			continue
		}
		seen[d] = true
		if err := syncDomainUnlocked(d); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("Domain sync warning for %s: %v", d, err))
		} else {
			res.Steps = append(res.Steps, fmt.Sprintf("Provisioned virtual mail domain & 2048-bit DKIM key for %s", d))
		}
	}

	// 11. Enable & restart opendkim, dovecot, postfix in dependency order
	for _, svc := range []string{"opendkim", "dovecot", "postfix"} {
		_, _ = runMailCmd(20*time.Second, "systemctl", "enable", svc)
		if out, err := runMailCmd(30*time.Second, "systemctl", "restart", svc); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("Service restart warning for %s: %v (%s)", svc, err, out))
		}
	}
	res.Steps = append(res.Steps, "Started and enabled opendkim, dovecot, and postfix systemd services")

	// 12. Persist MailStackConfig
	cfg := MailStackConfig{
		Configured:   true,
		MailHostname: mailHostname,
		BaseDomain:   baseDomain,
		AdminEmail:   strings.TrimSpace(adminEmail),
		TLSCertPath:  certPath,
		TLSKeyPath:   keyPath,
		TLSMode:      tlsMode,
	}
	_ = m.SaveConfig(cfg)

	res.Success = true
	res.Status = m.GetStatus()
	return res, nil
}

// IssueMailTLS obtains or renews a Let's Encrypt certificate for the configured mail hostname and updates Postfix & Dovecot.
func (m *MailServerManager) IssueMailTLS(mailHostname, adminEmail string) (string, error) {
	mailSyncMu.Lock()
	defer mailSyncMu.Unlock()

	cfg := m.LoadConfig()
	if mailHostname == "" {
		mailHostname = cfg.MailHostname
	}
	mailHostname = strings.ToLower(strings.TrimSpace(mailHostname))
	if !ValidDomain(mailHostname) {
		return "", fmt.Errorf("valid mail hostname is required")
	}
	if adminEmail == "" {
		adminEmail = cfg.AdminEmail
	}

	certPath, keyPath, tlsMode, warn := m.resolveOrIssueMailTLS(mailHostname, adminEmail)
	if tlsMode != "letsencrypt" {
		return "", fmt.Errorf("Let's Encrypt TLS issuance failed for %s: %s", mailHostname, warn)
	}

	// Update Postfix and Dovecot TLS paths
	_, _ = runMailCmd(15*time.Second, "postconf", "-e", "smtpd_tls_cert_file="+certPath)
	_, _ = runMailCmd(15*time.Second, "postconf", "-e", "smtpd_tls_key_file="+keyPath)
	if err := configureDovecot(certPath, keyPath); err != nil {
		return "", err
	}
	installCertbotMailHook()

	_, _ = runMailCmd(20*time.Second, "systemctl", "reload", "postfix")
	_, _ = runMailCmd(20*time.Second, "systemctl", "reload", "dovecot")

	cfg.Configured = true
	cfg.MailHostname = mailHostname
	cfg.BaseDomain = deriveBaseDomain(mailHostname)
	cfg.AdminEmail = adminEmail
	cfg.TLSCertPath = certPath
	cfg.TLSKeyPath = keyPath
	cfg.TLSMode = "letsencrypt"
	_ = m.SaveConfig(cfg)

	return fmt.Sprintf("Let's Encrypt TLS certificate active for %s (Postfix + Dovecot reloaded)", mailHostname), nil
}

func (m *MailServerManager) resolveOrIssueMailTLS(mailHostname, adminEmail string) (certPath, keyPath, tlsMode, warning string) {
	leCert := fmt.Sprintf("/etc/letsencrypt/live/%s/fullchain.pem", mailHostname)
	leKey := fmt.Sprintf("/etc/letsencrypt/live/%s/privkey.pem", mailHostname)
	if _, err1 := os.Stat(leCert); err1 == nil {
		if _, err2 := os.Stat(leKey); err2 == nil {
			return leCert, leKey, "letsencrypt", ""
		}
	}

	// Attempt automated Certbot HTTP-01 issuance via Nginx webroot so port 80 works seamlessly
	if _, err := exec.LookPath("certbot"); err == nil {
		webroot := "/var/www/certbot-mail"
		_ = os.MkdirAll(webroot, 0755)

		// Ensure Nginx serves ACME challenge for mailHostname
		mailVhostAvail := "/etc/nginx/sites-available/mail-hostname.conf"
		mailVhostEnabled := "/etc/nginx/sites-enabled/mail-hostname.conf"
		if _, err := os.Stat("/etc/nginx/sites-available"); err == nil {
			vhost := fmt.Sprintf(`server {
    listen 80;
    listen [::]:80;
    server_name %s;

    location ^~ /.well-known/acme-challenge/ {
        root %s;
        default_type "text/plain";
        allow all;
    }

    location / {
        return 444;
    }
}
`, mailHostname, webroot)
			_ = os.WriteFile(mailVhostAvail, []byte(vhost), 0644)
			_ = os.Remove(mailVhostEnabled)
			_ = os.Symlink(mailVhostAvail, mailVhostEnabled)
			if _, err := runMailCmd(10*time.Second, "nginx", "-t"); err == nil {
				_, _ = runMailCmd(10*time.Second, "systemctl", "reload", "nginx")
			}
		}

		args := []string{"certonly", "--webroot", "-w", webroot, "-d", mailHostname, "--non-interactive", "--agree-tos"}
		if strings.TrimSpace(adminEmail) != "" {
			args = append(args, "--email", strings.TrimSpace(adminEmail))
		} else {
			args = append(args, "--register-unsafely-without-email")
		}
		if out, err := runMailCmd(90*time.Second, "certbot", args...); err == nil {
			if _, err1 := os.Stat(leCert); err1 == nil {
				return leCert, leKey, "letsencrypt", ""
			}
		} else {
			warning = fmt.Sprintf("Using temporary self-signed TLS (point A record %s -> VPS IP, then click 'Issue Mail TLS'): %s", mailHostname, out)
		}
	} else {
		warning = "Certbot not installed; using temporary self-signed TLS certificate"
	}

	// Ensure snakeoil cert exists
	if _, err := os.Stat(SnakeoilCertPath); err != nil {
		_, _ = runMailCmd(20*time.Second, "make-ssl-cert", "generate-default-snakeoil", "--force-overwrite")
	}
	return SnakeoilCertPath, SnakeoilKeyPath, "selfsigned", warning
}

func ensureVmailUser() error {
	if _, err := user.LookupGroup("vmail"); err != nil {
		if out, err := runMailCmd(10*time.Second, "groupadd", "-g", fmt.Sprintf("%d", VmailGID), "vmail"); err != nil {
			return fmt.Errorf("failed to create vmail group: %v (%s)", err, out)
		}
	}
	if _, err := user.Lookup("vmail"); err != nil {
		if out, err := runMailCmd(10*time.Second, "useradd",
			"-g", "vmail",
			"-u", fmt.Sprintf("%d", VmailUID),
			"-d", MailVHostsRoot,
			"-s", "/usr/sbin/nologin",
			"-M", "vmail",
		); err != nil {
			return fmt.Errorf("failed to create vmail user: %v (%s)", err, out)
		}
	}
	if err := os.MkdirAll(MailVHostsRoot, 0750); err != nil {
		return err
	}
	_ = os.Chown(MailVHostsRoot, VmailUID, VmailGID)
	return nil
}

func configurePostfix(mailHostname, baseDomain, certPath, keyPath string) error {
	if err := os.WriteFile("/etc/mailname", []byte(mailHostname+"\n"), 0644); err != nil {
		return fmt.Errorf("failed writing /etc/mailname: %w", err)
	}

	// Ensure virtual map files exist before postconf references them
	for _, f := range []string{PostfixVDomains, PostfixVMailbox, PostfixVAlias} {
		if _, err := os.Stat(f); os.IsNotExist(err) {
			if err := os.WriteFile(f, []byte("# Managed by HoatzinGenz Protection Mail Module\n"), 0644); err != nil {
				return err
			}
		}
		_, _ = runMailCmd(10*time.Second, "postmap", f)
	}

	settings := []string{
		"myhostname=" + mailHostname,
		"mydomain=" + baseDomain,
		"myorigin=/etc/mailname",
		"mydestination=localhost." + baseDomain + ", localhost",
		"inet_interfaces=all",
		"inet_protocols=all",
		"mynetworks=127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128",
		"virtual_mailbox_domains=hash:" + PostfixVDomains,
		"virtual_mailbox_maps=hash:" + PostfixVMailbox,
		"virtual_alias_maps=hash:" + PostfixVAlias,
		"virtual_transport=lmtp:unix:private/dovecot-lmtp",
		"smtpd_sasl_type=dovecot",
		"smtpd_sasl_path=private/auth",
		"smtpd_sasl_auth_enable=yes",
		"smtpd_sasl_security_options=noanonymous",
		"smtpd_sasl_local_domain=$myhostname",
		"broken_sasl_auth_clients=yes",
		"smtpd_tls_cert_file=" + certPath,
		"smtpd_tls_key_file=" + keyPath,
		"smtpd_tls_security_level=may",
		"smtp_tls_security_level=may",
		"smtpd_tls_protocols=!SSLv2, !SSLv3, !TLSv1, !TLSv1.1",
		"smtp_tls_protocols=!SSLv2, !SSLv3, !TLSv1, !TLSv1.1",
		"smtpd_tls_auth_only=yes",
		"smtpd_tls_loglevel=1",
		"smtpd_helo_required=yes",
		"disable_vrfy_command=yes",
		"smtpd_recipient_restrictions=permit_sasl_authenticated, permit_mynetworks, reject_unauth_destination",
		"smtpd_relay_restrictions=permit_sasl_authenticated, permit_mynetworks, defer_unauth_destination",
		"milter_protocol=6",
		"milter_default_action=accept",
		"smtpd_milters=inet:127.0.0.1:8891",
		"non_smtpd_milters=inet:127.0.0.1:8891",
		"message_size_limit=52428800",
		"mailbox_size_limit=0",
	}

	args := append([]string{"-e"}, settings...)
	if out, err := runMailCmd(20*time.Second, "postconf", args...); err != nil {
		return fmt.Errorf("postconf main.cf failed: %v (%s)", err, out)
	}

	// Enable Submission (587) & SMTPS (465) in master.cf using postconf -M / -P
	masterOps := [][]string{
		{"-M", "submission/inet=submission inet n - y - - smtpd"},
		{"-P", "submission/inet/syslog_name=postfix/submission"},
		{"-P", "submission/inet/smtpd_tls_security_level=encrypt"},
		{"-P", "submission/inet/smtpd_sasl_auth_enable=yes"},
		{"-P", "submission/inet/smtpd_tls_auth_only=yes"},
		{"-P", "submission/inet/smtpd_reject_unlisted_recipient=no"},
		{"-P", "submission/inet/smtpd_client_restrictions=permit_sasl_authenticated,reject"},
		{"-P", "submission/inet/smtpd_recipient_restrictions=permit_sasl_authenticated,reject"},
		{"-P", "submission/inet/milter_macro_daemon_name=ORIGINATING"},
		{"-M", "smtps/inet=smtps inet n - y - - smtpd"},
		{"-P", "smtps/inet/syslog_name=postfix/smtps"},
		{"-P", "smtps/inet/smtpd_tls_wrappermode=yes"},
		{"-P", "smtps/inet/smtpd_sasl_auth_enable=yes"},
		{"-P", "smtps/inet/smtpd_reject_unlisted_recipient=no"},
		{"-P", "smtps/inet/smtpd_client_restrictions=permit_sasl_authenticated,reject"},
		{"-P", "smtps/inet/smtpd_recipient_restrictions=permit_sasl_authenticated,reject"},
		{"-P", "smtps/inet/milter_macro_daemon_name=ORIGINATING"},
	}
	for _, op := range masterOps {
		if out, err := runMailCmd(15*time.Second, "postconf", op...); err != nil {
			return fmt.Errorf("postconf %v failed: %v (%s)", op, err, out)
		}
	}

	return nil
}

func configureDovecot(certPath, keyPath string) error {
	if err := os.MkdirAll("/etc/dovecot/conf.d", 0755); err != nil {
		return err
	}

	// Ensure /etc/dovecot/users exists with strict permissions readable by dovecot
	if _, err := os.Stat(DovecotUsersFile); os.IsNotExist(err) {
		if err := os.WriteFile(DovecotUsersFile, []byte(""), 0640); err != nil {
			return err
		}
	}
	if grp, err := user.LookupGroup("dovecot"); err == nil {
		var gid int
		_, _ = fmt.Sscanf(grp.Gid, "%d", &gid)
		_ = os.Chown(DovecotUsersFile, 0, gid)
	}
	_ = os.Chmod(DovecotUsersFile, 0640)

	// Comment out auth-system.conf.ext in 10-auth.conf so virtual passwd-file is the sole clean passdb/userdb
	authConfPath := "/etc/dovecot/conf.d/10-auth.conf"
	if data, err := os.ReadFile(authConfPath); err == nil {
		lines := strings.Split(string(data), "\n")
		changed := false
		for i, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "!include auth-system.conf.ext" {
				lines[i] = "#!include auth-system.conf.ext # disabled by HoatzinGenz virtual mail module"
				changed = true
			}
		}
		if changed {
			_ = os.WriteFile(authConfPath, []byte(strings.Join(lines, "\n")), 0644)
		}
	}

	dovecotCfg := fmt.Sprintf(`# Managed automatically by HoatzinGenz Protection Mail Module
protocols = imap pop3 lmtp

mail_location = maildir:/var/mail/vhosts/%%d/%%n
mail_privileged_group = vmail
mail_uid = vmail
mail_gid = vmail
first_valid_uid = %d
last_valid_uid = %d

disable_plaintext_auth = yes
auth_mechanisms = plain login

ssl = required
ssl_cert = <%s
ssl_key = <%s
ssl_min_protocol = TLSv1.2
ssl_prefer_server_ciphers = yes

passdb {
  driver = passwd-file
  args = scheme=SHA512-CRYPT username_format=%%Lu %s
}

userdb {
  driver = passwd-file
  args = username_format=%%Lu %s
  default_fields = uid=vmail gid=vmail home=/var/mail/vhosts/%%d/%%n
}

namespace inbox {
  inbox = yes
  mailbox Drafts {
    auto = subscribe
    special_use = \Drafts
  }
  mailbox Junk {
    auto = subscribe
    special_use = \Junk
  }
  mailbox Sent {
    auto = subscribe
    special_use = \Sent
  }
  mailbox "Sent Messages" {
    special_use = \Sent
  }
  mailbox Trash {
    auto = subscribe
    special_use = \Trash
  }
}

mail_plugins = $mail_plugins quota

protocol imap {
  mail_plugins = $mail_plugins imap_quota
}

plugin {
  quota = count:User quota
  quota_vsizes = yes
  quota_rule = *:storage=2G
  quota_rule2 = Trash:storage=+100M
}

service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode = 0600
    user = postfix
    group = postfix
  }
}

service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
  unix_listener auth-userdb {
    mode = 0600
    user = vmail
    group = vmail
  }
  user = dovecot
}

service auth-worker {
  user = vmail
}
`, VmailUID, VmailUID, certPath, keyPath, DovecotUsersFile, DovecotUsersFile)

	if err := os.WriteFile(DovecotDropInFile, []byte(dovecotCfg), 0644); err != nil {
		return fmt.Errorf("failed writing %s: %w", DovecotDropInFile, err)
	}

	if out, err := runMailCmd(15*time.Second, "doveconf", "-n"); err != nil {
		return fmt.Errorf("dovecot config validation failed: %v (%s)", err, out)
	}
	return nil
}

func configureOpenDKIMBase(mailHostname string) error {
	if err := os.MkdirAll(OpenDKIMKeysDir, 0750); err != nil {
		return err
	}

	dkimConf := `# Managed automatically by HoatzinGenz Protection Mail Module
Syslog                  yes
SyslogSuccess           yes
LogWhy                  yes
Canonicalization        relaxed/simple
Mode                    sv
SubDomains              no
AutoRestart             yes
AutoRestartRate         10/1M
Background              yes
DNSTimeout              5
SignatureAlgorithm      rsa-sha256

UserID                  opendkim
UMask                   007
Socket                  inet:8891@localhost
PidFile                 /run/opendkim/opendkim.pid
OversignHeaders         From

TrustAnchorFile         /usr/share/dns/root.key
KeyTable                /etc/opendkim/KeyTable
SigningTable            refile:/etc/opendkim/SigningTable
ExternalIgnoreList      /etc/opendkim/TrustedHosts
InternalHosts           /etc/opendkim/TrustedHosts
`
	if err := os.WriteFile("/etc/opendkim.conf", []byte(dkimConf), 0644); err != nil {
		return fmt.Errorf("failed writing /etc/opendkim.conf: %w", err)
	}

	for _, f := range []string{OpenDKIMKeyTable, OpenDKIMSignTable} {
		if _, err := os.Stat(f); os.IsNotExist(err) {
			if err := os.WriteFile(f, []byte(""), 0640); err != nil {
				return err
			}
		}
	}

	if err := upsertLinesInFile(OpenDKIMTrusted, []string{
		"127.0.0.1",
		"::1",
		"localhost",
		mailHostname,
	}, 0644); err != nil {
		return err
	}

	// Ensure opendkim user owns /etc/opendkim
	_, _ = runMailCmd(10*time.Second, "chown", "-R", "opendkim:opendkim", OpenDKIMDir)
	return nil
}

func installCertbotMailHook() {
	hookDir := filepath.Dir(CertbotMailHook)
	if err := os.MkdirAll(hookDir, 0755); err != nil {
		return
	}
	script := "#!/usr/bin/env bash\nsystemctl reload postfix >/dev/null 2>&1 || true\nsystemctl reload dovecot >/dev/null 2>&1 || true\n"
	_ = os.WriteFile(CertbotMailHook, []byte(script), 0755)
}

func configureFail2BanMail() bool {
	if _, err := os.Stat("/etc/fail2ban/jail.d"); err != nil {
		return false
	}
	jail := `[postfix]
enabled  = true
mode     = aggressive
port     = smtp,465,submission
maxretry = 5
bantime  = 3600

[postfix-sasl]
enabled  = true
port     = smtp,465,submission,imap,imaps,pop3,pop3s
maxretry = 5
bantime  = 3600

[dovecot]
enabled  = true
port     = pop3,pop3s,imap,imaps,submission,465,sieve
maxretry = 5
bantime  = 3600
`
	if err := os.WriteFile(Fail2BanMailJail, []byte(jail), 0644); err != nil {
		return false
	}
	_, _ = runMailCmd(10*time.Second, "systemctl", "reload", "fail2ban")
	return true
}

func openMailPortsUFW() bool {
	if _, err := exec.LookPath("ufw"); err != nil {
		return false
	}
	for _, port := range []string{"25/tcp", "143/tcp", "465/tcp", "587/tcp", "993/tcp", "995/tcp"} {
		_, _ = runMailCmd(10*time.Second, "ufw", "allow", port)
	}
	return true
}

// SyncDomain registers a virtual mail domain in Postfix, creates its vhosts dir, and generates a 2048-bit OpenDKIM key.
func (m *MailServerManager) SyncDomain(domain string) error {
	mailSyncMu.Lock()
	defer mailSyncMu.Unlock()
	return syncDomainUnlocked(domain)
}

func syncDomainUnlocked(domain string) error {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if !ValidDomain(domain) {
		return fmt.Errorf("invalid domain: %s", domain)
	}

	// Create Maildir parent owned by vmail:vmail
	domainDir := filepath.Join(MailVHostsRoot, domain)
	if err := os.MkdirAll(domainDir, 0750); err != nil {
		return err
	}
	_ = os.Chown(domainDir, VmailUID, VmailGID)

	// Add domain to Postfix virtual_mailbox_domains if Postfix is installed
	if _, err := os.Stat("/etc/postfix"); err == nil {
		if err := upsertMapEntry(PostfixVDomains, domain, "OK"); err != nil {
			return err
		}
		if _, err := exec.LookPath("postmap"); err == nil {
			_, _ = runMailCmd(10*time.Second, "postmap", PostfixVDomains)
		}
		_, _ = runMailCmd(10*time.Second, "systemctl", "reload", "postfix")
	}

	// Generate OpenDKIM 2048-bit RSA keypair if opendkim-genkey is available
	if _, err := exec.LookPath("opendkim-genkey"); err == nil {
		keyDir := filepath.Join(OpenDKIMKeysDir, domain)
		privKey := filepath.Join(keyDir, "default.private")
		if err := os.MkdirAll(keyDir, 0750); err == nil {
			if _, statErr := os.Stat(privKey); os.IsNotExist(statErr) {
				_, _ = runMailCmd(30*time.Second, "opendkim-genkey", "-b", "2048", "-s", "default", "-d", domain, "-D", keyDir)
			}
			_, _ = runMailCmd(10*time.Second, "chown", "-R", "opendkim:opendkim", keyDir)
			_ = os.Chmod(privKey, 0600)

			keyTableKey := fmt.Sprintf("default._domainkey.%s", domain)
			keyTableVal := fmt.Sprintf("%s:default:%s", domain, privKey)
			_ = upsertMapEntry(OpenDKIMKeyTable, keyTableKey, keyTableVal)
			_ = upsertMapEntry(OpenDKIMSignTable, "*@"+domain, keyTableKey)
			_ = upsertLinesInFile(OpenDKIMTrusted, []string{domain, "*." + domain}, 0644)
			_, _ = runMailCmd(10*time.Second, "chown", "-R", "opendkim:opendkim", OpenDKIMDir)
			_, _ = runMailCmd(10*time.Second, "systemctl", "reload", "opendkim")
		}
	}

	return nil
}

// RemoveDomain cleans up Postfix vdomains/vmailbox, Dovecot users, and OpenDKIM tables for a deleted domain.
func (m *MailServerManager) RemoveDomain(domain string) error {
	mailSyncMu.Lock()
	defer mailSyncMu.Unlock()

	domain = strings.ToLower(strings.TrimSpace(domain))
	if !ValidDomain(domain) {
		return nil
	}

	if _, err := os.Stat(PostfixVDomains); err == nil {
		_ = removeMapEntriesMatching(PostfixVDomains, func(k string) bool { return strings.EqualFold(k, domain) })
		_, _ = runMailCmd(10*time.Second, "postmap", PostfixVDomains)
	}
	if _, err := os.Stat(PostfixVMailbox); err == nil {
		suffix := "@" + domain
		_ = removeMapEntriesMatching(PostfixVMailbox, func(k string) bool { return strings.HasSuffix(strings.ToLower(k), suffix) })
		_, _ = runMailCmd(10*time.Second, "postmap", PostfixVMailbox)
	}
	if _, err := os.Stat(DovecotUsersFile); err == nil {
		suffix := "@" + domain + ":"
		_ = removeLinesMatching(DovecotUsersFile, func(line string) bool {
			return strings.Contains(strings.ToLower(line), suffix)
		})
	}
	if _, err := os.Stat(OpenDKIMKeyTable); err == nil {
		keyTableKey := fmt.Sprintf("default._domainkey.%s", domain)
		_ = removeMapEntriesMatching(OpenDKIMKeyTable, func(k string) bool { return strings.EqualFold(k, keyTableKey) })
		_ = removeMapEntriesMatching(OpenDKIMSignTable, func(k string) bool { return strings.EqualFold(k, "*@"+domain) })
		_, _ = runMailCmd(10*time.Second, "systemctl", "reload", "opendkim")
	}
	_, _ = runMailCmd(10*time.Second, "systemctl", "reload", "postfix")
	return nil
}

// HashDovecotPassword generates a Dovecot-compatible {SHA512-CRYPT} hash without exposing the secret in argv.
func HashDovecotPassword(password string) (string, error) {
	if len(password) < 6 {
		return "", fmt.Errorf("mailbox password must be at least 6 characters")
	}
	if opensslBin, err := exec.LookPath("openssl"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, opensslBin, "passwd", "-6", "-stdin")
		cmd.Stdin = strings.NewReader(password + "\n")
		var out bytes.Buffer
		cmd.Stdout = &out
		if err := cmd.Run(); err == nil {
			h := strings.TrimSpace(out.String())
			if strings.HasPrefix(h, "$6$") {
				return "{SHA512-CRYPT}" + h, nil
			}
		}
	}
	if doveadmBin, err := exec.LookPath("doveadm"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, doveadmBin, "pw", "-s", "SHA512-CRYPT")
		cmd.Stdin = strings.NewReader(password + "\n" + password + "\n")
		if out, err := cmd.Output(); err == nil {
			h := strings.TrimSpace(string(out))
			if h != "" {
				return h, nil
			}
		}
	}
	return "", fmt.Errorf("neither openssl nor doveadm is available to hash mailbox password")
}

// SyncMailbox creates Maildir storage, upserts Dovecot passwd-file (with quota), and registers the Postfix vmailbox entry.
func (m *MailServerManager) SyncMailbox(domain, localPart, password string, quotaMB int64) error {
	mailSyncMu.Lock()
	defer mailSyncMu.Unlock()

	domain = strings.ToLower(strings.TrimSpace(domain))
	localPart = strings.ToLower(strings.TrimSpace(localPart))
	if !ValidDomain(domain) || !mailLocalPartRe.MatchString(localPart) {
		return fmt.Errorf("invalid domain or mailbox local part")
	}
	if quotaMB <= 0 {
		quotaMB = 2048
	}
	address := localPart + "@" + domain

	// Ensure Maildir directory exists and is owned by vmail:vmail
	maildir := filepath.Join(MailVHostsRoot, domain, localPart)
	if err := os.MkdirAll(maildir, 0750); err != nil {
		return err
	}
	_ = os.Chown(filepath.Join(MailVHostsRoot, domain), VmailUID, VmailGID)
	_ = os.Chown(maildir, VmailUID, VmailGID)

	// Upsert Dovecot passwd-file entry when password is provided
	if password != "" {
		pwHash, err := HashDovecotPassword(password)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(DovecotUsersFile), 0755); err != nil {
			return err
		}
		entry := fmt.Sprintf("%s:%s:%d:%d::%s::userdb_quota_rule=*:bytes=%dM",
			address, pwHash, VmailUID, VmailGID, maildir, quotaMB)
		if err := upsertDovecotUser(DovecotUsersFile, address, entry); err != nil {
			return err
		}
		if grp, err := user.LookupGroup("dovecot"); err == nil {
			var gid int
			_, _ = fmt.Sscanf(grp.Gid, "%d", &gid)
			_ = os.Chown(DovecotUsersFile, 0, gid)
		}
		_ = os.Chmod(DovecotUsersFile, 0640)
	}

	// Upsert Postfix virtual_mailbox_maps entry
	if _, err := os.Stat("/etc/postfix"); err == nil {
		// Ensure domain is also present in vdomains
		_ = upsertMapEntry(PostfixVDomains, domain, "OK")
		if err := upsertMapEntry(PostfixVMailbox, address, fmt.Sprintf("%s/%s/", domain, localPart)); err != nil {
			return err
		}
		if _, err := exec.LookPath("postmap"); err == nil {
			_, _ = runMailCmd(10*time.Second, "postmap", PostfixVDomains)
			_, _ = runMailCmd(10*time.Second, "postmap", PostfixVMailbox)
		}
		_, _ = runMailCmd(10*time.Second, "systemctl", "reload", "postfix")
	}

	return nil
}

// UpdateMailboxPassword rotates a mailbox's password in /etc/dovecot/users without deleting its maildir.
func (m *MailServerManager) UpdateMailboxPassword(address, newPassword string, quotaMB int64) error {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(address)), "@")
	if len(parts) != 2 {
		return fmt.Errorf("invalid email address")
	}
	return m.SyncMailbox(parts[1], parts[0], newPassword, quotaMB)
}

// RemoveMailbox deletes the mailbox from /etc/dovecot/users and /etc/postfix/vmailbox and reloads Postfix.
func (m *MailServerManager) RemoveMailbox(address string) error {
	mailSyncMu.Lock()
	defer mailSyncMu.Unlock()

	address = strings.ToLower(strings.TrimSpace(address))
	if !strings.Contains(address, "@") {
		return nil
	}

	if _, err := os.Stat(DovecotUsersFile); err == nil {
		prefix := address + ":"
		_ = removeLinesMatching(DovecotUsersFile, func(line string) bool {
			return strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), prefix)
		})
	}
	if _, err := os.Stat(PostfixVMailbox); err == nil {
		_ = removeMapEntriesMatching(PostfixVMailbox, func(k string) bool {
			return strings.EqualFold(k, address)
		})
		if _, err := exec.LookPath("postmap"); err == nil {
			_, _ = runMailCmd(10*time.Second, "postmap", PostfixVMailbox)
		}
		_, _ = runMailCmd(10*time.Second, "systemctl", "reload", "postfix")
	}
	return nil
}

// ReadCleanDKIMRecord reads /etc/opendkim/keys/<domain>/default.txt and joins quoted TXT chunks into one pasteable string.
func ReadCleanDKIMRecord(domain string) (string, bool) {
	if !ValidDomain(domain) {
		return "", false
	}
	candidates := []string{
		filepath.Join(OpenDKIMKeysDir, domain, "default.txt"),
		filepath.Join(OpenDKIMKeysDir, domain, "mail.txt"),
	}
	for _, p := range candidates {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		cleaned := ParseDKIMTxtFile(string(raw))
		if cleaned != "" {
			return cleaned, true
		}
	}
	return "", false
}

// ParseDKIMTxtFile extracts and concatenates all quoted segments from an opendkim-genkey .txt BIND file.
func ParseDKIMTxtFile(raw string) string {
	matches := dkimQuotedPartRe.FindAllStringSubmatch(raw, -1)
	if len(matches) == 0 {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "v=DKIM1") {
			return trimmed
		}
		return ""
	}
	var sb strings.Builder
	for _, m := range matches {
		if len(m) >= 2 {
			sb.WriteString(m[1])
		}
	}
	return strings.TrimSpace(sb.String())
}

// VerifyDomainDNS returns expected MX/SPF/DMARC/DKIM records plus live DNS verification status.
func (m *MailServerManager) VerifyDomainDNS(domain, serverIP string) MailDomainDNSCheck {
	domain = strings.ToLower(strings.TrimSpace(domain))
	cfg := m.LoadConfig()
	mailHost := cfg.MailHostname
	if mailHost == "" {
		mailHost = "mail." + domain
	}

	spfExpected := "v=spf1 mx a ~all"
	if ip := net.ParseIP(serverIP); ip != nil && ip.To4() != nil {
		spfExpected = fmt.Sprintf("v=spf1 mx a ip4:%s ~all", serverIP)
	}
	dmarcExpected := fmt.Sprintf("v=DMARC1; p=quarantine; rua=mailto:postmaster@%s; adkim=r; aspf=r", domain)
	dkimVal, dkimReady := ReadCleanDKIMRecord(domain)
	if !dkimReady {
		dkimVal = fmt.Sprintf("Click 'Setup Mail Server' or add domain again to auto-generate DKIM key for %s", domain)
	}

	res := MailDomainDNSCheck{
		Domain:        domain,
		MailHostname:  mailHost,
		ServerIP:      serverIP,
		MXExpected:    "10 " + mailHost,
		SPFExpected:   spfExpected,
		DMARCExpected: dmarcExpected,
		DKIMHost:      "default._domainkey." + domain,
		DKIMValue:     dkimVal,
		DKIMReady:     dkimReady,
	}

	if mxs, err := net.LookupMX(domain); err == nil {
		for _, mx := range mxs {
			host := strings.TrimSuffix(strings.ToLower(mx.Host), ".")
			res.MXRecords = append(res.MXRecords, fmt.Sprintf("%d %s", mx.Pref, host))
			if host == strings.ToLower(mailHost) || host == "mail."+domain {
				res.MXVerified = true
			}
		}
	}
	if txts, err := net.LookupTXT(domain); err == nil {
		for _, txt := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=spf1") {
				res.SPFVerified = true
				break
			}
		}
	}
	if txts, err := net.LookupTXT("_dmarc." + domain); err == nil {
		for _, txt := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=dmarc1") {
				res.DMARCVerified = true
				break
			}
		}
	}
	if txts, err := net.LookupTXT("default._domainkey." + domain); err == nil {
		for _, txt := range txts {
			if strings.Contains(txt, "v=DKIM1") && strings.Contains(txt, "p=") {
				res.DKIMVerified = true
				break
			}
		}
	}

	return res
}

// GetMailboxUsageMB returns actual disk usage in MB for a mailbox's Maildir.
func GetMailboxUsageMB(domain, localPart string) float64 {
	if !ValidDomain(domain) || !mailLocalPartRe.MatchString(localPart) {
		return 0
	}
	dir := filepath.Join(MailVHostsRoot, domain, localPart)
	var totalBytes int64
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			totalBytes += info.Size()
		}
		return nil
	})
	return float64(totalBytes) / (1024 * 1024)
}

// --- File helpers ---

func upsertMapEntry(path, key, value string) error {
	existing, _ := os.ReadFile(path)
	lines := strings.Split(string(existing), "\n")
	out := make([]string, 0, len(lines)+1)
	found := false
	keyLower := strings.ToLower(strings.TrimSpace(key))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			out = append(out, line)
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 1 && strings.ToLower(fields[0]) == keyLower {
			out = append(out, fmt.Sprintf("%s %s", key, value))
			found = true
		} else {
			out = append(out, line)
		}
	}
	if !found {
		out = append(out, fmt.Sprintf("%s %s", key, value))
	}
	return os.WriteFile(path, []byte(strings.Join(out, "\n")+"\n"), 0644)
}

func removeMapEntriesMatching(path string, match func(key string) bool) error {
	existing, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(existing), "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			out = append(out, line)
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 1 && match(fields[0]) {
			continue
		}
		out = append(out, line)
	}
	content := strings.Join(out, "\n")
	if content != "" {
		content += "\n"
	}
	return os.WriteFile(path, []byte(content), 0644)
}

func upsertDovecotUser(path, address, entry string) error {
	existing, _ := os.ReadFile(path)
	lines := strings.Split(string(existing), "\n")
	out := make([]string, 0, len(lines)+1)
	prefix := strings.ToLower(address) + ":"
	found := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(trimmed), prefix) {
			out = append(out, entry)
			found = true
		} else {
			out = append(out, line)
		}
	}
	if !found {
		out = append(out, entry)
	}
	return os.WriteFile(path, []byte(strings.Join(out, "\n")+"\n"), 0640)
}

func removeLinesMatching(path string, match func(line string) bool) error {
	existing, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(existing), "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if match(line) {
			continue
		}
		out = append(out, line)
	}
	content := strings.Join(out, "\n")
	if content != "" {
		content += "\n"
	}
	return os.WriteFile(path, []byte(content), 0640)
}

func upsertLinesInFile(path string, required []string, perm os.FileMode) error {
	existing, _ := os.ReadFile(path)
	lines := strings.Split(string(existing), "\n")
	present := map[string]bool{}
	out := make([]string, 0, len(lines)+len(required))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		present[strings.ToLower(trimmed)] = true
		out = append(out, trimmed)
	}
	for _, req := range required {
		r := strings.TrimSpace(req)
		if r == "" || present[strings.ToLower(r)] {
			continue
		}
		present[strings.ToLower(r)] = true
		out = append(out, r)
	}
	return os.WriteFile(path, []byte(strings.Join(out, "\n")+"\n"), perm)
}
