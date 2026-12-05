package services

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/template"
	"time"

	"hoatzingenz-protection/api/models"
)

// ---------------------------------------------------------------------------
// Basics
// ---------------------------------------------------------------------------

var domainRe = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$`)
var identRe = regexp.MustCompile(`^[a-zA-Z0-9_\-]{1,64}$`)
var cronScheduleRe = regexp.MustCompile(`^[0-9*/,\-]+( [0-9*/,\-]+){4}$`)
var nonAlnumRe = regexp.MustCompile(`[^a-zA-Z0-9]`)

// WebRootBase returns the parent directory that holds every site (<base>/<domain>).
func WebRootBase() string {
	if v := os.Getenv("HZ_WEB_ROOT"); v != "" {
		return v
	}
	return "/var/www/html"
}

// ValidDomain validates a hostname used for a site.
func ValidDomain(d string) bool {
	return len(d) > 0 && len(d) <= 253 && !strings.Contains(d, "..") && domainRe.MatchString(d)
}

func SiteRootDir(domain string) string { return filepath.Join(WebRootBase(), domain) }

// SitePublicURL returns the direct website URL, using https only when a real SSL cert exists.
func SitePublicURL(domain string) string {
	if _, err := os.Stat("/etc/letsencrypt/live/" + domain + "/fullchain.pem"); err == nil {
		return "https://" + domain + "/"
	}
	return "http://" + domain + "/"
}

// ValidIdent validates database / user identifiers.
func ValidIdent(s string) bool { return identRe.MatchString(s) }

// RandomString returns a cryptographically random alphanumeric string.
func RandomString(n int) string {
	const chars = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	out := make([]byte, n)
	for i := range out {
		idx, _ := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		out[i] = chars[idx.Int64()]
	}
	return string(out)
}

func runCmd(timeout time.Duration, name string, args ...string) (string, error) {
	return runCmdEnv(timeout, nil, name, args...)
}

func runCmdEnv(timeout time.Duration, extraEnv []string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	out, err := cmd.CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		if s == "" {
			s = err.Error()
		}
		return s, fmt.Errorf("%s %s: %s", name, strings.Join(args, " "), s)
	}
	return s, nil
}

// Live reports whether real system changes can be applied (root + nginx present).
func (v *VHostAutomationEngine) Live() bool {
	return !v.DryRun && os.Geteuid() == 0
}

func (v *VHostAutomationEngine) liveReason() string {
	switch {
	case v.DryRun:
		return "nginx is not installed (" + v.NginxAvailableDir + " not found)"
	case os.Geteuid() != 0:
		return "the panel is not running as root"
	}
	return ""
}

// ---------------------------------------------------------------------------
// System status
// ---------------------------------------------------------------------------

type SystemCheck struct {
	Name      string `json:"name"`
	Installed bool   `json:"installed"`
	Detail    string `json:"detail,omitempty"`
}

type SystemStatus struct {
	Live        bool          `json:"live"`
	Reason      string        `json:"reason,omitempty"`
	WebRoot     string        `json:"web_root"`
	PHPVersions []string      `json:"php_versions"`
	Checks      []SystemCheck `json:"checks"`
}

// InstalledPHPVersions lists PHP versions that have php-fpm installed.
func InstalledPHPVersions() []string {
	matches, _ := filepath.Glob("/etc/php/*/fpm/pool.d")
	var vers []string
	for _, m := range matches {
		vers = append(vers, filepath.Base(filepath.Dir(filepath.Dir(m))))
	}
	sort.Strings(vers)
	return vers
}

func (v *VHostAutomationEngine) Status() SystemStatus {
	st := SystemStatus{Live: v.Live(), Reason: v.liveReason(), WebRoot: WebRootBase(), PHPVersions: InstalledPHPVersions()}
	check := func(name, bin string) {
		p, err := exec.LookPath(bin)
		st.Checks = append(st.Checks, SystemCheck{Name: name, Installed: err == nil, Detail: p})
	}
	check("nginx", "nginx")
	check("mysql/mariadb", "mysql")
	check("certbot", "certbot")
	check("php-fpm", "php")
	st.Checks = append(st.Checks, SystemCheck{Name: "php-fpm pools", Installed: len(st.PHPVersions) > 0, Detail: strings.Join(st.PHPVersions, ", ")})
	return st
}

// ---------------------------------------------------------------------------
// MySQL / MariaDB
// ---------------------------------------------------------------------------

func sqlStr(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `'`, `''`)
}

func (v *VHostAutomationEngine) mysql(query string) (string, error) {
	return runCmd(60*time.Second, "mysql", "-u", "root", "-N", "-B", "-e", query)
}

// MySQLCreate creates a database and a user with full rights on it.
func (v *VHostAutomationEngine) MySQLCreate(name, user, pass string) error {
	if !ValidIdent(name) || !ValidIdent(user) {
		return fmt.Errorf("invalid database or user name (letters, digits, underscore; max 32)")
	}
	if len(pass) < 8 {
		return fmt.Errorf("password must be at least 8 characters")
	}
	if _, err := exec.LookPath("mysql"); err != nil {
		return fmt.Errorf("MariaDB/MySQL client not installed (apt install mariadb-server)")
	}
	q := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci; "+
		"CREATE USER IF NOT EXISTS '%s'@'localhost' IDENTIFIED BY '%s'; "+
		"ALTER USER '%s'@'localhost' IDENTIFIED BY '%s'; "+
		"GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'localhost'; "+
		"CREATE USER IF NOT EXISTS '%s'@'127.0.0.1' IDENTIFIED BY '%s'; "+
		"ALTER USER '%s'@'127.0.0.1' IDENTIFIED BY '%s'; "+
		"GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'127.0.0.1'; FLUSH PRIVILEGES;",
		name, user, sqlStr(pass), user, sqlStr(pass), name, user,
		user, sqlStr(pass), user, sqlStr(pass), name, user)
	_, err := v.mysql(q)
	return err
}

func (v *VHostAutomationEngine) MySQLChangePassword(user, newPass string) error {
	if !ValidIdent(user) {
		return fmt.Errorf("invalid user name")
	}
	if len(newPass) < 6 {
		return fmt.Errorf("password must be at least 6 characters")
	}
	q := fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'localhost' IDENTIFIED BY '%s'; "+
		"ALTER USER '%s'@'localhost' IDENTIFIED BY '%s'; "+
		"ALTER USER IF EXISTS '%s'@'127.0.0.1' IDENTIFIED BY '%s'; "+
		"ALTER USER IF EXISTS '%s'@'%%' IDENTIFIED BY '%s'; "+
		"FLUSH PRIVILEGES;", user, sqlStr(newPass), user, sqlStr(newPass), user, sqlStr(newPass), user, sqlStr(newPass))
	_, err := v.mysql(q)
	return err
}

func (v *VHostAutomationEngine) MySQLDrop(name, user string) error {
	if !ValidIdent(name) || (user != "" && !ValidIdent(user)) {
		return fmt.Errorf("invalid database or user name")
	}
	if !v.Live() {
		return fmt.Errorf("cannot drop database: %s", v.liveReason())
	}
	q := fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;", name)
	if user != "" {
		q += fmt.Sprintf(" DROP USER IF EXISTS '%s'@'localhost';", user)
	}
	q += " FLUSH PRIVILEGES;"
	_, err := v.mysql(q)
	return err
}

// MySQLSizeMB returns the on-disk size of a database in MB.
func (v *VHostAutomationEngine) MySQLSizeMB(name string) float64 {
	if !v.Live() || !ValidIdent(name) {
		return 0
	}
	out, err := v.mysql(fmt.Sprintf("SELECT ROUND(COALESCE(SUM(data_length+index_length),0)/1024/1024,2) FROM information_schema.tables WHERE table_schema='%s';", name))
	if err != nil {
		return 0
	}
	var f float64
	fmt.Sscanf(strings.TrimSpace(out), "%f", &f)
	return f
}

// MySQLDump exports the database as an SQL dump file bytes.
func (v *VHostAutomationEngine) MySQLDump(name string) ([]byte, error) {
	if !ValidIdent(name) {
		return nil, fmt.Errorf("invalid database name")
	}
	_, _ = v.mysql(fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;", name))
	cmd := exec.Command("mysqldump", "-u", "root", name)
	return cmd.CombinedOutput()
}

// MySQLOptimize runs optimization and maintenance on the database tables.
func (v *VHostAutomationEngine) MySQLOptimize(name string) (string, error) {
	if !ValidIdent(name) {
		return "", fmt.Errorf("invalid database name")
	}
	_, _ = v.mysql(fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;", name))
	return runCmd(60*time.Second, "mysqlcheck", "-u", "root", "--optimize", name)
}

// MySQLRestore imports SQL statements into the specified database.
func (v *VHostAutomationEngine) MySQLRestore(name, sqlText string) error {
	if !ValidIdent(name) {
		return fmt.Errorf("invalid database name")
	}
	_, _ = v.mysql(fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;", name))
	cmd := exec.Command("mysql", "-u", "root", name)
	cmd.Stdin = strings.NewReader(sqlText)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("mysql restore error: %s (%v)", string(out), err)
	}
	return nil
}

// MySQLQuery executes an arbitrary SQL query against the target database and returns tab-separated output.
func (v *VHostAutomationEngine) MySQLQuery(name, query string) (string, error) {
	if !ValidIdent(name) {
		return "", fmt.Errorf("invalid database name")
	}
	_, _ = v.mysql(fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;", name))
	return runCmd(30*time.Second, "mysql", "-u", "root", "-B", "-e", query, name)
}

// ---------------------------------------------------------------------------
// WordPress
// ---------------------------------------------------------------------------

// InstallWordPress downloads the latest WordPress release and extracts it into root,
// never overwriting existing files.
func InstallWordPress(root string) error {
	if err := os.MkdirAll(root, 0755); err != nil {
		return err
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Get("https://wordpress.org/latest.tar.gz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download returned %s", resp.Status)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(filepath.ToSlash(hdr.Name), "wordpress/")
		if name == "" || strings.HasPrefix(name, "wordpress") {
			continue
		}
		target := filepath.Join(root, filepath.FromSlash(name))
		if target != root && !strings.HasPrefix(target, root+string(os.PathSeparator)) {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
		case tar.TypeReg:
			if _, err := os.Stat(target); err == nil {
				continue
			}
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY, os.FileMode(hdr.Mode)&0777|0600)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, tr); err != nil {
				f.Close()
				return err
			}
			f.Close()
		}
	}
	return nil
}

func phpEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `'`, `\'`)
}

// WriteWPConfig writes a wp-config.php with real random salts (no-op if it exists).
func WriteWPConfig(root string, site models.Website) error {
	path := filepath.Join(root, "wp-config.php")
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	var salts strings.Builder
	for _, k := range []string{"AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"} {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		fmt.Fprintf(&salts, "define( '%s', '%s' );\n", k, hex.EncodeToString(b))
	}
	host := site.DBHost
	if host == "" {
		host = "localhost"
	}
	content := fmt.Sprintf(`<?php
// WordPress wp-config.php generated by HoatzinGenz for %s
define( 'DB_NAME', '%s' );
define( 'DB_USER', '%s' );
define( 'DB_PASSWORD', '%s' );
define( 'DB_HOST', '%s' );
define( 'DB_CHARSET', 'utf8mb4' );
define( 'DB_COLLATE', '' );

%s
$table_prefix = 'wp_';
define( 'WP_DEBUG', false );
define( 'FS_METHOD', 'direct' );

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}
require_once ABSPATH . 'wp-settings.php';
`, site.DomainName, phpEscape(site.DBName), phpEscape(site.DBUser), phpEscape(site.DBPass), phpEscape(host), salts.String())
	return os.WriteFile(path, []byte(content), 0644)
}

// ---------------------------------------------------------------------------
// Provisioning
// ---------------------------------------------------------------------------

func needsPHP(siteType string) bool {
	switch siteType {
	case "wordpress", "laravel", "php":
		return true
	}
	return false
}

func fpmService(ver string) string { return "php" + ver + "-fpm" }

func vhostFiles(v *VHostAutomationEngine, domain string) (avail, enabled, pool, unit string) {
	return filepath.Join(v.NginxAvailableDir, domain+".conf"),
		filepath.Join(v.NginxEnabledDir, domain+".conf"),
		"", "/etc/systemd/system/hz-site-" + nonAlnumRe.ReplaceAllString(domain, "-") + ".service"
}

// Provision creates everything a site needs on this server. It mutates site
// (document root, generated database credentials) and returns a human readable log.
func (v *VHostAutomationEngine) Provision(site *models.Website) ([]string, error) {
	var steps []string
	logf := func(format string, a ...interface{}) {
		m := fmt.Sprintf(format, a...)
		steps = append(steps, m)
		log.Printf("[PROVISION %s] %s", site.DomainName, m)
	}

	site.DocumentRoot = SiteRootDir(site.DomainName)
	site.PreviewURL = SitePublicURL(site.DomainName)
	if site.PHPVersion == "" {
		site.PHPVersion = "8.3"
	}
	dbEngine := strings.ToLower(strings.TrimSpace(site.DBEngine))
	dbMode := strings.ToLower(strings.TrimSpace(site.DBMode))
	if dbEngine == "" && (site.SiteType == "wordpress" || site.SiteType == "laravel") {
		dbEngine = "mysql"
		site.DBEngine = dbEngine
	}
	if dbMode == "" {
		if dbEngine == "none" {
			dbMode = "none"
		} else {
			dbMode = "new"
		}
		site.DBMode = dbMode
	}
	if site.DBHost == "" {
		site.DBHost = "127.0.0.1"
	}
	if site.DBPort == 0 {
		switch dbEngine {
		case "pgsql", "postgresql", "postgres":
			site.DBPort = 5432
		case "sqlite", "none":
			site.DBPort = 0
		default:
			site.DBPort = 3306
		}
	}

	skipDBProvision := dbMode == "none" || dbEngine == "none"
	dbUserMode := strings.ToLower(strings.TrimSpace(site.DBUserMode))
	if dbUserMode == "" {
		if dbMode == "existing" {
			dbUserMode = "existing"
		} else {
			dbUserMode = "new"
		}
		site.DBUserMode = dbUserMode
	}
	dbUserHost := strings.TrimSpace(site.DBUserHost)
	if dbUserHost == "" {
		dbUserHost = "localhost"
	}
	if dbEngine == "pgsql" || dbEngine == "postgresql" || dbEngine == "postgres" {
		dbUserHost = "localhost"
	}
	site.DBUserHost = dbUserHost

	privSlice, privCanon, privErr := NormalizePrivileges(site.DBPrivileges)
	if privErr != nil {
		privSlice = []string{"ALL PRIVILEGES"}
		privCanon = "ALL PRIVILEGES"
	}
	site.DBPrivileges = privCanon

	if needsPHP(site.SiteType) && site.SiteType != "php" && !skipDBProvision && dbEngine != "sqlite" {
		if dbMode != "existing" && site.DBName == "" {
			site.DBName = "db_" + strings.ReplaceAll(strings.ReplaceAll(site.DomainName, ".", "_"), "-", "_")
			if len(site.DBName) > 32 {
				site.DBName = site.DBName[:32]
			}
		}
		if dbUserMode != "existing" {
			if site.DBUser == "" {
				site.DBUser = site.DBName
				if len(site.DBUser) > 28 {
					site.DBUser = site.DBUser[:28]
				}
				site.DBUser += "_u"
			}
			if site.DBPass == "" {
				site.DBPass = RandomString(24)
			}
		}
	}

	if err := os.MkdirAll(site.DocumentRoot, 0755); err != nil {
		localFallback := filepath.Join("./data/sites", site.DomainName)
		_ = os.MkdirAll(localFallback, 0755)
		site.DocumentRoot = localFallback
	}
	logf("Created site directory %s", site.DocumentRoot)

	AddLocalHostsEntry(site.DomainName)

	provisionSiteDB := func() error {
		if skipDBProvision || (site.SiteType != "wordpress" && site.SiteType != "laravel") {
			return nil
		}
		switch dbEngine {
		case "sqlite":
			if dbMode == "existing" {
				logf("Linked existing SQLite database %s", site.DBName)
				return nil
			}
			dbDir := filepath.Join(site.DocumentRoot, "database")
			_ = os.MkdirAll(dbDir, 0755)
			sqliteFile := filepath.Join(dbDir, "database.sqlite")
			if site.DBName == "" || !strings.Contains(site.DBName, "/") {
				site.DBName = filepath.ToSlash(sqliteFile)
			}
			if _, err := os.Stat(sqliteFile); os.IsNotExist(err) {
				if err := os.WriteFile(sqliteFile, []byte{}, 0664); err != nil {
					return err
				}
			}
			logf("Initialized SQLite database file %s", sqliteFile)
			return nil

		case "pgsql", "postgresql", "postgres":
			if site.DBName == "" {
				return nil
			}
			if dbMode != "existing" {
				if err := v.PostgresCreateDatabaseOnly(site.DBName); err != nil {
					return err
				}
				logf("Created PostgreSQL database %s", site.DBName)
			}
			if site.DBUser != "" {
				if dbUserMode != "existing" {
					if err := v.PostgresCreateUser(site.DBUser, site.DBPass); err != nil {
						return err
					}
					logf("Created PostgreSQL user %s", site.DBUser)
				}
				if err := v.PostgresGrant(site.DBName, site.DBUser, privSlice); err != nil {
					return err
				}
				logf("Granted %s on PostgreSQL DB %s to %s", privCanon, site.DBName, site.DBUser)
			}
			return nil

		default:
			if site.DBName == "" {
				return nil
			}
			if dbMode != "existing" {
				if err := v.MySQLCreateDatabaseOnly(site.DBName); err != nil {
					return err
				}
				logf("Created MySQL/MariaDB database %s", site.DBName)
			}
			if site.DBUser != "" {
				if dbUserMode != "existing" {
					if err := v.MySQLCreateUser(site.DBUser, site.DBPass, dbUserHost); err != nil {
						return err
					}
					logf("Created MySQL/MariaDB user '%s'@'%s'", site.DBUser, dbUserHost)
				}
				if err := v.MySQLGrant(site.DBName, site.DBUser, dbUserHost, privSlice); err != nil {
					return err
				}
				logf("Granted %s on MySQL/MariaDB DB %s to '%s'@'%s'", privCanon, site.DBName, site.DBUser, dbUserHost)
			}
			return nil
		}
	}

	if !skipDBProvision && (site.SiteType == "wordpress" || site.SiteType == "laravel") {
		if err := provisionSiteDB(); err != nil {
			logf("Database setup note: %v", err)
		}
	} else if dbMode == "none" || dbEngine == "none" {
		logf("Database provisioning skipped (No Database mode)")
	}

	switch site.SiteType {
	case "wordpress":
		if strings.TrimSpace(site.GitRepoURL) != "" {
			logf("Git repository configured (%s); skipping WordPress core download in favor of Git deployment", site.GitRepoURL)
			if err := WriteWPConfig(site.DocumentRoot, *site); err != nil {
				logf("Warning writing wp-config.php: %v", err)
			} else {
				logf("Generated wp-config.php with unique cryptographic salts for Git deployment")
			}
			break
		}
		logf("Downloading WordPress core release...")
		if err := InstallWordPress(site.DocumentRoot); err != nil {
			return steps, fmt.Errorf("failed to download/extract WordPress core: %w", err)
		}
		logf("Installed WordPress core files")
		if err := WriteWPConfig(site.DocumentRoot, *site); err != nil {
			logf("Warning writing wp-config.php: %v", err)
		} else {
			logf("Generated wp-config.php with unique cryptographic salts")
		}

	case "laravel":
		logf("Initializing Laravel application environment...")
		if strings.TrimSpace(site.GitRepoURL) != "" {
			logf("Git repository configured (%s); skipping fresh Composer scaffold in favor of Git deployment", site.GitRepoURL)
			envContent := v.GenerateEnvConfig(*site)
			_ = os.WriteFile(filepath.Join(site.DocumentRoot, ".env"), []byte(envContent), 0640)
			logf("Generated Laravel .env configuration for Git deployment")
			break
		}
		composerBin, compErr := exec.LookPath("composer")
		if compErr != nil {
			for _, candidate := range []string{"/usr/local/bin/composer", "/usr/bin/composer"} {
				if _, err := os.Stat(candidate); err == nil {
					composerBin = candidate
					compErr = nil
					break
				}
			}
		}
		if compErr == nil {
			if _, statErr := os.Stat(filepath.Join(site.DocumentRoot, "artisan")); os.IsNotExist(statErr) {
				if out, err := runCmdEnv(4*time.Minute, []string{"COMPOSER_ALLOW_SUPERUSER=1"}, composerBin, "create-project", "--no-interaction", "--prefer-dist", "laravel/laravel", site.DocumentRoot); err == nil {
					logf("Installed Laravel project via Composer")
				} else {
					logf("Composer create-project skipped/failed (%v: %s); creating directory skeleton", err, strings.TrimSpace(out))
				}
			}
		} else {
			logf("Composer not found in PATH; creating Laravel directory skeleton")
		}
		for _, d := range []string{"app", "bootstrap", "bootstrap/cache", "config", "database", "public", "resources", "routes", "storage", "storage/app/public"} {
			_ = os.MkdirAll(filepath.Join(site.DocumentRoot, d), 0755)
		}
		envContent := v.GenerateEnvConfig(*site)
		_ = os.WriteFile(filepath.Join(site.DocumentRoot, ".env"), []byte(envContent), 0640)
		if _, err := os.Stat(filepath.Join(site.DocumentRoot, "public", "index.php")); os.IsNotExist(err) {
			stubPHP := fmt.Sprintf("<?php\nhttp_response_code(200);\nheader('Content-Type: text/plain; charset=utf-8');\necho \"Laravel host %s provisioned. Deploy your Laravel codebase into %s.\\n\";\n", site.DomainName, site.DocumentRoot)
			_ = os.WriteFile(filepath.Join(site.DocumentRoot, "public", "index.php"), []byte(stubPHP), 0644)
		}
		logf("Generated Laravel .env configuration")
		artisanPath := filepath.Join(site.DocumentRoot, "artisan")
		if _, statErr := os.Stat(artisanPath); statErr == nil {
			if phpBin, phpErr := exec.LookPath("php"); phpErr == nil {
				if out, err := runCmd(1*time.Minute, phpBin, artisanPath, "storage:link"); err == nil {
					logf("Created Laravel storage symlink (public/storage -> storage/app/public)")
				} else {
					logf("Laravel storage:link note: %v (%s)", err, strings.TrimSpace(out))
				}
				if !skipDBProvision {
					if out, err := runCmd(2*time.Minute, phpBin, artisanPath, "migrate", "--force"); err == nil {
						logf("Executed Laravel database migrations")
					} else {
						logf("Laravel migrate note: %v (%s)", err, strings.TrimSpace(out))
					}
				}
				_, _ = runCmd(30*time.Second, phpBin, artisanPath, "config:clear")
			}
		}

	case "nodejs":
		if strings.TrimSpace(site.GitRepoURL) != "" {
			logf("Git repository configured (%s); skipping Node.js starter scaffold in favor of Git deployment", site.GitRepoURL)
			break
		}
		logf("Initializing Node.js application core...")
		pkgJSON := fmt.Sprintf(`{
  "name": "%s",
  "version": "1.0.0",
  "main": "app.js",
  "scripts": { "start": "node app.js" }
}`, strings.ReplaceAll(strings.ToLower(site.DomainName), ".", "-"))
		_ = os.WriteFile(filepath.Join(site.DocumentRoot, "package.json"), []byte(pkgJSON), 0644)

		appJS := fmt.Sprintf(`const http = require('http');
const port = process.env.PORT || %d || 3000;
const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end('<h1>🟢 Node.js Host Online - %s</h1><p>Running on port ' + port + '</p>');
});
server.listen(port, () => console.log('Listening on ' + port));
`, site.AppPort, site.DomainName)
		_ = os.WriteFile(filepath.Join(site.DocumentRoot, "app.js"), []byte(appJS), 0644)
		_ = os.MkdirAll(filepath.Join(site.DocumentRoot, "public"), 0755)

		indexHTML := fmt.Sprintf(`<!DOCTYPE html><html><head><title>Node.js - %s</title><style>body{font-family:sans-serif;background:#0f172a;color:#f8fafc;padding:40px;text-align:center;}.card{max-width:600px;margin:auto;background:#1e293b;padding:30px;border-radius:12px;border:1px solid #334155;}</style></head><body><div class="card"><h1 style="color:#22c55e">🟢 Node.js App - %s</h1><p>Application ready on port %d</p></div></body></html>`, site.DomainName, site.DomainName, site.AppPort)
		_ = os.WriteFile(filepath.Join(site.DocumentRoot, "public", "index.html"), []byte(indexHTML), 0644)
		_ = os.WriteFile(filepath.Join(site.DocumentRoot, "index.html"), []byte(indexHTML), 0644)
		logf("Generated Node.js app.js and package.json")

	case "python":
		if strings.TrimSpace(site.GitRepoURL) != "" {
			logf("Git repository configured (%s); skipping Python starter scaffold in favor of Git deployment", site.GitRepoURL)
			break
		}
		logf("Initializing Python Flask WSGI core...")
		appPy := fmt.Sprintf(`from flask import Flask
app = Flask(__name__)
@app.route('/')
def home():
    return "<h1>🐍 Python WSGI Host - %s</h1>"
if __name__ == '__main__':
    app.run(port=%d)
`, site.DomainName, site.AppPort)
		_ = os.WriteFile(filepath.Join(site.DocumentRoot, "app.py"), []byte(appPy), 0644)
		_ = os.WriteFile(filepath.Join(site.DocumentRoot, "requirements.txt"), []byte("Flask==3.0.0\ngunicorn==21.2.0\n"), 0644)
		indexHTML := fmt.Sprintf(`<!DOCTYPE html><html><head><title>Python - %s</title><style>body{font-family:sans-serif;background:#0f172a;color:#f8fafc;padding:40px;text-align:center;}.card{max-width:600px;margin:auto;background:#1e293b;padding:30px;border-radius:12px;border:1px solid #334155;}</style></head><body><div class="card"><h1 style="color:#38bdf8">🐍 Python WSGI Host - %s</h1></div></body></html>`, site.DomainName, site.DomainName)
		_ = os.WriteFile(filepath.Join(site.DocumentRoot, "index.html"), []byte(indexHTML), 0644)
		logf("Generated Python app.py and requirements.txt")

	case "php":
		if strings.TrimSpace(site.GitRepoURL) != "" {
			logf("Git repository configured (%s); skipping PHP starter scaffold in favor of Git deployment", site.GitRepoURL)
			break
		}
		logf("Initializing Generic PHP Info dashboard...")
		indexPHP := fmt.Sprintf(`<?php
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>PHP Engine - %s</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; padding: 40px; display: flex; justify-content: center; }
    .card { max-width: 700px; width: 100%%; background: #1e293b; padding: 30px; border-radius: 12px; border: 1px solid #334155; }
    h1 { color: #8892bf; }
    .info { background: #0f172a; padding: 15px; border-radius: 8px; margin-top: 20px; font-family: monospace; }
  </style>
</head>
<body>
  <div class="card">
    <h1>🐘 PHP Website Host</h1>
    <p>Domain: <strong>%s</strong></p>
    <p>PHP Runtime: <strong>PHP <?php echo phpversion(); ?></strong></p>
    <div class="info">
      <div>Server Time: <?php echo date('Y-m-d H:i:s T'); ?></div>
      <div>Document Root: <?php echo __DIR__; ?></div>
    </div>
  </div>
</body>
</html>`, site.DomainName, site.DomainName)
		_ = os.WriteFile(filepath.Join(site.DocumentRoot, "index.php"), []byte(indexPHP), 0644)
		logf("Generated index.php")

	default:
		if strings.TrimSpace(site.GitRepoURL) != "" {
			logf("Git repository configured (%s); skipping Static HTML starter scaffold in favor of Git deployment", site.GitRepoURL)
			break
		}
		logf("Initializing Static HTML5 website core...")
		indexHTML := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>%s - Production Website</title>
  <style>
    :root { --bg: #0f172a; --card: #1e293b; --accent: #0ea5e9; --text: #f8fafc; --muted: #94a3b8; --border: #334155; }
    body { font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 40px 20px; display: flex; justify-content: center; }
    .container { max-width: 800px; width: 100%%; background: var(--card); border: 1px solid var(--border); border-radius: 16px; padding: 32px; box-shadow: 0 20px 25px -5px rgba(0,0,0,0.5); }
    .header { display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid var(--border); padding-bottom: 20px; margin-bottom: 24px; }
    .logo { font-size: 24px; font-weight: bold; color: var(--accent); display: flex; align-items: center; gap: 10px; }
    .status-badge { background: rgba(34, 197, 94, 0.15); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.3); padding: 6px 12px; border-radius: 20px; font-size: 14px; font-weight: 600; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div class="logo">⚡ %s</div>
      <div class="status-badge">● Active Website</div>
    </div>
    <h2>Production Website Host</h2>
    <p>This website host is provisioned and ready on <strong>HoatzinGenz Protection Suite</strong>.</p>
  </div>
</body>
</html>`, site.DomainName, site.DomainName)
		_ = os.WriteFile(filepath.Join(site.DocumentRoot, "index.html"), []byte(indexHTML), 0644)
		logf("Generated static index.html website")
	}

	if !v.Live() {
		logf("Core website files provisioned at %s. (Nginx/FPM service reload skipped: %s)", site.DocumentRoot, v.liveReason())
		return steps, nil
	}

	fpmPoolDir := ""
	if needsPHP(site.SiteType) {
		fpmPoolDir = filepath.Join("/etc/php", site.PHPVersion, "fpm", "pool.d")
		if _, err := os.Stat(fpmPoolDir); err != nil {
			return steps, fmt.Errorf("PHP %s FPM is not installed", site.PHPVersion)
		}
	}

	if !skipDBProvision && (site.SiteType == "wordpress" || site.SiteType == "laravel") {
		if err := provisionSiteDB(); err != nil {
			return steps, fmt.Errorf("create database: %w", err)
		}
	}

	_, _ = runCmd(2*time.Minute, "chown", "-R", "www-data:www-data", site.DocumentRoot)
	if site.SiteType == "laravel" {
		_, _ = runCmd(1*time.Minute, "chmod", "-R", "775", filepath.Join(site.DocumentRoot, "storage"), filepath.Join(site.DocumentRoot, "bootstrap", "cache"))
	}
	logf("Set ownership www-data:www-data")

	if fpmPoolDir != "" {
		tmpl, _ := template.New("fpm").Parse(fpmPoolTemplate)
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, site); err == nil {
			poolPath := filepath.Join(fpmPoolDir, site.DomainName+".conf")
			if err := os.WriteFile(poolPath, buf.Bytes(), 0644); err == nil {
				_, _ = runCmd(time.Minute, "systemctl", "reload", fpmService(site.PHPVersion))
				logf("Created PHP-FPM pool %s and reloaded %s", poolPath, fpmService(site.PHPVersion))
			}
		}
	}

	vhost := v.GenerateNginxConfig(*site)
	avail := filepath.Join(v.NginxAvailableDir, site.DomainName+".conf")
	enabled := filepath.Join(v.NginxEnabledDir, site.DomainName+".conf")
	if err := os.WriteFile(avail, []byte(vhost), 0644); err == nil {
		_ = os.Remove(enabled)
		_ = os.Symlink(avail, enabled)
		if _, err := runCmd(30*time.Second, "nginx", "-t"); err == nil {
			_, _ = runCmd(30*time.Second, "systemctl", "reload", "nginx")
			logf("Created nginx vhost %s and reloaded nginx", avail)
		}
	}

	if site.SiteType == "wordpress" {
		v.AutoInstallWordPress(site, logf)
	}

	return steps, nil
}

// AutoInstallWordPress executes automated installation of WordPress so it is immediately ready for login
func (v *VHostAutomationEngine) AutoInstallWordPress(site *models.Website, logf func(string, ...interface{})) {
	if site.SiteType != "wordpress" {
		return
	}

	adminUser := strings.TrimSpace(site.AdminUser)
	if adminUser == "" {
		adminUser = "wpadmin"
		site.AdminUser = adminUser
	}
	adminPass := strings.TrimSpace(site.AdminPass)
	if adminPass == "" {
		adminPass = GenerateSecurePassword(16)
		site.AdminPass = adminPass
	}
	adminEmail := strings.TrimSpace(site.AdminEmail)
	if adminEmail == "" {
		adminEmail = "admin@" + site.DomainName
	}
	siteTitle := strings.TrimSpace(site.SiteTitle)
	if siteTitle == "" {
		siteTitle = site.DomainName
	}
	siteURL := "http://" + site.DomainName

	logf("Executing automated WordPress installation with user '%s'...", adminUser)

	wpBin, err := exec.LookPath("wp")
	if err == nil {
		out, err := runCmd(2*time.Minute, wpBin,
			"core", "install",
			"--path="+site.DocumentRoot,
			"--url="+siteURL,
			"--title="+siteTitle,
			"--admin_user="+adminUser,
			"--admin_password="+adminPass,
			"--admin_email="+adminEmail,
			"--skip-email",
			"--allow-root",
		)
		if err == nil || strings.Contains(out, "already installed") {
			// Ensure admin user exists and has specified credentials
			_, errUser := runCmd(30*time.Second, wpBin, "user", "get", adminUser, "--path="+site.DocumentRoot, "--allow-root")
			if errUser != nil {
				_, _ = runCmd(30*time.Second, wpBin, "user", "create", adminUser, adminEmail, "--user_pass="+adminPass, "--role=administrator", "--path="+site.DocumentRoot, "--allow-root")
			} else {
				_, _ = runCmd(30*time.Second, wpBin, "user", "update", adminUser, "--user_pass="+adminPass, "--user_email="+adminEmail, "--path="+site.DocumentRoot, "--allow-root")
			}
			if siteTitle != "" {
				_, _ = runCmd(30*time.Second, wpBin, "option", "update", "blogname", siteTitle, "--path="+site.DocumentRoot, "--allow-root")
			}
			logf("WordPress automated installation complete. Ready for instant login with username '%s'!", adminUser)
			_, _ = runCmd(time.Minute, "chown", "-R", "www-data:www-data", site.DocumentRoot)
			return
		}
	}

	// Fallback via PHP execution of wp_install()
	phpScript := fmt.Sprintf(`<?php
define('WP_INSTALLING', true);
$root = '%s';
if (file_exists($root . '/wp-load.php') && file_exists($root . '/wp-admin/includes/upgrade.php')) {
    require_once $root . '/wp-load.php';
    require_once $root . '/wp-admin/includes/upgrade.php';
    if (!is_blog_installed()) {
        wp_install('%s', '%s', '%s', true, '', '%s');
        update_option('siteurl', '%s');
        update_option('home', '%s');
        echo "WP_INSTALLED_OK";
    }
}
`,
		site.DocumentRoot,
		phpEscape(siteTitle), phpEscape(adminUser), phpEscape(adminEmail), phpEscape(adminPass),
		siteURL, siteURL,
	)

	scriptPath := filepath.Join(site.DocumentRoot, "wp-auto-installer.php")
	if err := os.WriteFile(scriptPath, []byte(phpScript), 0600); err == nil {
		defer os.Remove(scriptPath)
		_, _ = runCmd(2*time.Minute, "php", scriptPath)
		logf("WordPress installed via internal PHP engine with user '%s'!", adminUser)
	}

	_, _ = runCmd(time.Minute, "chown", "-R", "www-data:www-data", site.DocumentRoot)
}

// ResetWPAdminPassword updates the WordPress administrator password via WP-CLI or PHP wp-load.php
// and returns the resolved administrator username.
func ResetWPAdminPassword(docRoot, adminUser, newPass string) (string, error) {
	if strings.TrimSpace(docRoot) == "" {
		return "", fmt.Errorf("website document root is not set")
	}
	if _, err := os.Stat(filepath.Join(docRoot, "wp-load.php")); err != nil {
		return "", fmt.Errorf("WordPress installation not found in %s", docRoot)
	}
	newPass = strings.TrimSpace(newPass)
	if len(newPass) < 8 {
		newPass = GenerateSecurePassword(16)
	}

	// Prefer WP-CLI when installed
	if wpBin, err := exec.LookPath("wp"); err == nil {
		target := strings.TrimSpace(adminUser)
		if target == "" {
			if out, err := runCmd(30*time.Second, wpBin, "user", "list", "--role=administrator", "--field=user_login", "--path="+docRoot, "--allow-root"); err == nil {
				lines := strings.Split(strings.TrimSpace(out), "\n")
				if len(lines) > 0 && strings.TrimSpace(lines[0]) != "" {
					target = strings.TrimSpace(lines[0])
				}
			}
		}
		if target != "" {
			if _, err := runCmd(30*time.Second, wpBin, "user", "update", target, "--user_pass="+newPass, "--path="+docRoot, "--allow-root"); err == nil {
				return target, nil
			}
		}
	}

	// Fallback via PHP using wp-load.php
	phpScript := fmt.Sprintf(`<?php
$root = '%s';
require_once $root . '/wp-load.php';
$target = '%s';
$user = $target !== '' ? get_user_by('login', $target) : false;
if (!$user) {
    $admins = get_users(['role' => 'administrator', 'number' => 1, 'orderby' => 'ID', 'order' => 'ASC']);
    if (!empty($admins)) {
        $user = $admins[0];
    }
}
if (!$user) {
    fwrite(STDERR, "No WordPress administrator user found\n");
    exit(1);
}
wp_set_password('%s', $user->ID);
echo "WP_USER:" . $user->user_login . "\n";
`, phpEscape(docRoot), phpEscape(strings.TrimSpace(adminUser)), phpEscape(newPass))

	scriptPath := filepath.Join(docRoot, fmt.Sprintf(".hz-wp-reset-%d.php", time.Now().UnixNano()))
	if err := os.WriteFile(scriptPath, []byte(phpScript), 0600); err != nil {
		return "", fmt.Errorf("failed to write helper script: %w", err)
	}
	defer os.Remove(scriptPath)

	out, err := runCmd(45*time.Second, "php", scriptPath)
	if err != nil {
		return "", fmt.Errorf("failed to reset WordPress password: %s", strings.TrimSpace(out))
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "WP_USER:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "WP_USER:")), nil
		}
	}
	if strings.TrimSpace(adminUser) != "" {
		return strings.TrimSpace(adminUser), nil
	}
	return "admin", nil
}
func (v *VHostAutomationEngine) Deprovision(site models.Website, removeFiles, dropDB bool) []string {
	var steps []string
	d := site.DomainName
	if !v.Live() {
		return []string{"DRY RUN: nothing removed from the system (" + v.liveReason() + ")"}
	}
	avail, enabled, _, unit := vhostFiles(v, d)
	_ = os.Remove(enabled)
	_ = os.Remove(avail)
	steps = append(steps, "Removed nginx vhost")
	for _, p := range filepath.SplitList(strings.Join(globPools(d), string(os.PathListSeparator))) {
		if p != "" {
			_ = os.Remove(p)
		}
	}
	if _, err := os.Stat(unit); err == nil {
		_, _ = runCmd(30*time.Second, "systemctl", "disable", "--now", filepath.Base(unit))
		_ = os.Remove(unit)
		_, _ = runCmd(30*time.Second, "systemctl", "daemon-reload")
	}
	_ = os.Remove(cronFile(d))
	if _, err := os.Stat("/etc/letsencrypt/live/" + d); err == nil {
		_, _ = runCmd(time.Minute, "certbot", "delete", "--cert-name", d, "--non-interactive")
	}
	if site.PHPVersion != "" {
		_, _ = runCmd(time.Minute, "systemctl", "reload", fpmService(site.PHPVersion))
	}
	_, _ = runCmd(30*time.Second, "systemctl", "reload", "nginx")
	if dropDB && site.DBName != "" {
		if err := v.MySQLDrop(site.DBName, site.DBUser); err == nil {
			steps = append(steps, "Dropped database "+site.DBName)
		}
	}
	if removeFiles && ValidDomain(d) {
		root := SiteRootDir(d)
		if root != WebRootBase() && strings.HasPrefix(root, WebRootBase()+string(os.PathSeparator)) {
			_ = os.RemoveAll(root)
			steps = append(steps, "Deleted "+root)
		}
	}
	return steps
}

func globPools(domain string) []string {
	m, _ := filepath.Glob("/etc/php/*/fpm/pool.d/" + domain + ".conf")
	return m
}

// ---------------------------------------------------------------------------
// SSL (Let's Encrypt via certbot)
// ---------------------------------------------------------------------------

type CertInfo struct {
	Issuer    string `json:"issuer"`
	ExpiresAt string `json:"expires_at"`
	DaysLeft  int    `json:"days_left"`
}

func ReadCertInfo(domain string) (*CertInfo, error) {
	data, err := os.ReadFile("/etc/letsencrypt/live/" + domain + "/fullchain.pem")
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("invalid certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	return &CertInfo{
		Issuer:    cert.Issuer.CommonName,
		ExpiresAt: cert.NotAfter.Format("2006-01-02 15:04:05"),
		DaysLeft:  int(time.Until(cert.NotAfter).Hours() / 24),
	}, nil
}

func (v *VHostAutomationEngine) IssueSSL(domain, email string) (string, error) {
	if !ValidDomain(domain) {
		return "", fmt.Errorf("invalid domain")
	}
	if !v.Live() {
		return "", fmt.Errorf("cannot issue certificate: %s", v.liveReason())
	}
	if _, err := exec.LookPath("certbot"); err != nil {
		return "", fmt.Errorf("certbot is not installed (apt install certbot python3-certbot-nginx)")
	}
	args := []string{"--nginx", "-d", domain, "-d", "www." + domain, "--non-interactive", "--agree-tos", "--redirect"}
	if email != "" {
		args = append(args, "-m", email)
	} else {
		args = append(args, "--register-unsafely-without-email")
	}
	return runCmd(5*time.Minute, "certbot", args...)
}

func (v *VHostAutomationEngine) RenewSSL(domain string) (string, error) {
	if !v.Live() {
		return "", fmt.Errorf("cannot renew: %s", v.liveReason())
	}
	if _, err := exec.LookPath("certbot"); err != nil {
		return "", fmt.Errorf("certbot is not installed")
	}
	return runCmd(5*time.Minute, "certbot", "renew", "--cert-name", domain, "--non-interactive")
}

// ---------------------------------------------------------------------------
// Cron
// ---------------------------------------------------------------------------

func cronFile(domain string) string {
	return "/etc/cron.d/hz_" + nonAlnumRe.ReplaceAllString(domain, "_")
}

func ValidCronSchedule(s string) bool { return cronScheduleRe.MatchString(strings.TrimSpace(s)) }

// WriteCron installs the active jobs of a site into /etc/cron.d.
func (v *VHostAutomationEngine) WriteCron(domain string, jobs []models.CronJob) error {
	if !v.Live() {
		return nil
	}
	var b strings.Builder
	b.WriteString("# Managed by HoatzinGenz for " + domain + "\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n")
	count := 0
	for _, j := range jobs {
		if !j.Active {
			continue
		}
		fmt.Fprintf(&b, "%s www-data %s\n", strings.TrimSpace(j.Schedule), strings.ReplaceAll(strings.ReplaceAll(j.Command, "\r", " "), "\n", " "))
		count++
	}
	if count == 0 {
		_ = os.Remove(cronFile(domain))
		return nil
	}
	return os.WriteFile(cronFile(domain), []byte(b.String()), 0644)
}

// ---------------------------------------------------------------------------
// Services & site actions
// ---------------------------------------------------------------------------

func unitActive(unit string) (bool, bool) {
	out, _ := exec.Command("systemctl", "is-active", unit).Output()
	state := strings.TrimSpace(string(out))
	if state == "active" {
		return true, true
	}
	// installed?
	if o, _ := exec.Command("systemctl", "cat", unit).Output(); len(o) > 0 {
		return false, true
	}
	return false, false
}

func (v *VHostAutomationEngine) managedUnits() []struct{ Label, Unit string } {
	units := []struct{ Label, Unit string }{
		{"Nginx HTTP Server", "nginx"},
		{"MariaDB / MySQL Server", "mariadb"},
		{"MySQL Server", "mysql"},
		{"Redis", "redis-server"},
		{"PostgreSQL", "postgresql"},
		{"Fail2ban", "fail2ban"},
		{"Cron", "cron"},
		{"SSH Server", "ssh"},
	}
	for _, ver := range InstalledPHPVersions() {
		units = append(units, struct{ Label, Unit string }{"PHP-FPM " + ver, fpmService(ver)})
	}
	return units
}

func (v *VHostAutomationEngine) ListServices() []models.SystemService {
	list := []models.SystemService{}
	for _, u := range v.managedUnits() {
		active, installed := unitActive(u.Unit)
		if !installed {
			continue
		}
		s := models.SystemService{Name: u.Label, Engine: u.Unit, Status: "stopped"}
		if active {
			s.Status = "running"
			if out, err := exec.Command("systemctl", "show", "-p", "MemoryCurrent", "--value", u.Unit).Output(); err == nil {
				var b float64
				if _, e := fmt.Sscanf(strings.TrimSpace(string(out)), "%f", &b); e == nil {
					s.MemoryMB = b / 1024 / 1024
				}
			}
			if out, err := exec.Command("systemctl", "show", "-p", "ActiveEnterTimestamp", "--value", u.Unit).Output(); err == nil {
				ts := strings.TrimSpace(string(out))
				if t, e := time.Parse("Mon 2006-01-02 15:04:05 MST", ts); e == nil {
					s.Uptime = time.Since(t).Round(time.Minute).String()
				} else {
					s.Uptime = ts
				}
			}
		}
		list = append(list, s)
	}
	return list
}

func (v *VHostAutomationEngine) ServiceAction(unit, action string) (string, error) {
	if !v.Live() {
		return "", fmt.Errorf("cannot manage services: %s", v.liveReason())
	}
	switch action {
	case "start", "stop", "restart", "reload":
	default:
		return "", fmt.Errorf("unsupported action")
	}
	allowed := false
	for _, u := range v.managedUnits() {
		if u.Unit == unit {
			allowed = true
		}
	}
	if !allowed {
		return "", fmt.Errorf("unknown service")
	}
	return runCmd(time.Minute, "systemctl", action, unit)
}

func (v *VHostAutomationEngine) SiteAction(site models.Website, action string) (string, error) {
	if !v.Live() {
		return "", fmt.Errorf("cannot run '%s': %s", action, v.liveReason())
	}
	switch action {
	case "reload_nginx":
		return runCmd(30*time.Second, "systemctl", "reload", "nginx")
	case "reload_fpm", "restart_fpm":
		verb := "reload"
		if action == "restart_fpm" {
			verb = "restart"
		}
		return runCmd(30*time.Second, "systemctl", verb, fpmService(site.PHPVersion))
	case "purge_cache":
		dir := "/var/cache/nginx/" + site.DomainName
		if _, err := os.Stat(dir); err != nil {
			return "No nginx cache directory for this site; nothing to purge", nil
		}
		if err := os.RemoveAll(dir); err != nil {
			return "", err
		}
		_ = os.MkdirAll(dir, 0755)
		_, _ = runCmd(30*time.Second, "systemctl", "reload", "nginx")
		return "Cache purged", nil
	case "ssl_renew":
		return v.RenewSSL(site.DomainName)
	case "fix_permissions":
		_, err := runCmd(5*time.Minute, "chown", "-R", "www-data:www-data", SiteRootDir(site.DomainName))
		return "Ownership reset to www-data", err
	case "deactivate", "suspend":
		_, enabled, _, unit := vhostFiles(v, site.DomainName)
		_ = os.Remove(enabled)
		if _, err := os.Stat(unit); err == nil {
			_, _ = runCmd(30*time.Second, "systemctl", "stop", filepath.Base(unit))
		}
		if globalSupervisor != nil {
			for _, app := range globalSupervisor.ListApps() {
				if strings.EqualFold(app.Domain, site.DomainName) {
					_ = globalSupervisor.StopApp(app.ID)
				}
			}
		}
		_, _ = runCmd(30*time.Second, "systemctl", "reload", "nginx")
		return "Website / application deactivated successfully", nil
	case "activate", "unsuspend", "resume":
		avail, enabled, _, unit := vhostFiles(v, site.DomainName)
		if _, err := os.Stat(avail); os.IsNotExist(err) {
			cfg := v.GenerateNginxConfig(site)
			_ = os.WriteFile(avail, []byte(cfg), 0644)
		}
		_ = os.Remove(enabled)
		if err := os.Symlink(avail, enabled); err != nil {
			log.Printf("[WARN] Failed to create vhost symlink on activate: %v", err)
		}
		if _, err := os.Stat(unit); err == nil {
			_, _ = runCmd(30*time.Second, "systemctl", "start", filepath.Base(unit))
		}
		if err := exec.Command("nginx", "-t").Run(); err == nil {
			_, _ = runCmd(30*time.Second, "systemctl", "reload", "nginx")
		}
		return "Website / application activated successfully", nil
	}
	return "", fmt.Errorf("unknown action")
}

// TailLog returns the last n lines of a site log.
func TailLog(domain, kind string, n int) (string, error) {
	if !ValidDomain(domain) {
		return "", fmt.Errorf("invalid domain name")
	}
	var path string
	switch kind {
	case "access":
		path = "/var/log/nginx/" + domain + "_access.log"
	case "error":
		path = "/var/log/nginx/" + domain + "_error.log"
	case "fpm":
		m, _ := filepath.Glob("/var/log/php*-fpm.log")
		if len(m) == 0 {
			return "", fmt.Errorf("no php-fpm log found")
		}
		path = m[0]
	default:
		return "", fmt.Errorf("unknown log type")
	}
	if n <= 0 || n > 2000 {
		n = 200
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, _ := f.Stat()
	size := st.Size()
	const maxRead = 512 * 1024
	start := int64(0)
	if size > maxRead {
		start = size - maxRead
	}
	buf := make([]byte, size-start)
	if _, err := f.ReadAt(buf, start); err != nil && err != io.EOF {
		return "", err
	}
	lines := strings.Split(strings.TrimRight(string(buf), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n"), nil
}


func AddLocalHostsEntry(domain string) {
	if !ValidDomain(domain) {
		return
	}
	hostsPath := "/etc/hosts"
	content, err := os.ReadFile(hostsPath)
	if err != nil {
		return
	}
	entry := fmt.Sprintf("127.0.0.1 %s www.%s", domain, domain)
	for _, line := range strings.Split(string(content), "\n") {
		for _, field := range strings.Fields(line) {
			if field == domain {
				return
			}
		}
	}
	newContent := string(content) + "\n" + entry + " # Managed by HoatzinGenz\n"
	_ = os.WriteFile(hostsPath, []byte(newContent), 0644)
}

func runCmdBytes(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// ---------------------------------------------------------------------------
// PostgreSQL Engine
// ---------------------------------------------------------------------------

func (v *VHostAutomationEngine) psql(dbName, query string) (string, error) {
	if dbName == "" {
		dbName = "postgres"
	}
	return runCmd(60*time.Second, "sudo", "-u", "postgres", "psql", "-d", dbName, "-A", "-F", "\t", "-c", query)
}

func (v *VHostAutomationEngine) PostgresCreate(name, user, pass string) error {
	if !ValidIdent(name) || !ValidIdent(user) {
		return fmt.Errorf("invalid database or user name")
	}
	if len(pass) < 8 {
		return fmt.Errorf("password must be at least 8 characters")
	}
	qUser := fmt.Sprintf("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = '%s') THEN CREATE USER \"%s\" WITH PASSWORD '%s'; END IF; END $$;", user, user, sqlStr(pass))
	_, _ = v.psql("postgres", qUser)

	qDb := fmt.Sprintf("CREATE DATABASE \"%s\" OWNER \"%s\";", name, user)
	_, err := v.psql("postgres", qDb)
	if err != nil && !strings.Contains(err.Error(), "already exists") {
		return err
	}

	qGrant := fmt.Sprintf("GRANT ALL PRIVILEGES ON DATABASE \"%s\" TO \"%s\";", name, user)
	_, _ = v.psql("postgres", qGrant)
	return nil
}

func (v *VHostAutomationEngine) PostgresChangePassword(user, newPass string) error {
	if !ValidIdent(user) {
		return fmt.Errorf("invalid user name")
	}
	if len(newPass) < 6 {
		return fmt.Errorf("password must be at least 6 characters")
	}
	q := fmt.Sprintf("ALTER USER \"%s\" WITH PASSWORD '%s';", user, sqlStr(newPass))
	_, err := v.psql("postgres", q)
	return err
}

func (v *VHostAutomationEngine) PostgresDrop(name, user string) error {
	if !ValidIdent(name) {
		return fmt.Errorf("invalid database name")
	}
	_, _ = runCmd(15*time.Second, "sudo", "-u", "postgres", "psql", "-c", fmt.Sprintf("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '%s';", name))
	_, err := v.psql("postgres", fmt.Sprintf("DROP DATABASE IF EXISTS \"%s\";", name))
	if user != "" && ValidIdent(user) {
		_, _ = v.psql("postgres", fmt.Sprintf("DROP USER IF EXISTS \"%s\";", user))
	}
	return err
}

func (v *VHostAutomationEngine) PostgresSizeMB(name string) float64 {
	if !ValidIdent(name) {
		return 0
	}
	out, err := v.psql("postgres", fmt.Sprintf("SELECT ROUND(pg_database_size('%s') / 1024.0 / 1024.0, 2);", name))
	if err != nil {
		return 0
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) >= 2 {
		var f float64
		fmt.Sscanf(strings.TrimSpace(lines[1]), "%f", &f)
		return f
	}
	return 0
}

func (v *VHostAutomationEngine) PostgresDump(name string) ([]byte, error) {
	if !ValidIdent(name) {
		return nil, fmt.Errorf("invalid database name")
	}
	_, _ = v.psql("postgres", fmt.Sprintf("CREATE DATABASE \"%s\";", name))
	return runCmdBytes(60*time.Second, "sudo", "-u", "postgres", "pg_dump", name)
}

func (v *VHostAutomationEngine) PostgresOptimize(name string) (string, error) {
	if !ValidIdent(name) {
		return "", fmt.Errorf("invalid database name")
	}
	_, _ = v.psql("postgres", fmt.Sprintf("CREATE DATABASE \"%s\";", name))
	return v.psql(name, "VACUUM ANALYZE;")
}

func (v *VHostAutomationEngine) PostgresRestore(name, sqlText string) error {
	if !ValidIdent(name) {
		return fmt.Errorf("invalid database name")
	}
	_, _ = v.psql("postgres", fmt.Sprintf("CREATE DATABASE \"%s\";", name))
	cmd := exec.Command("sudo", "-u", "postgres", "psql", "-d", name)
	cmd.Stdin = strings.NewReader(sqlText)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("postgres restore error: %s (%v)", string(out), err)
	}
	return nil
}

func (v *VHostAutomationEngine) PostgresQuery(name, query string) (string, error) {
	if !ValidIdent(name) {
		return "", fmt.Errorf("invalid database name")
	}
	_, _ = v.psql("postgres", fmt.Sprintf("CREATE DATABASE \"%s\";", name))

	qTrim := strings.TrimSpace(query)
	qUpper := strings.ToUpper(qTrim)

	// Translate common MySQL query aliases to PostgreSQL catalog queries
	if qUpper == "SHOW TABLES;" || qUpper == "SHOW TABLES" {
		query = "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public';"
	} else if qUpper == "SHOW DATABASES;" || qUpper == "SHOW DATABASES" {
		query = "SELECT datname FROM pg_database WHERE datistemplate = false;"
	} else if strings.HasPrefix(qUpper, "DESCRIBE ") || strings.HasPrefix(qUpper, "DESC ") {
		parts := strings.Fields(qTrim)
		if len(parts) >= 2 {
			tblName := strings.TrimSuffix(parts[1], ";")
			if !ValidIdent(tblName) {
				return "", fmt.Errorf("invalid table identifier: %q", tblName)
			}
			query = fmt.Sprintf("SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns WHERE table_name = '%s';", tblName)
		}
	}

	return v.psql(name, query)
}


func (v *VHostAutomationEngine) MongoQuery(name, query string) (string, error) {
	if !ValidIdent(name) {
		return "", fmt.Errorf("invalid database name")
	}
	mongoBin := "mongosh"
	if _, err := exec.LookPath("mongosh"); err != nil {
		if _, err2 := exec.LookPath("mongo"); err2 == nil {
			mongoBin = "mongo"
		} else {
			return "", fmt.Errorf("MongoDB CLI (mongosh / mongo) is not installed on the system")
		}
	}
	return runCmd(30*time.Second, mongoBin, name, "--quiet", "--eval", query)
}

func (v *VHostAutomationEngine) RedisQuery(name, query string) (string, error) {
	redisBin, err := exec.LookPath("redis-cli")
	if err != nil {
		return "", fmt.Errorf("redis-cli is not installed on this server (install redis-tools)")
	}
	qTrim := strings.TrimSpace(query)
	if qTrim == "" {
		return "", fmt.Errorf("redis command cannot be empty")
	}
	qUpper := strings.ToUpper(strings.TrimSuffix(qTrim, ";"))
	var args []string
	switch qUpper {
	case "SHOW TABLES", "SHOW TABLE STATUS":
		args = []string{"--raw", "SCAN", "0", "COUNT", "100"}
	default:
		args = append([]string{"--raw"}, strings.Fields(strings.TrimSuffix(qTrim, ";"))...)
	}
	out, err := runCmd(15*time.Second, redisBin, args...)
	if err != nil {
		return "", fmt.Errorf("redis-cli failed: %v (%s)", err, strings.TrimSpace(out))
	}
	return strings.TrimSpace(out), nil
}
