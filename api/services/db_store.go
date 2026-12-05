package services

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"
	"strings"

	"hoatzingenz-protection/api/models"
	_ "modernc.org/sqlite"
)

type DBStore struct {
	db        *sql.DB
	dbDir     string
	mu        sync.RWMutex
	diagSites map[string]bool
}

func NewDBStore(dbPath string) (*DBStore, error) {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create db directory: %w", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite database: %w", err)
	}

	// Set connection pragma for concurrency and safety
	if _, err := db.Exec("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;"); err != nil {
		log.Printf("[WARN] Failed to set WAL pragma: %v", err)
	}

	store := &DBStore{db: db, dbDir: dir, diagSites: make(map[string]bool)}
	if err := store.initTables(); err != nil {
		return nil, fmt.Errorf("failed to initialize db tables: %w", err)
	}

	store.initTeamAccessTable()
	store.seedInitialData()

	return store, nil
}

func (s *DBStore) initTables() error {
	queries := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT UNIQUE NOT NULL,
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'admin',
			two_factor_enabled INTEGER DEFAULT 0,
			two_factor_secret TEXT DEFAULT '',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS websites (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			team_id INTEGER DEFAULT 1,
			domain_name TEXT UNIQUE NOT NULL,
			document_root TEXT NOT NULL,
			php_version TEXT NOT NULL DEFAULT '8.3',
			site_type TEXT NOT NULL DEFAULT 'wordpress',
			app_port INTEGER DEFAULT 0,
			ssl_enabled INTEGER NOT NULL DEFAULT 0,
			ssl_provider TEXT DEFAULT 'letsencrypt',
			ssl_auto_renew INTEGER DEFAULT 1,
			force_https INTEGER DEFAULT 0,
			hsts_enabled INTEGER DEFAULT 0,
			site_title TEXT DEFAULT '',
			admin_user TEXT DEFAULT '',
			admin_pass TEXT DEFAULT '',
			admin_email TEXT DEFAULT '',
			db_name TEXT DEFAULT '',
			db_user TEXT DEFAULT '',
			db_pass TEXT DEFAULT '',
			db_host TEXT DEFAULT 'localhost',
			db_engine TEXT DEFAULT 'mysql',
			deep_diagnostics_enabled INTEGER DEFAULT 0,
			status TEXT NOT NULL DEFAULT 'active',
			tracking_id TEXT NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS kv_settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS security_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			event_type TEXT NOT NULL,
			severity TEXT NOT NULL,
			source TEXT NOT NULL,
			server_id TEXT DEFAULT 'srv_prod_01',
			target_path TEXT NOT NULL,
			payload TEXT,
			is_quarantined INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS server_metrics (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			server_id TEXT NOT NULL,
			cpu_percent REAL NOT NULL,
			ram_percent REAL NOT NULL,
			disk_percent REAL NOT NULL,
			load_1min REAL NOT NULL,
			load_5min REAL NOT NULL,
			load_15min REAL NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS mail_domains (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			team_id INTEGER DEFAULT 1,
			name TEXT UNIQUE NOT NULL,
			status TEXT DEFAULT 'verified',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS mailboxes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			domain_id INTEGER NOT NULL,
			local_part TEXT NOT NULL,
			address TEXT UNIQUE NOT NULL,
			quota_mb INTEGER DEFAULT 2048,
			active INTEGER DEFAULT 1,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS server_databases (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			team_id INTEGER DEFAULT 1,
			name TEXT UNIQUE NOT NULL,
			engine TEXT DEFAULT 'mysql',
			host TEXT DEFAULT '127.0.0.1',
			port INTEGER DEFAULT 3306,
			charset TEXT DEFAULT 'utf8mb4',
			"collate" TEXT DEFAULT 'utf8mb4_unicode_ci',
			username TEXT,
			password TEXT,
			connection_uri TEXT,
			size_mb REAL DEFAULT 0.0,
			status TEXT DEFAULT 'active',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS ftp_accounts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			website_id INTEGER,
			domain_name TEXT NOT NULL,
			username TEXT UNIQUE NOT NULL,
			path TEXT NOT NULL,
			status TEXT DEFAULT 'active',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS api_keys (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			key_hash TEXT UNIQUE NOT NULL,
			prefix TEXT NOT NULL,
			role TEXT DEFAULT 'agent',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
				`CREATE TABLE IF NOT EXISTS user_sessions (
			id TEXT PRIMARY KEY,
			user_id INTEGER DEFAULT 1,
			username TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'admin',
			ip_address TEXT NOT NULL,
			mac_address TEXT NOT NULL,
			user_agent TEXT NOT NULL,
			device_info TEXT NOT NULL,
			location TEXT NOT NULL,
			token_hash TEXT NOT NULL,
			is_active INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			last_active DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS cron_jobs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			website_id INTEGER DEFAULT 0,
			domain_name TEXT NOT NULL,
			schedule TEXT NOT NULL DEFAULT '0 * * * *',
			command TEXT NOT NULL,
			active INTEGER DEFAULT 1,
			last_run TEXT DEFAULT 'Never',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS site_metrics (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			domain TEXT NOT NULL,
			ts INTEGER NOT NULL,
			cpu_percent REAL NOT NULL DEFAULT 0,
			ram_mb REAL NOT NULL DEFAULT 0,
			ram_percent REAL NOT NULL DEFAULT 0,
			processes INTEGER NOT NULL DEFAULT 0,
			req_per_min REAL NOT NULL DEFAULT 0,
			bandwidth_kbps REAL NOT NULL DEFAULT 0,
			disk_mb REAL NOT NULL DEFAULT 0,
			visitors INTEGER NOT NULL DEFAULT 0
		);`,
		`CREATE INDEX IF NOT EXISTS idx_site_metrics_domain_ts ON site_metrics(domain, ts);`,
		`CREATE TABLE IF NOT EXISTS database_users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			team_id INTEGER DEFAULT 1,
			username TEXT NOT NULL,
			password TEXT DEFAULT '',
			engine TEXT NOT NULL DEFAULT 'mysql',
			host TEXT NOT NULL DEFAULT 'localhost',
			status TEXT NOT NULL DEFAULT 'active',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(username, engine, host)
		);`,
		`CREATE TABLE IF NOT EXISTS database_grants (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			database_name TEXT NOT NULL,
			username TEXT NOT NULL,
			engine TEXT NOT NULL DEFAULT 'mysql',
			host TEXT NOT NULL DEFAULT 'localhost',
			privileges TEXT NOT NULL DEFAULT 'ALL PRIVILEGES',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(database_name, username, engine, host)
		);`,
		`CREATE TABLE IF NOT EXISTS team_invitations (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			token_hash TEXT UNIQUE NOT NULL,
			name TEXT NOT NULL DEFAULT '',
			username TEXT NOT NULL DEFAULT '',
			email TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'developer',
			invited_by TEXT NOT NULL DEFAULT 'admin',
			status TEXT NOT NULL DEFAULT 'pending',
			expires_at DATETIME NOT NULL,
			accepted_at DATETIME,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE INDEX IF NOT EXISTS idx_team_invitations_email ON team_invitations(email);`,
		`CREATE TABLE IF NOT EXISTS git_deployments_config (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			website_id INTEGER DEFAULT 0,
			domain_name TEXT UNIQUE NOT NULL,
			repo_url TEXT NOT NULL DEFAULT '',
			branch TEXT NOT NULL DEFAULT 'main',
			subdirectory TEXT DEFAULT '',
			auth_type TEXT NOT NULL DEFAULT 'public',
			access_token TEXT DEFAULT '',
			ssh_public_key TEXT DEFAULT '',
			ssh_key_path TEXT DEFAULT '',
			zero_downtime INTEGER NOT NULL DEFAULT 0,
			keep_releases INTEGER NOT NULL DEFAULT 5,
			auto_deploy INTEGER NOT NULL DEFAULT 0,
			webhook_secret TEXT DEFAULT '',
			run_migrations INTEGER NOT NULL DEFAULT 1,
			run_npm_build INTEGER NOT NULL DEFAULT 0,
			run_optimize INTEGER NOT NULL DEFAULT 1,
			deploy_script TEXT DEFAULT '',
			queue_worker_enabled INTEGER NOT NULL DEFAULT 0,
			queue_connection TEXT DEFAULT 'database',
			queue_name TEXT DEFAULT 'default',
			scheduler_enabled INTEGER NOT NULL DEFAULT 0,
			maintenance_mode INTEGER NOT NULL DEFAULT 0,
			current_release TEXT DEFAULT '',
			last_commit_hash TEXT DEFAULT '',
			last_commit_msg TEXT DEFAULT '',
			last_deploy_at TEXT DEFAULT '',
			last_deploy_status TEXT DEFAULT '',
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS git_deployment_history (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			website_id INTEGER DEFAULT 0,
			domain_name TEXT NOT NULL,
			trigger TEXT NOT NULL DEFAULT 'manual',
			branch TEXT NOT NULL DEFAULT 'main',
			commit_hash TEXT DEFAULT '',
			commit_message TEXT DEFAULT '',
			author TEXT DEFAULT '',
			release_id TEXT DEFAULT '',
			status TEXT NOT NULL DEFAULT 'queued',
			log_output TEXT DEFAULT '',
			duration_ms INTEGER NOT NULL DEFAULT 0,
			started_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			finished_at DATETIME
		);`,
		`CREATE INDEX IF NOT EXISTS idx_git_deploy_history_domain ON git_deployment_history(domain_name, id DESC);`,
	}

	for _, q := range queries {
		if _, err := s.db.Exec(q); err != nil {
			log.Printf("[WARN] Error running table DDL query: %v", err)
		}
	}

	// Idempotent schema migrations for existing SQLite databases
	migrations := []string{
		"ALTER TABLE websites ADD COLUMN deep_diagnostics_enabled INTEGER DEFAULT 0;",
		"ALTER TABLE websites ADD COLUMN db_name TEXT DEFAULT '';",
		"ALTER TABLE websites ADD COLUMN db_user TEXT DEFAULT '';",
		"ALTER TABLE websites ADD COLUMN db_pass TEXT DEFAULT '';",
		"ALTER TABLE websites ADD COLUMN db_host TEXT DEFAULT 'localhost';",
		"ALTER TABLE websites ADD COLUMN db_engine TEXT DEFAULT 'mysql';",
		"ALTER TABLE websites ADD COLUMN force_https INTEGER DEFAULT 0;",
		"ALTER TABLE websites ADD COLUMN hsts_enabled INTEGER DEFAULT 0;",
		"ALTER TABLE websites ADD COLUMN site_title TEXT DEFAULT '';",
		"ALTER TABLE websites ADD COLUMN admin_user TEXT DEFAULT '';",
		"ALTER TABLE websites ADD COLUMN admin_pass TEXT DEFAULT '';",
		"ALTER TABLE websites ADD COLUMN admin_email TEXT DEFAULT '';",
		"ALTER TABLE websites ADD COLUMN app_port INTEGER DEFAULT 0;",
		"ALTER TABLE users ADD COLUMN two_factor_enabled INTEGER DEFAULT 0;",
		"ALTER TABLE users ADD COLUMN two_factor_secret TEXT DEFAULT '';",
		"ALTER TABLE security_events ADD COLUMN username TEXT DEFAULT '';",
		"ALTER TABLE security_events ADD COLUMN ip_address TEXT DEFAULT '';",
		"ALTER TABLE site_metrics ADD COLUMN visitors INTEGER NOT NULL DEFAULT 0;",
	}
	for _, m := range migrations {
		_, _ = s.db.Exec(m)
	}

	return nil
}

func HashAPIKey(key string) string {
	hasher := sha256.New()
	hasher.Write([]byte(key + "_hoatzin_salt_2026"))
	return hex.EncodeToString(hasher.Sum(nil))
}

func (s *DBStore) seedInitialData() {
	var userCount int
	_ = s.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&userCount)
	if userCount == 0 {
		initialPass := strings.TrimSpace(os.Getenv("HZ_ADMIN_PASSWORD"))
		generated := false
		if initialPass == "" {
			initialPass = GenerateSecurePassword(20)
			generated = true
		}
		hash, err := HashPassword(initialPass)
		if err == nil {
			_, _ = s.db.Exec("INSERT INTO users (username, password_hash, role, two_factor_enabled, two_factor_secret) VALUES (?, ?, ?, 0, '')", "admin", hash, "admin")
			if generated && s.dbDir != "" {
				pwFile := filepath.Join(s.dbDir, "initial_admin_password.txt")
				_ = os.WriteFile(pwFile, []byte(initialPass+"\n"), 0600)
				log.Printf("[SECURITY] Generated one-time initial admin password saved to %s (chmod 600). Change it immediately after first sign-in.", pwFile)
			} else {
				log.Printf("[INFO] Initialized master admin user (Username: admin) from HZ_ADMIN_PASSWORD")
			}
		}
	}

	var keyCount int
	_ = s.db.QueryRow("SELECT COUNT(*) FROM api_keys").Scan(&keyCount)
	if keyCount == 0 {
		agentKey := strings.TrimSpace(os.Getenv("HZ_AGENT_API_KEY"))
		generated := false
		if agentKey == "" {
			agentKey = "hz_ak_" + GenerateRandomHex(24)
			generated = true
		}
		keyHash := HashAPIKey(agentKey)
		prefix := agentKey
		if len(prefix) > 12 {
			prefix = prefix[:12]
		}
		_, _ = s.db.Exec("INSERT INTO api_keys (name, key_hash, prefix, role) VALUES (?, ?, ?, ?)", "Host Security Agent Key", keyHash, prefix, "agent")
		if generated && s.dbDir != "" {
			keyFile := filepath.Join(s.dbDir, "agent_api_key.txt")
			_ = os.WriteFile(keyFile, []byte(agentKey+"\n"), 0600)
			log.Printf("[SECURITY] Generated unique agent API key saved to %s (chmod 600).", keyFile)
		}
	}
}

func (s *DBStore) GetSetting(key string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var val string
	err := s.db.QueryRow("SELECT value FROM kv_settings WHERE key = ?", key).Scan(&val)
	if err != nil {
		return "", false
	}
	return val, true
}

func (s *DBStore) SetSetting(key, val string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("INSERT INTO kv_settings (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP", key, val)
	return err
}

func (s *DBStore) CreateUser(username, passwordHash, role string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec("INSERT INTO users (username, password_hash, role, two_factor_enabled, two_factor_secret) VALUES (?, ?, ?, 0, '')", username, passwordHash, role)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *DBStore) UpdateUserRole(username, role string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("UPDATE users SET role = ? WHERE username = ?", role, username)
	return err
}

func (s *DBStore) DeleteUser(username string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("DELETE FROM users WHERE username = ?", username)
	return err
}

func (s *DBStore) GetPrimaryAPIKeyPrefix() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var prefix string
	_ = s.db.QueryRow("SELECT prefix FROM api_keys ORDER BY id DESC LIMIT 1").Scan(&prefix)
	return prefix
}

func (s *DBStore) RotateAgentAPIKey() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	newKey := "hz_ak_" + GenerateRandomHex(24)
	keyHash := HashAPIKey(newKey)
	prefix := newKey[:12]
	_, _ = s.db.Exec("DELETE FROM api_keys WHERE role = 'agent'")
	if _, err := s.db.Exec("INSERT INTO api_keys (name, key_hash, prefix, role) VALUES (?, ?, ?, ?)", "Host Security Agent Key", keyHash, prefix, "agent"); err != nil {
		return "", err
	}
	if s.dbDir != "" {
		_ = os.WriteFile(filepath.Join(s.dbDir, "agent_api_key.txt"), []byte(newKey+"\n"), 0600)
	}
	return newKey, nil
}

// FTP Accounts CRUD
func (s *DBStore) GetFTPAccounts() []models.FTPAccount {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows, err := s.db.Query("SELECT id, COALESCE(website_id, 0), domain_name, username, path, status, created_at FROM ftp_accounts ORDER BY id DESC")
	if err != nil {
		return []models.FTPAccount{}
	}
	defer rows.Close()
	list := make([]models.FTPAccount, 0)
	for rows.Next() {
		var a models.FTPAccount
		var createdAtStr string
		if err := rows.Scan(&a.ID, &a.WebsiteID, &a.DomainName, &a.Username, &a.Path, &a.Status, &createdAtStr); err == nil {
			a.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdAtStr)
			list = append(list, a)
		}
	}
	return list
}

func (s *DBStore) GetFTPAccountByID(id int64) (*models.FTPAccount, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var a models.FTPAccount
	var createdAtStr string
	err := s.db.QueryRow("SELECT id, COALESCE(website_id, 0), domain_name, username, path, status, created_at FROM ftp_accounts WHERE id = ?", id).
		Scan(&a.ID, &a.WebsiteID, &a.DomainName, &a.Username, &a.Path, &a.Status, &createdAtStr)
	if err != nil {
		return nil, err
	}
	a.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdAtStr)
	return &a, nil
}

func (s *DBStore) GetFTPAccountByUsername(username string) (*models.FTPAccount, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var a models.FTPAccount
	var createdAtStr string
	err := s.db.QueryRow("SELECT id, COALESCE(website_id, 0), domain_name, username, path, status, created_at FROM ftp_accounts WHERE username = ?", username).
		Scan(&a.ID, &a.WebsiteID, &a.DomainName, &a.Username, &a.Path, &a.Status, &createdAtStr)
	if err != nil {
		return nil, err
	}
	a.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdAtStr)
	return &a, nil
}

func (s *DBStore) AddFTPAccount(a models.FTPAccount) (models.FTPAccount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a.CreatedAt = time.Now()
	if a.Status == "" {
		a.Status = "active"
	}
	res, err := s.db.Exec("INSERT INTO ftp_accounts (website_id, domain_name, username, path, status) VALUES (?, ?, ?, ?, ?)",
		a.WebsiteID, a.DomainName, a.Username, a.Path, a.Status)
	if err != nil {
		return a, err
	}
	a.ID, _ = res.LastInsertId()
	a.Password = ""
	return a, nil
}

func (s *DBStore) UpdateFTPAccount(a models.FTPAccount) (models.FTPAccount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.Status == "" {
		a.Status = "active"
	}
	var err error
	if a.ID > 0 {
		_, err = s.db.Exec("UPDATE ftp_accounts SET website_id = ?, domain_name = ?, path = ?, status = ? WHERE id = ?",
			a.WebsiteID, a.DomainName, a.Path, a.Status, a.ID)
	} else {
		_, err = s.db.Exec("UPDATE ftp_accounts SET website_id = ?, domain_name = ?, path = ?, status = ? WHERE username = ?",
			a.WebsiteID, a.DomainName, a.Path, a.Status, a.Username)
	}
	a.Password = ""
	return a, err
}

func (s *DBStore) DeleteFTPAccount(username string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("DELETE FROM ftp_accounts WHERE username = ?", username)
	return err
}

func (s *DBStore) DeleteFTPAccountByID(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("DELETE FROM ftp_accounts WHERE id = ?", id)
	return err
}

// GetUsers returns all registered users
func (s *DBStore) GetUsers() []models.User {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.Query("SELECT id, username, role, two_factor_enabled, created_at FROM users ORDER BY id ASC")
	if err != nil {
		return []models.User{}
	}
	defer rows.Close()

	users := make([]models.User, 0)
	for rows.Next() {
		var u models.User
		var twoFA int
		var createdAtStr string
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &twoFA, &createdAtStr); err == nil {
			u.TwoFactorEnabled = (twoFA == 1)
			u.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdAtStr)
			users = append(users, u)
		}
	}
	return users
}

// User & Auth
func (s *DBStore) GetUserByUsername(username string) (*models.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var u models.User
	var createdAtStr string
	var twoFactorEnabledInt int
	err := s.db.QueryRow("SELECT id, username, password_hash, role, COALESCE(two_factor_enabled, 0), COALESCE(two_factor_secret, ''), created_at FROM users WHERE username = ?", username).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &twoFactorEnabledInt, &u.TwoFactorSecret, &createdAtStr)
	if err != nil {
		return nil, err
	}
	u.TwoFactorEnabled = twoFactorEnabledInt == 1
	u.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdAtStr)
	return &u, nil
}

func (s *DBStore) UpdateUserPassword(username, newHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("UPDATE users SET password_hash = ? WHERE username = ?", newHash, username)
	return err
}

func (s *DBStore) UpdateUser2FA(username string, enabled bool, secret string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	enabledInt := 0
	if enabled {
		enabledInt = 1
	}
	_, err := s.db.Exec("UPDATE users SET two_factor_enabled = ?, two_factor_secret = ? WHERE username = ?", enabledInt, secret, username)
	return err
}

func (s *DBStore) VerifyAPIKey(key string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	keyHash := HashAPIKey(key)
	var count int
	s.db.QueryRow("SELECT COUNT(*) FROM api_keys WHERE key_hash = ?", keyHash).Scan(&count)
	return count > 0
}

// Websites CRUD
func (s *DBStore) GetWebsites() []models.Website {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.Query(`SELECT id, team_id, domain_name, document_root, php_version, site_type,
		COALESCE(app_port, 0), ssl_enabled, COALESCE(ssl_provider, 'letsencrypt'), COALESCE(ssl_auto_renew, 1),
		COALESCE(force_https, 0), COALESCE(hsts_enabled, 0), COALESCE(site_title, ''),
		COALESCE(admin_user, ''), COALESCE(admin_pass, ''), COALESCE(admin_email, ''),
		COALESCE(db_name, ''), COALESCE(db_user, ''), COALESCE(db_pass, ''), COALESCE(db_host, 'localhost'), COALESCE(db_engine, 'mysql'),
		COALESCE(deep_diagnostics_enabled, 0), status, tracking_id, created_at
		FROM websites ORDER BY id DESC`)
	if err != nil {
		return []models.Website{}
	}
	defer rows.Close()

	list := make([]models.Website, 0)
	for rows.Next() {
		var w models.Website
		var sslInt, autoRenewInt, forceHTTPSInt, hstsInt, diagInt int
		var createdAtStr string
		if err := rows.Scan(
			&w.ID, &w.TeamID, &w.DomainName, &w.DocumentRoot, &w.PHPVersion, &w.SiteType,
			&w.AppPort, &sslInt, &w.SSLProvider, &autoRenewInt,
			&forceHTTPSInt, &hstsInt, &w.SiteTitle,
			&w.AdminUser, &w.AdminPass, &w.AdminEmail,
			&w.DBName, &w.DBUser, &w.DBPass, &w.DBHost, &w.DBEngine,
			&diagInt, &w.Status, &w.TrackingID, &createdAtStr,
		); err == nil {
			w.SSLEnabled = sslInt == 1
			w.SSLAutoRenew = autoRenewInt == 1
			w.ForceHTTPS = forceHTTPSInt == 1
			w.HSTSEnabled = hstsInt == 1
			w.DeepDiagnosticsEnabled = diagInt == 1
			if s.diagSites != nil {
				if v, ok := s.diagSites[strings.ToLower(w.DomainName)]; ok {
					w.DeepDiagnosticsEnabled = v
				}
			}
			w.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdAtStr)
			if w.PreviewURL == "" {
				w.PreviewURL = SitePublicURL(w.DomainName)
			}
			list = append(list, w)
		}
	}
	return list
}

func (s *DBStore) AddWebsite(w models.Website) models.Website {
	s.mu.Lock()
	defer s.mu.Unlock()

	w.CreatedAt = time.Now()
	if w.TrackingID == "" {
		w.TrackingID = fmt.Sprintf("trk_%d", time.Now().UnixNano())
	}
	boolInt := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}

	res, err := s.db.Exec(`INSERT INTO websites (
		team_id, domain_name, document_root, php_version, site_type, app_port,
		ssl_enabled, ssl_provider, ssl_auto_renew, force_https, hsts_enabled,
		site_title, admin_user, admin_pass, admin_email, db_name, db_user, db_pass, db_host, db_engine,
		deep_diagnostics_enabled, status, tracking_id
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		w.TeamID, w.DomainName, w.DocumentRoot, w.PHPVersion, w.SiteType, w.AppPort,
		boolInt(w.SSLEnabled), w.SSLProvider, boolInt(w.SSLAutoRenew), boolInt(w.ForceHTTPS), boolInt(w.HSTSEnabled),
		w.SiteTitle, w.AdminUser, w.AdminPass, w.AdminEmail, w.DBName, w.DBUser, w.DBPass, w.DBHost, w.DBEngine,
		boolInt(w.DeepDiagnosticsEnabled), w.Status, w.TrackingID)
	if err == nil {
		w.ID, _ = res.LastInsertId()
	}
	return w
}

func (s *DBStore) UpdateWebsiteSSL(domain string, enabled bool, forceHTTPS bool, provider string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	enInt, fhInt := 0, 0
	if enabled {
		enInt = 1
	}
	if forceHTTPS {
		fhInt = 1
	}
	_, err := s.db.Exec("UPDATE websites SET ssl_enabled = ?, force_https = ?, ssl_provider = ? WHERE LOWER(domain_name) = LOWER(?)", enInt, fhInt, provider, domain)
	return err
}


func (s *DBStore) SetWebsiteDeepDiagnostics(domain string, enabled bool) bool {
	s.mu.Lock()
	if s.diagSites == nil {
		s.diagSites = make(map[string]bool)
	}
	s.diagSites[strings.ToLower(domain)] = enabled
	s.mu.Unlock()

	intVal := 0
	if enabled {
		intVal = 1
	}
	_, _ = s.db.Exec("UPDATE websites SET deep_diagnostics_enabled = ? WHERE LOWER(domain_name) = LOWER(?)", intVal, domain)
	return true
}

func (s *DBStore) GetWebsiteDeepDiagnostics(domain string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.diagSites != nil {
		if v, ok := s.diagSites[strings.ToLower(domain)]; ok {
			return v
		}
	}
	var diagInt int
	if err := s.db.QueryRow("SELECT COALESCE(deep_diagnostics_enabled, 0) FROM websites WHERE LOWER(domain_name) = LOWER(?)", domain).Scan(&diagInt); err == nil {
		return diagInt == 1
	}
	return false
}

func (s *DBStore) DeleteWebsite(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	res, err := s.db.Exec("DELETE FROM websites WHERE id = ?", id)
	if err != nil {
		return false
	}
	rowsAffected, _ := res.RowsAffected()
	return rowsAffected > 0
}

func (s *DBStore) GetWebsiteByID(id int64) (*models.Website, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var w models.Website
	var sslInt, autoRenewInt, forceHTTPSInt, hstsInt, diagInt int
	var createdAtStr string
	err := s.db.QueryRow(`SELECT id, team_id, domain_name, document_root, php_version, site_type,
		COALESCE(app_port, 0), ssl_enabled, COALESCE(ssl_provider, 'letsencrypt'), COALESCE(ssl_auto_renew, 1),
		COALESCE(force_https, 0), COALESCE(hsts_enabled, 0), COALESCE(site_title, ''),
		COALESCE(admin_user, ''), COALESCE(admin_pass, ''), COALESCE(admin_email, ''),
		COALESCE(db_name, ''), COALESCE(db_user, ''), COALESCE(db_pass, ''), COALESCE(db_host, 'localhost'), COALESCE(db_engine, 'mysql'),
		COALESCE(deep_diagnostics_enabled, 0), status, tracking_id, created_at
		FROM websites WHERE id = ?`, id).
		Scan(&w.ID, &w.TeamID, &w.DomainName, &w.DocumentRoot, &w.PHPVersion, &w.SiteType,
			&w.AppPort, &sslInt, &w.SSLProvider, &autoRenewInt,
			&forceHTTPSInt, &hstsInt, &w.SiteTitle,
			&w.AdminUser, &w.AdminPass, &w.AdminEmail,
			&w.DBName, &w.DBUser, &w.DBPass, &w.DBHost, &w.DBEngine,
			&diagInt, &w.Status, &w.TrackingID, &createdAtStr)
	if err != nil {
		return nil, err
	}
	w.SSLEnabled = sslInt == 1
	w.SSLAutoRenew = autoRenewInt == 1
	w.ForceHTTPS = forceHTTPSInt == 1
	w.HSTSEnabled = hstsInt == 1
	w.DeepDiagnosticsEnabled = diagInt == 1
	w.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdAtStr)
	return &w, nil
}

func (s *DBStore) GetWebsiteByDomain(domain string) (*models.Website, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var w models.Website
	var sslInt, autoRenewInt, forceHTTPSInt, hstsInt, diagInt int
	var createdAtStr string
	err := s.db.QueryRow(`SELECT id, team_id, domain_name, document_root, php_version, site_type,
		COALESCE(app_port, 0), ssl_enabled, COALESCE(ssl_provider, 'letsencrypt'), COALESCE(ssl_auto_renew, 1),
		COALESCE(force_https, 0), COALESCE(hsts_enabled, 0), COALESCE(site_title, ''),
		COALESCE(admin_user, ''), COALESCE(admin_pass, ''), COALESCE(admin_email, ''),
		COALESCE(db_name, ''), COALESCE(db_user, ''), COALESCE(db_pass, ''), COALESCE(db_host, 'localhost'), COALESCE(db_engine, 'mysql'),
		COALESCE(deep_diagnostics_enabled, 0), status, tracking_id, created_at
		FROM websites WHERE LOWER(domain_name) = LOWER(?)`, domain).
		Scan(&w.ID, &w.TeamID, &w.DomainName, &w.DocumentRoot, &w.PHPVersion, &w.SiteType,
			&w.AppPort, &sslInt, &w.SSLProvider, &autoRenewInt,
			&forceHTTPSInt, &hstsInt, &w.SiteTitle,
			&w.AdminUser, &w.AdminPass, &w.AdminEmail,
			&w.DBName, &w.DBUser, &w.DBPass, &w.DBHost, &w.DBEngine,
			&diagInt, &w.Status, &w.TrackingID, &createdAtStr)
	if err != nil {
		return nil, err
	}
	w.SSLEnabled = sslInt == 1
	w.SSLAutoRenew = autoRenewInt == 1
	w.ForceHTTPS = forceHTTPSInt == 1
	w.HSTSEnabled = hstsInt == 1
	w.DeepDiagnosticsEnabled = diagInt == 1
	w.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdAtStr)
	return &w, nil
}

func (s *DBStore) UpdateWebsiteStatus(domain string, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, err := s.db.Exec("UPDATE websites SET status = ? WHERE LOWER(domain_name) = LOWER(?)", status, domain)
	return err
}

func (s *DBStore) UpdateWebsiteAdminCredentials(domain, adminUser, adminPass string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, err := s.db.Exec("UPDATE websites SET admin_user = ?, admin_pass = ? WHERE LOWER(domain_name) = LOWER(?)", adminUser, adminPass, domain)
	return err
}

// Security Events
func (s *DBStore) RecordSecurityEvent(e models.SecurityEvent) models.SecurityEvent {
	s.mu.Lock()
	defer s.mu.Unlock()

	e.CreatedAt = time.Now()
	e.Payload = RedactSecrets(e.Payload)

	quarantinedInt := 0
	if e.IsQuarantined {
		quarantinedInt = 1
	}

	res, err := s.db.Exec("INSERT INTO security_events (event_type, severity, source, server_id, target_path, payload, is_quarantined) VALUES (?, ?, ?, ?, ?, ?, ?)",
		e.EventType, e.Severity, e.Source, e.ServerID, e.TargetPath, e.Payload, quarantinedInt)
	if err == nil {
		e.ID, _ = res.LastInsertId()
	}
	return e
}

func (s *DBStore) GetSecurityEvents() []models.SecurityEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.Query("SELECT id, event_type, severity, source, server_id, target_path, payload, is_quarantined, created_at FROM security_events ORDER BY id DESC LIMIT 100")
	if err != nil {
		return []models.SecurityEvent{}
	}
	defer rows.Close()

	list := make([]models.SecurityEvent, 0)
	for rows.Next() {
		var e models.SecurityEvent
		var qInt int
		var createdAtStr string
		if err := rows.Scan(&e.ID, &e.EventType, &e.Severity, &e.Source, &e.ServerID, &e.TargetPath, &e.Payload, &qInt, &createdAtStr); err == nil {
			e.IsQuarantined = qInt == 1
			e.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdAtStr)
			list = append(list, e)
		}
	}
	return list
}

// Metrics
func (s *DBStore) RecordMetric(m models.ServerMetric) models.ServerMetric {
	s.mu.Lock()
	defer s.mu.Unlock()

	m.CreatedAt = time.Now()
	res, err := s.db.Exec("INSERT INTO server_metrics (server_id, cpu_percent, ram_percent, disk_percent, load_1min, load_5min, load_15min) VALUES (?, ?, ?, ?, ?, ?, ?)",
		m.ServerID, m.CPUPercent, m.RAMPercent, m.DiskPercent, m.Load1Min, m.Load5Min, m.Load15Min)
	if err == nil {
		m.ID, _ = res.LastInsertId()
	}
	return m
}

func (s *DBStore) GetLatestMetric() *models.ServerMetric {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var m models.ServerMetric
	var createdAtStr string
	err := s.db.QueryRow("SELECT id, server_id, cpu_percent, ram_percent, disk_percent, load_1min, load_5min, load_15min, created_at FROM server_metrics ORDER BY id DESC LIMIT 1").
		Scan(&m.ID, &m.ServerID, &m.CPUPercent, &m.RAMPercent, &m.DiskPercent, &m.Load1Min, &m.Load5Min, &m.Load15Min, &createdAtStr)
	if err != nil {
		return nil
	}
	m.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdAtStr)
	return &m
}

func (s *DBStore) GetMetricsHistory() []models.ServerMetric {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.Query("SELECT id, server_id, cpu_percent, ram_percent, disk_percent, load_1min, load_5min, load_15min, created_at FROM server_metrics ORDER BY id DESC LIMIT 50")
	if err != nil {
		return []models.ServerMetric{}
	}
	defer rows.Close()

	list := make([]models.ServerMetric, 0)
	for rows.Next() {
		var m models.ServerMetric
		var createdAtStr string
		if err := rows.Scan(&m.ID, &m.ServerID, &m.CPUPercent, &m.RAMPercent, &m.DiskPercent, &m.Load1Min, &m.Load5Min, &m.Load15Min, &createdAtStr); err == nil {
			m.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdAtStr)
			list = append(list, m)
		}
	}
	return list
}

// HostMetricAverages holds rolling 1h and 24h host CPU & RAM averages from server_metrics.
type HostMetricAverages struct {
	CPUAvg1h   float64
	RAMAvg1h   float64
	Samples1h  int
	CPUAvg24h  float64
	CPUPeak24h float64
	RAMAvg24h  float64
	RAMPeak24h float64
	Samples24h int
}

// GetHostMetricAverages computes rolling 1-hour and 24-hour CPU and RAM averages from server_metrics.
func (s *DBStore) GetHostMetricAverages() HostMetricAverages {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var out HostMetricAverages
	_ = s.db.QueryRow(`
		SELECT COALESCE(AVG(cpu_percent), 0), COALESCE(AVG(ram_percent), 0), COUNT(*)
		FROM server_metrics
		WHERE created_at >= datetime('now', '-1 hour')
	`).Scan(&out.CPUAvg1h, &out.RAMAvg1h, &out.Samples1h)

	_ = s.db.QueryRow(`
		SELECT COALESCE(AVG(cpu_percent), 0), COALESCE(MAX(cpu_percent), 0),
		       COALESCE(AVG(ram_percent), 0), COALESCE(MAX(ram_percent), 0), COUNT(*)
		FROM server_metrics
		WHERE created_at >= datetime('now', '-24 hours')
	`).Scan(&out.CPUAvg24h, &out.CPUPeak24h, &out.RAMAvg24h, &out.RAMPeak24h, &out.Samples24h)

	out.CPUAvg1h = math.Round(out.CPUAvg1h*10) / 10
	out.RAMAvg1h = math.Round(out.RAMAvg1h*10) / 10
	out.CPUAvg24h = math.Round(out.CPUAvg24h*10) / 10
	out.CPUPeak24h = math.Round(out.CPUPeak24h*10) / 10
	out.RAMAvg24h = math.Round(out.RAMAvg24h*10) / 10
	out.RAMPeak24h = math.Round(out.RAMPeak24h*10) / 10
	return out
}

// Mail & Databases CRUD
func (s *DBStore) GetDatabases() []models.ServerDatabase {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.Query("SELECT id, team_id, name, engine, host, port, charset, \"collate\", username, password, connection_uri, size_mb, status FROM server_databases")
	if err != nil {
		// Fallback query if older schema
		rowsOld, errOld := s.db.Query("SELECT id, team_id, name, charset, \"collate\", driver, size_mb FROM server_databases")
		if errOld != nil {
			return []models.ServerDatabase{}
		}
		defer rowsOld.Close()
		list := make([]models.ServerDatabase, 0)
		for rowsOld.Next() {
			var db models.ServerDatabase
			if err := rowsOld.Scan(&db.ID, &db.TeamID, &db.Name, &db.Charset, &db.Collate, &db.Engine, &db.SizeMB); err == nil {
				if db.Engine == "" {
					db.Engine = "mysql"
				}
				db.Host = "127.0.0.1"
				db.Port = 3306
				db.ConnectionURI = fmt.Sprintf("mysql://root@127.0.0.1:3306/%s", db.Name)
				db.Status = "active"
				list = append(list, db)
			}
		}
		return list
	}
	defer rows.Close()

	list := make([]models.ServerDatabase, 0)
	for rows.Next() {
		var db models.ServerDatabase
		if err := rows.Scan(&db.ID, &db.TeamID, &db.Name, &db.Engine, &db.Host, &db.Port, &db.Charset, &db.Collate, &db.Username, &db.Password, &db.ConnectionURI, &db.SizeMB, &db.Status); err == nil {
			list = append(list, db)
		}
	}
	return list
}

func (s *DBStore) AddDatabase(db models.ServerDatabase) models.ServerDatabase {
	s.mu.Lock()
	defer s.mu.Unlock()

	db.CreatedAt = time.Now()
	if db.Engine == "" {
		db.Engine = "mysql"
	}
	if db.Host == "" {
		db.Host = "127.0.0.1"
	}
	if db.Port == 0 {
		switch db.Engine {
		case "postgresql":
			db.Port = 5432
		case "mongodb":
			db.Port = 27017
		case "redis":
			db.Port = 6379
		default:
			db.Port = 3306
		}
	}
	if db.ConnectionURI == "" {
		switch db.Engine {
		case "postgresql":
			db.ConnectionURI = fmt.Sprintf("postgresql://%s:%s@%s:%d/%s", db.Username, db.Password, db.Host, db.Port, db.Name)
		case "mongodb":
			db.ConnectionURI = fmt.Sprintf("mongodb://%s:%s@%s:%d/%s", db.Username, db.Password, db.Host, db.Port, db.Name)
		case "redis":
			db.ConnectionURI = fmt.Sprintf("redis://:%s@%s:%d/0", db.Password, db.Host, db.Port)
		case "sqlite":
			db.ConnectionURI = fmt.Sprintf("file:///var/www/html/db/%s.sqlite", db.Name)
		default:
			db.ConnectionURI = fmt.Sprintf("mysql://%s:%s@%s:%d/%s", db.Username, db.Password, db.Host, db.Port, db.Name)
		}
	}
	db.Status = "active"

	res, err := s.db.Exec("INSERT INTO server_databases (team_id, name, engine, host, port, charset, \"collate\", username, password, connection_uri, size_mb, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		db.TeamID, db.Name, db.Engine, db.Host, db.Port, db.Charset, db.Collate, db.Username, db.Password, db.ConnectionURI, db.SizeMB, db.Status)
	if err == nil {
		db.ID, _ = res.LastInsertId()
	}
	return db
}

func (s *DBStore) DeleteDatabase(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	res, err := s.db.Exec("DELETE FROM server_databases WHERE id = ?", id)
	if err != nil {
		return false
	}
	rowsAffected, _ := res.RowsAffected()
	return rowsAffected > 0
}

func (s *DBStore) GetDatabaseByID(id int64) (*models.ServerDatabase, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var db models.ServerDatabase
	err := s.db.QueryRow("SELECT id, team_id, name, engine, host, port, charset, \"collate\", username, password, connection_uri, size_mb, status FROM server_databases WHERE id = ?", id).
		Scan(&db.ID, &db.TeamID, &db.Name, &db.Engine, &db.Host, &db.Port, &db.Charset, &db.Collate, &db.Username, &db.Password, &db.ConnectionURI, &db.SizeMB, &db.Status)
	if err != nil {
		return nil, err
	}
	return &db, nil
}

func (s *DBStore) GetDatabaseByName(name string) (*models.ServerDatabase, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var db models.ServerDatabase
	err := s.db.QueryRow("SELECT id, team_id, name, engine, host, port, charset, \"collate\", username, password, connection_uri, size_mb, status FROM server_databases WHERE LOWER(name) = LOWER(?)", name).
		Scan(&db.ID, &db.TeamID, &db.Name, &db.Engine, &db.Host, &db.Port, &db.Charset, &db.Collate, &db.Username, &db.Password, &db.ConnectionURI, &db.SizeMB, &db.Status)
	if err != nil {
		return nil, err
	}
	return &db, nil
}

func (s *DBStore) UpdateDatabasePassword(name, newPassword, newURI string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("UPDATE server_databases SET password = ?, connection_uri = ? WHERE LOWER(name) = LOWER(?)", newPassword, newURI, name)
	return err
}

func (s *DBStore) UpdateDatabaseSize(name string, sizeMB float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec("UPDATE server_databases SET size_mb = ? WHERE name = ?", sizeMB, name)
}

// Cron Jobs
func (s *DBStore) GetCronJobs(domain string) []models.CronJob {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var rows *sql.Rows
	var err error
	if domain != "" {
		rows, err = s.db.Query("SELECT id, website_id, domain_name, schedule, command, active, last_run, created_at FROM cron_jobs WHERE domain_name = ? ORDER BY id DESC", domain)
	} else {
		rows, err = s.db.Query("SELECT id, website_id, domain_name, schedule, command, active, last_run, created_at FROM cron_jobs ORDER BY id DESC")
	}
	if err != nil {
		return []models.CronJob{}
	}
	defer rows.Close()

	list := make([]models.CronJob, 0)
	for rows.Next() {
		var c models.CronJob
		var activeInt int
		var createdAtStr string
		if err := rows.Scan(&c.ID, &c.WebsiteID, &c.DomainName, &c.Schedule, &c.Command, &activeInt, &c.LastRun, &createdAtStr); err == nil {
			c.Active = activeInt == 1
			c.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdAtStr)
			list = append(list, c)
		}
	}
	return list
}

func (s *DBStore) AddCronJob(c models.CronJob) models.CronJob {
	s.mu.Lock()
	defer s.mu.Unlock()

	c.CreatedAt = time.Now()
	activeInt := 0
	if c.Active {
		activeInt = 1
	}
	res, err := s.db.Exec("INSERT INTO cron_jobs (website_id, domain_name, schedule, command, active, last_run) VALUES (?, ?, ?, ?, ?, ?)",
		c.WebsiteID, c.DomainName, c.Schedule, c.Command, activeInt, c.LastRun)
	if err == nil {
		c.ID, _ = res.LastInsertId()
	}
	return c
}

func (s *DBStore) DeleteCronJob(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	res, err := s.db.Exec("DELETE FROM cron_jobs WHERE id = ?", id)
	if err != nil {
		return false
	}
	rowsAffected, _ := res.RowsAffected()
	return rowsAffected > 0
}

func (s *DBStore) GetMailDomains() []models.MailDomain {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.Query("SELECT id, team_id, name, status, created_at FROM mail_domains")
	if err != nil {
		return []models.MailDomain{}
	}
	defer rows.Close()

	list := make([]models.MailDomain, 0)
	for rows.Next() {
		var m models.MailDomain
		var createdAtStr string
		if err := rows.Scan(&m.ID, &m.TeamID, &m.Name, &m.Status, &createdAtStr); err == nil {
			m.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdAtStr)
			list = append(list, m)
		}
	}
	return list
}

func (s *DBStore) GetMailboxes() []models.Mailbox {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.Query("SELECT id, domain_id, local_part, address, quota_mb, active, created_at FROM mailboxes")
	if err != nil {
		return []models.Mailbox{}
	}
	defer rows.Close()

	list := make([]models.Mailbox, 0)
	for rows.Next() {
		var mb models.Mailbox
		var activeInt int
		var createdAtStr string
		if err := rows.Scan(&mb.ID, &mb.DomainID, &mb.LocalPart, &mb.Address, &mb.QuotaMB, &activeInt, &createdAtStr); err == nil {
			mb.Active = activeInt == 1
			mb.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdAtStr)
			list = append(list, mb)
		}
	}
	return list
}

func (s *DBStore) AddMailDomain(name string) (*models.MailDomain, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	res, err := s.db.Exec("INSERT INTO mail_domains (team_id, name, status, created_at) VALUES (1, ?, 'verified', DATETIME('now'))", name)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &models.MailDomain{
		ID:        id,
		TeamID:    1,
		Name:      name,
		Status:    "verified",
		CreatedAt: time.Now(),
	}, nil
}

func (s *DBStore) DeleteMailDomain(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, _ = s.db.Exec("DELETE FROM mailboxes WHERE domain_id = ?", id)
	_, err := s.db.Exec("DELETE FROM mail_domains WHERE id = ?", id)
	return err
}

func (s *DBStore) AddMailbox(domainID int64, localPart, address string, quotaMB int64) (*models.Mailbox, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	res, err := s.db.Exec("INSERT INTO mailboxes (domain_id, local_part, address, quota_mb, active, created_at) VALUES (?, ?, ?, ?, 1, DATETIME('now'))", domainID, localPart, address, quotaMB)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &models.Mailbox{
		ID:        id,
		DomainID:  domainID,
		LocalPart: localPart,
		Address:   address,
		QuotaMB:   quotaMB,
		Active:    true,
		CreatedAt: time.Now(),
	}, nil
}

func (s *DBStore) DeleteMailbox(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, err := s.db.Exec("DELETE FROM mailboxes WHERE id = ?", id)
	return err
}

func (s *DBStore) Close() error {
	return s.db.Close()
}


// ---------------------------------------------------------------------------
// User Sessions Management (Superadmin & Hardware Tracking)
// ---------------------------------------------------------------------------

// CreateSession inserts or updates an active user session
func (s *DBStore) CreateSession(sess models.UserSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	query := `INSERT OR REPLACE INTO user_sessions (
		id, user_id, username, role, ip_address, mac_address, user_agent, device_info, location, token_hash, is_active, created_at, last_active
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.db.Exec(query,
		sess.ID, sess.UserID, sess.Username, sess.Role, sess.IPAddress, sess.MACAddress,
		sess.UserAgent, sess.DeviceInfo, sess.Location, sess.TokenHash, 1, sess.CreatedAt, sess.CreatedAt,
	)
	return err
}

// GetActiveSessions returns all active sessions (is_active = 1) ordered by last_active DESC
func (s *DBStore) GetActiveSessions() []models.UserSession {
	s.mu.RLock()
	defer s.mu.RUnlock()
	query := `SELECT id, user_id, username, role, ip_address, mac_address, user_agent, device_info, location, token_hash, is_active, created_at, last_active
	          FROM user_sessions WHERE is_active = 1 ORDER BY last_active DESC`
	rows, err := s.db.Query(query)
	if err != nil {
		return []models.UserSession{}
	}
	defer rows.Close()

	sessions := make([]models.UserSession, 0)
	for rows.Next() {
		var sess models.UserSession
		var lastActiveTime time.Time
		var createdAtTime time.Time
		var isAct int
		if err := rows.Scan(
			&sess.ID, &sess.UserID, &sess.Username, &sess.Role, &sess.IPAddress, &sess.MACAddress,
			&sess.UserAgent, &sess.DeviceInfo, &sess.Location, &sess.TokenHash, &isAct,
			&createdAtTime, &lastActiveTime,
		); err == nil {
			sess.IsActive = (isAct == 1)
			sess.CreatedAt = createdAtTime
			sess.LastActive = FormatRelativeTime(lastActiveTime)
			sessions = append(sessions, sess)
		}
	}
	return sessions
}

// GetUserSessions returns all active sessions for a specific user
func (s *DBStore) GetUserSessions(username string) []models.UserSession {
	s.mu.RLock()
	defer s.mu.RUnlock()
	query := `SELECT id, user_id, username, role, ip_address, mac_address, user_agent, device_info, location, token_hash, is_active, created_at, last_active
	          FROM user_sessions WHERE username = ? AND is_active = 1 ORDER BY last_active DESC`
	rows, err := s.db.Query(query, username)
	if err != nil {
		return []models.UserSession{}
	}
	defer rows.Close()

	sessions := make([]models.UserSession, 0)
	for rows.Next() {
		var sess models.UserSession
		var lastActiveTime time.Time
		var createdAtTime time.Time
		var isAct int
		if err := rows.Scan(
			&sess.ID, &sess.UserID, &sess.Username, &sess.Role, &sess.IPAddress, &sess.MACAddress,
			&sess.UserAgent, &sess.DeviceInfo, &sess.Location, &sess.TokenHash, &isAct,
			&createdAtTime, &lastActiveTime,
		); err == nil {
			sess.IsActive = (isAct == 1)
			sess.CreatedAt = createdAtTime
			sess.LastActive = FormatRelativeTime(lastActiveTime)
			sessions = append(sessions, sess)
		}
	}
	return sessions
}

// TouchSession updates the last_active timestamp for a token hash
func (s *DBStore) TouchSession(tokenHash string) {
	if tokenHash == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec(`UPDATE user_sessions SET last_active = CURRENT_TIMESTAMP WHERE token_hash = ? AND is_active = 1`, tokenHash)
}

// RevokeSession terminates a session by ID
func (s *DBStore) RevokeSession(sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE user_sessions SET is_active = 0 WHERE id = ?`, sessionID)
	return err
}

// RevokeSessionByTokenHash terminates a session by token hash (used on logout)
func (s *DBStore) RevokeSessionByTokenHash(tokenHash string) error {
	if tokenHash == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE user_sessions SET is_active = 0 WHERE token_hash = ?`, tokenHash)
	return err
}

// RevokeAllUserSessionsExcept terminates all active sessions for a user except the specified one
func (s *DBStore) RevokeAllUserSessionsExcept(username string, exceptID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE user_sessions SET is_active = 0 WHERE username = ? AND id != ?`, username, exceptID)
	return err
}

// RevokeAllUserSessionsExceptToken terminates all active sessions for a user except the specified token hash
func (s *DBStore) RevokeAllUserSessionsExceptToken(username string, exceptTokenHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE user_sessions SET is_active = 0 WHERE username = ? AND token_hash != ?`, username, exceptTokenHash)
	return err
}

// IsSessionRevoked checks if a token hash corresponds to a revoked/inactive session
func (s *DBStore) IsSessionRevoked(tokenHash string) bool {
	if tokenHash == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var isActive int
	err := s.db.QueryRow(`SELECT is_active FROM user_sessions WHERE token_hash = ?`, tokenHash).Scan(&isActive)
	if err != nil {
		return false
	}
	return isActive == 0
}

// RevokeAllSessionsExceptToken terminates all active sessions except the specified token hash
func (s *DBStore) RevokeAllSessionsExceptToken(tokenHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("UPDATE user_sessions SET is_active = 0 WHERE token_hash != ?", tokenHash)
	return err
}
