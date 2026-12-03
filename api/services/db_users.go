package services

import (
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"hoatzingenz-protection/api/models"
)

var dbHostRe = regexp.MustCompile(`^(%|localhost|[a-zA-Z0-9.\-_%]{1,128})$`)

var allowedMySQLPrivileges = map[string]bool{
	"ALL PRIVILEGES":          true,
	"ALL":                     true,
	"SELECT":                  true,
	"INSERT":                  true,
	"UPDATE":                  true,
	"DELETE":                  true,
	"CREATE":                  true,
	"DROP":                    true,
	"ALTER":                   true,
	"INDEX":                   true,
	"REFERENCES":              true,
	"CREATE TEMPORARY TABLES": true,
	"LOCK TABLES":             true,
	"EXECUTE":                 true,
	"CREATE VIEW":             true,
	"SHOW VIEW":               true,
	"TRIGGER":                 true,
}

// ValidDBHost checks that a MySQL/PostgreSQL host specification is safe.
func ValidDBHost(host string) bool {
	return dbHostRe.MatchString(strings.TrimSpace(host))
}

// NormalizeDBEngine normalizes engine strings to canonical form.
func NormalizeDBEngine(engine string) string {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "pgsql", "postgres", "postgresql":
		return "postgresql"
	case "mariadb":
		return "mariadb"
	case "sqlite":
		return "sqlite"
	case "mongodb", "mongo":
		return "mongodb"
	case "redis":
		return "redis"
	default:
		return "mysql"
	}
}

// NormalizePrivileges validates and canonicalizes privilege presets or comma-separated privileges.
func NormalizePrivileges(raw string) ([]string, string, error) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	switch s {
	case "", "ALL", "ALL PRIVILEGES", "FULL":
		return []string{"ALL PRIVILEGES"}, "ALL PRIVILEGES", nil
	case "READ_ONLY", "READONLY", "READ":
		return []string{"SELECT"}, "SELECT", nil
	case "READ_WRITE", "READWRITE", "RW":
		privs := []string{"SELECT", "INSERT", "UPDATE", "DELETE"}
		return privs, strings.Join(privs, ", "), nil
	case "APP", "APP_STANDARD":
		privs := []string{"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "INDEX", "ALTER", "CREATE TEMPORARY TABLES", "LOCK TABLES"}
		return privs, strings.Join(privs, ", "), nil
	}

	parts := strings.Split(s, ",")
	seen := make(map[string]bool)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if p == "ALL" {
			p = "ALL PRIVILEGES"
		}
		if !allowedMySQLPrivileges[p] {
			return nil, "", fmt.Errorf("unsupported privilege: %s", p)
		}
		if p == "ALL PRIVILEGES" {
			return []string{"ALL PRIVILEGES"}, "ALL PRIVILEGES", nil
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return []string{"ALL PRIVILEGES"}, "ALL PRIVILEGES", nil
	}
	return out, strings.Join(out, ", "), nil
}

// ---------------------------------------------------------------------------
// Real MySQL / MariaDB User & Grant Operations
// ---------------------------------------------------------------------------

// MySQLCreateDatabaseOnly creates an empty database without creating a user.
func (v *VHostAutomationEngine) MySQLCreateDatabaseOnly(name string) error {
	if !ValidIdent(name) {
		return fmt.Errorf("invalid database name")
	}
	if _, err := exec.LookPath("mysql"); err != nil {
		return fmt.Errorf("MariaDB/MySQL client not installed")
	}
	q := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;", name)
	_, err := v.mysql(q)
	return err
}

// MySQLCreateUser creates or updates a standalone MySQL/MariaDB user.
func (v *VHostAutomationEngine) MySQLCreateUser(user, pass, host string) error {
	if !ValidIdent(user) {
		return fmt.Errorf("invalid username (letters, digits, underscore; max 64)")
	}
	if len(pass) < 6 {
		return fmt.Errorf("password must be at least 6 characters")
	}
	host = strings.TrimSpace(host)
	if host == "" {
		host = "localhost"
	}
	if !ValidDBHost(host) {
		return fmt.Errorf("invalid host specification")
	}
	if _, err := exec.LookPath("mysql"); err != nil {
		return fmt.Errorf("MariaDB/MySQL client not installed")
	}
	hosts := mysqlEffectiveHosts(host)
	var sb strings.Builder
	for _, h := range hosts {
		fmt.Fprintf(&sb,
			"CREATE USER IF NOT EXISTS '%s'@'%s' IDENTIFIED BY '%s'; "+
				"ALTER USER '%s'@'%s' IDENTIFIED BY '%s'; ",
			user, sqlStr(h), sqlStr(pass),
			user, sqlStr(h), sqlStr(pass),
		)
	}
	sb.WriteString("FLUSH PRIVILEGES;")
	_, err := v.mysql(sb.String())
	return err
}

// MySQLDropUser removes a MySQL/MariaDB user.
func (v *VHostAutomationEngine) MySQLDropUser(user, host string) error {
	if !ValidIdent(user) {
		return fmt.Errorf("invalid username")
	}
	if host == "" {
		host = "localhost"
	}
	if !ValidDBHost(host) {
		return fmt.Errorf("invalid host")
	}
	hosts := mysqlEffectiveHosts(host)
	var sb strings.Builder
	for _, h := range hosts {
		fmt.Fprintf(&sb, "DROP USER IF EXISTS '%s'@'%s'; ", user, sqlStr(h))
	}
	sb.WriteString("FLUSH PRIVILEGES;")
	_, err := v.mysql(sb.String())
	return err
}

// MySQLGrant assigns a user to a database with validated privileges.
func (v *VHostAutomationEngine) MySQLGrant(dbName, user, host string, privileges []string) error {
	if !ValidIdent(dbName) || !ValidIdent(user) {
		return fmt.Errorf("invalid database or username")
	}
	if host == "" {
		host = "localhost"
	}
	if !ValidDBHost(host) {
		return fmt.Errorf("invalid host")
	}
	privList := strings.Join(privileges, ", ")
	if privList == "" {
		privList = "ALL PRIVILEGES"
	}
	hosts := mysqlEffectiveHosts(host)
	for _, h := range hosts {
		// Revoke existing grants first so downgrading privileges (e.g. ALL -> SELECT) takes effect cleanly.
		_, _ = v.mysql(fmt.Sprintf("REVOKE ALL PRIVILEGES ON `%s`.* FROM '%s'@'%s';", dbName, user, sqlStr(h)))
		q := fmt.Sprintf("GRANT %s ON `%s`.* TO '%s'@'%s'; FLUSH PRIVILEGES;", privList, dbName, user, sqlStr(h))
		if _, err := v.mysql(q); err != nil {
			return err
		}
	}
	return nil
}

// MySQLRevoke revokes all privileges for a user on a database.
func (v *VHostAutomationEngine) MySQLRevoke(dbName, user, host string) error {
	if !ValidIdent(dbName) || !ValidIdent(user) {
		return fmt.Errorf("invalid database or username")
	}
	if host == "" {
		host = "localhost"
	}
	if !ValidDBHost(host) {
		return fmt.Errorf("invalid host")
	}
	hosts := mysqlEffectiveHosts(host)
	for _, h := range hosts {
		_, _ = v.mysql(fmt.Sprintf("REVOKE ALL PRIVILEGES ON `%s`.* FROM '%s'@'%s';", dbName, user, sqlStr(h)))
	}
	_, err := v.mysql("FLUSH PRIVILEGES;")
	return err
}

// mysqlEffectiveHosts ensures local connections work over both unix socket (localhost) and TCP (127.0.0.1).
func mysqlEffectiveHosts(host string) []string {
	if host == "localhost" || host == "127.0.0.1" {
		return []string{"localhost", "127.0.0.1"}
	}
	return []string{host}
}

// ---------------------------------------------------------------------------
// Real PostgreSQL User & Grant Operations
// ---------------------------------------------------------------------------

// PostgresCreateDatabaseOnly creates a PostgreSQL database without creating a new role.
func (v *VHostAutomationEngine) PostgresCreateDatabaseOnly(name string) error {
	if !ValidIdent(name) {
		return fmt.Errorf("invalid database name")
	}
	_, err := v.psql("postgres", fmt.Sprintf("CREATE DATABASE \"%s\";", name))
	if err != nil && !strings.Contains(err.Error(), "already exists") {
		return err
	}
	return nil
}

// PostgresCreateUser creates or updates a standalone PostgreSQL role.
func (v *VHostAutomationEngine) PostgresCreateUser(user, pass string) error {
	if !ValidIdent(user) {
		return fmt.Errorf("invalid username")
	}
	if len(pass) < 6 {
		return fmt.Errorf("password must be at least 6 characters")
	}
	q := fmt.Sprintf("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = '%s') THEN CREATE USER \"%s\" WITH PASSWORD '%s'; ELSE ALTER USER \"%s\" WITH PASSWORD '%s'; END IF; END $$;",
		user, user, sqlStr(pass), user, sqlStr(pass))
	_, err := v.psql("postgres", q)
	return err
}

// PostgresDropUser drops a PostgreSQL user role.
func (v *VHostAutomationEngine) PostgresDropUser(user string) error {
	if !ValidIdent(user) {
		return fmt.Errorf("invalid username")
	}
	_, err := v.psql("postgres", fmt.Sprintf("DROP USER IF EXISTS \"%s\";", user))
	return err
}

// PostgresGrant grants validated privileges on a PostgreSQL database and its public schema.
func (v *VHostAutomationEngine) PostgresGrant(dbName, user string, privileges []string) error {
	if !ValidIdent(dbName) || !ValidIdent(user) {
		return fmt.Errorf("invalid database or username")
	}
	// Reset existing privileges cleanly
	_ = v.PostgresRevoke(dbName, user)

	isAll := len(privileges) == 1 && privileges[0] == "ALL PRIVILEGES"
	if isAll {
		if _, err := v.psql("postgres", fmt.Sprintf("GRANT ALL PRIVILEGES ON DATABASE \"%s\" TO \"%s\";", dbName, user)); err != nil {
			return err
		}
		_, _ = v.psql(dbName, fmt.Sprintf("GRANT ALL ON SCHEMA public TO \"%s\"; GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO \"%s\"; GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO \"%s\"; ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL PRIVILEGES ON TABLES TO \"%s\";", user, user, user, user))
		return nil
	}

	if _, err := v.psql("postgres", fmt.Sprintf("GRANT CONNECT ON DATABASE \"%s\" TO \"%s\";", dbName, user)); err != nil {
		return err
	}
	// Map SQL privileges to valid PostgreSQL table privileges
	pgPrivs := make([]string, 0, len(privileges))
	for _, p := range privileges {
		switch p {
		case "SELECT", "INSERT", "UPDATE", "DELETE", "REFERENCES", "TRIGGER":
			pgPrivs = append(pgPrivs, p)
		}
	}
	if len(pgPrivs) == 0 {
		pgPrivs = []string{"SELECT"}
	}
	pStr := strings.Join(pgPrivs, ", ")
	_, err := v.psql(dbName, fmt.Sprintf("GRANT USAGE ON SCHEMA public TO \"%s\"; GRANT %s ON ALL TABLES IN SCHEMA public TO \"%s\"; ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT %s ON TABLES TO \"%s\";", user, pStr, user, pStr, user))
	return err
}

// PostgresRevoke revokes a user's access to a PostgreSQL database.
func (v *VHostAutomationEngine) PostgresRevoke(dbName, user string) error {
	if !ValidIdent(dbName) || !ValidIdent(user) {
		return fmt.Errorf("invalid database or username")
	}
	_, _ = v.psql(dbName, fmt.Sprintf("REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM \"%s\"; REVOKE ALL ON SCHEMA public FROM \"%s\";", user, user))
	_, err := v.psql("postgres", fmt.Sprintf("REVOKE ALL PRIVILEGES ON DATABASE \"%s\" FROM \"%s\";", dbName, user))
	return err
}

// ---------------------------------------------------------------------------
// DBStore Persistence for Database Users & Grants
// ---------------------------------------------------------------------------

// SyncDatabaseOwners backfills legacy server_databases owners into database_users/database_grants
// without overwriting custom privileges or re-adding explicitly revoked grants.
func (s *DBStore) SyncDatabaseOwners() {
	dbs := s.GetDatabases()
	for _, db := range dbs {
		eng := NormalizeDBEngine(db.Engine)
		if eng != "mysql" && eng != "mariadb" && eng != "postgresql" {
			continue
		}
		if strings.TrimSpace(db.Username) == "" {
			continue
		}
		host := "localhost"
		if db.Host != "" && db.Host != "127.0.0.1" && db.Host != "localhost" {
			host = db.Host
		}
		s.mu.Lock()
		_, _ = s.db.Exec(
			`INSERT OR IGNORE INTO database_users (team_id, username, password, engine, host, status) VALUES (1, ?, ?, ?, ?, 'active')`,
			db.Username, db.Password, eng, host,
		)
		var existingGrants int
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM database_grants WHERE LOWER(database_name) = LOWER(?)`, db.Name).Scan(&existingGrants)
		if existingGrants == 0 {
			_, _ = s.db.Exec(
				`INSERT OR IGNORE INTO database_grants (database_name, username, engine, host, privileges) VALUES (?, ?, ?, ?, 'ALL PRIVILEGES')`,
				db.Name, db.Username, eng, host,
			)
		}
		s.mu.Unlock()
	}
}

func (s *DBStore) UpsertDatabaseUser(u models.DatabaseUser) models.DatabaseUser {
	s.mu.Lock()
	defer s.mu.Unlock()

	if u.Engine == "" {
		u.Engine = "mysql"
	}
	if u.Host == "" {
		u.Host = "localhost"
	}
	if u.Status == "" {
		u.Status = "active"
	}
	if u.TeamID == 0 {
		u.TeamID = 1
	}

	_, _ = s.db.Exec(
		`INSERT INTO database_users (team_id, username, password, engine, host, status)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(username, engine, host) DO UPDATE SET
		   password = CASE WHEN excluded.password <> '' THEN excluded.password ELSE database_users.password END,
		   status = excluded.status`,
		u.TeamID, u.Username, u.Password, u.Engine, u.Host, u.Status,
	)

	var id int64
	var createdStr string
	_ = s.db.QueryRow(
		`SELECT id, created_at FROM database_users WHERE username = ? AND engine = ? AND host = ?`,
		u.Username, u.Engine, u.Host,
	).Scan(&id, &createdStr)
	u.ID = id
	u.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdStr)
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now()
	}
	return u
}

func (s *DBStore) GetDatabaseUsers() []models.DatabaseUser {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.Query(`SELECT id, team_id, username, password, engine, host, status, created_at FROM database_users ORDER BY id DESC`)
	if err != nil {
		return []models.DatabaseUser{}
	}
	defer rows.Close()

	users := make([]models.DatabaseUser, 0)
	for rows.Next() {
		var u models.DatabaseUser
		var createdStr string
		if err := rows.Scan(&u.ID, &u.TeamID, &u.Username, &u.Password, &u.Engine, &u.Host, &u.Status, &createdStr); err == nil {
			u.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdStr)
			u.Grants = []models.DatabaseGrant{}
			users = append(users, u)
		}
	}

	// Attach grants to each user
	gRows, err := s.db.Query(`SELECT id, database_name, username, engine, host, privileges, created_at FROM database_grants ORDER BY id DESC`)
	if err == nil {
		defer gRows.Close()
		grantMap := make(map[string][]models.DatabaseGrant)
		for gRows.Next() {
			var g models.DatabaseGrant
			var cStr string
			if err := gRows.Scan(&g.ID, &g.DatabaseName, &g.Username, &g.Engine, &g.Host, &g.Privileges, &cStr); err == nil {
				g.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", cStr)
				key := strings.ToLower(g.Username + "|" + g.Engine + "|" + g.Host)
				grantMap[key] = append(grantMap[key], g)
			}
		}
		for i := range users {
			key := strings.ToLower(users[i].Username + "|" + users[i].Engine + "|" + users[i].Host)
			if list, ok := grantMap[key]; ok {
				users[i].Grants = list
			}
		}
	}
	return users
}

func (s *DBStore) GetDatabaseUserByID(id int64) (*models.DatabaseUser, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var u models.DatabaseUser
	var createdStr string
	err := s.db.QueryRow(`SELECT id, team_id, username, password, engine, host, status, created_at FROM database_users WHERE id = ?`, id).
		Scan(&u.ID, &u.TeamID, &u.Username, &u.Password, &u.Engine, &u.Host, &u.Status, &createdStr)
	if err != nil {
		return nil, err
	}
	u.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdStr)
	return &u, nil
}

func (s *DBStore) GetDatabaseUserByKey(username, engine, host string) (*models.DatabaseUser, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var u models.DatabaseUser
	var createdStr string
	err := s.db.QueryRow(
		`SELECT id, team_id, username, password, engine, host, status, created_at FROM database_users WHERE LOWER(username) = LOWER(?) AND LOWER(engine) = LOWER(?) AND LOWER(host) = LOWER(?)`,
		username, engine, host,
	).Scan(&u.ID, &u.TeamID, &u.Username, &u.Password, &u.Engine, &u.Host, &u.Status, &createdStr)
	if err != nil {
		return nil, err
	}
	u.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", createdStr)
	return &u, nil
}

func (s *DBStore) UpdateDatabaseUserPassword(username, engine, host, newPass string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(
		`UPDATE database_users SET password = ? WHERE LOWER(username) = LOWER(?) AND LOWER(engine) = LOWER(?) AND LOWER(host) = LOWER(?)`,
		newPass, username, engine, host,
	)
	return err
}

func (s *DBStore) DeleteDatabaseUser(id int64, username, engine, host string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if username != "" {
		_, _ = s.db.Exec(
			`DELETE FROM database_grants WHERE LOWER(username) = LOWER(?) AND LOWER(engine) = LOWER(?) AND LOWER(host) = LOWER(?)`,
			username, engine, host,
		)
	}
	var resErr error
	var rows int64
	if id > 0 {
		res, err := s.db.Exec(`DELETE FROM database_users WHERE id = ?`, id)
		resErr = err
		if err == nil {
			rows, _ = res.RowsAffected()
		}
	} else {
		res, err := s.db.Exec(
			`DELETE FROM database_users WHERE LOWER(username) = LOWER(?) AND LOWER(engine) = LOWER(?) AND LOWER(host) = LOWER(?)`,
			username, engine, host,
		)
		resErr = err
		if err == nil {
			rows, _ = res.RowsAffected()
		}
	}
	return resErr == nil && rows > 0
}

func (s *DBStore) UpsertDatabaseGrant(g models.DatabaseGrant) models.DatabaseGrant {
	s.mu.Lock()
	defer s.mu.Unlock()

	if g.Engine == "" {
		g.Engine = "mysql"
	}
	if g.Host == "" {
		g.Host = "localhost"
	}
	if g.Privileges == "" {
		g.Privileges = "ALL PRIVILEGES"
	}

	_, _ = s.db.Exec(
		`INSERT INTO database_grants (database_name, username, engine, host, privileges)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(database_name, username, engine, host) DO UPDATE SET privileges = excluded.privileges`,
		g.DatabaseName, g.Username, g.Engine, g.Host, g.Privileges,
	)
	var id int64
	var cStr string
	_ = s.db.QueryRow(
		`SELECT id, created_at FROM database_grants WHERE database_name = ? AND username = ? AND engine = ? AND host = ?`,
		g.DatabaseName, g.Username, g.Engine, g.Host,
	).Scan(&id, &cStr)
	g.ID = id
	g.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", cStr)
	if g.CreatedAt.IsZero() {
		g.CreatedAt = time.Now()
	}
	return g
}

func (s *DBStore) GetDatabaseGrants(databaseName, username string) []models.DatabaseGrant {
	s.mu.RLock()
	defer s.mu.RUnlock()

	query := `SELECT id, database_name, username, engine, host, privileges, created_at FROM database_grants WHERE 1=1`
	args := []interface{}{}
	if databaseName != "" {
		query += ` AND LOWER(database_name) = LOWER(?)`
		args = append(args, databaseName)
	}
	if username != "" {
		query += ` AND LOWER(username) = LOWER(?)`
		args = append(args, username)
	}
	query += ` ORDER BY id DESC`

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return []models.DatabaseGrant{}
	}
	defer rows.Close()

	list := make([]models.DatabaseGrant, 0)
	for rows.Next() {
		var g models.DatabaseGrant
		var cStr string
		if err := rows.Scan(&g.ID, &g.DatabaseName, &g.Username, &g.Engine, &g.Host, &g.Privileges, &cStr); err == nil {
			g.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", cStr)
			list = append(list, g)
		}
	}
	return list
}

func (s *DBStore) GetDatabaseGrantByID(id int64) (*models.DatabaseGrant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var g models.DatabaseGrant
	var cStr string
	err := s.db.QueryRow(`SELECT id, database_name, username, engine, host, privileges, created_at FROM database_grants WHERE id = ?`, id).
		Scan(&g.ID, &g.DatabaseName, &g.Username, &g.Engine, &g.Host, &g.Privileges, &cStr)
	if err != nil {
		return nil, err
	}
	g.CreatedAt, _ = time.Parse("2006-01-02 15:04:05", cStr)
	return &g, nil
}

func (s *DBStore) DeleteDatabaseGrant(id int64, dbName, username, engine, host string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	var affected int64
	if id > 0 {
		res, e := s.db.Exec(`DELETE FROM database_grants WHERE id = ?`, id)
		err = e
		if e == nil {
			affected, _ = res.RowsAffected()
		}
	} else {
		res, e := s.db.Exec(
			`DELETE FROM database_grants WHERE LOWER(database_name) = LOWER(?) AND LOWER(username) = LOWER(?) AND LOWER(engine) = LOWER(?) AND LOWER(host) = LOWER(?)`,
			dbName, username, engine, host,
		)
		err = e
		if e == nil {
			affected, _ = res.RowsAffected()
		}
	}
	return err == nil && affected > 0
}

func (s *DBStore) DeleteGrantsForDatabase(dbName string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec(`DELETE FROM database_grants WHERE LOWER(database_name) = LOWER(?)`, dbName)
}
