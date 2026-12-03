package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"hoatzingenz-protection/api/models"
	"hoatzingenz-protection/api/services"
)

// HandleDatabaseUsers manages standalone database users (MySQL/MariaDB & PostgreSQL).
//
//	GET    /api/v1/databases/users
//	POST   /api/v1/databases/users   {username, password, engine, host, database_name?, privileges?}
//	PUT    /api/v1/databases/users   {username, password, engine, host} (change password)
//	DELETE /api/v1/databases/users?id=...&username=...&engine=...&host=...
func (h *APIHandler) HandleDatabaseUsers(w http.ResponseWriter, r *http.Request) {
	if h.DBStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Database store unavailable"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.DBStore.SyncDatabaseOwners()
		users := h.DBStore.GetDatabaseUsers()
		writeJSON(w, http.StatusOK, map[string]interface{}{"data": users})

	case http.MethodPost:
		var req struct {
			Username     string `json:"username"`
			Password     string `json:"password"`
			Engine       string `json:"engine"`
			Host         string `json:"host"`
			DatabaseName string `json:"database_name"`
			Privileges   string `json:"privileges"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
			return
		}

		username := strings.TrimSpace(req.Username)
		if !services.ValidIdent(username) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Username must contain only letters, digits, underscores, or hyphens (max 64 chars)"})
			return
		}
		engine := services.NormalizeDBEngine(req.Engine)
		if engine != "mysql" && engine != "mariadb" && engine != "postgresql" {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "User creation is supported for mysql, mariadb, and postgresql"})
			return
		}
		host := strings.TrimSpace(req.Host)
		if host == "" {
			host = "localhost"
		}
		if engine == "postgresql" {
			host = "localhost"
		}
		if !services.ValidDBHost(host) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Invalid allowed host (use localhost, 127.0.0.1, %, or an IP/hostname)"})
			return
		}
		password := strings.TrimSpace(req.Password)
		if password == "" {
			password = services.RandomString(20)
		}
		if len(password) < 6 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Password must be at least 6 characters"})
			return
		}

		// Execute real user creation on the host DB engine
		if h.VHostEngine != nil && h.VHostEngine.Live() {
			if engine == "postgresql" {
				if err := h.VHostEngine.PostgresCreateUser(username, password); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to create PostgreSQL user: " + err.Error()})
					return
				}
			} else {
				if err := h.VHostEngine.MySQLCreateUser(username, password, host); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to create MySQL/MariaDB user: " + err.Error()})
					return
				}
			}
		}

		savedUser := h.DBStore.UpsertDatabaseUser(models.DatabaseUser{
			TeamID:   1,
			Username: username,
			Password: password,
			Engine:   engine,
			Host:     host,
			Status:   "active",
		})

		// Optional immediate database assignment
		dbName := strings.TrimSpace(req.DatabaseName)
		if dbName != "" {
			if !services.ValidIdent(dbName) {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Invalid database_name"})
				return
			}
			privSlice, privCanon, err := services.NormalizePrivileges(req.Privileges)
			if err != nil {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
				return
			}
			if h.VHostEngine != nil && h.VHostEngine.Live() {
				if engine == "postgresql" {
					if err := h.VHostEngine.PostgresGrant(dbName, username, privSlice); err != nil {
						writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "User created, but failed to grant privileges: " + err.Error()})
						return
					}
				} else {
					if err := h.VHostEngine.MySQLGrant(dbName, username, host, privSlice); err != nil {
						writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "User created, but failed to grant privileges: " + err.Error()})
						return
					}
				}
			}
			grant := h.DBStore.UpsertDatabaseGrant(models.DatabaseGrant{
				DatabaseName: dbName,
				Username:     username,
				Engine:       engine,
				Host:         host,
				Privileges:   privCanon,
			})
			savedUser.Grants = []models.DatabaseGrant{grant}
		}

		writeJSON(w, http.StatusCreated, map[string]interface{}{
			"data":    savedUser,
			"message": fmt.Sprintf("Database user '%s'@'%s' created successfully", username, host),
		})

	case http.MethodPut, http.MethodPatch:
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
			Engine   string `json:"engine"`
			Host     string `json:"host"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
			return
		}
		username := strings.TrimSpace(req.Username)
		password := strings.TrimSpace(req.Password)
		engine := services.NormalizeDBEngine(req.Engine)
		host := strings.TrimSpace(req.Host)
		if host == "" {
			host = "localhost"
		}
		if !services.ValidIdent(username) || len(password) < 6 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Valid username and password (min 6 chars) are required"})
			return
		}

		if h.VHostEngine != nil && h.VHostEngine.Live() {
			if engine == "postgresql" {
				if err := h.VHostEngine.PostgresChangePassword(username, password); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to update PostgreSQL password: " + err.Error()})
					return
				}
			} else {
				if err := h.VHostEngine.MySQLCreateUser(username, password, host); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to update MySQL password: " + err.Error()})
					return
				}
			}
		}

		_ = h.DBStore.UpdateDatabaseUserPassword(username, engine, host, password)
		// Sync password on any server_databases rows owned by this username
		for _, db := range h.DBStore.GetDatabases() {
			if strings.EqualFold(db.Username, username) && services.NormalizeDBEngine(db.Engine) == engine {
				scheme := "mysql"
				port := 3306
				if engine == "postgresql" {
					scheme = "postgresql"
					port = 5432
				}
				if db.Port > 0 {
					port = db.Port
				}
				uri := fmt.Sprintf("%s://%s:%s@%s:%d/%s", scheme, username, password, db.Host, port, db.Name)
				_ = h.DBStore.UpdateDatabasePassword(db.Name, password, uri)
			}
		}

		writeJSON(w, http.StatusOK, map[string]string{
			"message": fmt.Sprintf("Password updated for '%s'@'%s'", username, host),
		})

	case http.MethodDelete:
		id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		username := strings.TrimSpace(r.URL.Query().Get("username"))
		engine := services.NormalizeDBEngine(r.URL.Query().Get("engine"))
		host := strings.TrimSpace(r.URL.Query().Get("host"))

		if id > 0 {
			if existing, err := h.DBStore.GetDatabaseUserByID(id); err == nil {
				username = existing.Username
				engine = existing.Engine
				host = existing.Host
			}
		}
		if host == "" {
			host = "localhost"
		}
		if username == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "User id or username is required"})
			return
		}

		if h.VHostEngine != nil && h.VHostEngine.Live() {
			if engine == "postgresql" {
				// Revoke grants on known DBs first so DROP USER succeeds cleanly
				for _, g := range h.DBStore.GetDatabaseGrants("", username) {
					_ = h.VHostEngine.PostgresRevoke(g.DatabaseName, username)
				}
				if err := h.VHostEngine.PostgresDropUser(username); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to drop PostgreSQL user: " + err.Error()})
					return
				}
			} else {
				if err := h.VHostEngine.MySQLDropUser(username, host); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to drop MySQL/MariaDB user: " + err.Error()})
					return
				}
			}
		}

		h.DBStore.DeleteDatabaseUser(id, username, engine, host)
		writeJSON(w, http.StatusOK, map[string]string{
			"message": fmt.Sprintf("Database user '%s'@'%s' deleted", username, host),
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
	}
}

// HandleDatabaseGrants assigns or revokes user access privileges on databases.
//
//	GET    /api/v1/databases/grants?database=...&username=...
//	POST   /api/v1/databases/grants   {database_name, username, engine, host, privileges}
//	DELETE /api/v1/databases/grants?id=... (or ?database=...&username=...&engine=...&host=...)
func (h *APIHandler) HandleDatabaseGrants(w http.ResponseWriter, r *http.Request) {
	if h.DBStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Database store unavailable"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.DBStore.SyncDatabaseOwners()
		dbName := strings.TrimSpace(r.URL.Query().Get("database"))
		username := strings.TrimSpace(r.URL.Query().Get("username"))
		grants := h.DBStore.GetDatabaseGrants(dbName, username)
		writeJSON(w, http.StatusOK, map[string]interface{}{"data": grants})

	case http.MethodPost:
		var req struct {
			DatabaseName string `json:"database_name"`
			Username     string `json:"username"`
			Engine       string `json:"engine"`
			Host         string `json:"host"`
			Privileges   string `json:"privileges"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
			return
		}

		dbName := strings.TrimSpace(req.DatabaseName)
		username := strings.TrimSpace(req.Username)
		if !services.ValidIdent(dbName) || !services.ValidIdent(username) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Valid database_name and username are required"})
			return
		}

		engine := services.NormalizeDBEngine(req.Engine)
		if req.Engine == "" {
			if dbObj, err := h.DBStore.GetDatabaseByName(dbName); err == nil {
				engine = services.NormalizeDBEngine(dbObj.Engine)
			}
		}
		host := strings.TrimSpace(req.Host)
		if host == "" {
			host = "localhost"
		}
		if engine == "postgresql" {
			host = "localhost"
		}
		if !services.ValidDBHost(host) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Invalid host"})
			return
		}

		privSlice, privCanon, err := services.NormalizePrivileges(req.Privileges)
		if err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}

		if h.VHostEngine != nil && h.VHostEngine.Live() {
			if engine == "postgresql" {
				if err := h.VHostEngine.PostgresGrant(dbName, username, privSlice); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "PostgreSQL GRANT failed: " + err.Error()})
					return
				}
			} else {
				if err := h.VHostEngine.MySQLGrant(dbName, username, host, privSlice); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "MySQL GRANT failed: " + err.Error()})
					return
				}
			}
		}

		grant := h.DBStore.UpsertDatabaseGrant(models.DatabaseGrant{
			DatabaseName: dbName,
			Username:     username,
			Engine:       engine,
			Host:         host,
			Privileges:   privCanon,
		})

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"data":    grant,
			"message": fmt.Sprintf("Assigned '%s'@'%s' to '%s' (%s)", username, host, dbName, privCanon),
		})

	case http.MethodDelete:
		id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		dbName := strings.TrimSpace(r.URL.Query().Get("database"))
		username := strings.TrimSpace(r.URL.Query().Get("username"))
		engine := services.NormalizeDBEngine(r.URL.Query().Get("engine"))
		host := strings.TrimSpace(r.URL.Query().Get("host"))

		if id > 0 {
			if existing, err := h.DBStore.GetDatabaseGrantByID(id); err == nil {
				dbName = existing.DatabaseName
				username = existing.Username
				engine = existing.Engine
				host = existing.Host
			}
		}
		if host == "" {
			host = "localhost"
		}
		if dbName == "" || username == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Grant id or database + username is required"})
			return
		}

		if h.VHostEngine != nil && h.VHostEngine.Live() {
			if engine == "postgresql" {
				if err := h.VHostEngine.PostgresRevoke(dbName, username); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "PostgreSQL REVOKE failed: " + err.Error()})
					return
				}
			} else {
				if err := h.VHostEngine.MySQLRevoke(dbName, username, host); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "MySQL REVOKE failed: " + err.Error()})
					return
				}
			}
		}

		h.DBStore.DeleteDatabaseGrant(id, dbName, username, engine, host)
		writeJSON(w, http.StatusOK, map[string]string{
			"message": fmt.Sprintf("Revoked '%s'@'%s' access from '%s'", username, host, dbName),
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
	}
}
