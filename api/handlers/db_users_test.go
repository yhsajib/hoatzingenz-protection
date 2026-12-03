package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"hoatzingenz-protection/api/services"
)

func TestDatabaseUsersAndGrantsFlow(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "db_users_test.db")
	dbStore, err := services.NewDBStore(dbPath)
	if err != nil {
		t.Fatalf("NewDBStore failed: %v", err)
	}
	defer dbStore.Close()

	h := NewAPIHandler(services.NewMemoryStore(), dbStore, nil)

	doJSON := func(method, target string, handler http.HandlerFunc, body interface{}) *httptest.ResponseRecorder {
		t.Helper()
		var r *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		} else {
			r = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, target, r)
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		handler(rr, req)
		return rr
	}

	// 1. Create a standalone DB user
	rr := doJSON(http.MethodPost, "/api/v1/databases/users", h.HandleDatabaseUsers, map[string]interface{}{
		"username": "app_reader",
		"password": "StrongPass#2026",
		"engine":   "mysql",
		"host":     "localhost",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create user failed: %d %s", rr.Code, rr.Body.String())
	}

	// 2. Create a database assigned to that existing user with READ_ONLY privileges
	rr = doJSON(http.MethodPost, "/api/v1/databases", h.HandleDatabases, map[string]interface{}{
		"name":       "shop_prod",
		"engine":     "mysql",
		"user_mode":  "existing",
		"username":   "app_reader",
		"user_host":  "localhost",
		"privileges": "READ_ONLY",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create db with existing user failed: %d %s", rr.Code, rr.Body.String())
	}

	// 3. Upgrade grant to custom privileges
	rr = doJSON(http.MethodPost, "/api/v1/databases/grants", h.HandleDatabaseGrants, map[string]interface{}{
		"database_name": "shop_prod",
		"username":      "app_reader",
		"engine":        "mysql",
		"host":          "localhost",
		"privileges":    "SELECT, INSERT, UPDATE",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("grant update failed: %d %s", rr.Code, rr.Body.String())
	}

	// 4. Reject invalid / injected privilege
	rr = doJSON(http.MethodPost, "/api/v1/databases/grants", h.HandleDatabaseGrants, map[string]interface{}{
		"database_name": "shop_prod",
		"username":      "app_reader",
		"engine":        "mysql",
		"host":          "localhost",
		"privileges":    "SELECT; DROP DATABASE mysql",
	})
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for invalid privilege, got %d %s", rr.Code, rr.Body.String())
	}

	// 5. List users and verify grant attached
	rr = doJSON(http.MethodGet, "/api/v1/databases/users", h.HandleDatabaseUsers, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("list users failed: %d %s", rr.Code, rr.Body.String())
	}
	var listResp struct {
		Data []struct {
			ID       int64  `json:"id"`
			Username string `json:"username"`
			Grants   []struct {
				ID           int64  `json:"id"`
				DatabaseName string `json:"database_name"`
				Privileges   string `json:"privileges"`
			} `json:"grants"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil || len(listResp.Data) != 1 || len(listResp.Data[0].Grants) != 1 {
		t.Fatalf("unexpected users list response: %s", rr.Body.String())
	}
	if listResp.Data[0].Grants[0].Privileges != "SELECT, INSERT, UPDATE" {
		t.Fatalf("unexpected grant privileges: %s", listResp.Data[0].Grants[0].Privileges)
	}

	// 6. Revoke grant & delete user
	rr = doJSON(http.MethodDelete, "/api/v1/databases/grants?database=shop_prod&username=app_reader&engine=mysql&host=localhost", h.HandleDatabaseGrants, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("revoke grant failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodDelete, "/api/v1/databases/users?username=app_reader&engine=mysql&host=localhost", h.HandleDatabaseUsers, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete user failed: %d %s", rr.Code, rr.Body.String())
	}

	// 7. Create a website using a brand-new DB assigned to an existing DB user & verify grant synced
	rr = doJSON(http.MethodPost, "/api/v1/databases/users", h.HandleDatabaseUsers, map[string]interface{}{
		"username": "shared_laravel_u",
		"password": "SharedPass#2026",
		"engine":   "postgresql",
		"host":     "localhost",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create pg user failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodPost, "/api/v1/websites", h.HandleWebsites, map[string]interface{}{
		"domain_name":   "lrv-shared.test",
		"site_type":     "laravel",
		"db_mode":       "new",
		"db_engine":     "pgsql",
		"db_name":       "lrv_shared_db",
		"db_user_mode":  "existing",
		"db_user":       "shared_laravel_u",
		"db_privileges": "APP_STANDARD",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create laravel site with existing user failed: %d %s", rr.Code, rr.Body.String())
	}
	grants := dbStore.GetDatabaseGrants("lrv_shared_db", "shared_laravel_u")
	if len(grants) != 1 || grants[0].Engine != "postgresql" {
		t.Fatalf("expected synced postgresql grant for website db, got %+v", grants)
	}
}
