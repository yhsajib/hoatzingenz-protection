package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"hoatzingenz-protection/api/models"
	"hoatzingenz-protection/api/services"
)

func TestResolveFTPAccessPath(t *testing.T) {
	t.Setenv("HZ_WEB_ROOT", "/var/www/html")

	tests := []struct {
		name    string
		domain  string
		rawPath string
		want    string
		wantErr bool
	}{
		{"domain default root", "example.com", "", "/var/www/html/example.com", false},
		{"domain slash root", "example.com", "/", "/var/www/html/example.com", false},
		{"domain relative subpath", "example.com", "wp-content/uploads", "/var/www/html/example.com/wp-content/uploads", false},
		{"domain leading slash subpath", "example.com", "/public/assets", "/var/www/html/example.com/public/assets", false},
		{"domain full path inside root", "example.com", "/var/www/html/example.com/public_html", "/var/www/html/example.com/public_html", false},
		{"domain escape to sibling site", "example.com", "/var/www/html/other.com", "", true},
		{"domain path traversal", "example.com", "../other.com", "", true},
		{"custom relative path", "", "shared/uploads", "/var/www/html/shared/uploads", false},
		{"custom full path under web root", "", "/var/www/html/custom-dir", "/var/www/html/custom-dir", false},
		{"custom escape outside web root", "", "/etc/passwd", "", true},
		{"invalid shell chars", "example.com", "public;rm -rf /", "", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveFTPAccessPath(tc.domain, tc.rawPath)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for (%q, %q), got %q", tc.domain, tc.rawPath, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for (%q, %q): %v", tc.domain, tc.rawPath, err)
			}
			if got != tc.want {
				t.Fatalf("resolveFTPAccessPath(%q, %q) = %q, want %q", tc.domain, tc.rawPath, got, tc.want)
			}
		})
	}
}

func TestFTPAccountsCRUDFlow(t *testing.T) {
	t.Setenv("HZ_WEB_ROOT", "/var/www/html")

	dbPath := filepath.Join(t.TempDir(), "ftp_test.db")
	dbStore, err := services.NewDBStore(dbPath)
	if err != nil {
		t.Fatalf("NewDBStore failed: %v", err)
	}
	defer dbStore.Close()

	h := NewAPIHandler(services.NewMemoryStore(), dbStore, nil)

	doJSON := func(method, target string, body interface{}) *httptest.ResponseRecorder {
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
		h.HandleFTPAccounts(rr, req)
		return rr
	}

	// 1. Reject weak password
	rr := doJSON(http.MethodPost, "/api/v1/ftp", map[string]interface{}{
		"domain_name": "example.com",
		"username":    "ftp_demo",
		"password":    "short",
		"path":        "public_html",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for short password, got %d: %s", rr.Code, rr.Body.String())
	}

	// 2. Reject path traversal
	rr = doJSON(http.MethodPost, "/api/v1/ftp", map[string]interface{}{
		"domain_name": "example.com",
		"username":    "ftp_demo",
		"password":    "StrongPass#2026",
		"path":        "../../etc",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for path traversal, got %d: %s", rr.Code, rr.Body.String())
	}

	// 3. Create domain-scoped FTP account with custom subfolder
	rr = doJSON(http.MethodPost, "/api/v1/ftp", map[string]interface{}{
		"domain_name": "example.com",
		"username":    "ftp_demo",
		"password":    "StrongPass#2026",
		"path":        "wp-content/uploads",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
	}
	var created models.FTPAccount
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if created.Path != "/var/www/html/example.com/wp-content/uploads" {
		t.Fatalf("unexpected created path: %q", created.Path)
	}
	if created.Password != "" {
		t.Fatalf("password must never be returned in API response")
	}

	// 4. Reject duplicate username
	rr = doJSON(http.MethodPost, "/api/v1/ftp", map[string]interface{}{
		"domain_name": "example.com",
		"username":    "ftp_demo",
		"password":    "StrongPass#2026",
	})
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate username, got %d: %s", rr.Code, rr.Body.String())
	}

	// 5. Create custom-path FTP account (no domain)
	rr = doJSON(http.MethodPost, "/api/v1/ftp", map[string]interface{}{
		"domain_name": "custom",
		"username":    "ftp_shared",
		"password":    "AnotherPass#2026",
		"path":        "/var/www/html/shared-assets",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 for custom path account, got %d: %s", rr.Code, rr.Body.String())
	}
	var customAcc models.FTPAccount
	_ = json.Unmarshal(rr.Body.Bytes(), &customAcc)
	if customAcc.Path != "/var/www/html/shared-assets" || customAcc.DomainName != "custom" {
		t.Fatalf("unexpected custom account: %+v", customAcc)
	}

	// 6. Update access path and status via PUT
	rr = doJSON(http.MethodPut, "/api/v1/ftp", map[string]interface{}{
		"id":          created.ID,
		"domain_name": "example.com",
		"path":        "public",
		"status":      "suspended",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT, got %d: %s", rr.Code, rr.Body.String())
	}
	var updated models.FTPAccount
	_ = json.Unmarshal(rr.Body.Bytes(), &updated)
	if updated.Path != "/var/www/html/example.com/public" || updated.Status != "suspended" {
		t.Fatalf("unexpected updated account: %+v", updated)
	}

	// 7. GET list returns both accounts and metadata
	rr = doJSON(http.MethodGet, "/api/v1/ftp", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET, got %d", rr.Code)
	}
	var listResp struct {
		Data []models.FTPAccount    `json:"data"`
		Meta map[string]interface{} `json:"meta"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode GET response: %v", err)
	}
	if len(listResp.Data) != 2 {
		t.Fatalf("expected 2 accounts, got %d", len(listResp.Data))
	}
	if listResp.Meta["web_root_base"] != "/var/www/html" {
		t.Fatalf("expected web_root_base in meta, got %+v", listResp.Meta)
	}

	// 8. Delete by ID only
	rr = doJSON(http.MethodDelete, "/api/v1/ftp?id="+string(rune('0'+created.ID)), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d: %s", rr.Code, rr.Body.String())
	}
	remaining := dbStore.GetFTPAccounts()
	if len(remaining) != 1 || remaining[0].Username != "ftp_shared" {
		t.Fatalf("expected only ftp_shared remaining, got %+v", remaining)
	}
}
