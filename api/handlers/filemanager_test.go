package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestFileManagerAdvancedActions(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HZ_WEB_ROOT", tmpDir)

	domain := "fmtest.local"
	siteDir := filepath.Join(tmpDir, domain)
	if err := os.MkdirAll(siteDir, 0755); err != nil {
		t.Fatal(err)
	}

	h := &APIHandler{}

	postJSON := func(body map[string]interface{}) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/website/files", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		h.HandleWebsiteFiles(rr, req)
		return rr
	}

	getReq := func(query string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/website/files?"+query, nil)
		rr := httptest.NewRecorder()
		h.HandleWebsiteFiles(rr, req)
		return rr
	}

	// 1. Create folder & file
	if rr := postJSON(map[string]interface{}{"domain": domain, "action": "mkdir", "path": "/subdir"}); rr.Code != http.StatusCreated {
		t.Fatalf("mkdir failed: %d %s", rr.Code, rr.Body.String())
	}
	if rr := postJSON(map[string]interface{}{"domain": domain, "action": "create", "path": "/subdir/hello.txt", "content": "hello world"}); rr.Code != http.StatusCreated {
		t.Fatalf("create failed: %d %s", rr.Code, rr.Body.String())
	}

	// 2. Recursive search
	rr := getReq("domain=" + domain + "&path=/&search=hello")
	if rr.Code != http.StatusOK {
		t.Fatalf("search failed: %d %s", rr.Code, rr.Body.String())
	}
	var searchResp struct {
		Data []struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &searchResp); err != nil || len(searchResp.Data) != 1 || searchResp.Data[0].Name != "hello.txt" {
		t.Fatalf("unexpected search response: %s", rr.Body.String())
	}

	// 3. Copy file into root and duplicate
	if rr := postJSON(map[string]interface{}{"domain": domain, "action": "copy", "paths": []string{"/subdir/hello.txt"}, "destination": "/"}); rr.Code != http.StatusOK {
		t.Fatalf("copy failed: %d %s", rr.Code, rr.Body.String())
	}
	if _, err := os.Stat(filepath.Join(siteDir, "hello.txt")); err != nil {
		t.Fatalf("copied file missing: %v", err)
	}
	// Copy again into same dir -> should create "hello (copy).txt"
	if rr := postJSON(map[string]interface{}{"domain": domain, "action": "copy", "paths": []string{"/hello.txt"}, "destination": "/"}); rr.Code != http.StatusOK {
		t.Fatalf("duplicate copy failed: %d %s", rr.Code, rr.Body.String())
	}
	if _, err := os.Stat(filepath.Join(siteDir, "hello (copy).txt")); err != nil {
		t.Fatalf("duplicate copied file missing: %v", err)
	}

	// 4. Compress to zip & extract into /extracted
	if rr := postJSON(map[string]interface{}{
		"domain":       domain,
		"action":       "compress",
		"path":         "/",
		"paths":        []string{"/subdir", "/hello.txt"},
		"archive_name": "bundle.zip",
		"format":       "zip",
	}); rr.Code != http.StatusCreated {
		t.Fatalf("compress zip failed: %d %s", rr.Code, rr.Body.String())
	}
	if rr := postJSON(map[string]interface{}{
		"domain":      domain,
		"action":      "extract",
		"path":        "/bundle.zip",
		"destination": "/extracted",
	}); rr.Code != http.StatusOK {
		t.Fatalf("extract zip failed: %d %s", rr.Code, rr.Body.String())
	}
	if _, err := os.Stat(filepath.Join(siteDir, "extracted", "subdir", "hello.txt")); err != nil {
		t.Fatalf("extracted file missing: %v", err)
	}

	// 5. Move file
	if rr := postJSON(map[string]interface{}{
		"domain":      domain,
		"action":      "move",
		"paths":       []string{"/hello (copy).txt"},
		"destination": "/subdir",
	}); rr.Code != http.StatusOK {
		t.Fatalf("move failed: %d %s", rr.Code, rr.Body.String())
	}
	if _, err := os.Stat(filepath.Join(siteDir, "subdir", "hello (copy).txt")); err != nil {
		t.Fatalf("moved file missing: %v", err)
	}

	// 6. Info endpoint
	rr = getReq("domain=" + domain + "&path=/subdir&info=1")
	if rr.Code != http.StatusOK {
		t.Fatalf("info failed: %d %s", rr.Code, rr.Body.String())
	}

	// 7. Recursive chmod
	if rr := postJSON(map[string]interface{}{
		"domain":      domain,
		"action":      "chmod",
		"path":        "/subdir",
		"permissions": "0755",
		"recursive":   true,
	}); rr.Code != http.StatusOK {
		t.Fatalf("recursive chmod failed: %d %s", rr.Code, rr.Body.String())
	}

	// 8. Bulk delete (including attempt on root which must be ignored)
	if rr := postJSON(map[string]interface{}{
		"domain": domain,
		"action": "bulk_delete",
		"paths":  []string{"/", "/extracted", "/bundle.zip"},
	}); rr.Code != http.StatusOK {
		t.Fatalf("bulk_delete failed: %d %s", rr.Code, rr.Body.String())
	}
	if _, err := os.Stat(siteDir); err != nil {
		t.Fatalf("site root should not have been deleted")
	}
	if _, err := os.Stat(filepath.Join(siteDir, "bundle.zip")); !os.IsNotExist(err) {
		t.Fatalf("bundle.zip should have been deleted")
	}
}
