package handlers

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"hoatzingenz-protection/api/models"
	"hoatzingenz-protection/api/services"
)

func TestGitDeployHandlersAndWebhook(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HZ_WEB_ROOT", filepath.Join(tmp, "www"))

	dbStore, err := services.NewDBStore(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatalf("NewDBStore: %v", err)
	}
	h := NewAPIHandler(services.NewMemoryStore(), dbStore, nil)

	// Seed a Laravel website
	dbStore.AddWebsite(models.Website{
		DomainName:   "laravel-api.test",
		DocumentRoot: services.SiteRootDir("laravel-api.test"),
		PHPVersion:   "8.3",
		SiteType:     "laravel",
		Status:       "active",
	})

	// 1. GET unconfigured Git config
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/websites/git?domain=laravel-api.test", nil)
	h.HandleWebsiteGit(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /websites/git expected 200, got %d: %s", rr.Code, rr.Body.String())
	}

	// 2. PUT save Git config
	body, _ := json.Marshal(map[string]interface{}{
		"domain_name":    "laravel-api.test",
		"repo_url":       "https://github.com/laravel/laravel.git",
		"branch":         "main",
		"auth_type":      "token",
		"access_token":   "ghp_super_secret",
		"zero_downtime":  true,
		"auto_deploy":    true,
		"run_migrations": true,
		"run_npm_build":  false,
		"run_optimize":   true,
	})
	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/api/v1/websites/git", bytes.NewReader(body))
	h.HandleWebsiteGit(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT /websites/git expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var saveResp struct {
		Config models.GitDeploymentConfig `json:"config"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &saveResp); err != nil {
		t.Fatalf("unmarshal save resp: %v", err)
	}
	if saveResp.Config.AccessToken != "" {
		t.Fatalf("expected access_token to be redacted in API response")
	}
	if !saveResp.Config.HasAccessToken {
		t.Fatalf("expected has_access_token=true")
	}
	if saveResp.Config.WebhookSecret == "" {
		t.Fatalf("expected webhook_secret to be generated")
	}

	// 3. Webhook rejects invalid signature
	payload := []byte(`{"ref":"refs/heads/main"}`)
	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/git/laravel-api.test", bytes.NewReader(payload))
	req.Header.Set("X-Hub-Signature-256", "sha256=invalid")
	h.HandleGitWebhook(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad webhook sig, got %d", rr.Code)
	}

	// 4. Webhook accepts valid GitHub ping
	mac := hmac.New(sha256.New, []byte(saveResp.Config.WebhookSecret))
	mac.Write(payload)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/git/laravel-api.test", bytes.NewReader(payload))
	req.Header.Set("X-Hub-Signature-256", sig)
	req.Header.Set("X-GitHub-Event", "ping")
	h.HandleGitWebhook(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid GitHub ping, got %d: %s", rr.Code, rr.Body.String())
	}

	// 5. Laravel .env PUT & GET
	envPayload, _ := json.Marshal(map[string]interface{}{
		"domain":  "laravel-api.test",
		"content": "APP_NAME=TestApp\nAPP_ENV=production\n",
		"recache": false,
	})
	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/api/v1/websites/laravel/env", bytes.NewReader(envPayload))
	h.HandleWebsiteLaravelEnv(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT /websites/laravel/env expected 200, got %d: %s", rr.Code, rr.Body.String())
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/websites/laravel/env?domain=laravel-api.test", nil)
	h.HandleWebsiteLaravelEnv(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /websites/laravel/env expected 200, got %d", rr.Code)
	}
	var envResp struct {
		Content string `json:"content"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &envResp)
	if envResp.Content != "APP_NAME=TestApp\nAPP_ENV=production\n" {
		t.Fatalf("unexpected .env content: %q", envResp.Content)
	}
}
