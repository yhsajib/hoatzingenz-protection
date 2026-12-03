package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"hoatzingenz-protection/api/models"
	"hoatzingenz-protection/api/services"
)

func setupTeamTestServer(t *testing.T) (http.Handler, string, func()) {
	t.Helper()
	testAdminPass := "TestAdminPass#2026!"
	t.Setenv("HZ_ADMIN_PASSWORD", testAdminPass)

	tmpFile, err := os.CreateTemp("", "team_test_*.db")
	if err != nil {
		t.Fatalf("create temp db: %v", err)
	}
	dbPath := tmpFile.Name()
	tmpFile.Close()

	dbStore, err := services.NewDBStore(dbPath)
	if err != nil {
		t.Fatalf("NewDBStore: %v", err)
	}

	memStore := services.NewMemoryStore()
	h := NewAPIHandler(memStore, dbStore, nil)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/auth/login", h.HandleLogin)
	mux.HandleFunc("/api/v1/team/invite/verify", h.HandleTeamInviteVerify)
	mux.HandleFunc("/api/v1/team/invite/accept", h.HandleTeamInviteAccept)
	mux.HandleFunc("/api/v1/team/members", h.AuthMiddleware(h.HandleTeamMembers))
	mux.HandleFunc("/api/v1/team/create", h.AuthMiddleware(h.HandleTeamCreate))
	mux.HandleFunc("/api/v1/team/invite", h.AuthMiddleware(h.HandleTeamInvite))
	mux.HandleFunc("/api/v1/team/invitations", h.AuthMiddleware(h.HandleTeamInvitations))
	mux.HandleFunc("/api/v1/team/invitations/resend", h.AuthMiddleware(h.HandleTeamInvitationResend))
	mux.HandleFunc("/api/v1/websites", h.AuthMiddleware(h.HandleWebsites))

	loginBody, _ := json.Marshal(models.AuthRequest{Username: "admin", Password: testAdminPass})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBuffer(loginBody))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", rr.Code, rr.Body.String())
	}
	var authResp models.AuthResponse
	_ = json.NewDecoder(rr.Body).Decode(&authResp)
	if authResp.Token == "" {
		t.Fatalf("expected admin JWT token")
	}

	cleanup := func() {
		dbStore.Close()
		_ = os.Remove(dbPath)
	}
	return mux, authResp.Token, cleanup
}

func TestTeamCreateWithPasswordAndLogin(t *testing.T) {
	mux, adminToken, cleanup := setupTeamTestServer(t)
	defer cleanup()

	// 1. Weak password rejected
	weakBody, _ := json.Marshal(map[string]interface{}{
		"mode":     "password",
		"name":     "Weak User",
		"username": "weakuser",
		"email":    "weak@example.com",
		"role":     "developer",
		"password": "short",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/team/create", bytes.NewBuffer(weakBody))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for weak password, got %d: %s", rr.Code, rr.Body.String())
	}

	// 2. Strong password succeeds
	createBody, _ := json.Marshal(map[string]interface{}{
		"mode":     "password",
		"name":     "Alice Dev",
		"username": "alice.dev",
		"email":    "alice@hoatzinlabs.com",
		"role":     "developer",
		"password": "AliceStrongPass99!",
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/team/create", bytes.NewBuffer(createBody))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %s", rr.Code, rr.Body.String())
	}

	// 3. New member can log in immediately
	loginBody, _ := json.Marshal(models.AuthRequest{Username: "alice.dev", Password: "AliceStrongPass99!"})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBuffer(loginBody))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected created member login 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var aliceAuth models.AuthResponse
	_ = json.NewDecoder(rr.Body).Decode(&aliceAuth)
	if aliceAuth.Token == "" || aliceAuth.User.Role != "developer" {
		t.Fatalf("unexpected login response: %+v", aliceAuth)
	}

	// 4. Non-admin cannot create another member
	req = httptest.NewRequest(http.MethodPost, "/api/v1/team/create", bytes.NewBuffer(createBody))
	req.Header.Set("Authorization", "Bearer "+aliceAuth.Token)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin create, got %d", rr.Code)
	}

	// 5. Admin resets password via PUT /api/v1/team/members
	resetBody, _ := json.Marshal(map[string]string{
		"username": "alice.dev",
		"password": "NewAlicePass2026!",
	})
	req = httptest.NewRequest(http.MethodPut, "/api/v1/team/members", bytes.NewBuffer(resetBody))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for password reset, got %d: %s", rr.Code, rr.Body.String())
	}

	loginNew, _ := json.Marshal(models.AuthRequest{Username: "alice.dev", Password: "NewAlicePass2026!"})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBuffer(loginNew))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected login with reset password 200, got %d", rr.Code)
	}
}

func TestTeamInviteLifecycleAndResendRevoke(t *testing.T) {
	mux, adminToken, cleanup := setupTeamTestServer(t)
	defer cleanup()

	sendEmail := false
	inviteBody, _ := json.Marshal(map[string]interface{}{
		"mode":          "invite",
		"name":          "Bob Ops",
		"email":         "bob.ops@hoatzinlabs.com",
		"role":          "operator",
		"expires_hours": 48,
		"send_email":    sendEmail,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/team/invite", bytes.NewBuffer(inviteBody))
	req.Host = "panel.hoatzinlabs.com"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 for invite, got %d: %s", rr.Code, rr.Body.String())
	}

	var invResp struct {
		InviteURL  string `json:"invite_url"`
		Invitation struct {
			ID     int64  `json:"id"`
			Status string `json:"status"`
			Email  string `json:"email"`
		} `json:"invitation"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&invResp); err != nil {
		t.Fatalf("decode invite resp: %v", err)
	}
	if !strings.Contains(invResp.InviteURL, "/invite/") {
		t.Fatalf("expected invite_url containing /invite/, got %q", invResp.InviteURL)
	}
	rawToken := invResp.InviteURL[strings.LastIndex(invResp.InviteURL, "/")+1:]

	// Duplicate pending invite for same email should return 409
	req = httptest.NewRequest(http.MethodPost, "/api/v1/team/invite", bytes.NewBuffer(inviteBody))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate pending invite, got %d", rr.Code)
	}

	// Resend rotates token (invalidates old token, activates new token)
	resendBody, _ := json.Marshal(map[string]interface{}{
		"id":         invResp.Invitation.ID,
		"send_email": false,
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/team/invitations/resend", bytes.NewBuffer(resendBody))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on resend, got %d: %s", rr.Code, rr.Body.String())
	}
	var resendResp struct {
		InviteURL string `json:"invite_url"`
	}
	_ = json.NewDecoder(rr.Body).Decode(&resendResp)
	newToken := resendResp.InviteURL[strings.LastIndex(resendResp.InviteURL, "/")+1:]
	if newToken == rawToken || len(newToken) < 32 {
		t.Fatalf("expected rotated token, old=%s new=%s", rawToken, newToken)
	}

	// Old token should now fail verification
	req = httptest.NewRequest(http.MethodGet, "/api/v1/team/invite/verify?token="+rawToken, nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for rotated-out token, got %d", rr.Code)
	}

	// New token verifies cleanly
	req = httptest.NewRequest(http.MethodGet, "/api/v1/team/invite/verify?token="+newToken, nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid invite verify, got %d: %s", rr.Code, rr.Body.String())
	}

	// Accept invitation
	acceptBody, _ := json.Marshal(map[string]string{
		"token":    newToken,
		"username": "bob.ops",
		"name":     "Bob Operator",
		"password": "BobSecurePassword88!",
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/team/invite/accept", bytes.NewBuffer(acceptBody))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 on invite accept, got %d: %s", rr.Code, rr.Body.String())
	}
	var acceptResp models.AuthResponse
	_ = json.NewDecoder(rr.Body).Decode(&acceptResp)
	if acceptResp.Token == "" || acceptResp.User.Username != "bob.ops" || acceptResp.User.Role != "operator" {
		t.Fatalf("unexpected accept response: %+v", acceptResp)
	}

	// Issued token immediately works against protected endpoints
	req = httptest.NewRequest(http.MethodGet, "/api/v1/websites", nil)
	req.Header.Set("Authorization", "Bearer "+acceptResp.Token)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with newly accepted user's JWT, got %d", rr.Code)
	}

	// Re-using the accepted token fails with 410 Gone
	req = httptest.NewRequest(http.MethodGet, "/api/v1/team/invite/verify?token="+newToken, nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone for already accepted token, got %d", rr.Code)
	}

	// Create another invite and revoke it
	inv2Body, _ := json.Marshal(map[string]interface{}{
		"mode":       "invite",
		"email":      "charlie@hoatzinlabs.com",
		"role":       "viewer",
		"send_email": false,
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/team/invite", bytes.NewBuffer(inv2Body))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 for second invite, got %d", rr.Code)
	}
	var inv2Resp struct {
		InviteURL  string `json:"invite_url"`
		Invitation struct {
			ID int64 `json:"id"`
		} `json:"invitation"`
	}
	_ = json.NewDecoder(rr.Body).Decode(&inv2Resp)
	tok2 := inv2Resp.InviteURL[strings.LastIndex(inv2Resp.InviteURL, "/")+1:]

	req = httptest.NewRequest(http.MethodDelete, "/api/v1/team/invitations?id="+strings.TrimSpace(jsonInt(inv2Resp.Invitation.ID)), nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on revoke, got %d: %s", rr.Code, rr.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/team/invite/verify?token="+tok2, nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone for revoked token, got %d", rr.Code)
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
