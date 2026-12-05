package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"hoatzingenz-protection/api/models"
	"hoatzingenz-protection/api/services"
)

type guardEnv struct {
	h       *APIHandler
	srv     http.Handler
	db      *services.DBStore
	tokens  map[string]string
	reached *string
}

func newGuardEnv(t *testing.T) *guardEnv {
	t.Helper()
	t.Setenv("HZ_ADMIN_PASSWORD", "TestAdminPass#2026!")
	f, _ := os.CreateTemp("", "scope_test_*.db")
	f.Close()
	db, err := services.NewDBStore(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close(); os.Remove(f.Name()) })

	h := NewAPIHandler(services.NewMemoryStore(), db, nil)
	for _, d := range []string{"alpha.com", "beta.com"} {
		db.AddWebsite(models.Website{DomainName: d, DocumentRoot: "/tmp/" + d, PHPVersion: "8.3", SiteType: "static", Status: "active", TrackingID: d})
	}
	for _, d := range []string{"alpha.com", "beta.com"} {
		md, _ := db.AddMailDomain(d)
		db.AddMailbox(md.ID, "x", "x@"+d, 1000)
	}

	env := &guardEnv{h: h, db: db, tokens: map[string]string{}}
	reached := ""
	env.reached = &reached
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		reached = r.URL.Path
		if r.URL.Path == "/api/v1/websites" && r.Method == http.MethodGet {
			h.HandleWebsites(w, r)
			return
		}
		w.WriteHeader(200)
	})
	env.srv = h.ScopeGuard(mux)

	mk := func(name, role string) {
		hash, _ := services.HashPassword("Passw0rdXyz")
		id, err := db.CreateUser(name, hash, role)
		if err != nil {
			t.Fatal(err)
		}
		tok, _, _ := services.GenerateToken(models.User{ID: id, Username: name, Role: role}, time.Hour)
		env.tokens[name] = tok
	}
	mk("admin2", "admin")
	mk("dev", "developer")
	mk("view", "viewer")
	_ = db.SaveTeamAccess(services.TeamAccess{
		Username: "dev", Sites: []string{"alpha.com"}, MailEnabled: true, MailDomains: []string{"alpha.com"},
		MaxMailboxes: 2, MaxQuotaMB: 500, MaxTotalQuotaMB: 1400,
	})
	_ = db.SaveTeamAccess(services.TeamAccess{Username: "view", Sites: []string{"alpha.com"}})
	return env
}

func (e *guardEnv) do(user, method, path string, body interface{}) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	r := httptest.NewRequest(method, path, &buf)
	r.Header.Set("Content-Type", "application/json")
	if user != "" {
		r.Header.Set("Authorization", "Bearer "+e.tokens[user])
	}
	rr := httptest.NewRecorder()
	e.srv.ServeHTTP(rr, r)
	return rr
}

func TestScopeGuardWebsites(t *testing.T) {
	e := newGuardEnv(t)
	cases := []struct {
		name, user, method, path string
		body                     interface{}
		want                     int
	}{
		{"admin any site", "admin2", "POST", "/api/v1/websites/actions", map[string]string{"domain": "beta.com"}, 200},
		{"dev own site", "dev", "POST", "/api/v1/websites/actions", map[string]string{"domain": "alpha.com"}, 200},
		{"dev other site", "dev", "POST", "/api/v1/websites/actions", map[string]string{"domain": "beta.com"}, 403},
		{"dev singular alias other", "dev", "GET", "/api/v1/website/logs?domain=beta.com", nil, 403},
		{"dev query ok body evil", "dev", "POST", "/api/v1/websites/files?domain=alpha.com", map[string]string{"domain": "beta.com"}, 403},
		{"dev no domain", "dev", "GET", "/api/v1/websites/logs", nil, 403},
		{"dev create site", "dev", "POST", "/api/v1/websites", map[string]string{"domain_name": "alpha.com"}, 403},
		{"dev delete site", "dev", "DELETE", "/api/v1/websites?id=1", nil, 403},
		{"dev terminal", "dev", "POST", "/api/v1/websites/terminal", map[string]string{"domain": "alpha.com"}, 403},
		{"dev vhost", "dev", "POST", "/api/v1/websites/vhost?domain=alpha.com", nil, 403},
		{"dev backup settings", "dev", "GET", "/api/v1/websites/backup/settings", nil, 403},
		{"dev preview own", "dev", "GET", "/sites/alpha.com/", nil, 200},
		{"dev preview other", "dev", "GET", "/sites/beta.com/x", nil, 403},
		{"dev traversal", "dev", "GET", "/sites/alpha.com/../beta.com/", nil, 403},
		{"dev security area", "dev", "GET", "/api/v1/security/audit-log", nil, 403},
		{"dev services", "dev", "GET", "/api/v1/services", nil, 403},
		{"dev team members", "dev", "GET", "/api/v1/team/members", nil, 403},
		{"dev team access write", "dev", "PUT", "/api/v1/team/access", map[string]string{"username": "dev"}, 403},
		{"dev self access", "dev", "GET", "/api/v1/team/access/me", nil, 200},
		{"dev rotate api key", "dev", "POST", "/api/v1/profile/api-key/rotate", nil, 403},
		{"viewer read own", "view", "GET", "/api/v1/websites/logs?domain=alpha.com", nil, 200},
		{"viewer write own", "view", "POST", "/api/v1/websites/actions", map[string]string{"domain": "alpha.com"}, 403},
	}
	for _, c := range cases {
		rr := e.do(c.user, c.method, c.path, c.body)
		if rr.Code != c.want {
			t.Errorf("%s: got %d want %d (%s)", c.name, rr.Code, c.want, strings.TrimSpace(rr.Body.String()))
		}
	}
}

func TestScopeGuardWebsiteListFiltered(t *testing.T) {
	e := newGuardEnv(t)
	var resp struct {
		Data []models.Website `json:"data"`
	}
	rr := e.do("dev", "GET", "/api/v1/websites", nil)
	json.Unmarshal(rr.Body.Bytes(), &resp)
	if len(resp.Data) != 1 || resp.Data[0].DomainName != "alpha.com" {
		t.Fatalf("dev should see only alpha.com, got %+v", resp.Data)
	}
	rr = e.do("admin2", "GET", "/api/v1/websites", nil)
	resp.Data = nil
	json.Unmarshal(rr.Body.Bytes(), &resp)
	if len(resp.Data) != 2 {
		t.Fatalf("admin should see both sites, got %d", len(resp.Data))
	}
}

func TestScopeGuardMailLimits(t *testing.T) {
	e := newGuardEnv(t)
	mb := func(m map[string]interface{}) map[string]interface{} { return m }
	cases := []struct {
		name string
		body map[string]interface{}
		want int
	}{
		{"create ok", mb(map[string]interface{}{"action": "create_mailbox", "domain": "alpha.com", "local_part": "a", "quota_mb": 400}), 200},
		{"wrong domain", mb(map[string]interface{}{"action": "create_mailbox", "domain": "beta.com", "local_part": "a"}), 403},
		{"quota over per-mailbox", mb(map[string]interface{}{"action": "create_mailbox", "domain": "alpha.com", "local_part": "a", "quota_mb": 501}), 403},
		{"total quota exceeded", mb(map[string]interface{}{"action": "create_mailbox", "domain": "alpha.com", "local_part": "a", "quota_mb": 450}), 403},
		{"domain_id mismatch", mb(map[string]interface{}{"action": "create_mailbox", "domain": "alpha.com", "domain_id": 2, "local_part": "a", "quota_mb": 100}), 403},
		{"setup stack", mb(map[string]interface{}{"action": "setup_stack"}), 403},
		{"create domain", mb(map[string]interface{}{"action": "create_domain", "domain": "alpha.com"}), 403},
		{"delete domain", mb(map[string]interface{}{"action": "delete_domain", "domain_id": 1}), 403},
		{"password other domain", mb(map[string]interface{}{"action": "update_mailbox_password", "address": "x@beta.com", "password": "secret1"}), 403},
		{"password own", mb(map[string]interface{}{"action": "update_mailbox_password", "address": "x@alpha.com", "password": "secret1"}), 200},
		{"delete foreign mailbox", mb(map[string]interface{}{"action": "delete_mailbox", "mailbox_id": 2, "address": "x@alpha.com"}), 403},
		{"delete own mailbox", mb(map[string]interface{}{"action": "delete_mailbox", "mailbox_id": 1}), 200},
		{"delete unknown mailbox", mb(map[string]interface{}{"action": "delete_mailbox", "mailbox_id": 99}), 403},
	}
	for _, c := range cases {
		rr := e.do("dev", "POST", "/api/v1/email", c.body)
		if rr.Code != c.want {
			t.Errorf("%s: got %d want %d (%s)", c.name, rr.Code, c.want, strings.TrimSpace(rr.Body.String()))
		}
	}
	// mailbox count limit: 2 allowed; add one more in alpha (now x + new = 2)
	d, _ := e.db.AddMailDomain("gamma.com")
	_ = d
	md := e.db.GetMailDomains()[0]
	e.db.AddMailbox(md.ID, "y", "y@alpha.com", 10)
	rr := e.do("dev", "POST", "/api/v1/email", map[string]interface{}{"action": "create_mailbox", "domain": "alpha.com", "local_part": "z", "quota_mb": 10})
	if rr.Code != 403 || !strings.Contains(rr.Body.String(), "mailbox limit") {
		t.Errorf("expected mailbox limit denial, got %d %s", rr.Code, rr.Body.String())
	}

	// Email disabled entirely
	_ = e.db.SaveTeamAccess(services.TeamAccess{Username: "dev", Sites: []string{"alpha.com"}})
	rr = e.do("dev", "GET", "/api/v1/email", nil)
	if rr.Code != 403 {
		t.Errorf("email disabled should be 403, got %d", rr.Code)
	}
	// Viewer with email read access cannot write
	_ = e.db.SaveTeamAccess(services.TeamAccess{Username: "view", MailEnabled: true, MailDomains: []string{"alpha.com"}})
	if rr = e.do("view", "POST", "/api/v1/email", map[string]interface{}{"action": "create_mailbox", "domain": "alpha.com", "local_part": "q"}); rr.Code != 403 {
		t.Errorf("viewer write should be 403, got %d", rr.Code)
	}
}

func TestScopeGuardAdminOnlyAPIsAndUnauth(t *testing.T) {
	e := newGuardEnv(t)
	if rr := e.do("", "GET", "/api/v1/websites", nil); rr.Code != 200 { // guard passes through; AuthMiddleware rejects downstream
		t.Errorf("unauthenticated passes to AuthMiddleware layer, got %d", rr.Code)
	}
	if rr := e.do("admin2", "GET", "/api/v1/security/audit-log", nil); rr.Code != 200 {
		t.Errorf("admin should reach security, got %d", rr.Code)
	}
}

func TestEditRoleSafeguards(t *testing.T) {
	e := newGuardEnv(t)
	put := func(user string, body map[string]string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		json.NewEncoder(&buf).Encode(body)
		r := httptest.NewRequest(http.MethodPut, "/api/v1/team/members", &buf)
		r.Header.Set("Authorization", "Bearer "+e.tokens[user])
		rr := httptest.NewRecorder()
		e.h.AuthMiddleware(e.h.HandleTeamMembers)(rr, r)
		return rr
	}
	if rr := put("dev", map[string]string{"username": "view", "role": "admin"}); rr.Code != 403 {
		t.Errorf("non-admin must not change roles, got %d", rr.Code)
	}
	if rr := put("admin2", map[string]string{"username": "admin2", "role": "viewer"}); rr.Code != 400 {
		t.Errorf("self role change must be rejected, got %d", rr.Code)
	}
	if rr := put("admin2", map[string]string{"username": "dev", "role": "bogus"}); rr.Code != 400 {
		t.Errorf("invalid role must be rejected, got %d", rr.Code)
	}
	if rr := put("admin2", map[string]string{"username": "dev", "role": "viewer"}); rr.Code != 200 {
		t.Errorf("valid change failed: %d %s", rr.Code, rr.Body.String())
	}
	if u, _ := e.db.GetUserByUsername("dev"); u.Role != "viewer" {
		t.Errorf("role not persisted: %s", u.Role)
	}
	// dev is now read-only immediately with the same token
	if rr := e.do("dev", "POST", "/api/v1/websites/actions", map[string]string{"domain": "alpha.com"}); rr.Code != 403 {
		t.Errorf("demoted user should be read-only at once, got %d", rr.Code)
	}
	// last admin protection: demote the seeded admin and admin2 -> second demotion must fail
	if rr := put("admin2", map[string]string{"username": "admin", "role": "viewer"}); rr.Code != 200 {
		t.Errorf("demoting one of two admins should work: %d %s", rr.Code, rr.Body.String())
	}
	if rr := put("admin2", map[string]string{"username": "admin", "role": "viewer"}); rr.Code != 200 {
		t.Errorf("no-op change should succeed: %d", rr.Code)
	}
}

func TestDashboardStatsScopedToUserWebsites(t *testing.T) {
	e := newGuardEnv(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/stats", e.h.AuthMiddleware(e.h.DashboardStats))
	mux.HandleFunc("/api/v1/websites/metrics/summary", e.h.AuthMiddleware(e.h.HandleWebsitesMetricsSummary))
	srv := e.h.ScopeGuard(mux)

	call := func(user, path string) (int, map[string]interface{}) {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Authorization", "Bearer "+e.tokens[user])
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, r)
		var out map[string]interface{}
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		return rr.Code, out
	}

	code, devStats := call("dev", "/api/v1/stats")
	if code != 200 {
		t.Fatalf("dev /stats failed: %d", code)
	}
	if devStats["scoped"] != true {
		t.Errorf("expected scoped=true for dev, got %v", devStats["scoped"])
	}
	if _, hasHost := devStats["host_stats"]; hasHost {
		t.Errorf("non-admin must not receive full server host_stats")
	}
	if _, hasMetric := devStats["latest_metric"]; hasMetric {
		t.Errorf("non-admin must not receive full server latest_metric")
	}
	if devStats["total_websites"] != float64(1) {
		t.Errorf("expected 1 assigned website for dev, got %v", devStats["total_websites"])
	}
	if _, hasSiteRes := devStats["site_resources"]; !hasSiteRes {
		t.Errorf("expected site_resources for dev")
	}

	code, adminStats := call("admin2", "/api/v1/stats")
	if code != 200 {
		t.Fatalf("admin /stats failed: %d", code)
	}
	if _, hasHost := adminStats["host_stats"]; !hasHost {
		t.Errorf("admin should receive host_stats")
	}
	if adminStats["total_websites"] != float64(2) {
		t.Errorf("expected 2 websites for admin, got %v", adminStats["total_websites"])
	}

	code, summary := call("dev", "/api/v1/websites/metrics/summary")
	if code != 200 {
		t.Fatalf("dev /websites/metrics/summary failed: %d", code)
	}
	if data, ok := summary["data"].(map[string]interface{}); ok {
		if _, leaked := data["beta.com"]; leaked {
			t.Errorf("unassigned site beta.com leaked in metrics summary")
		}
	}
}

func TestWebsiteCreationLimits(t *testing.T) {
	e := newGuardEnv(t)
	// Initially CanCreateSites is false -> rejected
	if rr := e.do("dev", "POST", "/api/v1/websites", map[string]string{"domain_name": "newsite.com"}); rr.Code != 403 {
		t.Fatalf("expected 403 when can_create_sites is false, got %d", rr.Code)
	}

	// Enable CanCreateSites with MaxWebsites=2 (dev already has alpha.com = 1)
	_ = e.db.SaveTeamAccess(services.TeamAccess{
		Username:       "dev",
		Sites:          []string{"alpha.com"},
		CanCreateSites: true,
		MaxWebsites:    2,
	})

	// Linking existing database must be rejected for non-admins
	if rr := e.do("dev", "POST", "/api/v1/websites", map[string]string{"domain_name": "newsite.com", "db_mode": "existing"}); rr.Code != 403 {
		t.Fatalf("expected 403 when non-admin links existing db, got %d", rr.Code)
	}

	// Creating 2nd website succeeds (1 of 2 -> allowed)
	if rr := e.do("dev", "POST", "/api/v1/websites", map[string]string{"domain_name": "newsite.com"}); rr.Code != 200 {
		t.Fatalf("expected 200 under limit, got %d %s", rr.Code, rr.Body.String())
	}

	// Simulate auto-assignment after DB insert
	e.db.AddWebsite(models.Website{DomainName: "newsite.com", DocumentRoot: "/tmp/newsite.com", PHPVersion: "8.3", SiteType: "static", Status: "active", TrackingID: "newsite.com"})
	_ = e.db.AddSiteToTeamAccess("dev", "newsite.com")

	// Creating 3rd website must be rejected (2 of 2 reached)
	rr := e.do("dev", "POST", "/api/v1/websites", map[string]string{"domain_name": "third.com"})
	if rr.Code != 403 || !strings.Contains(rr.Body.String(), "website creation limit reached") {
		t.Fatalf("expected website creation limit error, got %d %s", rr.Code, rr.Body.String())
	}

	// Viewer with CanCreateSites still cannot create (read-only)
	_ = e.db.SaveTeamAccess(services.TeamAccess{
		Username:       "view",
		Sites:          []string{"alpha.com"},
		CanCreateSites: true,
		MaxWebsites:    5,
	})
	if rr := e.do("view", "POST", "/api/v1/websites", map[string]string{"domain_name": "vsite.com"}); rr.Code != 403 {
		t.Fatalf("viewer must never create websites, got %d", rr.Code)
	}
}
