package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"

	"hoatzingenz-protection/api/models"
	"hoatzingenz-protection/api/services"
)

// ---------------------------------------------------------------------------
// Team access scoping (per-member websites + email limits) and the central
// authorization guard that enforces roles and scopes on every API request.
// ---------------------------------------------------------------------------

const scopeContextKey contextKey = "team_scope"

// accessScope is the resolved authorization context of an interactive (JWT) user.
type accessScope struct {
	User   *models.User
	Role   string // normalized: admin, operator, developer, viewer
	Admin  bool
	Access services.TeamAccess
}

func (sc *accessScope) siteAllowed(domain string) bool {
	if sc == nil || sc.Admin {
		return true
	}
	domain = strings.ToLower(strings.TrimSpace(domain))
	for _, d := range sc.Access.Sites {
		if d == domain {
			return true
		}
	}
	return false
}

func (sc *accessScope) mailDomainAllowed(domain string) bool {
	if sc == nil || sc.Admin {
		return true
	}
	if !sc.Access.MailEnabled {
		return false
	}
	domain = strings.ToLower(strings.TrimSpace(domain))
	for _, d := range sc.Access.MailDomains {
		if d == domain {
			return true
		}
	}
	return false
}

// scopeFrom returns the scope attached by ScopeGuard, or nil for unrestricted
// callers (API-key / agent requests, which are authenticated separately).
func scopeFrom(r *http.Request) *accessScope {
	sc, _ := r.Context().Value(scopeContextKey).(*accessScope)
	return sc
}

// Site capabilities a scoped member may use, always bound to an assigned domain.
// Terminal, CLI, raw vhost editing, cloning, resource limits and global backup
// storage settings remain administrator-only on purpose.
var scopedSitePaths = map[string]bool{
	"/websites/actions":            true,
	"/websites/action":             true,
	"/websites/cron":               true,
	"/websites/security":           true,
	"/websites/ssl":                true,
	"/websites/logs":               true,
	"/websites/files":              true,
	"/websites/backups":            true,
	"/websites/backup":             true,
	"/websites/php-config":         true,
	"/websites/cache":              true,
	"/websites/metrics":            true,
	"/websites/download-wp-config": true,
	"/websites/git":                true,
	"/websites/git/deploy-key":     true,
	"/websites/git/deploy":         true,
	"/websites/git/deployments":    true,
	"/websites/git/stream":         true,
	"/websites/git/releases":       true,
	"/websites/git/rollback":       true,
	"/websites/laravel/env":        true,
	"/websites/laravel/artisan":    true,
	"/websites/laravel/runtime":    true,
}

var scopedMailActions = map[string]bool{
	"create_mailbox":          true,
	"update_mailbox_password": true,
	"delete_mailbox":          true,
	"get_dns_records":         true,
}

func deny(w http.ResponseWriter, msg string) {
	writeJSON(w, http.StatusForbidden, map[string]string{"error": "Forbidden: " + msg})
}

func normalizeAPIPath(p string) string {
	p = path.Clean("/" + p)
	p = strings.TrimPrefix(p, "/api/v1")
	p = strings.Replace(p, "/website/", "/websites/", 1)
	if p == "/website" {
		p = "/websites"
	}
	return p
}

func isReadMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// resolveScope builds the scope for a JWT claims holder from the live DB state, so
// role/scope changes take effect immediately.
func (h *APIHandler) resolveScope(claims *services.JWTClaims) *accessScope {
	if h.DBStore == nil {
		return nil
	}
	user, err := h.DBStore.GetUserByUsername(claims.Username)
	if err != nil || user == nil {
		return &accessScope{Role: "none"} // deleted user: deny everything
	}
	sc := &accessScope{User: user, Role: normalizeTeamRole(user.Role), Admin: isTeamAdmin(user)}
	if sc.Admin {
		sc.Role = "admin"
		return sc
	}
	sc.Access = h.DBStore.GetTeamAccess(user.Username)
	return sc
}

// ScopeGuard is the central authorization layer. It runs in front of the whole mux:
//   - admins: unrestricted
//   - viewers: read-only
//   - operators/developers: only their assigned websites and email domains (with limits)
//   - everything not explicitly delegated is administrator-only (default deny)
func (h *APIHandler) ScopeGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if r.Method == http.MethodOptions || !strings.HasPrefix(authHeader, "Bearer ") {
			next.ServeHTTP(w, r) // unauthenticated / API-key: handled by AuthMiddleware
			return
		}
		claims, err := services.ValidateToken(strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer ")))
		if err != nil {
			next.ServeHTTP(w, r) // AuthMiddleware will reject
			return
		}
		sc := h.resolveScope(claims)
		if sc == nil {
			next.ServeHTTP(w, r)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), scopeContextKey, sc))
		if sc.Admin {
			next.ServeHTTP(w, r)
			return
		}
		if sc.Role == "none" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Account no longer exists"})
			return
		}
		if !h.authorizeScoped(w, r, sc) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

// authorizeScoped returns true when the request may proceed (it may rewrite the
// request body); otherwise it has already written the error response.
func (h *APIHandler) authorizeScoped(w http.ResponseWriter, r *http.Request, sc *accessScope) bool {
	p := normalizeAPIPath(r.URL.Path)

	// Website preview: /sites/{domain}/...
	if strings.HasPrefix(r.URL.Path, "/sites/") {
		rest := strings.TrimPrefix(path.Clean(r.URL.Path), "/sites/")
		dom := strings.SplitN(rest, "/", 2)[0]
		if !sc.siteAllowed(dom) {
			deny(w, "this website is not assigned to your account")
			return false
		}
		return true
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		return true // static frontend
	}

	// Always available to any signed-in member.
	switch {
	case p == "/health", strings.HasPrefix(p, "/auth/"), p == "/profile", strings.HasPrefix(p, "/profile/"),
		p == "/team/access/me", strings.HasPrefix(p, "/team/invite/"):
		if p == "/profile/api-key/rotate" {
			break // API keys are admin-level credentials
		}
		return true
	case (p == "/stats" || p == "/dashboard/stats" || p == "/websites/metrics/summary") && isReadMethod(r.Method):
		return true
	}

	// Viewers are strictly read-only.
	if sc.Role == "viewer" && !isReadMethod(r.Method) {
		deny(w, "viewer accounts are read-only")
		return false
	}

	switch {
	case p == "/websites":
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			return true // handler filters the list to assigned sites
		case http.MethodPost:
			return h.authorizeSiteCreate(w, r, sc)
		case http.MethodPut, http.MethodPatch:
			return h.checkSiteRefs(w, r, sc, true)
		}
		deny(w, "only administrators can delete websites")
		return false

	case scopedSitePaths[p]:
		return h.checkSiteRefs(w, r, sc, false)

	case p == "/email":
		return h.authorizeMail(w, r, sc)
	}

	deny(w, "this area is restricted to administrators")
	return false
}

// authorizeSiteCreate enforces per-member website creation permission and max_websites quota.
func (h *APIHandler) authorizeSiteCreate(w http.ResponseWriter, r *http.Request, sc *accessScope) bool {
	if !sc.Access.CanCreateSites {
		deny(w, "website creation is not enabled for your account")
		return false
	}
	// Prevent non-admins from attaching another tenant's existing database.
	if body := readJSONBody(r); body != nil {
		if dbMode, ok := body["db_mode"].(string); ok && strings.EqualFold(strings.TrimSpace(dbMode), "existing") {
			deny(w, "linking existing databases is restricted to administrators")
			return false
		}
	}
	if sc.Access.MaxWebsites > 0 && h.DBStore != nil {
		existing := 0
		for _, s := range h.DBStore.GetWebsites() {
			if sc.siteAllowed(s.DomainName) {
				existing++
			}
		}
		if existing >= sc.Access.MaxWebsites {
			deny(w, fmt.Sprintf("website creation limit reached (%d of %d)", existing, sc.Access.MaxWebsites))
			return false
		}
	}
	return true
}

// readJSONBody reads (and restores) a JSON request body as a generic map.
func readJSONBody(r *http.Request) map[string]interface{} {
	if r.Body == nil || strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 10<<20))
	if err != nil {
		return nil
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var m map[string]interface{}
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

func replaceJSONBody(r *http.Request, m map[string]interface{}) {
	raw, _ := json.Marshal(m)
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))
	r.Header.Set("Content-Length", fmt.Sprint(len(raw)))
}

// checkSiteRefs verifies EVERY website reference in the request (query, JSON body,
// multipart form) is assigned to the member, and that at least one is present.
func (h *APIHandler) checkSiteRefs(w http.ResponseWriter, r *http.Request, sc *accessScope, allowID bool) bool {
	var domains []string
	q := r.URL.Query()
	for _, k := range []string{"domain", "domain_name", "site"} {
		if v := strings.TrimSpace(q.Get(k)); v != "" {
			domains = append(domains, v)
		}
	}
	var ids []int64

	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, 256<<20)
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid upload: " + err.Error()})
			return false
		}
		for _, k := range []string{"domain", "domain_name"} {
			if v := strings.TrimSpace(r.FormValue(k)); v != "" {
				domains = append(domains, v)
			}
		}
	} else if body := readJSONBody(r); body != nil {
		for _, k := range []string{"domain", "domain_name", "site"} {
			if v, ok := body[k].(string); ok && strings.TrimSpace(v) != "" {
				domains = append(domains, v)
			}
		}
		if allowID {
			if f, ok := body["id"].(float64); ok && f > 0 {
				ids = append(ids, int64(f))
			}
		}
	}
	if allowID {
		if v := strings.TrimSpace(q.Get("id")); v != "" {
			var n int64
			if _, err := fmt.Sscan(v, &n); err == nil && n > 0 {
				ids = append(ids, n)
			}
		}
	}
	for _, id := range ids {
		site, err := h.DBStore.GetWebsiteByID(id)
		if err != nil || site == nil {
			deny(w, "unknown website")
			return false
		}
		domains = append(domains, site.DomainName)
	}

	if len(domains) == 0 {
		deny(w, "a website must be specified for this operation")
		return false
	}
	for _, d := range domains {
		if !sc.siteAllowed(d) {
			deny(w, "website "+strings.ToLower(d)+" is not assigned to your account")
			return false
		}
	}
	return true
}

func addrDomain(addr string) string {
	addr = strings.ToLower(strings.TrimSpace(addr))
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		return addr[i+1:]
	}
	return ""
}

// authorizeMail restricts email access to assigned domains and enforces mailbox limits.
func (h *APIHandler) authorizeMail(w http.ResponseWriter, r *http.Request, sc *accessScope) bool {
	if !sc.Access.MailEnabled {
		deny(w, "email access is not enabled for your account")
		return false
	}
	if isReadMethod(r.Method) {
		return true // handler filters to assigned domains
	}
	if r.Method != http.MethodPost {
		deny(w, "unsupported method")
		return false
	}
	body := readJSONBody(r)
	if body == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON payload"})
		return false
	}
	str := func(k string) string { s, _ := body[k].(string); return strings.ToLower(strings.TrimSpace(s)) }
	num := func(k string) int64 { f, _ := body[k].(float64); return int64(f) }

	action := str("action")
	if action == "" && str("local_part") != "" {
		action = "create_mailbox"
	}
	if !scopedMailActions[action] {
		deny(w, "this email operation is restricted to administrators")
		return false
	}

	var mailboxes []models.Mailbox
	var domains []models.MailDomain
	if h.DBStore != nil {
		mailboxes = h.DBStore.GetMailboxes()
		domains = h.DBStore.GetMailDomains()
	}
	domainName := func(id int64) string {
		for _, d := range domains {
			if d.ID == id {
				return strings.ToLower(d.Name)
			}
		}
		return ""
	}

	switch action {
	case "get_dns_records":
		if !sc.mailDomainAllowed(str("domain")) {
			deny(w, "mail domain is not assigned to your account")
			return false
		}
	case "update_mailbox_password":
		if !sc.mailDomainAllowed(addrDomain(str("address"))) {
			deny(w, "mailbox is outside your assigned mail domains")
			return false
		}
		if q := num("quota_mb"); sc.Access.MaxQuotaMB > 0 && q > sc.Access.MaxQuotaMB {
			deny(w, fmt.Sprintf("mailbox quota exceeds your limit of %d MB", sc.Access.MaxQuotaMB))
			return false
		}
	case "delete_mailbox":
		// Authorize by the mailbox's real domain, never by client-supplied fields.
		id := num("mailbox_id")
		found := false
		for _, mb := range mailboxes {
			if mb.ID == id {
				found = true
				if !sc.mailDomainAllowed(addrDomain(mb.Address)) {
					deny(w, "mailbox is outside your assigned mail domains")
					return false
				}
			}
		}
		if !found {
			deny(w, "unknown mailbox")
			return false
		}
		if a := str("address"); a != "" { // handler trusts this field: force it to the real address
			for _, mb := range mailboxes {
				if mb.ID == id && strings.ToLower(mb.Address) != a {
					body["address"] = mb.Address
					replaceJSONBody(r, body)
				}
			}
		}
	case "create_mailbox":
		dom := str("domain")
		if !sc.mailDomainAllowed(dom) {
			deny(w, "mail domain is not assigned to your account")
			return false
		}
		// domain_id is trusted by the handler: it must belong to the same domain.
		if did := num("domain_id"); did > 0 && domainName(did) != dom {
			deny(w, "domain_id does not match domain")
			return false
		}
		quota := num("quota_mb")
		if quota <= 0 {
			quota = 2048 // handler default
			if sc.Access.MaxQuotaMB > 0 && quota > sc.Access.MaxQuotaMB {
				quota = sc.Access.MaxQuotaMB
			}
			body["quota_mb"] = quota
			replaceJSONBody(r, body)
		}
		if sc.Access.MaxQuotaMB > 0 && quota > sc.Access.MaxQuotaMB {
			deny(w, fmt.Sprintf("mailbox quota exceeds your limit of %d MB", sc.Access.MaxQuotaMB))
			return false
		}
		count, total := 0, int64(0)
		for _, mb := range mailboxes {
			if sc.mailDomainAllowed(addrDomain(mb.Address)) {
				count++
				total += mb.QuotaMB
			}
		}
		if sc.Access.MaxMailboxes > 0 && count >= sc.Access.MaxMailboxes {
			deny(w, fmt.Sprintf("mailbox limit reached (%d of %d)", count, sc.Access.MaxMailboxes))
			return false
		}
		if sc.Access.MaxTotalQuotaMB > 0 && total+quota > sc.Access.MaxTotalQuotaMB {
			deny(w, fmt.Sprintf("total mail storage limit would be exceeded (%d of %d MB used)", total, sc.Access.MaxTotalQuotaMB))
			return false
		}
	}
	return true
}

// filterWebsitesForScope / filterMailForScope are used by list handlers.
func filterWebsitesForScope(sc *accessScope, in []models.Website) []models.Website {
	if sc == nil || sc.Admin {
		return in
	}
	out := make([]models.Website, 0)
	for _, s := range in {
		if sc.siteAllowed(s.DomainName) {
			out = append(out, s)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------

// HandleTeamAccessMe returns the caller's own role and scope so the UI can adapt.
func (h *APIHandler) HandleTeamAccessMe(w http.ResponseWriter, r *http.Request) {
	sc := scopeFrom(r)
	if sc == nil || sc.User == nil {
		// API-key caller: full access
		writeJSON(w, http.StatusOK, map[string]interface{}{"role": "admin", "is_admin": true})
		return
	}
	resp := map[string]interface{}{
		"username":  sc.User.Username,
		"role":      sc.Role,
		"is_admin":  sc.Admin,
		"read_only": sc.Role == "viewer",
	}
	if !sc.Admin {
		resp["sites"] = sc.Access.Sites
		resp["can_create_sites"] = sc.Access.CanCreateSites && sc.Role != "viewer"
		resp["max_websites"] = sc.Access.MaxWebsites
		resp["mail"] = map[string]interface{}{
			"enabled":            sc.Access.MailEnabled,
			"domains":            sc.Access.MailDomains,
			"max_mailboxes":      sc.Access.MaxMailboxes,
			"max_quota_mb":       sc.Access.MaxQuotaMB,
			"max_total_quota_mb": sc.Access.MaxTotalQuotaMB,
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// HandleTeamAccess (admin only): GET ?username= (or all), PUT to save a member's scope.
func (h *APIHandler) HandleTeamAccess(w http.ResponseWriter, r *http.Request) {
	actor, code, msg := h.currentUser(r)
	if actor == nil {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	if !isTeamAdmin(actor) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Administrator privileges required"})
		return
	}
	if h.DBStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Database store unavailable"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		if u := strings.TrimSpace(r.URL.Query().Get("username")); u != "" {
			writeJSON(w, http.StatusOK, map[string]interface{}{"status": "success", "access": h.DBStore.GetTeamAccess(u)})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "success", "access": h.DBStore.ListTeamAccess()})

	case http.MethodPut:
		var req services.TeamAccess
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil || strings.TrimSpace(req.Username) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username is required"})
			return
		}
		target, err := h.DBStore.GetUserByUsername(strings.TrimSpace(req.Username))
		if err != nil || target == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "User not found"})
			return
		}
		if isTeamAdmin(target) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Administrators always have full access; scope applies to operator, developer and viewer roles"})
			return
		}
		req.Username = target.Username

		// Validate against reality: only existing websites / mail domains may be assigned.
		validSites := map[string]bool{}
		for _, s := range h.DBStore.GetWebsites() {
			validSites[strings.ToLower(s.DomainName)] = true
		}
		validMail := map[string]bool{}
		for _, d := range h.DBStore.GetMailDomains() {
			validMail[strings.ToLower(d.Name)] = true
		}
		for _, s := range req.Sites {
			if !validSites[strings.ToLower(strings.TrimSpace(s))] {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Unknown website: " + s})
				return
			}
		}
		for _, d := range req.MailDomains {
			if !validMail[strings.ToLower(strings.TrimSpace(d))] {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Unknown mail domain: " + d})
				return
			}
		}
		if req.MailEnabled && len(req.MailDomains) == 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Select at least one mail domain to enable email access"})
			return
		}
		if req.MaxQuotaMB > 0 && req.MaxTotalQuotaMB > 0 && req.MaxQuotaMB > req.MaxTotalQuotaMB {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Per-mailbox quota cannot exceed total storage limit"})
			return
		}
		req.UpdatedBy = actor.Username
		if err := h.DBStore.SaveTeamAccess(req); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to save access: " + err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"message": "Access updated for " + target.Username,
			"access":  h.DBStore.GetTeamAccess(target.Username),
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
	}
}
