package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"

	"hoatzingenz-protection/api/services"
)

type contextKey string

const (
	UserContextKey contextKey = "authenticated_user"
)

// WAF Threat Patterns
var (
	sqliRegex     = regexp.MustCompile(`(?i)(union\s+select|select\s+.*\s+from|drop\s+table|delete\s+from|insert\s+into|or\s+1=1|information_schema|pg_sleep|sleep\(\d+\)|benchmark\()`)
	xssRegex      = regexp.MustCompile(`(?i)(<script|javascript:|onerror\s*=|onload\s*=|<iframe|<object|document\.cookie|window\.location|eval\()`)
	pathTravRegex = regexp.MustCompile(`(\.\./|\.\.\\|/etc/passwd|/etc/shadow|%00)`)
	cmdInjRegex   = regexp.MustCompile(`(;|\&\&|\|\||` + "`" + `)\s*(cat|ls|id|whoami|curl|wget|bash|sh|rm)\b`)
)

// isCodeOrAdminBodyEndpoint returns true for authenticated admin endpoints whose JSON bodies
// legitimately contain SQL, HTML, PHP, Nginx configs, cron commands, or shell commands.
func isCodeOrAdminBodyEndpoint(path string) bool {
	suffixes := []string{
		"/database/restore",
		"/database/query",
		"/website/files",
		"/websites/files",
		"/website/vhost",
		"/websites/vhost",
		"/website/cron",
		"/websites/cron",
		"/website/terminal",
		"/websites/terminal",
		"/website/cli",
		"/websites/cli",
		"/websites/git",
		"/websites/laravel/env",
	}
	if strings.HasPrefix(path, "/api/v1/webhooks/git/") {
		return true
	}
	for _, s := range suffixes {
		if strings.HasSuffix(path, s) {
			return true
		}
	}
	return false
}

// WAFSecurityFilter scans incoming requests for SQLi, XSS, Path Traversal, and OS Command Execution attacks.
func WAFSecurityFilter(r *http.Request) (bool, string) {
	// 1. Scan Request URI & Query String
	uri := r.RequestURI
	if sqliRegex.MatchString(uri) {
		return true, "SQL Injection payload detected in URI"
	}
	if xssRegex.MatchString(uri) {
		return true, "Cross-Site Scripting (XSS) payload detected in URI"
	}
	if pathTravRegex.MatchString(uri) {
		return true, "Path Traversal attack detected in URI"
	}

	// 2. Scan Headers
	for key, values := range r.Header {
		if strings.EqualFold(key, "Authorization") || strings.EqualFold(key, "Cookie") || strings.EqualFold(key, "User-Agent") {
			continue
		}
		for _, val := range values {
			if sqliRegex.MatchString(val) {
				return true, "SQL Injection payload detected in Header: " + key
			}
			if xssRegex.MatchString(val) {
				return true, "XSS payload detected in Header: " + key
			}
		}
	}

	// 3. Scan bounded JSON POST / PUT bodies (skip large multipart uploads & code/SQL endpoints)
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if r.Body != nil && (r.Method == http.MethodPost || r.Method == http.MethodPut) &&
		!strings.HasPrefix(ct, "multipart/") && !isCodeOrAdminBodyEndpoint(r.URL.Path) {
		const maxInspect = 256 * 1024
		limited := io.LimitReader(r.Body, maxInspect+1)
		bodyBytes, err := io.ReadAll(limited)
		if err == nil && len(bodyBytes) > 0 {
			if len(bodyBytes) > maxInspect {
				// Restore full stream without inspecting oversized payload
				r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(bodyBytes), r.Body))
				return false, ""
			}
			r.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
			bodyStr := string(bodyBytes)

			if sqliRegex.MatchString(bodyStr) {
				return true, "SQL Injection payload detected in request body"
			}
			if xssRegex.MatchString(bodyStr) {
				return true, "Cross-Site Scripting (XSS) payload detected in request body"
			}
			if cmdInjRegex.MatchString(bodyStr) {
				return true, "OS Command Execution payload detected in request body"
			}
		}
	}

	return false, ""
}

func isAllowedCORSOrigin(origin, reqHost string) bool {
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	// Always allow same-host origin
	if strings.EqualFold(u.Host, reqHost) {
		return true
	}
	// Allow explicitly configured origins via HZ_ALLOWED_ORIGINS (comma-separated)
	if allowed := strings.TrimSpace(os.Getenv("HZ_ALLOWED_ORIGINS")); allowed != "" {
		for _, item := range strings.Split(allowed, ",") {
			if strings.EqualFold(strings.TrimSpace(item), origin) {
				return true
			}
		}
	}
	return false
}

// SecurityHeadersMiddleware adds WAF filtering, HSTS, CSP, and hardening headers to all HTTP responses
func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Set Hardened HTTP Headers
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

		// Strict same-origin / allowlisted CORS
		origin := r.Header.Get("Origin")
		if origin != "" && isAllowedCORSOrigin(origin, r.Host) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		}
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Agent-Key, X-API-Key")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		// WAF Threat Filter Inspection
		if threatBlocked, reason := WAFSecurityFilter(r); threatBlocked {
			log.Printf("[WAF THREAT BLOCKED] IP: %s | Path: %s | Threat: %s", r.RemoteAddr, r.URL.Path, reason)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status": "blocked",
				"error":  "Security Threat Blocked: WAF Filter detected malicious payload",
				"reason": reason,
			})
			return
		}

		next.ServeHTTP(w, r)
	})
}

// AuthMiddleware protects routes requiring a valid JWT token or DB-registered API Key
func (h *APIHandler) AuthMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			next(w, r)
			return
		}

		// 1. Public endpoints
		if r.URL.Path == "/api/v1/health" || r.URL.Path == "/api/v1/auth/login" {
			next(w, r)
			return
		}

		// 2. Check Bearer JWT token in Authorization header (or ?token= for SSE streams)
		tokenStr := ""
		authHeader := r.Header.Get("Authorization")
		if strings.HasPrefix(authHeader, "Bearer ") {
			tokenStr = strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		} else if r.URL.Path == "/api/v1/events/stream" || r.URL.Path == "/api/v1/websites/git/stream" {
			tokenStr = strings.TrimSpace(r.URL.Query().Get("token"))
		}

		if tokenStr != "" {
			claims, err := services.ValidateToken(tokenStr)
			if err == nil {
				tokenHash := services.HashToken(tokenStr)
				if h.DBStore != nil && h.DBStore.IsSessionRevoked(tokenHash) {
					writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Session terminated: This session has been revoked by an administrator."})
					return
				}
				if h.DBStore != nil {
					h.DBStore.TouchSession(tokenHash)
				}
				ctx := context.WithValue(r.Context(), UserContextKey, claims)
				next(w, r.WithContext(ctx))
				return
			}
		}

		// 3. Check X-Agent-Key or X-API-Key against SQLite api_keys table (no hardcoded backdoor keys)
		apiKey := r.Header.Get("X-Agent-Key")
		if apiKey == "" {
			apiKey = r.Header.Get("X-API-Key")
		}
		if apiKey == "" {
			apiKey = r.Header.Get("X-Api-Key")
		}
		if apiKey != "" && h.DBStore != nil && h.DBStore.VerifyAPIKey(apiKey) {
			next(w, r)
			return
		}

		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Unauthorized: Missing or invalid authentication token"})
	}
}

// RequireRole enforces Role-Based Access Control (RBAC) on protected endpoints
func (h *APIHandler) RequireRole(roles ...string) func(http.HandlerFunc) http.HandlerFunc {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return h.AuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := r.Context().Value(UserContextKey).(*services.JWTClaims)
			if !ok || claims == nil {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "Forbidden: User JWT session required for this endpoint"})
				return
			}
			userRole := strings.ToUpper(claims.Role)
			for _, rName := range roles {
				if strings.EqualFold(userRole, rName) || userRole == "OWNER" || userRole == "SUPERADMIN" || userRole == "ADMIN" {
					next(w, r)
					return
				}
			}
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Forbidden: Insufficient role permissions for this endpoint"})
		})
	}
}
