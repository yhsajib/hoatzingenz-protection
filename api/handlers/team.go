package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"hoatzingenz-protection/api/models"
	"hoatzingenz-protection/api/services"
)

var teamUsernameCleanRe = regexp.MustCompile(`[^a-z0-9._-]`)

func isTeamAdmin(user *models.User) bool {
	if user == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(user.Role)) {
	case "admin", "superadmin", "owner":
		return true
	default:
		return false
	}
}

func normalizeTeamRole(raw string) string {
	r := strings.ToLower(strings.TrimSpace(raw))
	switch r {
	case "admin", "superadmin", "owner", "administrator":
		return "admin"
	case "developer":
		return "developer"
	case "operator":
		return "operator"
	case "viewer", "auditor":
		return "viewer"
	}
	switch {
	case strings.Contains(r, "admin") || strings.Contains(r, "owner"):
		return "admin"
	case strings.Contains(r, "dev") || strings.Contains(r, "db") || strings.Contains(r, "database"):
		return "developer"
	case strings.Contains(r, "oper") || strings.Contains(r, "sec"):
		return "operator"
	case strings.Contains(r, "view") || strings.Contains(r, "audit"):
		return "viewer"
	default:
		return "developer"
	}
}

func teamRoleTitle(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "admin", "superadmin", "owner":
		return "Super Admin"
	case "developer":
		return "Developer"
	case "operator":
		return "Security Operator"
	case "viewer":
		return "Viewer"
	default:
		if role != "" {
			return strings.ToUpper(role[:1]) + role[1:]
		}
		return "Viewer"
	}
}

func teamRolePermissions(role string) []string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "admin", "superadmin", "owner":
		return []string{"all"}
	case "operator":
		return []string{"security", "diagnostics", "monitoring", "backups"}
	case "developer":
		return []string{"websites", "databases", "files", "terminal"}
	default:
		return []string{"read"}
	}
}

func sanitizeTeamUsername(raw, fallbackEmail string) string {
	u := strings.ToLower(strings.TrimSpace(raw))
	if u == "" && strings.TrimSpace(fallbackEmail) != "" {
		u = strings.ToLower(strings.Split(strings.TrimSpace(fallbackEmail), "@")[0])
	}
	u = teamUsernameCleanRe.ReplaceAllString(u, "")
	if len(u) > 30 {
		u = u[:30]
	}
	return u
}

func resolvePanelBaseURL(r *http.Request) string {
	// 1. Prefer configured panel domain if present
	if data, err := os.ReadFile("/var/lib/hoatzingenz/panel_domain.json"); err == nil {
		var cfg struct {
			Configured bool   `json:"configured"`
			Domain     string `json:"domain"`
			SSLEnabled bool   `json:"ssl_enabled"`
		}
		if json.Unmarshal(data, &cfg) == nil && strings.TrimSpace(cfg.Domain) != "" {
			scheme := "https"
			if !cfg.SSLEnabled {
				scheme = "http"
			}
			return fmt.Sprintf("%s://%s", scheme, strings.TrimSpace(cfg.Domain))
		}
	}

	// 2. Use Origin header if valid HTTP(S) URL
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if u, err := url.Parse(origin); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			return u.Scheme + "://" + u.Host
		}
	}

	// 3. Reverse proxy forwarded headers or request host
	proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if proto == "" {
		if r.TLS != nil {
			proto = "https"
		} else {
			proto = "http"
		}
	}
	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	if host == "" {
		host = "localhost:8080"
	}
	return proto + "://" + host
}

func stripHeaderCRLF(v string) string {
	v = strings.ReplaceAll(v, "\r", "")
	v = strings.ReplaceAll(v, "\n", "")
	return strings.TrimSpace(v)
}

func sendTeamInviteEmail(toEmail, toName, roleTitle, invitedBy, inviteURL string, expiresAt time.Time, panelBaseURL string) (bool, string) {
	toEmail = stripHeaderCRLF(toEmail)
	if toEmail == "" {
		return false, "No recipient email address provided"
	}

	fromDomain := "localhost"
	if u, err := url.Parse(panelBaseURL); err == nil && u.Hostname() != "" && net.ParseIP(u.Hostname()) == nil {
		host := strings.ToLower(u.Hostname())
		// e.g. panel.hoatzinlabs.com -> hoatzinlabs.com
		parts := strings.Split(host, ".")
		if len(parts) >= 3 && (parts[0] == "panel" || parts[0] == "cp" || parts[0] == "admin") {
			fromDomain = strings.Join(parts[1:], ".")
		} else {
			fromDomain = host
		}
	}
	fromAddr := "noreply@" + fromDomain

	greeting := "Hello,"
	if cleanName := stripHeaderCRLF(toName); cleanName != "" {
		greeting = fmt.Sprintf("Hello %s,", cleanName)
	}

	subject := "You're invited to join HoatzinGenz Protection Panel"
	body := fmt.Sprintf(
		"%s\n\n"+
			"%s has invited you to join the HoatzinGenz Protection Control Panel as %s.\n\n"+
			"Accept your invitation and set your password using this one-time link:\n"+
			"%s\n\n"+
			"This invitation expires on %s UTC.\n"+
			"If you were not expecting this invitation, you can safely ignore this email.\n",
		greeting,
		stripHeaderCRLF(invitedBy),
		stripHeaderCRLF(roleTitle),
		stripHeaderCRLF(inviteURL),
		expiresAt.UTC().Format("2006-01-02 15:04"),
	)

	var msg bytes.Buffer
	msg.WriteString("From: HoatzinGenz Protection <" + fromAddr + ">\r\n")
	msg.WriteString("To: " + toEmail + "\r\n")
	msg.WriteString("Subject: " + subject + "\r\n")
	msg.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString("Content-Type: text/plain; charset=UTF-8\r\n\r\n")
	msg.WriteString(body)

	// 1. Try local sendmail (Postfix / Exim / msmtp)
	sendmailPath := ""
	for _, candidate := range []string{"/usr/sbin/sendmail", "/usr/bin/sendmail"} {
		if _, err := os.Stat(candidate); err == nil {
			sendmailPath = candidate
			break
		}
	}
	if sendmailPath == "" {
		if p, err := exec.LookPath("sendmail"); err == nil {
			sendmailPath = p
		}
	}
	if sendmailPath != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, sendmailPath, "-t", "-i", "-f", fromAddr)
		cmd.Stdin = bytes.NewReader(msg.Bytes())
		if out, err := cmd.CombinedOutput(); err == nil {
			return true, fmt.Sprintf("Invitation email queued to %s via local mail server.", toEmail)
		} else if len(out) > 0 {
			// Fall through to local SMTP attempt
			_ = out
		}
	}

	// 2. Fallback: local Postfix SMTP on 127.0.0.1:25
	conn, err := net.DialTimeout("tcp", "127.0.0.1:25", 3*time.Second)
	if err == nil {
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		client, cerr := smtp.NewClient(conn, "127.0.0.1")
		if cerr == nil {
			defer client.Close()
			if err := client.Mail(fromAddr); err == nil {
				if err := client.Rcpt(toEmail); err == nil {
					if wc, err := client.Data(); err == nil {
						_, werr := wc.Write(msg.Bytes())
						_ = wc.Close()
						if werr == nil {
							_ = client.Quit()
							return true, fmt.Sprintf("Invitation email sent to %s via local SMTP.", toEmail)
						}
					}
				}
			}
		} else {
			_ = conn.Close()
		}
	}

	return false, "Local mail server unavailable — copy and share the invite link directly."
}

func formatInvitationResponse(inv models.TeamInvitation) map[string]interface{} {
	displayStatus := "invited"
	if inv.Status == "expired" {
		displayStatus = "expired"
	} else if inv.Status != "pending" {
		displayStatus = inv.Status
	}
	name := inv.Name
	if name == "" {
		if inv.Username != "" {
			name = inv.Username
		} else {
			name = inv.Email
		}
	}
	return map[string]interface{}{
		"id":          inv.ID,
		"name":        name,
		"username":    inv.Username,
		"email":       inv.Email,
		"role":        teamRoleTitle(inv.Role),
		"raw_role":    inv.Role,
		"permissions": teamRolePermissions(inv.Role),
		"invited_by":  inv.InvitedBy,
		"status":      displayStatus,
		"raw_status":  inv.Status,
		"expires_at":  inv.ExpiresAt.UTC().Format(time.RFC3339),
		"created_at":  inv.CreatedAt.UTC().Format(time.RFC3339),
	}
}

// HandleTeamMembers manages real SQLite panel user accounts (GET list, PUT update role/password, DELETE remove)
func (h *APIHandler) HandleTeamMembers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if sc := scopeFrom(r); sc != nil && !sc.Admin {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Administrator privileges required"})
			return
		}
		members := make([]map[string]interface{}, 0)
		invitations := make([]map[string]interface{}, 0)
		if h.DBStore != nil {
			users := h.DBStore.GetUsers()
			accessMap := h.DBStore.ListTeamAccess()
			for _, u := range users {
				email := ""
				displayName := u.Username
				if raw, _, err := h.DBStore.GetUserProfile(u.ID); err == nil {
					var p UserProfile
					if err := json.Unmarshal([]byte(raw), &p); err == nil {
						if p.Email != "" {
							email = p.Email
						}
						if p.DisplayName != "" {
							displayName = p.DisplayName
						}
					}
				}

				members = append(members, map[string]interface{}{
					"id":                 u.ID,
					"name":               displayName,
					"email":              email,
					"username":           u.Username,
					"role":               teamRoleTitle(u.Role),
					"raw_role":           u.Role,
					"permissions":        teamRolePermissions(u.Role),
					"two_factor_enabled": u.TwoFactorEnabled,
					"status":             "active",
					"access":             accessMap[strings.ToLower(u.Username)],
					"last_login":         u.CreatedAt.Format(time.RFC3339),
				})
			}

			if invs, err := h.DBStore.ListTeamInvitations(); err == nil {
				for _, inv := range invs {
					invitations = append(invitations, formatInvitationResponse(inv))
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":      "success",
			"members":     members,
			"invitations": invitations,
		})

	case http.MethodPut:
		actor, code, msg := h.currentUser(r)
		if actor == nil {
			writeJSON(w, code, map[string]string{"error": msg})
			return
		}
		if !isTeamAdmin(actor) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Administrator privileges required"})
			return
		}
		var req struct {
			Username string `json:"username"`
			Role     string `json:"role"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Username) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username is required"})
			return
		}
		targetUsername := strings.TrimSpace(req.Username)
		if strings.TrimSpace(req.Role) == "" && strings.TrimSpace(req.Password) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "role or password is required"})
			return
		}

		updatedParts := make([]string, 0, 2)
		if strings.TrimSpace(req.Role) != "" {
			role := strings.ToLower(strings.TrimSpace(req.Role))
			switch role {
			case "admin", "operator", "developer", "viewer":
			default:
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid role (expected admin, operator, developer, or viewer)"})
				return
			}
			target, terr := h.DBStore.GetUserByUsername(targetUsername)
			if terr != nil || target == nil {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "User not found"})
				return
			}
			if strings.EqualFold(target.Username, actor.Username) && normalizeTeamRole(target.Role) != role {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "You cannot change your own role; ask another administrator"})
				return
			}
			if isTeamAdmin(target) && role != "admin" {
				admins := 0
				for _, u := range h.DBStore.GetUsers() {
					if isTeamAdmin(&u) {
						admins++
					}
				}
				if admins <= 1 {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Cannot demote the last remaining administrator"})
					return
				}
			}
			if normalizeTeamRole(target.Role) == role {
				writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": target.Username + " already has the " + teamRoleTitle(role) + " role"})
				return
			}
			if err := h.DBStore.UpdateUserRole(targetUsername, role); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to update role: " + err.Error()})
				return
			}
			updatedParts = append(updatedParts, "role")
		}
		if strings.TrimSpace(req.Password) != "" {
			if err := services.ValidatePasswordStrength(req.Password); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			hash, err := services.HashPassword(req.Password)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to hash password"})
				return
			}
			if err := h.DBStore.UpdateUserPassword(targetUsername, hash); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to update password: " + err.Error()})
				return
			}
			updatedParts = append(updatedParts, "password")
		}

		writeJSON(w, http.StatusOK, map[string]string{
			"status":  "success",
			"message": fmt.Sprintf("Updated %s for %s", strings.Join(updatedParts, " and "), targetUsername),
		})

	case http.MethodDelete:
		actor, code, msg := h.currentUser(r)
		if actor == nil {
			writeJSON(w, code, map[string]string{"error": msg})
			return
		}
		if !isTeamAdmin(actor) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Administrator privileges required"})
			return
		}
		username := strings.TrimSpace(r.URL.Query().Get("username"))
		if username == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username parameter is required"})
			return
		}
		if strings.EqualFold(username, actor.Username) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Cannot delete your own active account"})
			return
		}
		if err := h.DBStore.DeleteUser(username); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to delete user: " + err.Error()})
			return
		}
		h.DBStore.DeleteTeamAccess(username)
		writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": "User " + username + " removed"})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
	}
}

type teamMemberActionRequest struct {
	Mode                 string `json:"mode"` // "password" or "invite"
	Name                 string `json:"name"`
	Username             string `json:"username"`
	Email                string `json:"email"`
	Role                 string `json:"role"`
	Password             string `json:"password"`
	AutoGeneratePassword bool   `json:"auto_generate_password"`
	ExpiresHours         int    `json:"expires_hours"`
	SendEmail            *bool  `json:"send_email"`
	CanCreateSites       bool   `json:"can_create_sites"`
	MaxWebsites          int    `json:"max_websites"`
}

// HandleTeamCreate creates a team account directly with a password.
func (h *APIHandler) HandleTeamCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	actor, code, msg := h.currentUser(r)
	if actor == nil {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	if !isTeamAdmin(actor) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Administrator privileges required to create team members"})
		return
	}
	var req teamMemberActionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON payload"})
		return
	}
	req.Mode = "password"
	h.createTeamMemberWithPassword(w, actor, req)
}

// HandleTeamInvite handles both direct password creation (mode="password") and invitation link creation (mode="invite").
func (h *APIHandler) HandleTeamInvite(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	actor, code, msg := h.currentUser(r)
	if actor == nil {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	if !isTeamAdmin(actor) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Administrator privileges required to add team members"})
		return
	}
	var req teamMemberActionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON payload"})
		return
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		if strings.TrimSpace(req.Password) != "" || req.AutoGeneratePassword {
			mode = "password"
		} else {
			mode = "invite"
		}
	}

	switch mode {
	case "password", "create", "direct":
		h.createTeamMemberWithPassword(w, actor, req)
	case "invite", "link", "email":
		h.createTeamInvitation(w, r, actor, req)
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid mode (expected 'password' or 'invite')"})
	}
}

func (h *APIHandler) createTeamMemberWithPassword(w http.ResponseWriter, actor *models.User, req teamMemberActionRequest) {
	username := sanitizeTeamUsername(req.Username, req.Email)
	if len(username) < 3 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Username must be at least 3 characters (letters, numbers, ., _, -)"})
		return
	}

	cleanEmail := strings.TrimSpace(req.Email)
	if cleanEmail != "" {
		if _, err := mail.ParseAddress(cleanEmail); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Please enter a valid email address"})
			return
		}
	}

	role := normalizeTeamRole(req.Role)

	password := req.Password
	autoGenerated := false
	if strings.TrimSpace(password) == "" {
		if req.AutoGeneratePassword {
			password = services.GenerateSecurePassword(16)
			autoGenerated = true
		} else {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Password is required when creating an account directly"})
			return
		}
	} else {
		if err := services.ValidatePasswordStrength(password); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}

	hash, err := services.HashPassword(password)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to hash password"})
		return
	}

	uid, err := h.DBStore.CreateUser(username, hash, role)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "Could not create user (username may already exist)"})
		return
	}

	profile := defaultUserProfile(username)
	if strings.TrimSpace(req.Name) != "" {
		profile.DisplayName = clip(req.Name, 120)
	}
	if cleanEmail != "" {
		profile.Email = clip(cleanEmail, 254)
	}
	if b, err := json.Marshal(profile); err == nil {
		_ = h.DBStore.SaveUserProfile(uid, string(b))
	}

	if role != "admin" && role != "viewer" && req.CanCreateSites {
		maxSites := req.MaxWebsites
		if maxSites < 0 {
			maxSites = 0
		}
		_ = h.DBStore.SaveTeamAccess(services.TeamAccess{
			Username:       username,
			CanCreateSites: true,
			MaxWebsites:    maxSites,
			UpdatedBy:      actor.Username,
		})
	}

	h.DBStore.RecordSecurityEvent(models.SecurityEvent{
		EventType:  "TEAM_USER_CREATED",
		Severity:   "info",
		Source:     "auth-guard",
		Payload:    fmt.Sprintf("Administrator '%s' created team account '%s' with role '%s' (direct password)", actor.Username, username, role),
		TargetPath: "/api/v1/team/create",
	})

	msg := fmt.Sprintf("Team account '%s' created and ready to sign in.", username)
	if autoGenerated {
		msg = fmt.Sprintf("Account '%s' created with generated password. Share it securely.", username)
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"status":             "success",
		"mode":               "password",
		"message":            msg,
		"id":                 uid,
		"username":           username,
		"name":               profile.DisplayName,
		"email":              profile.Email,
		"role":               teamRoleTitle(role),
		"raw_role":           role,
		"temporary_password": password,
		"password":           password,
	})
}

func (h *APIHandler) createTeamInvitation(w http.ResponseWriter, r *http.Request, actor *models.User, req teamMemberActionRequest) {
	cleanEmail := strings.ToLower(strings.TrimSpace(req.Email))
	if cleanEmail == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Email address is required to send an invitation"})
		return
	}
	if _, err := mail.ParseAddress(cleanEmail); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Please enter a valid email address"})
		return
	}

	suggestedUsername := sanitizeTeamUsername(req.Username, cleanEmail)
	if strings.TrimSpace(req.Username) != "" {
		if len(suggestedUsername) < 3 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Username must be at least 3 characters (letters, numbers, ., _, -)"})
			return
		}
		if existing, err := h.DBStore.GetUserByUsername(suggestedUsername); err == nil && existing != nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": fmt.Sprintf("Username '%s' is already taken", suggestedUsername)})
			return
		}
	}

	if hasPending, err := h.DBStore.HasPendingInvitationForEmail(cleanEmail); err == nil && hasPending {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "A pending invitation already exists for this email. Use Regenerate Link or Revoke first."})
		return
	}

	role := normalizeTeamRole(req.Role)
	expiresHours := req.ExpiresHours
	if expiresHours <= 0 {
		expiresHours = 72
	}
	if expiresHours > 720 {
		expiresHours = 720
	}

	rawToken := services.GenerateRandomHex(32)
	tokenHash := services.HashToken(rawToken)
	expiresAt := time.Now().UTC().Add(time.Duration(expiresHours) * time.Hour)

	inv := models.TeamInvitation{
		TokenHash: tokenHash,
		Name:      clip(req.Name, 120),
		Username:  suggestedUsername,
		Email:     clip(cleanEmail, 254),
		Role:      role,
		InvitedBy: actor.Username,
		Status:    "pending",
		ExpiresAt: expiresAt,
		CreatedAt: time.Now().UTC(),
	}
	id, err := h.DBStore.CreateTeamInvitation(inv)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to create invitation: " + err.Error()})
		return
	}
	inv.ID = id

	baseURL := resolvePanelBaseURL(r)
	inviteURL := fmt.Sprintf("%s/invite/%s", strings.TrimRight(baseURL, "/"), rawToken)

	shouldSendEmail := true
	if req.SendEmail != nil {
		shouldSendEmail = *req.SendEmail
	}
	emailSent := false
	emailStatus := "Email delivery skipped — copy and share the invite link directly."
	if shouldSendEmail {
		emailSent, emailStatus = sendTeamInviteEmail(inv.Email, inv.Name, teamRoleTitle(role), actor.Username, inviteURL, expiresAt, baseURL)
	}

	h.DBStore.RecordSecurityEvent(models.SecurityEvent{
		EventType:  "TEAM_INVITE_CREATED",
		Severity:   "info",
		Source:     "auth-guard",
		Payload:    fmt.Sprintf("Administrator '%s' created invitation #%d for '%s' with role '%s' (expires %s)", actor.Username, id, inv.Email, role, expiresAt.Format(time.RFC3339)),
		TargetPath: "/api/v1/team/invite",
	})

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"status":       "success",
		"mode":         "invite",
		"message":      fmt.Sprintf("Invitation created for %s", inv.Email),
		"invitation":   formatInvitationResponse(inv),
		"invite_url":   inviteURL,
		"expires_at":   expiresAt.Format(time.RFC3339),
		"email_sent":   emailSent,
		"email_status": emailStatus,
	})
}

// HandleTeamInvitations lists (GET) or revokes (DELETE ?id=...) pending invitations.
func (h *APIHandler) HandleTeamInvitations(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list := make([]map[string]interface{}, 0)
		if h.DBStore != nil {
			if invs, err := h.DBStore.ListTeamInvitations(); err == nil {
				for _, inv := range invs {
					list = append(list, formatInvitationResponse(inv))
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":      "success",
			"invitations": list,
		})

	case http.MethodDelete:
		actor, code, msg := h.currentUser(r)
		if actor == nil {
			writeJSON(w, code, map[string]string{"error": msg})
			return
		}
		if !isTeamAdmin(actor) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Administrator privileges required"})
			return
		}
		idStr := strings.TrimSpace(r.URL.Query().Get("id"))
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || id <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid invitation id is required"})
			return
		}
		if err := h.DBStore.RevokeTeamInvitation(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to revoke invitation: " + err.Error()})
			return
		}
		h.DBStore.RecordSecurityEvent(models.SecurityEvent{
			EventType:  "TEAM_INVITE_REVOKED",
			Severity:   "info",
			Source:     "auth-guard",
			Payload:    fmt.Sprintf("Administrator '%s' revoked team invitation #%d", actor.Username, id),
			TargetPath: "/api/v1/team/invitations",
		})
		writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": "Invitation revoked"})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
	}
}

// HandleTeamInvitationResend rotates the token, extends expiration, and optionally resends the invitation email.
func (h *APIHandler) HandleTeamInvitationResend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	actor, code, msg := h.currentUser(r)
	if actor == nil {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	if !isTeamAdmin(actor) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Administrator privileges required"})
		return
	}

	var req struct {
		ID           int64 `json:"id"`
		ExpiresHours int   `json:"expires_hours"`
		SendEmail    *bool `json:"send_email"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil || req.ID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid invitation id is required"})
		return
	}

	inv, err := h.DBStore.GetTeamInvitationByID(req.ID)
	if err != nil || inv == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Invitation not found"})
		return
	}
	if inv.Status != "pending" && inv.Status != "expired" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": fmt.Sprintf("Cannot resend invitation with status '%s'", inv.Status)})
		return
	}

	expiresHours := req.ExpiresHours
	if expiresHours <= 0 {
		expiresHours = 72
	}
	if expiresHours > 720 {
		expiresHours = 720
	}

	rawToken := services.GenerateRandomHex(32)
	tokenHash := services.HashToken(rawToken)
	newExpiry := time.Now().UTC().Add(time.Duration(expiresHours) * time.Hour)

	if err := h.DBStore.RefreshTeamInvitation(inv.ID, tokenHash, newExpiry); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to regenerate invitation: " + err.Error()})
		return
	}
	inv.Status = "pending"
	inv.ExpiresAt = newExpiry

	baseURL := resolvePanelBaseURL(r)
	inviteURL := fmt.Sprintf("%s/invite/%s", strings.TrimRight(baseURL, "/"), rawToken)

	shouldSendEmail := true
	if req.SendEmail != nil {
		shouldSendEmail = *req.SendEmail
	}
	emailSent := false
	emailStatus := "Email delivery skipped — copy and share the regenerated link."
	if shouldSendEmail {
		emailSent, emailStatus = sendTeamInviteEmail(inv.Email, inv.Name, teamRoleTitle(inv.Role), actor.Username, inviteURL, newExpiry, baseURL)
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":       "success",
		"message":      fmt.Sprintf("Generated a fresh invite link for %s", inv.Email),
		"invitation":   formatInvitationResponse(*inv),
		"invite_url":   inviteURL,
		"expires_at":   newExpiry.Format(time.RFC3339),
		"email_sent":   emailSent,
		"email_status": emailStatus,
	})
}

// HandleTeamInviteVerify is a public endpoint that validates an invite token for the Accept Invite screen.
func (h *APIHandler) HandleTeamInviteVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	rawToken := strings.TrimSpace(r.URL.Query().Get("token"))
	if len(rawToken) < 16 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid invitation token"})
		return
	}
	if h.DBStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Database unavailable"})
		return
	}

	inv, err := h.DBStore.GetTeamInvitationByTokenHash(services.HashToken(rawToken))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to verify invitation"})
		return
	}
	if inv == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Invitation link is invalid or has been replaced."})
		return
	}
	if inv.Status == "accepted" {
		writeJSON(w, http.StatusGone, map[string]string{"error": "This invitation has already been accepted. Please sign in with your account."})
		return
	}
	if inv.Status == "revoked" {
		writeJSON(w, http.StatusGone, map[string]string{"error": "This invitation has been revoked by an administrator."})
		return
	}
	if inv.Status == "expired" || time.Now().UTC().After(inv.ExpiresAt) {
		writeJSON(w, http.StatusGone, map[string]string{"error": "This invitation link has expired. Ask an administrator to regenerate a fresh link."})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"valid":      true,
		"invitation": formatInvitationResponse(*inv),
	})
}

// HandleTeamInviteAccept is a public endpoint where an invited user sets their password and activates their account.
func (h *APIHandler) HandleTeamInviteAccept(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	if h.DBStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Database unavailable"})
		return
	}

	var req struct {
		Token    string `json:"token"`
		Username string `json:"username"`
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request payload"})
		return
	}

	rawToken := strings.TrimSpace(req.Token)
	if len(rawToken) < 16 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid invitation token"})
		return
	}

	inv, err := h.DBStore.GetTeamInvitationByTokenHash(services.HashToken(rawToken))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to lookup invitation"})
		return
	}
	if inv == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Invitation link is invalid or has been replaced."})
		return
	}
	if inv.Status != "pending" || time.Now().UTC().After(inv.ExpiresAt) {
		writeJSON(w, http.StatusGone, map[string]string{"error": "This invitation is no longer active. Request a new invite link from your administrator."})
		return
	}

	username := sanitizeTeamUsername(req.Username, inv.Username)
	if username == "" {
		username = sanitizeTeamUsername("", inv.Email)
	}
	if len(username) < 3 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Username must be at least 3 characters (letters, numbers, ., _, -)"})
		return
	}

	if err := services.ValidatePasswordStrength(req.Password); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	hash, err := services.HashPassword(req.Password)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to hash password"})
		return
	}

	uid, err := h.DBStore.CreateUser(username, hash, inv.Role)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": fmt.Sprintf("Username '%s' is already taken. Please choose a different username.", username)})
		return
	}

	displayName := clip(req.Name, 120)
	if displayName == "" {
		displayName = inv.Name
	}
	if displayName == "" {
		displayName = username
	}
	profile := defaultUserProfile(username)
	profile.DisplayName = displayName
	profile.Email = inv.Email
	if b, err := json.Marshal(profile); err == nil {
		_ = h.DBStore.SaveUserProfile(uid, string(b))
	}

	_ = h.DBStore.MarkTeamInvitationAccepted(inv.ID, username)

	user := models.User{
		ID:        uid,
		Username:  username,
		Role:      inv.Role,
		CreatedAt: time.Now(),
	}

	token, exp, err := services.GenerateToken(user, 24*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Account created, but failed to issue session token. Please sign in."})
		return
	}

	clientIP := services.GetClientIP(r)
	tokenHash := services.HashToken(token)
	clientMAC := services.ResolveClientMAC(clientIP, r.UserAgent(), r.Header.Get("X-Device-MAC"))
	deviceInfo := services.ParseDeviceInfo(r.UserAgent())
	sessID := fmt.Sprintf("sess_%s_%x", user.Username, time.Now().UnixNano()%1000000)

	loc := "Remote WAN / External"
	if clientIP == "127.0.0.1" || clientIP == "::1" || clientIP == "localhost" {
		loc = "Local Management Console (Host Interface)"
	} else if strings.HasPrefix(clientIP, "192.168.") || strings.HasPrefix(clientIP, "10.") || strings.HasPrefix(clientIP, "172.") {
		loc = "Internal Subnet / LAN"
	}

	_ = h.DBStore.CreateSession(models.UserSession{
		ID:         sessID,
		UserID:     user.ID,
		Username:   user.Username,
		Role:       user.Role,
		IPAddress:  clientIP,
		MACAddress: clientMAC,
		UserAgent:  r.UserAgent(),
		DeviceInfo: deviceInfo,
		Location:   loc,
		TokenHash:  tokenHash,
		IsActive:   true,
		CreatedAt:  time.Now(),
	})

	h.DBStore.RecordSecurityEvent(models.SecurityEvent{
		EventType:  "TEAM_INVITE_ACCEPTED",
		Severity:   "info",
		Source:     "auth-guard",
		Payload:    fmt.Sprintf("User '%s' (%s) accepted team invitation #%d with role '%s' from IP %s", username, inv.Email, inv.ID, inv.Role, clientIP),
		TargetPath: "/api/v1/team/invite/accept",
	})

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"status":     "success",
		"message":    fmt.Sprintf("Welcome, %s! Your account has been activated.", displayName),
		"token":      token,
		"expires_at": exp.Format(time.RFC3339),
		"user":       user,
	})
}
