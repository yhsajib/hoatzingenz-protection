package handlers

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"hoatzingenz-protection/api/models"
	"hoatzingenz-protection/api/services"
)

const ftpSshdDropInPath = "/etc/ssh/sshd_config.d/90-hoatzingenz-ftp.conf"

// resolveFTPAccessPath validates and resolves an FTP access path.
// If domainName is provided, the path is constrained to that website's root directory
// (supporting empty/"/" for site root, relative subpaths like "wp-content/uploads",
// or full paths inside the site root).
// If domainName is empty, the path is constrained to WebRootBase() (e.g. /var/www/html).
func resolveFTPAccessPath(domainName, rawPath string) (string, error) {
	webRoot := filepath.Clean(services.WebRootBase())
	p := strings.TrimSpace(rawPath)

	if strings.ContainsAny(p, "\x00\r\n\"'`$;|&<>") {
		return "", fmt.Errorf("access path contains invalid characters")
	}

	// Reject explicit parent-directory traversal segments before cleaning
	for _, seg := range strings.Split(filepath.ToSlash(p), "/") {
		if seg == ".." {
			return "", fmt.Errorf("path traversal ('..') is not allowed")
		}
	}

	if domainName != "" {
		if !services.ValidDomain(domainName) {
			return "", fmt.Errorf("valid domain_name is required")
		}
		siteRoot := filepath.Clean(services.SiteRootDir(domainName))
		if p == "" || p == "/" {
			return siteRoot, nil
		}

		pSlash := filepath.ToSlash(p)
		siteSlash := filepath.ToSlash(siteRoot)
		webRootSlash := filepath.ToSlash(webRoot)

		var target string
		if pSlash == siteSlash || strings.HasPrefix(pSlash, siteSlash+"/") {
			target = filepath.Clean(filepath.FromSlash(pSlash))
		} else if strings.HasPrefix(pSlash, webRootSlash+"/") || pSlash == webRootSlash {
			return "", fmt.Errorf("access path must stay inside %s", siteRoot)
		} else {
			rel := strings.TrimPrefix(pSlash, "/")
			target = filepath.Clean(filepath.Join(siteRoot, filepath.FromSlash(rel)))
		}

		if target != siteRoot && !strings.HasPrefix(target, siteRoot+string(os.PathSeparator)) {
			return "", fmt.Errorf("access path escapes website root (%s)", siteRoot)
		}
		return target, nil
	}

	// Standalone custom path (no domain selected): must stay under WebRootBase()
	if p == "" || p == "/" {
		return webRoot, nil
	}
	pSlash := filepath.ToSlash(p)
	webRootSlash := filepath.ToSlash(webRoot)

	var target string
	if pSlash == webRootSlash || strings.HasPrefix(pSlash, webRootSlash+"/") {
		target = filepath.Clean(filepath.FromSlash(pSlash))
	} else if strings.HasPrefix(pSlash, "/") {
		// Treat absolute paths outside webRoot as invalid rather than silently remapping /etc -> /var/www/html/etc
		return "", fmt.Errorf("custom access path must be inside %s (or a relative subfolder)", webRoot)
	} else {
		target = filepath.Clean(filepath.Join(webRoot, filepath.FromSlash(pSlash)))
	}

	if target != webRoot && !strings.HasPrefix(target, webRoot+string(os.PathSeparator)) {
		return "", fmt.Errorf("access path escapes web root (%s)", webRoot)
	}
	return target, nil
}

func setSystemUserPassword(username, password string) error {
	cmd := exec.Command("chpasswd")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("%s:%s\n", username, password))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func isSystemdUnitActive(units ...string) bool {
	for _, u := range units {
		out, err := exec.Command("systemctl", "is-active", u).Output()
		if err == nil && strings.TrimSpace(string(out)) == "active" {
			return true
		}
	}
	return false
}

// syncFTPSshdConfig writes /etc/ssh/sshd_config.d/90-hoatzingenz-ftp.conf so
// panel-managed FTP/SFTP accounts can log in via SFTP jailed to their starting
// directory without shell access, even when using /usr/sbin/nologin.
func (h *APIHandler) syncFTPSshdConfig() {
	if h.VHostEngine == nil || !h.VHostEngine.Live() {
		return
	}
	if _, err := os.Stat("/etc/ssh/sshd_config.d"); err != nil {
		return
	}

	var accounts []models.FTPAccount
	if h.DBStore != nil {
		accounts = h.DBStore.GetFTPAccounts()
	} else if h.Store != nil {
		accounts = h.Store.GetFTPAccounts()
	}

	var sb strings.Builder
	sb.WriteString("# Managed by HoatzinGenz Control Panel - DO NOT EDIT MANUALLY\n")
	activeCount := 0
	for _, acc := range accounts {
		if acc.Status == "suspended" {
			continue
		}
		if !validFTPUserRe.MatchString(acc.Username) || reservedSysUsers[acc.Username] {
			continue
		}
		if acc.Path == "" || strings.ContainsAny(acc.Path, "\r\n\"'`") {
			continue
		}
		activeCount++
		sb.WriteString(fmt.Sprintf("\nMatch User %s\n", acc.Username))
		sb.WriteString(fmt.Sprintf("    ForceCommand internal-sftp -d %s\n", acc.Path))
		sb.WriteString("    AllowTcpForwarding no\n")
		sb.WriteString("    X11Forwarding no\n")
		sb.WriteString("    PermitTTY no\n")
		sb.WriteString("    PasswordAuthentication yes\n")
	}

	prev, prevErr := os.ReadFile(ftpSshdDropInPath)

	if activeCount == 0 {
		_ = os.Remove(ftpSshdDropInPath)
		_ = exec.Command("systemctl", "reload", "ssh").Run()
		return
	}

	if err := os.WriteFile(ftpSshdDropInPath, []byte(sb.String()), 0600); err != nil {
		log.Printf("[FTP WARN] Failed to write %s: %v", ftpSshdDropInPath, err)
		return
	}

	// Validate sshd configuration before reloading so we never break SSH access
	if out, err := exec.Command("sshd", "-t").CombinedOutput(); err != nil {
		log.Printf("[FTP WARN] sshd -t failed after updating FTP drop-in, rolling back: %v (%s)", err, strings.TrimSpace(string(out)))
		if prevErr == nil {
			_ = os.WriteFile(ftpSshdDropInPath, prev, 0600)
		} else {
			_ = os.Remove(ftpSshdDropInPath)
		}
		return
	}

	if err := exec.Command("systemctl", "reload", "ssh").Run(); err != nil {
		_ = exec.Command("systemctl", "reload", "sshd").Run()
	}
}

func (h *APIHandler) lookupWebsiteID(domain string) int64 {
	if domain == "" {
		return 0
	}
	var sites []models.Website
	if h.DBStore != nil {
		sites = h.DBStore.GetWebsites()
	} else if h.Store != nil {
		sites = h.Store.GetWebsites()
	}
	for _, s := range sites {
		if strings.EqualFold(s.DomainName, domain) {
			return s.ID
		}
	}
	return 0
}

func extractRequestHost(r *http.Request) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

// HandleFTPAccounts handles GET, POST, PUT/PATCH, and DELETE for /api/v1/ftp.
func (h *APIHandler) HandleFTPAccounts(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		var list []models.FTPAccount
		if h.DBStore != nil {
			list = h.DBStore.GetFTPAccounts()
		} else if h.Store != nil {
			list = h.Store.GetFTPAccounts()
		}
		if list == nil {
			list = []models.FTPAccount{}
		}

		sftpActive := isSystemdUnitActive("ssh", "sshd")
		ftpActive := isSystemdUnitActive("vsftpd", "proftpd", "pure-ftpd")

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"data": list,
			"meta": map[string]interface{}{
				"web_root_base": services.WebRootBase(),
				"server_host":   extractRequestHost(r),
				"sftp_port":     22,
				"sftp_active":   sftpActive,
				"ftp_port":      21,
				"ftp_active":    ftpActive,
			},
		})

	case http.MethodPost:
		var req models.FTPAccount
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid payload"})
			return
		}
		req.Username = strings.ToLower(strings.TrimSpace(req.Username))
		req.DomainName = strings.ToLower(strings.TrimSpace(req.DomainName))
		if req.DomainName == "custom" {
			req.DomainName = ""
		}
		req.Password = strings.TrimSpace(req.Password)

		if !validFTPUserRe.MatchString(req.Username) || reservedSysUsers[req.Username] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid or reserved FTP username (3-31 lowercase alphanumeric/underscore/hyphen chars, starting with a letter)"})
			return
		}
		if len(req.Password) < 8 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Password is required and must be at least 8 characters"})
			return
		}
		if strings.ContainsAny(req.Password, "\r\n") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Password cannot contain newline characters"})
			return
		}

		accessPath, err := resolveFTPAccessPath(req.DomainName, req.Path)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		req.Path = accessPath
		if req.DomainName == "" {
			req.DomainName = "custom"
		} else if req.WebsiteID == 0 {
			req.WebsiteID = h.lookupWebsiteID(req.DomainName)
		}
		if req.Status != "suspended" {
			req.Status = "active"
		}

		// Duplicate username check before touching the OS
		if h.DBStore != nil {
			if existing, _ := h.DBStore.GetFTPAccountByUsername(req.Username); existing != nil {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "FTP account with this username already exists"})
				return
			}
		} else if h.Store != nil {
			if existing, ok := h.Store.GetFTPAccountByUsername(req.Username); ok && existing != nil {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "FTP account with this username already exists"})
				return
			}
		}

		createdSysUser := false
		if h.VHostEngine != nil && h.VHostEngine.Live() {
			if exec.Command("id", "-u", req.Username).Run() == nil {
				writeJSON(w, http.StatusConflict, map[string]string{"error": fmt.Sprintf("System user '%s' already exists on this server", req.Username)})
				return
			}

			if err := os.MkdirAll(accessPath, 0775); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("Failed to create access directory %s: %v", accessPath, err)})
				return
			}

			shell := "/usr/sbin/nologin"
			if _, err := os.Stat(shell); err != nil {
				shell = "/bin/false"
			}

			// Try adding to www-data group so the FTP user can read/write web files seamlessly
			args := []string{"-M", "-d", accessPath, "-s", shell, "-G", "www-data", req.Username}
			if out, err := exec.Command("useradd", args...).CombinedOutput(); err != nil {
				// Fallback without -G www-data if group doesn't exist
				fallbackArgs := []string{"-M", "-d", accessPath, "-s", shell, req.Username}
				if out2, err2 := exec.Command("useradd", fallbackArgs...).CombinedOutput(); err2 != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{
						"error": fmt.Sprintf("Failed to create system FTP user: %v (%s / %s)", err2, strings.TrimSpace(string(out)), strings.TrimSpace(string(out2))),
					})
					return
				}
			}
			createdSysUser = true

			if err := setSystemUserPassword(req.Username, req.Password); err != nil {
				_ = exec.Command("userdel", req.Username).Run()
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to set FTP user password: " + err.Error()})
				return
			}

			if req.Status == "suspended" {
				_ = exec.Command("usermod", "-L", req.Username).Run()
			}
		}

		if h.DBStore != nil {
			created, err := h.DBStore.AddFTPAccount(req)
			if err != nil {
				if createdSysUser {
					_ = exec.Command("userdel", req.Username).Run()
				}
				writeJSON(w, http.StatusConflict, map[string]string{"error": "Failed to save FTP account: " + err.Error()})
				return
			}
			h.syncFTPSshdConfig()
			writeJSON(w, http.StatusCreated, created)
			return
		}
		if h.Store != nil {
			created := h.Store.AddFTPAccount(req)
			h.syncFTPSshdConfig()
			writeJSON(w, http.StatusCreated, created)
			return
		}

	case http.MethodPut, http.MethodPatch:
		var req struct {
			ID         int64  `json:"id"`
			Username   string `json:"username"`
			DomainName string `json:"domain_name"`
			Path       string `json:"path"`
			Password   string `json:"password"`
			Status     string `json:"status"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid payload"})
			return
		}
		req.Username = strings.ToLower(strings.TrimSpace(req.Username))
		req.DomainName = strings.ToLower(strings.TrimSpace(req.DomainName))
		req.Password = strings.TrimSpace(req.Password)
		req.Status = strings.ToLower(strings.TrimSpace(req.Status))

		var existing *models.FTPAccount
		if h.DBStore != nil {
			if req.ID > 0 {
				existing, _ = h.DBStore.GetFTPAccountByID(req.ID)
			} else if req.Username != "" {
				existing, _ = h.DBStore.GetFTPAccountByUsername(req.Username)
			}
		} else if h.Store != nil {
			if req.ID > 0 {
				existing, _ = h.Store.GetFTPAccountByID(req.ID)
			} else if req.Username != "" {
				existing, _ = h.Store.GetFTPAccountByUsername(req.Username)
			}
		}
		if existing == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "FTP account not found"})
			return
		}

		updated := *existing

		// Resolve domain & access path if provided
		if req.DomainName != "" || req.Path != "" {
			effectiveDomain := req.DomainName
			if effectiveDomain == "" && existing.DomainName != "custom" {
				effectiveDomain = existing.DomainName
			}
			if effectiveDomain == "custom" {
				effectiveDomain = ""
			}
			newPath, err := resolveFTPAccessPath(effectiveDomain, req.Path)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			updated.Path = newPath
			if effectiveDomain == "" {
				updated.DomainName = "custom"
				updated.WebsiteID = 0
			} else {
				updated.DomainName = effectiveDomain
				updated.WebsiteID = h.lookupWebsiteID(effectiveDomain)
			}
		}

		// Validate status if provided
		if req.Status != "" {
			if req.Status != "active" && req.Status != "suspended" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Status must be 'active' or 'suspended'"})
				return
			}
			updated.Status = req.Status
		}

		// Validate password if provided
		if req.Password != "" {
			if len(req.Password) < 8 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Password must be at least 8 characters"})
				return
			}
			if strings.ContainsAny(req.Password, "\r\n") {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Password cannot contain newline characters"})
				return
			}
		}

		// Apply system-level changes when live
		if h.VHostEngine != nil && h.VHostEngine.Live() {
			if updated.Path != existing.Path {
				if err := os.MkdirAll(updated.Path, 0775); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("Failed to create access directory %s: %v", updated.Path, err)})
					return
				}
				if out, err := exec.Command("usermod", "-d", updated.Path, existing.Username).CombinedOutput(); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("Failed to update user home directory: %v (%s)", err, strings.TrimSpace(string(out)))})
					return
				}
			}
			if req.Password != "" {
				if err := setSystemUserPassword(existing.Username, req.Password); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to update FTP password: " + err.Error()})
					return
				}
			}
			if updated.Status != existing.Status {
				flag := "-U"
				if updated.Status == "suspended" {
					flag = "-L"
				}
				if out, err := exec.Command("usermod", flag, existing.Username).CombinedOutput(); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("Failed to update account lock state: %v (%s)", err, strings.TrimSpace(string(out)))})
					return
				}
			}
		}

		if h.DBStore != nil {
			saved, err := h.DBStore.UpdateFTPAccount(updated)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to update FTP account: " + err.Error()})
				return
			}
			h.syncFTPSshdConfig()
			writeJSON(w, http.StatusOK, saved)
			return
		}
		if h.Store != nil {
			saved, _ := h.Store.UpdateFTPAccount(updated)
			h.syncFTPSshdConfig()
			writeJSON(w, http.StatusOK, saved)
			return
		}

	case http.MethodDelete:
		idStr := r.URL.Query().Get("id")
		username := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("username")))
		id, _ := strconv.ParseInt(idStr, 10, 64)

		// Look up username by ID if only ID was supplied
		if username == "" && id > 0 {
			if h.DBStore != nil {
				if acc, err := h.DBStore.GetFTPAccountByID(id); err == nil && acc != nil {
					username = acc.Username
				}
			} else if h.Store != nil {
				if acc, ok := h.Store.GetFTPAccountByID(id); ok && acc != nil {
					username = acc.Username
				}
			}
		}

		if username != "" {
			if !validFTPUserRe.MatchString(username) || reservedSysUsers[username] {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Refusing to delete invalid or reserved system user"})
				return
			}
			if h.VHostEngine != nil && h.VHostEngine.Live() {
				// Never pass -r so website files are preserved
				_ = exec.Command("userdel", username).Run()
			}
			if h.DBStore != nil {
				_ = h.DBStore.DeleteFTPAccount(username)
			}
			if h.Store != nil {
				h.Store.DeleteFTPAccountByUsername(username)
			}
		} else if id > 0 {
			if h.DBStore != nil {
				_ = h.DBStore.DeleteFTPAccountByID(id)
			}
			if h.Store != nil {
				h.Store.DeleteFTPAccount(id)
			}
		} else {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Either id or username is required"})
			return
		}

		h.syncFTPSshdConfig()
		writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": "FTP account deleted"})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
	}
}
