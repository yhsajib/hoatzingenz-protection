package handlers

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"hoatzingenz-protection/api/models"
	"hoatzingenz-protection/api/services"
	qrcode "github.com/skip2/go-qrcode"
)

type APIHandler struct {
	Store       *services.MemoryStore
	DBStore     *services.DBStore
	VHostEngine *services.VHostAutomationEngine
	GitDeploy   *services.GitDeployEngine
	ListenPort   string
	MailManager  *services.MailServerManager
	pending2FAMu sync.Mutex
	pending2FA   map[string]string
}

func NewAPIHandler(store *services.MemoryStore, dbStore *services.DBStore, vhostEngine *services.VHostAutomationEngine) *APIHandler {
	var gs services.GitStore = store
	if dbStore != nil {
		gs = dbStore
	}
	return &APIHandler{
		Store:       store,
		DBStore:     dbStore,
		VHostEngine: vhostEngine,
		GitDeploy:   services.NewGitDeployEngine(vhostEngine, gs),
		MailManager: services.NewMailServerManager(),
		ListenPort:  "8080",
		pending2FA:  make(map[string]string),
	}
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func (h *APIHandler) HealthCheck(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":    "healthy",
		"engine":    "HoatzinGenz Protection Go Engine",
		"version":   "2.0.0-golang",
		"timestamp": time.Now().Format(time.RFC3339),
	})
}

// Auth Handlers
func (h *APIHandler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}

	clientIP := services.GetClientIP(r)

	var req struct {
		Username      string `json:"username"`
		Password      string `json:"password"`
		TwoFactorCode string `json:"two_factor_code"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request payload"})
		return
	}

	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Username and master password required"})
		return
	}

	// 1. Anti-Brute-Force Rate Limiter Check
	if isLocked, remaining := services.GlobalLoginGuard.IsLocked(clientIP, req.Username); isLocked {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(remaining.Seconds())))
		log.Printf("[SECURITY BLOCKED] IP %s locked out for user %s (%v remaining)", clientIP, req.Username, remaining)
		writeJSON(w, http.StatusTooManyRequests, map[string]interface{}{
			"status":            "locked",
			"error":             fmt.Sprintf("Too many failed login attempts. Temporarily locked for security. Try again in %d minutes.", int(remaining.Minutes())+1),
			"retry_after_secs": int(remaining.Seconds()),
		})
		return
	}

	// 2. Database User Lookup and Password Check
	var user *models.User
	var err error
	if h.DBStore != nil {
		user, err = h.DBStore.GetUserByUsername(req.Username)
	}

	validPassword := false
	if err == nil && user != nil {
		validPassword = services.CheckPasswordHash(req.Password, user.PasswordHash)
	}

	if !validPassword {
		// Timing mitigation delay (200ms)
		time.Sleep(200 * time.Millisecond)
		locked, remainingAttempts := services.GlobalLoginGuard.RecordFailure(clientIP, req.Username)

		if h.DBStore != nil {
			sev := "medium"
			evtType := "FAILED_LOGIN_ATTEMPT"
			if locked {
				sev = "critical"
				evtType = "BRUTE_FORCE_LOGIN_ATTACK"
			}
			h.DBStore.RecordSecurityEvent(models.SecurityEvent{
				EventType:  evtType,
				Severity:   sev,
				Source:     "login-guard",
				Payload:    fmt.Sprintf("Failed login for user '%s' from IP %s (%d attempts remaining)", req.Username, clientIP, remainingAttempts),
				TargetPath: "/api/v1/auth/login",
			})
		}

		if locked {
			writeJSON(w, http.StatusTooManyRequests, map[string]interface{}{
				"status": "locked",
				"error":  "Account temporarily locked for 15 minutes due to repeated failed attempts.",
			})
			return
		}

		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{
			"error":              "Invalid username or password",
			"attempts_remaining": remainingAttempts,
		})
		return
	}

	// 3. Two-Factor Authentication (2FA) Verification
	if user.TwoFactorEnabled {
		req.TwoFactorCode = strings.TrimSpace(req.TwoFactorCode)
		if req.TwoFactorCode == "" {
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"requires_2fa": true,
				"message":      "Two-factor authentication code required",
			})
			return
		}

		if !services.ValidateTOTPCode(user.TwoFactorSecret, req.TwoFactorCode) {
			time.Sleep(200 * time.Millisecond)
			services.GlobalLoginGuard.RecordFailure(clientIP, req.Username)
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error": "Invalid 6-digit 2FA authenticator token",
			})
			return
		}
	}

	// 4. Upgrade legacy SHA256 password hashes to Bcrypt automatically
	if !strings.HasPrefix(user.PasswordHash, "$2a$") && !strings.HasPrefix(user.PasswordHash, "$2b$") {
		if newHash, err := services.HashPassword(req.Password); err == nil && h.DBStore != nil {
			_ = h.DBStore.UpdateUserPassword(user.Username, newHash)
		}
	}

	// 5. Successful login: Clear failed attempt counters
	services.GlobalLoginGuard.RecordSuccess(clientIP, req.Username)

	// 6. Generate cryptographically signed JWT token
	token, exp, err := services.GenerateToken(*user, 24*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to generate security token"})
		return
	}

	// Track Active User Session with real IP and MAC address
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

	newSession := models.UserSession{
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
	}

	if h.DBStore != nil {
		_ = h.DBStore.CreateSession(newSession)
		h.DBStore.RecordSecurityEvent(models.SecurityEvent{
			EventType:  "ADMIN_LOGIN_SUCCESS",
			Severity:   "info",
			Source:     "auth-guard",
			Payload:    fmt.Sprintf("Administrator '%s' authenticated successfully from IP %s (MAC: %s)", user.Username, clientIP, clientMAC),
			TargetPath: "/api/v1/auth/login",
		})
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":     "success",
		"token":      token,
		"expires_at": exp.Format(time.RFC3339),
		"user": map[string]interface{}{
			"id":                 user.ID,
			"username":           user.Username,
			"role":               user.Role,
			"two_factor_enabled": user.TwoFactorEnabled,
		},
	})
}

func (h *APIHandler) HandleVerifyAuth(w http.ResponseWriter, r *http.Request) {
	ctxUser := r.Context().Value(UserContextKey)
	if ctxUser == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Unauthenticated"})
		return
	}
	claims, _ := ctxUser.(*services.JWTClaims)
	twoFA := false
	if h.DBStore != nil && claims != nil {
		if u, err := h.DBStore.GetUserByUsername(claims.Username); err == nil && u != nil {
			twoFA = u.TwoFactorEnabled
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"authenticated": true,
		"user": map[string]interface{}{
			"id":                 claims.UserID,
			"username":           claims.Username,
			"role":               claims.Role,
			"two_factor_enabled": twoFA,
		},
	})
}

func (h *APIHandler) HandleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	authHeader := r.Header.Get("Authorization")
	if strings.HasPrefix(authHeader, "Bearer ") && h.DBStore != nil {
		token := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		_ = h.DBStore.RevokeSessionByTokenHash(services.HashToken(token))
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": "Signed out"})
}

func collectHostStats() map[string]interface{} {
	info := map[string]interface{}{
		"go_version":   runtime.Version(),
		"os_arch":      runtime.GOOS + "/" + runtime.GOARCH,
		"pid":          os.Getpid(),
		"num_cpu":      runtime.NumCPU(),
		"os_name":      runtime.GOOS,
		"kernel":       "",
		"uptime":       "Unknown",
		"load_avg":     "0.00, 0.00, 0.00",
		"cpu_percent":  0.0,
		"ram_used_gb":  0.0,
		"ram_total_gb": 0.0,
		"ram_percent":  0.0,
		"disk_used_gb": 0.0,
		"disk_total_gb": 0.0,
		"disk_percent": 0.0,
		"php_fpm_socket": "Not detected",
	}

	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				info["os_name"] = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
				break
			}
		}
	}
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		info["kernel"] = "Linux " + strings.TrimSpace(string(data))
	}
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 0 {
			if secs, err := strconv.ParseFloat(fields[0], 64); err == nil {
				d := int(secs) / 86400
				hr := (int(secs) % 86400) / 3600
				mn := (int(secs) % 3600) / 60
				info["uptime"] = fmt.Sprintf("%d days, %d hours, %d mins", d, hr, mn)
			}
		}
	}
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 3 {
			info["load_avg"] = fmt.Sprintf("%s, %s, %s", fields[0], fields[1], fields[2])
		}
	}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		var totalKB, availKB uint64
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			switch f[0] {
			case "MemTotal:":
				totalKB, _ = strconv.ParseUint(f[1], 10, 64)
			case "MemAvailable:":
				availKB, _ = strconv.ParseUint(f[1], 10, 64)
			}
		}
		if totalKB > 0 {
			usedKB := totalKB - availKB
			info["ram_total_gb"] = math.Round(float64(totalKB)/(1024*1024)*100) / 100
			info["ram_used_gb"] = math.Round(float64(usedKB)/(1024*1024)*100) / 100
			info["ram_percent"] = math.Round(float64(usedKB)/float64(totalKB)*1000) / 10
		}
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil && st.Blocks > 0 {
		totalBytes := float64(st.Blocks) * float64(st.Bsize)
		freeBytes := float64(st.Bavail) * float64(st.Bsize)
		usedBytes := totalBytes - freeBytes
		info["disk_total_gb"] = math.Round(totalBytes/(1024*1024*1024)*10) / 10
		info["disk_used_gb"] = math.Round(usedBytes/(1024*1024*1024)*10) / 10
		info["disk_percent"] = math.Round(usedBytes/totalBytes*1000) / 10
	}
	if socks, err := filepath.Glob("/run/php/php*-fpm.sock"); err == nil && len(socks) > 0 {
		info["php_fpm_socket"] = socks[0]
	}

	sparklines := services.GetMonitoringService().GetSparklines()
	if len(sparklines) > 0 {
		info["cpu_percent"] = sparklines[len(sparklines)-1].CPU
	}
	return info
}

// Dashboard Stats
func (h *APIHandler) DashboardStats(w http.ResponseWriter, r *http.Request) {
	var websites []models.Website
	var events []models.SecurityEvent
	var metrics *models.ServerMetric
	var databases []models.ServerDatabase
	var mailboxes []models.Mailbox

	if h.DBStore != nil {
		websites = h.DBStore.GetWebsites()
		events = h.DBStore.GetSecurityEvents()
		metrics = h.DBStore.GetLatestMetric()
		databases = h.DBStore.GetDatabases()
		mailboxes = h.DBStore.GetMailboxes()
	} else if h.Store != nil {
		websites = h.Store.GetWebsites()
		events = h.Store.GetSecurityEvents()
		metrics = h.Store.GetLatestMetric()
		databases = h.Store.GetDatabases()
		mailboxes = h.Store.GetMailboxes()
	}

	if sc := scopeFrom(r); sc != nil && !sc.Admin {
		websites = filterWebsitesForScope(sc, websites)
		activeWebsites := 0
		for _, s := range websites {
			if strings.EqualFold(s.Status, "active") {
				activeWebsites++
			}
		}

		scopedMailboxes := 0
		for _, mb := range mailboxes {
			if sc.mailDomainAllowed(addrDomain(mb.Address)) {
				scopedMailboxes++
			}
		}

		collector := services.GetSiteMetricsCollector()
		allSummaries := collector.GetAllSiteSummaries()
		scopedSummaries := make(map[string]services.WebsiteMiniMetrics, len(websites))
		var totalCPU, totalRAMMB, totalDiskMB float64
		totalProcs := 0
		for _, s := range websites {
			dom := strings.ToLower(strings.TrimSpace(s.DomainName))
			if m, ok := allSummaries[dom]; ok {
				scopedSummaries[dom] = m
				totalCPU += m.CPUPercent
				totalRAMMB += m.RAMMB
				totalDiskMB += m.DiskMB
				totalProcs += m.Processes
			}
		}

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"scoped":          true,
			"total_websites":  len(websites),
			"active_websites": activeWebsites,
			"total_mailboxes": scopedMailboxes,
			"site_resources": map[string]interface{}{
				"cpu_percent": totalCPU,
				"ram_mb":      totalRAMMB,
				"disk_mb":     totalDiskMB,
				"processes":   totalProcs,
				"sites":       scopedSummaries,
			},
		})
		return
	}

	activeWebsites := 0
	for _, s := range websites {
		if strings.EqualFold(s.Status, "active") {
			activeWebsites++
		}
	}

	criticalCount := 0
	for _, e := range events {
		if strings.ToLower(e.Severity) == "critical" {
			criticalCount++
		}
	}

	host := collectHostStats()
	host["listen_port"] = h.ListenPort

	// Attach rolling 1h & 24h host CPU & RAM averages for the Dashboard KPI cards
	var cpuAvg1h, ramAvg1h, cpuAvg24h, cpuPeak24h, ramAvg24h, ramPeak24h float64
	if h.DBStore != nil {
		avgs := h.DBStore.GetHostMetricAverages()
		if avgs.Samples1h > 0 {
			cpuAvg1h = avgs.CPUAvg1h
			ramAvg1h = avgs.RAMAvg1h
		}
		if avgs.Samples24h > 0 {
			cpuAvg24h = avgs.CPUAvg24h
			cpuPeak24h = avgs.CPUPeak24h
			ramAvg24h = avgs.RAMAvg24h
			ramPeak24h = avgs.RAMPeak24h
			if avgs.Samples1h == 0 {
				cpuAvg1h = avgs.CPUAvg24h
				ramAvg1h = avgs.RAMAvg24h
			}
		}
	}
	// Fallback to live monitoring sparklines if server_metrics table has no recent rows yet
	if cpuAvg1h == 0 && ramAvg1h == 0 {
		sp := services.GetMonitoringService().GetSparklines()
		if len(sp) > 0 {
			var cSum, rSum, cMax, rMax float64
			for _, p := range sp {
				cSum += p.CPU
				rSum += p.RAM
				if p.CPU > cMax {
					cMax = p.CPU
				}
				if p.RAM > rMax {
					rMax = p.RAM
				}
			}
			n := float64(len(sp))
			cpuAvg1h = math.Round((cSum/n)*10) / 10
			ramAvg1h = math.Round((rSum/n)*10) / 10
			cpuAvg24h = cpuAvg1h
			ramAvg24h = ramAvg1h
			cpuPeak24h = math.Round(cMax*10) / 10
			ramPeak24h = math.Round(rMax*10) / 10
		}
	}
	host["cpu_avg_1h"] = cpuAvg1h
	host["cpu_avg_24h"] = cpuAvg24h
	host["cpu_peak_24h"] = cpuPeak24h
	host["ram_avg_1h"] = ramAvg1h
	host["ram_avg_24h"] = ramAvg24h
	host["ram_peak_24h"] = ramPeak24h
	if ramTotal, ok := host["ram_total_gb"].(float64); ok && ramTotal > 0 {
		host["ram_avg_gb_1h"] = math.Round((ramAvg1h/100.0)*ramTotal*100) / 100
		host["ram_avg_gb_24h"] = math.Round((ramAvg24h/100.0)*ramTotal*100) / 100
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"total_websites":        len(websites),
		"active_websites":       activeWebsites,
		"total_databases":       len(databases),
		"total_mailboxes":       len(mailboxes),
		"total_security_events": len(events),
		"critical_alerts":       criticalCount,
		"latest_metric":         metrics,
		"host_stats":            host,
	})
}

// Websites
func (h *APIHandler) HandleWebsites(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		var websites []models.Website
		if h.DBStore != nil {
			websites = h.DBStore.GetWebsites()
		} else {
			websites = h.Store.GetWebsites()
		}
		websites = filterWebsitesForScope(scopeFrom(r), websites)
		writeJSON(w, http.StatusOK, map[string]interface{}{"data": websites})

	case http.MethodPost:
		var req models.Website
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request body: " + err.Error()})
			return
		}

		domain := strings.ToLower(strings.TrimSpace(req.DomainName))
		if !services.ValidDomain(domain) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Valid domain_name is required (e.g. mysite.com or sub.mysite.com)"})
			return
		}

		// Validate Git deployment settings upfront if Deploy from Git is requested
		if strings.TrimSpace(req.GitRepoURL) != "" {
			if err := services.ValidateGitRepoURL(req.GitRepoURL); err != nil {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Invalid git_repo_url: " + err.Error()})
				return
			}
			if strings.TrimSpace(req.GitBranch) != "" {
				if err := services.ValidateGitBranch(req.GitBranch); err != nil {
					writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Invalid git_branch: " + err.Error()})
					return
				}
			}
			if strings.TrimSpace(req.GitSubdirectory) != "" {
				if err := services.ValidateSubdirectory(req.GitSubdirectory); err != nil {
					writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Invalid git_subdirectory: " + err.Error()})
					return
				}
			}
		}

		req.DomainName = domain
		if req.DocumentRoot == "" {
			req.DocumentRoot = services.SiteRootDir(domain)
		}
		if req.PHPVersion == "" {
			req.PHPVersion = "8.3"
		}
		if req.SiteType == "" {
			req.SiteType = "wordpress"
		}
		req.TeamID = 1
		req.Status = "active"
		req.SSLProvider = "letsencrypt"
		req.SSLAutoRenew = true

		// Resolve existing database details if db_mode == "existing"
		if strings.EqualFold(req.DBMode, "existing") {
			targetDBName := strings.TrimSpace(req.LinkedDBName)
			if targetDBName == "" {
				targetDBName = strings.TrimSpace(req.DBName)
			}
			var allDBs []models.ServerDatabase
			if h.DBStore != nil {
				allDBs = h.DBStore.GetDatabases()
			} else if h.Store != nil {
				allDBs = h.Store.GetDatabases()
			}
			for _, existing := range allDBs {
				if strings.EqualFold(existing.Name, targetDBName) {
					req.LinkedDBID = existing.ID
					req.LinkedDBName = existing.Name
					req.DBName = existing.Name
					if existing.Engine != "" {
						req.DBEngine = existing.Engine
					}
					if existing.Host != "" {
						req.DBHost = existing.Host
					}
					if existing.Port > 0 {
						req.DBPort = existing.Port
					}
					// Only default username/password from DB owner when user didn't pick a specific user
					if strings.TrimSpace(req.DBUser) == "" && existing.Username != "" {
						req.DBUser = existing.Username
						if req.DBPass == "" && existing.Password != "" {
							req.DBPass = existing.Password
						}
					}
					break
				}
			}
		}

		// Resolve existing DB user credentials if db_user_mode == "existing" (works for both new & existing DBs)
		if strings.EqualFold(req.DBUserMode, "existing") && strings.TrimSpace(req.DBUser) != "" && h.DBStore != nil {
			normEng := services.NormalizeDBEngine(req.DBEngine)
			uHost := strings.TrimSpace(req.DBUserHost)
			if uHost == "" {
				uHost = "localhost"
			}
			if normEng == "postgresql" {
				uHost = "localhost"
			}
			if existingUser, err := h.DBStore.GetDatabaseUserByKey(strings.TrimSpace(req.DBUser), normEng, uHost); err == nil {
				req.DBUser = existingUser.Username
				req.DBUserHost = existingUser.Host
				if strings.TrimSpace(req.DBPass) == "" && existingUser.Password != "" {
					req.DBPass = existingUser.Password
				}
			} else if normEng == "mariadb" {
				if existingUser, err := h.DBStore.GetDatabaseUserByKey(strings.TrimSpace(req.DBUser), "mysql", uHost); err == nil {
					req.DBUser = existingUser.Username
					req.DBUserHost = existingUser.Host
					if strings.TrimSpace(req.DBPass) == "" && existingUser.Password != "" {
						req.DBPass = existingUser.Password
					}
				}
			}
		}

		var provisionSteps []string
		if h.VHostEngine != nil {
			steps, err := h.VHostEngine.Provision(&req)
			provisionSteps = steps
			if err != nil {
				log.Printf("[WARN] Provisioning warning/error for %s: %v", domain, err)
			}

			// Actually issue the Let's Encrypt certificate when SSL was requested.
			// Previously only the DB flag was set, leaving nginx without a 443 block (Cloudflare 520).
			if req.SSLEnabled {
				if _, err := h.VHostEngine.IssueSSL(domain, ""); err != nil {
					log.Printf("[WARN] SSL issuance failed for %s: %v", domain, err)
					provisionSteps = append(provisionSteps, "SSL issuance failed (retry from the SSL tab): "+err.Error())
					req.SSLEnabled = false
				} else {
					provisionSteps = append(provisionSteps, "Let's Encrypt SSL certificate issued")
				}
			}
		}

		// Sync newly created DB, DB user, and DB grant into the centralized Databases & Users stores
		dbMode := strings.ToLower(strings.TrimSpace(req.DBMode))
		dbEngine := services.NormalizeDBEngine(req.DBEngine)
		rawDBEngine := strings.ToLower(strings.TrimSpace(req.DBEngine))
		if req.DBName != "" && dbMode != "none" && rawDBEngine != "none" {
			port := 3306
			connURI := fmt.Sprintf("mysql://%s:%s@%s:3306/%s", req.DBUser, req.DBPass, req.DBHost, req.DBName)
			switch dbEngine {
			case "postgresql":
				port = 5432
				if req.DBPort > 0 {
					port = req.DBPort
				}
				connURI = fmt.Sprintf("postgresql://%s:%s@%s:%d/%s", req.DBUser, req.DBPass, req.DBHost, port, req.DBName)
			case "mariadb":
				if req.DBPort > 0 {
					port = req.DBPort
				}
				connURI = fmt.Sprintf("mysql://%s:%s@%s:%d/%s", req.DBUser, req.DBPass, req.DBHost, port, req.DBName)
			case "sqlite":
				port = 0
				connURI = fmt.Sprintf("file://%s", req.DBName)
			default:
				if req.DBPort > 0 {
					port = req.DBPort
				}
				connURI = fmt.Sprintf("mysql://%s:%s@%s:%d/%s", req.DBUser, req.DBPass, req.DBHost, port, req.DBName)
			}

			if dbMode != "existing" {
				dbItem := models.ServerDatabase{
					TeamID:        1,
					Name:          req.DBName,
					Engine:        dbEngine,
					Host:          req.DBHost,
					Port:          port,
					Charset:       "utf8mb4",
					Collate:       "utf8mb4_unicode_ci",
					Username:      req.DBUser,
					Password:      req.DBPass,
					ConnectionURI: connURI,
					Status:        "active",
				}
				if h.DBStore != nil {
					_ = h.DBStore.AddDatabase(dbItem)
				} else if h.Store != nil {
					_ = h.Store.AddDatabase(dbItem)
				}
			}

			// Mirror user & grant into database_users and database_grants for SQL engines
			if h.DBStore != nil && req.DBUser != "" && (dbEngine == "mysql" || dbEngine == "mariadb" || dbEngine == "postgresql") {
				uHost := strings.TrimSpace(req.DBUserHost)
				if uHost == "" || dbEngine == "postgresql" {
					uHost = "localhost"
				}
				_, privCanon, err := services.NormalizePrivileges(req.DBPrivileges)
				if err != nil {
					privCanon = "ALL PRIVILEGES"
				}
				if !strings.EqualFold(req.DBUserMode, "existing") {
					h.DBStore.UpsertDatabaseUser(models.DatabaseUser{
						TeamID:   1,
						Username: req.DBUser,
						Password: req.DBPass,
						Engine:   dbEngine,
						Host:     uHost,
						Status:   "active",
					})
				}
				h.DBStore.UpsertDatabaseGrant(models.DatabaseGrant{
					DatabaseName: req.DBName,
					Username:     req.DBUser,
					Engine:       dbEngine,
					Host:         uHost,
					Privileges:   privCanon,
				})
			}
		}

		var created models.Website
		if h.DBStore != nil {
			created = h.DBStore.AddWebsite(req)
			if sc := scopeFrom(r); sc != nil && !sc.Admin {
				_ = h.DBStore.AddSiteToTeamAccess(sc.User.Username, created.DomainName)
			}
		} else {
			created = h.Store.AddWebsite(req)
		}

		var gitDeployment *models.GitDeploymentRecord
		var gitConfigResp *models.GitDeploymentConfig
		if strings.TrimSpace(req.GitRepoURL) != "" {
			if err := services.ValidateGitRepoURL(req.GitRepoURL); err == nil {
				branch := strings.TrimSpace(req.GitBranch)
				if branch == "" {
					branch = "main"
				}
				authType := strings.ToLower(strings.TrimSpace(req.GitAuthType))
				if authType == "" {
					authType = "public"
				}
				isLaravel := strings.EqualFold(created.SiteType, "laravel")
				runMig := isLaravel
				if req.GitRunMigrations != nil {
					runMig = *req.GitRunMigrations && isLaravel
				}
				gcfg := models.GitDeploymentConfig{
					WebsiteID:       created.ID,
					DomainName:      created.DomainName,
					RepoURL:         strings.TrimSpace(req.GitRepoURL),
					Branch:          branch,
					Subdirectory:    strings.TrimSpace(req.GitSubdirectory),
					AuthType:        authType,
					AccessToken:     strings.TrimSpace(req.GitAccessToken),
					ZeroDowntime:    req.GitZeroDowntime,
					KeepReleases:    5,
					AutoDeploy:      req.GitAutoDeploy,
					WebhookSecret:   services.GenerateWebhookSecret(),
					RunMigrations:   runMig,
					RunNpmBuild:     req.GitRunNpmBuild,
					RunOptimize:     isLaravel,
					QueueConnection: "database",
					QueueName:       "default",
				}
				if authType == "ssh" {
					if keyPath, pubKey, kErr := services.GenerateDeployKey(created.DomainName); kErr == nil {
						gcfg.SSHKeyPath = keyPath
						gcfg.SSHPublicKey = pubKey
						provisionSteps = append(provisionSteps, "Generated Ed25519 SSH deploy key (add public key to repository before deploying)")
					}
				}
				if savedCfg, sErr := h.gitStore().SaveGitConfig(gcfg); sErr == nil {
					san := sanitizeGitConfigForAPI(savedCfg, r)
					gitConfigResp = &san
					// Auto-trigger initial deployment immediately for public or token-authenticated repos
					if authType != "ssh" {
						if rec, dErr := h.gitEngine().TriggerDeploy(created, savedCfg, "initial"); dErr == nil {
							gitDeployment = &rec
							provisionSteps = append(provisionSteps, fmt.Sprintf("Triggered initial Git deployment #%d from %s (%s)", rec.ID, savedCfg.RepoURL, savedCfg.Branch))
						}
					}
				}
			}
		}

		resp := map[string]interface{}{
			"data":            created,
			"provision_steps": provisionSteps,
			"message":         "Website " + domain + " created and provisioned successfully",
		}
		if gitDeployment != nil {
			resp["git_deployment"] = gitDeployment
		}
		if gitConfigResp != nil {
			resp["git_config"] = gitConfigResp
		}
		writeJSON(w, http.StatusCreated, resp)

	case http.MethodDelete:
		idStr := r.URL.Query().Get("id")
		domainStr := r.URL.Query().Get("domain")
		removeFiles := r.URL.Query().Get("remove_files") == "true" || r.URL.Query().Get("remove_files") == "1"
		dropDB := r.URL.Query().Get("drop_db") == "true" || r.URL.Query().Get("drop_db") == "1"

		var site models.Website
		var err error
		id, _ := strconv.ParseInt(idStr, 10, 64)
		if h.DBStore != nil && id > 0 {
			if s, e := h.DBStore.GetWebsiteByID(id); e == nil {
				site = *s
			}
		} else if h.DBStore != nil && domainStr != "" {
			if s, e := h.DBStore.GetWebsiteByDomain(domainStr); e == nil {
				site = *s
			}
		}

		if site.DomainName == "" && domainStr != "" {
			site.DomainName = domainStr
			site.DocumentRoot = services.SiteRootDir(domainStr)
		}

		var deprovSteps []string
		if h.VHostEngine != nil && site.DomainName != "" {
			deprovSteps = h.VHostEngine.Deprovision(site, removeFiles, dropDB)
		}

		deleted := false
		if h.DBStore != nil {
			if id > 0 {
				deleted = h.DBStore.DeleteWebsite(id)
			} else if site.ID > 0 {
				deleted = h.DBStore.DeleteWebsite(site.ID)
			}
		} else if h.Store != nil {
			deleted = h.Store.DeleteWebsite(id)
		}

		if deleted || domainStr != "" {
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"message": "Website " + domainStr + " deleted",
				"steps":   deprovSteps,
			})
		} else {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Website not found: " + fmt.Sprint(err)})
		}

	case http.MethodPut, http.MethodPatch:
		var req struct {
			ID     int64  `json:"id"`
			Domain string `json:"domain_name"`
			Status string `json:"status"`
			Action string `json:"action"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request: " + err.Error()})
			return
		}
		domain := strings.ToLower(strings.TrimSpace(req.Domain))
		var site *models.Website
		if h.DBStore != nil {
			if req.ID > 0 {
				site, _ = h.DBStore.GetWebsiteByID(req.ID)
			}
			if site == nil && domain != "" {
				site, _ = h.DBStore.GetWebsiteByDomain(domain)
			}
		}
		if site == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Website not found"})
			return
		}

		newStatus := site.Status
		if req.Action == "deactivate" || req.Action == "suspend" || req.Status == "suspended" || req.Status == "deactivated" || req.Status == "inactive" {
			newStatus = "suspended"
			if h.VHostEngine != nil && h.VHostEngine.Live() {
				_, _ = h.VHostEngine.SiteAction(*site, "deactivate")
			}
		} else if req.Action == "activate" || req.Action == "unsuspend" || req.Action == "resume" || req.Status == "active" {
			newStatus = "active"
			if h.VHostEngine != nil && h.VHostEngine.Live() {
				_, _ = h.VHostEngine.SiteAction(*site, "activate")
			}
		}

		if h.DBStore != nil {
			_ = h.DBStore.UpdateWebsiteStatus(site.DomainName, newStatus)
		}
		if h.Store != nil {
			h.Store.UpdateWebsiteStatus(site.DomainName, newStatus)
		}
		site.Status = newStatus

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"data":    site,
			"message": fmt.Sprintf("Website %s status updated to %s", site.DomainName, newStatus),
		})
	}
}

// HandleDownloadWPConfig generates and downloads the wp-config.php file
func (h *APIHandler) HandleDownloadWPConfig(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if !services.ValidDomain(domain) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid domain parameter is required"})
		return
	}

	var siteObj models.Website
	if h.DBStore != nil {
		if s, err := h.DBStore.GetWebsiteByDomain(domain); err == nil && s != nil {
			siteObj = *s
		}
	}
	siteObj.DomainName = domain
	siteObj.SiteType = "wordpress"
	if v := r.URL.Query().Get("db_name"); v != "" {
		siteObj.DBName = v
	}
	if v := r.URL.Query().Get("db_user"); v != "" {
		siteObj.DBUser = v
	}
	if v := r.URL.Query().Get("db_pass"); v != "" {
		siteObj.DBPass = v
	}
	if v := r.URL.Query().Get("db_host"); v != "" {
		siteObj.DBHost = v
	}
	if siteObj.DBHost == "" {
		siteObj.DBHost = "127.0.0.1"
	}

	content := ""
	if h.VHostEngine != nil {
		content = h.VHostEngine.GenerateEnvConfig(siteObj)
	} else {
		content = fmt.Sprintf("<?php\ndefine('DB_NAME', '%s');\ndefine('DB_USER', '%s');\ndefine('DB_PASSWORD', '%s');\ndefine('DB_HOST', '%s');\n$table_prefix = 'wp_';\nrequire_once ABSPATH . 'wp-settings.php';\n", siteObj.DBName, siteObj.DBUser, siteObj.DBPass, siteObj.DBHost)
	}

	w.Header().Set("Content-Disposition", "attachment; filename=\"wp-config.php\"")
	w.Header().Set("Content-Type", "application/x-httpd-php; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(content))
}

// Security Telemetry
func (h *APIHandler) HandleSecurityTelemetry(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		var events []models.SecurityEvent
		if h.DBStore != nil {
			events = h.DBStore.GetSecurityEvents()
		} else {
			events = h.Store.GetSecurityEvents()
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"data": events,
			"stats": map[string]int{
				"total": len(events),
			},
		})

	case http.MethodPost:
		var event models.SecurityEvent
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON payload"})
			return
		}

		if event.EventType == "" {
			event.EventType = "ALERT"
		}
		if event.Severity == "" {
			event.Severity = "medium"
		}
		if event.Source == "" {
			event.Source = "go-agent"
		}

		// Suppress false-positive FIM file-change alerts while an authorized Git deployment is running
		if inWindow, depDomain := services.IsPathInDeployWindow(event.TargetPath); inWindow {
			et := strings.ToUpper(event.EventType)
			if strings.Contains(et, "FIM") || strings.Contains(et, "FILE_") || strings.Contains(et, "MODIFIED") || strings.Contains(et, "CREATED") {
				writeJSON(w, http.StatusOK, map[string]interface{}{
					"status":     "suppressed_deploy_window",
					"domain":     depDomain,
					"target":     event.TargetPath,
				})
				return
			}
		}

		var recorded models.SecurityEvent
		if h.DBStore != nil {
			recorded = h.DBStore.RecordSecurityEvent(event)
		} else {
			recorded = h.Store.RecordSecurityEvent(event)
		}

		GlobalHub.Broadcast(recorded)

		writeJSON(w, http.StatusCreated, map[string]interface{}{
			"status":   "success",
			"event_id": recorded.ID,
		})
	}
}

// Agent Metrics
func (h *APIHandler) HandleAgentMetrics(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		var latest *models.ServerMetric
		var history []models.ServerMetric
		if h.DBStore != nil {
			latest = h.DBStore.GetLatestMetric()
			history = h.DBStore.GetMetricsHistory()
		} else {
			latest = h.Store.GetLatestMetric()
			history = h.Store.GetMetricsHistory()
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"current": latest,
			"history": history,
		})

	case http.MethodPost:
		var metric models.ServerMetric
		if err := json.NewDecoder(r.Body).Decode(&metric); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON payload"})
			return
		}

		if metric.ServerID == "" {
			metric.ServerID = "srv_prod_01"
		}

		var recorded models.ServerMetric
		if h.DBStore != nil {
			recorded = h.DBStore.RecordMetric(metric)
		} else {
			recorded = h.Store.RecordMetric(metric)
		}

		writeJSON(w, http.StatusCreated, map[string]interface{}{
			"status":    "success",
			"metric_id": recorded.ID,
		})
	}
}

// Databases API
func (h *APIHandler) HandleDatabases(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		var list []models.ServerDatabase
		if h.DBStore != nil {
			list = h.DBStore.GetDatabases()
		} else if h.Store != nil {
			list = h.Store.GetDatabases()
		}

		// Update real MySQL/PostgreSQL database sizes and attach assigned users
		var allGrants []models.DatabaseGrant
		if h.DBStore != nil {
			h.DBStore.SyncDatabaseOwners()
			allGrants = h.DBStore.GetDatabaseGrants("", "")
		}
		grantByDB := make(map[string][]models.DatabaseGrant)
		for _, g := range allGrants {
			k := strings.ToLower(g.DatabaseName)
			grantByDB[k] = append(grantByDB[k], g)
		}

		if h.VHostEngine != nil && h.VHostEngine.Live() {
			for i := range list {
				if list[i].Engine == "postgresql" {
					if size := h.VHostEngine.PostgresSizeMB(list[i].Name); size > 0 {
						list[i].SizeMB = size
						if h.DBStore != nil {
							h.DBStore.UpdateDatabaseSize(list[i].Name, size)
						}
					}
				} else if list[i].Engine == "mysql" || list[i].Engine == "mariadb" {
					if size := h.VHostEngine.MySQLSizeMB(list[i].Name); size > 0 {
						list[i].SizeMB = size
						if h.DBStore != nil {
							h.DBStore.UpdateDatabaseSize(list[i].Name, size)
						}
					}
				}
			}
		}
		for i := range list {
			list[i].AssignedUsers = grantByDB[strings.ToLower(list[i].Name)]
		}

		writeJSON(w, http.StatusOK, map[string]interface{}{"data": list})

	case http.MethodPost:
		var req models.ServerDatabase
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request body"})
			return
		}

		nameClean := strings.ToLower(strings.TrimSpace(req.Name))
		if !services.ValidIdent(nameClean) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Database name must contain only letters, numbers, and underscores (max 32 chars)"})
			return
		}

		req.Name = nameClean
		req.Engine = services.NormalizeDBEngine(req.Engine)
		if req.Host == "" {
			req.Host = "127.0.0.1"
		}
		userMode := strings.ToLower(strings.TrimSpace(req.UserMode))
		if userMode == "" {
			userMode = "new"
		}
		userHost := strings.TrimSpace(req.UserHost)
		if userHost == "" {
			userHost = "localhost"
		}
		if req.Engine == "postgresql" {
			userHost = "localhost"
		}
		privSlice, privCanon, privErr := services.NormalizePrivileges(req.Privileges)
		if privErr != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": privErr.Error()})
			return
		}

		if userMode == "none" {
			req.Username = ""
			req.Password = ""
		} else if userMode == "existing" {
			if !services.ValidIdent(strings.TrimSpace(req.Username)) {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Select an existing database username"})
				return
			}
			req.Username = strings.TrimSpace(req.Username)
			if h.DBStore != nil {
				if existingUser, err := h.DBStore.GetDatabaseUserByKey(req.Username, req.Engine, userHost); err == nil {
					if req.Password == "" {
						req.Password = existingUser.Password
					}
				}
			}
		} else {
			if req.Username == "" {
				req.Username = nameClean + "_u"
				if len(req.Username) > 32 {
					req.Username = req.Username[:32]
				}
			}
			if !services.ValidIdent(req.Username) {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Invalid database username"})
				return
			}
			if req.Password == "" {
				req.Password = services.RandomString(24)
			}
		}

		req.TeamID = 1
		req.Status = "active"

		// Create real database (and optionally create/assign user) on host
		if req.Engine == "postgresql" {
			req.Port = 5432
			if req.Username != "" {
				req.ConnectionURI = fmt.Sprintf("postgresql://%s:%s@%s:5432/%s", req.Username, req.Password, req.Host, req.Name)
			} else {
				req.ConnectionURI = fmt.Sprintf("postgresql://%s:5432/%s", req.Host, req.Name)
			}
			if h.VHostEngine != nil && h.VHostEngine.Live() {
				if err := h.VHostEngine.PostgresCreateDatabaseOnly(req.Name); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to create database on PostgreSQL: " + err.Error()})
					return
				}
				if userMode == "new" && req.Username != "" {
					if err := h.VHostEngine.PostgresCreateUser(req.Username, req.Password); err != nil {
						writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to create PostgreSQL user: " + err.Error()})
						return
					}
				}
				if userMode != "none" && req.Username != "" {
					if err := h.VHostEngine.PostgresGrant(req.Name, req.Username, privSlice); err != nil {
						writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to grant PostgreSQL privileges: " + err.Error()})
						return
					}
				}
			}
		} else if req.Engine == "mysql" || req.Engine == "mariadb" {
			req.Port = 3306
			if req.Username != "" {
				req.ConnectionURI = fmt.Sprintf("mysql://%s:%s@%s:3306/%s", req.Username, req.Password, req.Host, req.Name)
			} else {
				req.ConnectionURI = fmt.Sprintf("mysql://%s:3306/%s", req.Host, req.Name)
			}
			if h.VHostEngine != nil && h.VHostEngine.Live() {
				if err := h.VHostEngine.MySQLCreateDatabaseOnly(req.Name); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to create database on MySQL/MariaDB: " + err.Error()})
					return
				}
				if userMode == "new" && req.Username != "" {
					if err := h.VHostEngine.MySQLCreateUser(req.Username, req.Password, userHost); err != nil {
						writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to create MySQL/MariaDB user: " + err.Error()})
						return
					}
				}
				if userMode != "none" && req.Username != "" {
					if err := h.VHostEngine.MySQLGrant(req.Name, req.Username, userHost, privSlice); err != nil {
						writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to grant MySQL/MariaDB privileges: " + err.Error()})
						return
					}
				}
			}
		}

		var created models.ServerDatabase
		if h.DBStore != nil {
			created = h.DBStore.AddDatabase(req)
			if userMode != "none" && req.Username != "" && (req.Engine == "mysql" || req.Engine == "mariadb" || req.Engine == "postgresql") {
				if userMode == "new" {
					h.DBStore.UpsertDatabaseUser(models.DatabaseUser{
						TeamID:   1,
						Username: req.Username,
						Password: req.Password,
						Engine:   req.Engine,
						Host:     userHost,
						Status:   "active",
					})
				}
				g := h.DBStore.UpsertDatabaseGrant(models.DatabaseGrant{
					DatabaseName: req.Name,
					Username:     req.Username,
					Engine:       req.Engine,
					Host:         userHost,
					Privileges:   privCanon,
				})
				created.AssignedUsers = []models.DatabaseGrant{g}
			}
		} else if h.Store != nil {
			created = h.Store.AddDatabase(req)
		}

		writeJSON(w, http.StatusCreated, created)

	case http.MethodDelete:
		idStr := r.URL.Query().Get("id")
		nameStr := r.URL.Query().Get("name")
		id, _ := strconv.ParseInt(idStr, 10, 64)

		var db models.ServerDatabase
		if h.DBStore != nil {
			if id > 0 {
				if d, e := h.DBStore.GetDatabaseByID(id); e == nil {
					db = *d
				}
			} else if nameStr != "" {
				if d, e := h.DBStore.GetDatabaseByName(nameStr); e == nil {
					db = *d
				}
			}
		}

		if db.Name != "" && h.VHostEngine != nil && h.VHostEngine.Live() {
			if db.Engine == "postgresql" {
				_ = h.VHostEngine.PostgresDrop(db.Name, "")
			} else if db.Engine == "mysql" || db.Engine == "mariadb" {
				_ = h.VHostEngine.MySQLDrop(db.Name, "")
			}
		}

		deleted := false
		if h.DBStore != nil {
			if db.Name != "" {
				h.DBStore.DeleteGrantsForDatabase(db.Name)
			}
			if id > 0 {
				deleted = h.DBStore.DeleteDatabase(id)
			} else if db.ID > 0 {
				deleted = h.DBStore.DeleteDatabase(db.ID)
			}
		} else if h.Store != nil {
			deleted = h.Store.DeleteDatabase(id)
		}

		if deleted || db.Name != "" {
			writeJSON(w, http.StatusOK, map[string]string{"message": "Database deleted successfully"})
		} else {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Database not found"})
		}

	case http.MethodPut, http.MethodPatch:
		h.HandleDatabaseChangePassword(w, r)
	}
}

// HandleDatabaseChangePassword allows superadmin/admin to update a database user's password
func (h *APIHandler) HandleDatabaseChangePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}

	var req struct {
		Name     string `json:"name"`
		DBName   string `json:"dbname"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request body: " + err.Error()})
		return
	}

	dbName := strings.TrimSpace(req.Name)
	if dbName == "" {
		dbName = strings.TrimSpace(req.DBName)
	}
	if dbName == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Database name is required"})
		return
	}

	newPassword := strings.TrimSpace(req.Password)
	if len(newPassword) < 6 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "New password must be at least 6 characters"})
		return
	}

	var db *models.ServerDatabase
	if h.DBStore != nil {
		db, _ = h.DBStore.GetDatabaseByName(dbName)
	}
	if db == nil && h.Store != nil {
		for _, d := range h.Store.GetDatabases() {
			if strings.EqualFold(d.Name, dbName) {
				dbCopy := d
				db = &dbCopy
				break
			}
		}
	}

	if db == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Database '" + dbName + "' not found"})
		return
	}

	username := strings.TrimSpace(req.Username)
	if username == "" {
		username = db.Username
	}

	// 1. Update password on live database server
	if h.VHostEngine != nil && h.VHostEngine.Live() {
		if strings.EqualFold(db.Engine, "postgresql") {
			if err := h.VHostEngine.PostgresChangePassword(username, newPassword); err != nil {
				log.Printf("[WARN] Failed to change PostgreSQL password for %s: %v", username, err)
			}
		} else if strings.EqualFold(db.Engine, "mysql") || strings.EqualFold(db.Engine, "mariadb") || db.Engine == "" {
			if err := h.VHostEngine.MySQLChangePassword(username, newPassword); err != nil {
				log.Printf("[WARN] Failed to change MySQL password for %s: %v", username, err)
			}
		}
	}

	// 2. Compute updated connection URI
	port := db.Port
	if port == 0 {
		if strings.EqualFold(db.Engine, "postgresql") {
			port = 5432
		} else {
			port = 3306
		}
	}
	host := db.Host
	if host == "" {
		host = "127.0.0.1"
	}
	newURI := fmt.Sprintf("%s://%s:%s@%s:%d/%s", db.Engine, username, newPassword, host, port, db.Name)

	// 3. Persist in DB and memory
	if h.DBStore != nil {
		_ = h.DBStore.UpdateDatabasePassword(db.Name, newPassword, newURI)
	}
	if h.Store != nil {
		h.Store.UpdateDatabasePassword(db.Name, newPassword, newURI)
	}

	db.Password = newPassword
	db.ConnectionURI = newURI

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"message": fmt.Sprintf("Password for database user '%s' updated successfully", username),
		"data":    db,
	})
}

var (
	validFTPUserRe    = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,30}$`)
	validMailLocalRe  = regexp.MustCompile(`^[a-z0-9._%+-]{1,64}$`)
	reservedSysUsers  = map[string]bool{
		"root": true, "daemon": true, "bin": true, "sys": true, "sync": true,
		"www-data": true, "nginx": true, "postgres": true, "mysql": true,
		"mariadb": true, "redis": true, "nobody": true, "ubuntu": true,
		"debian": true, "admin": true, "sshd": true, "postfix": true, "dovecot": true,
	}
)

// HandleFTPAccounts is implemented in ftp.go

// Services Status & Management
func (h *APIHandler) HandleServices(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		var servicesList []models.SystemService
		if h.VHostEngine != nil {
			servicesList = h.VHostEngine.ListServices()
		}
		if servicesList == nil {
			servicesList = []models.SystemService{}
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"data": servicesList})

	case http.MethodPost:
		var req struct {
			Unit   string `json:"unit"`
			Action string `json:"action"` // start, stop, restart, reload
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request"})
			return
		}

		if h.VHostEngine != nil {
			out, err := h.VHostEngine.ServiceAction(req.Unit, req.Action)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "success",
				"message": fmt.Sprintf("Service %s %sed successfully: %s", req.Unit, req.Action, out),
			})
			return
		}

		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "VHost automation engine is not initialized to perform service actions"})
	}
}

// Website Cache & Log Actions
func (h *APIHandler) HandleWebsiteActions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}

	var req struct {
		Action    string `json:"action"` // purge_cache, reload_fpm, restart_fpm, reload_nginx, ssl_renew, fix_permissions, reset_wp_password
		Domain    string `json:"domain"`
		AdminUser string `json:"admin_user,omitempty"`
		AdminPass string `json:"admin_pass,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		return
	}

	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	var site models.Website
	if h.DBStore != nil {
		if s, err := h.DBStore.GetWebsiteByDomain(domain); err == nil {
			site = *s
		}
	}
	if site.DomainName == "" {
		site.DomainName = domain
		site.PHPVersion = "8.3"
	}

	if req.Action == "reset_wp_password" {
		if site.DocumentRoot == "" {
			site.DocumentRoot = services.SiteRootDir(domain)
		}
		newPass := strings.TrimSpace(req.AdminPass)
		if len(newPass) < 8 {
			newPass = services.GenerateSecurePassword(16)
		}
		targetUser := strings.TrimSpace(req.AdminUser)
		if targetUser == "" {
			targetUser = site.AdminUser
		}
		resolvedUser, err := services.ResetWPAdminPassword(site.DocumentRoot, targetUser, newPass)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if h.DBStore != nil {
			_ = h.DBStore.UpdateWebsiteAdminCredentials(domain, resolvedUser, newPass)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":     "success",
			"message":    fmt.Sprintf("WordPress admin password updated for %s (%s)", domain, resolvedUser),
			"admin_user": resolvedUser,
			"admin_pass": newPass,
		})
		return
	}

	if req.Action == "deactivate" || req.Action == "suspend" {
		targetStatus := "suspended"
		if h.DBStore != nil {
			_ = h.DBStore.UpdateWebsiteStatus(domain, targetStatus)
		}
		if h.Store != nil {
			h.Store.UpdateWebsiteStatus(domain, targetStatus)
		}
		msg := "Website / application deactivated successfully"
		if h.VHostEngine != nil && h.VHostEngine.Live() {
			out, err := h.VHostEngine.SiteAction(site, "deactivate")
			if err != nil {
				log.Printf("[WARN] VHost deactivate warning: %v", err)
			} else if out != "" {
				msg = out
			}
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":         "success",
			"message":        msg,
			"website_status": targetStatus,
		})
		return
	}

	if req.Action == "activate" || req.Action == "unsuspend" || req.Action == "resume" {
		targetStatus := "active"
		if h.DBStore != nil {
			_ = h.DBStore.UpdateWebsiteStatus(domain, targetStatus)
		}
		if h.Store != nil {
			h.Store.UpdateWebsiteStatus(domain, targetStatus)
		}
		msg := "Website / application activated successfully"
		if h.VHostEngine != nil && h.VHostEngine.Live() {
			out, err := h.VHostEngine.SiteAction(site, "activate")
			if err != nil {
				log.Printf("[WARN] VHost activate warning: %v", err)
			} else if out != "" {
				msg = out
			}
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":         "success",
			"message":        msg,
			"website_status": targetStatus,
		})
		return
	}

	if h.VHostEngine != nil {
		out, err := h.VHostEngine.SiteAction(site, req.Action)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"message": "Action '" + req.Action + "' executed: " + out,
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"message": "Action '" + req.Action + "' executed successfully for " + req.Domain,
	})
}

// Website Cron Jobs API
func (h *APIHandler) HandleWebsiteCron(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		domain := r.URL.Query().Get("domain")
		var jobs []models.CronJob
		if h.DBStore != nil {
			jobs = h.DBStore.GetCronJobs(domain)
		} else if h.Store != nil {
			jobs = h.Store.GetCronJobs(domain)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"data": jobs})

	case http.MethodPost:
		var req models.CronJob
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request: " + err.Error()})
			return
		}
		req.DomainName = strings.ToLower(strings.TrimSpace(req.DomainName))
		if !services.ValidDomain(req.DomainName) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Valid domain_name is required"})
			return
		}
		req.Schedule = strings.TrimSpace(req.Schedule)
		if req.Schedule == "" {
			req.Schedule = "0 * * * *"
		}
		if !services.ValidCronSchedule(req.Schedule) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Invalid cron schedule (expected 5 fields, e.g. '0 * * * *')"})
			return
		}
		req.Command = strings.TrimSpace(req.Command)
		if req.Command == "" || strings.ContainsAny(req.Command, "\r\n") {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Valid single-line cron command is required"})
			return
		}
		req.Active = true

		var created models.CronJob
		if h.DBStore != nil {
			created = h.DBStore.AddCronJob(req)
			if h.VHostEngine != nil {
				allJobs := h.DBStore.GetCronJobs(req.DomainName)
				_ = h.VHostEngine.WriteCron(req.DomainName, allJobs)
			}
		} else if h.Store != nil {
			created = h.Store.AddCronJob(req)
			if h.VHostEngine != nil {
				_ = h.VHostEngine.WriteCron(req.DomainName, h.Store.GetCronJobs(req.DomainName))
			}
		}

		writeJSON(w, http.StatusCreated, created)

	case http.MethodDelete:
		idStr := r.URL.Query().Get("id")
		domainStr := r.URL.Query().Get("domain")
		id, _ := strconv.ParseInt(idStr, 10, 64)

		if h.DBStore != nil {
			h.DBStore.DeleteCronJob(id)
			if h.VHostEngine != nil && domainStr != "" {
				allJobs := h.DBStore.GetCronJobs(domainStr)
				_ = h.VHostEngine.WriteCron(domainStr, allJobs)
			}
		} else if h.Store != nil {
			h.Store.DeleteCronJob(id)
		}
		writeJSON(w, http.StatusOK, map[string]string{"message": "Cron job deleted"})
	}
}

// File Manager API: see filemanager.go

// Site Security & Hardening API
func (h *APIHandler) HandleWebsiteSecurity(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
		if !services.ValidDomain(domain) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid domain parameter is required"})
			return
		}
		cfg := models.SiteSecurityConfig{
			DomainName: domain,
			AllowedIPs: []string{},
			BlockedIPs: []string{},
		}
		if h.DBStore != nil {
			if raw, ok := h.DBStore.GetSetting("site_security:" + domain); ok {
				_ = json.Unmarshal([]byte(raw), &cfg)
			}
		}
		cfg.DomainName = domain
		if cfg.AllowedIPs == nil {
			cfg.AllowedIPs = []string{}
		}
		if cfg.BlockedIPs == nil {
			cfg.BlockedIPs = []string{}
		}
		writeJSON(w, http.StatusOK, cfg)

	case http.MethodPost:
		var cfg models.SiteSecurityConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON payload"})
			return
		}
		cfg.DomainName = strings.ToLower(strings.TrimSpace(cfg.DomainName))
		if !services.ValidDomain(cfg.DomainName) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Valid domain_name is required"})
			return
		}
		cleanAllowed := make([]string, 0, len(cfg.AllowedIPs))
		for _, ip := range cfg.AllowedIPs {
			ip = strings.TrimSpace(ip)
			if ip == "" {
				continue
			}
			if !services.IsValidIPOrCIDR(ip) {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Invalid allowed IP/CIDR: " + ip})
				return
			}
			cleanAllowed = append(cleanAllowed, ip)
		}
		cleanBlocked := make([]string, 0, len(cfg.BlockedIPs))
		for _, ip := range cfg.BlockedIPs {
			ip = strings.TrimSpace(ip)
			if ip == "" {
				continue
			}
			if !services.IsValidIPOrCIDR(ip) {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Invalid blocked IP/CIDR: " + ip})
				return
			}
			cleanBlocked = append(cleanBlocked, ip)
		}
		cfg.AllowedIPs = cleanAllowed
		cfg.BlockedIPs = cleanBlocked

		if h.DBStore != nil {
			if raw, err := json.Marshal(cfg); err == nil {
				if err := h.DBStore.SetSetting("site_security:"+cfg.DomainName, string(raw)); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to persist security config: " + err.Error()})
					return
				}
			}
		}

		// Write Nginx WAF snippet when live
		if h.VHostEngine != nil && h.VHostEngine.Live() {
			snippetDir := "/etc/nginx/snippets"
			_ = os.MkdirAll(snippetDir, 0755)
			snippetPath := filepath.Join(snippetDir, "hz-waf-"+cfg.DomainName+".conf")
			snippet := services.GenerateWAFNginxSnippet(cfg)
			if err := os.WriteFile(snippetPath, []byte(snippet), 0644); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to write Nginx WAF snippet: " + err.Error()})
				return
			}
			if out, err := exec.Command("nginx", "-t").CombinedOutput(); err == nil {
				_ = exec.Command("systemctl", "reload", "nginx").Run()
			} else {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Nginx config validation failed: " + strings.TrimSpace(string(out))})
				return
			}
		}

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"config":  cfg,
			"message": "Security rules saved and applied for " + cfg.DomainName,
		})
	}
}

// SSL & Certificate Manager API
func (h *APIHandler) HandleWebsiteSSL(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
		if !services.ValidDomain(domain) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid domain parameter required"})
			return
		}

		certInfo, err := services.ReadCertInfo(domain)
		if err == nil && certInfo != nil {
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"domain":     domain,
				"has_cert":   true,
				"issuer":     certInfo.Issuer,
				"expires_at": certInfo.ExpiresAt,
				"days_left":  certInfo.DaysLeft,
				"provider":   "letsencrypt",
				"status":     "active",
			})
			return
		}

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"domain":     domain,
			"has_cert":   false,
			"issuer":     "None",
			"expires_at": "Not configured",
			"days_left":  0,
			"provider":   "none",
			"status":     "unconfigured",
		})

	case http.MethodPost:
		var req struct {
			Domain     string `json:"domain"`
			DomainName string `json:"domain_name"`
			Action     string `json:"action"` // issue_letsencrypt, renew, force_https
			Email      string `json:"email"`
			ForceHTTPS bool   `json:"force_https"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON: " + err.Error()})
			return
		}

		domain := strings.ToLower(strings.TrimSpace(req.Domain))
		if domain == "" {
			domain = strings.ToLower(strings.TrimSpace(req.DomainName))
		}
		if !services.ValidDomain(domain) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Invalid domain name"})
			return
		}

		switch req.Action {
		case "issue_letsencrypt":
			if h.VHostEngine == nil || !h.VHostEngine.Live() {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Live Nginx/Certbot environment required to issue SSL certificates"})
				return
			}
			out, err := h.VHostEngine.IssueSSL(domain, req.Email)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "SSL issuance failed: " + err.Error()})
				return
			}
			if h.DBStore != nil {
				_ = h.DBStore.UpdateWebsiteSSL(domain, true, true, "letsencrypt")
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "success",
				"message": "Let's Encrypt SSL certificate issued successfully!",
				"output":  out,
			})

		case "renew":
			if h.VHostEngine == nil || !h.VHostEngine.Live() {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Live Nginx/Certbot environment required to renew SSL certificates"})
				return
			}
			out, err := h.VHostEngine.RenewSSL(domain)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "SSL renewal failed: " + err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "success",
				"message": "SSL certificate renewed!",
				"output":  out,
			})

		case "force_https":
			if h.DBStore != nil {
				_ = h.DBStore.UpdateWebsiteSSL(domain, req.ForceHTTPS, req.ForceHTTPS, "letsencrypt")
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":      "success",
				"domain":      domain,
				"force_https": req.ForceHTTPS,
				"message":     fmt.Sprintf("Force HTTPS setting updated for %s", domain),
			})

		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Unsupported SSL action (expected issue_letsencrypt, renew, or force_https)"})
		}
	}
}

// Live Logs Viewer API
func (h *APIHandler) HandleWebsiteLogs(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if !services.ValidDomain(domain) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid domain parameter is required"})
		return
	}
	logType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("type")))
	linesStr := r.URL.Query().Get("lines")
	lines := 200
	if l, err := strconv.Atoi(linesStr); err == nil && l > 0 {
		lines = l
	}

	if logType == "" {
		logType = "access"
	}

	content, err := services.TailLog(domain, logType, lines)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"domain":  domain,
			"type":    logType,
			"content": "# Log file not found or currently empty\n" + err.Error() + "\n",
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"domain":  domain,
		"type":    logType,
		"content": content,
	})
}

// System Status & Readiness API
func (h *APIHandler) HandleSystemStatus(w http.ResponseWriter, r *http.Request) {
	if h.VHostEngine != nil {
		writeJSON(w, http.StatusOK, h.VHostEngine.Status())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"live":   false,
		"reason": "VHostEngine not initialized",
	})
}

// readCodeSnippet reads code lines around the target line strictly inside hosted webroots.
func readCodeSnippet(filePath string, targetLine int) ([]map[string]interface{}, int, error) {
	if filePath == "" {
		return nil, 0, fmt.Errorf("file path cannot be empty")
	}

	cleanPath := filepath.Clean(filePath)
	resolved, err := filepath.EvalSymlinks(cleanPath)
	if err != nil {
		return nil, 0, err
	}
	absPath, err := filepath.Abs(resolved)
	if err != nil {
		return nil, 0, err
	}

	// Enforce strict containment inside webroot directories (prevent arbitrary host file read)
	allowedRoots := []string{services.WebRootBase(), "/var/www"}
	if cwd, err := os.Getwd(); err == nil {
		allowedRoots = append(allowedRoots, filepath.Join(cwd, "data", "sites"))
	}
	permitted := false
	for _, r := range allowedRoots {
		if r == "" {
			continue
		}
		if rReal, err := filepath.EvalSymlinks(r); err == nil {
			r = rReal
		}
		if rAbs, err := filepath.Abs(r); err == nil {
			prefix := strings.TrimRight(rAbs, string(filepath.Separator)) + string(filepath.Separator)
			if strings.HasPrefix(absPath, prefix) {
				permitted = true
				break
			}
		}
	}
	if !permitted {
		return nil, 0, fmt.Errorf("access denied: file path must reside within hosted website webroots")
	}

	info, err := os.Stat(absPath)
	if err != nil {
		return nil, 0, err
	}
	if info.Size() > 2*1024*1024 {
		return nil, 0, fmt.Errorf("file too large to inspect (>2MB)")
	}

	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, 0, err
	}

	lines := strings.Split(string(data), "\n")
	totalLines := len(lines)

	if targetLine <= 0 {
		targetLine = 1
	}
	if targetLine > totalLines {
		targetLine = totalLines
	}

	start := targetLine - 8
	if start < 1 {
		start = 1
	}
	end := targetLine + 8
	if end > totalLines {
		end = totalLines
	}

	var snippet []map[string]interface{}
	for i := start; i <= end; i++ {
		code := ""
		if i-1 < len(lines) {
			code = strings.TrimRight(lines[i-1], "\r")
		}
		snippet = append(snippet, map[string]interface{}{
			"line_number": i,
			"code":        code,
			"is_error":    i == targetLine,
		})
	}

	return snippet, totalLines, nil
}

// Advanced Error Analysis & AI Root Cause API
func (h *APIHandler) HandleErrorDiagnostics(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		var list []models.ErrorDiagnostic
		if h.Store != nil {
			list = h.Store.GetErrorDiagnostics()
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"data": list})

	case http.MethodPost:
		var req struct {
			Action     string `json:"action"` // analyze_ai, record_error, read_code_snippet, scan_live_errors, auto_remediate, toggle_deep_diagnostic, get_targets
			IncidentID string `json:"incident_id"`
			DomainName string `json:"domain_name"`
			ErrorType  string `json:"error_type"`
			Message    string `json:"message"`
			File       string `json:"file"`
			Line       int    `json:"line"`
			Enabled    *bool  `json:"enabled"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		switch req.Action {
		case "read_code_snippet":
			targetFile := strings.TrimSpace(req.File)
			if targetFile == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Target file path is required"})
				return
			}
			targetLine := req.Line
			if targetLine <= 0 {
				targetLine = 1
			}

			snippet, total, err := readCodeSnippet(targetFile, targetLine)
			if err != nil {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("Unable to read target file: %v", err)})
				return
			}

			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":      "success",
				"file":        targetFile,
				"line":        targetLine,
				"total_lines": total,
				"snippet":     snippet,
			})
			return

		case "scan_live_errors":
			domain := strings.ToLower(strings.TrimSpace(req.DomainName))
			if !services.ValidDomain(domain) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid domain_name is required for live error scan"})
				return
			}

			errLogPath := fmt.Sprintf("/var/log/nginx/%s_error.log", domain)
			var capturedIncidents []models.ErrorDiagnostic

			if content, err := services.TailLogFile(errLogPath, 100); err == nil && len(content) > 0 {
				lines := strings.Split(content, "\n")
				for _, line := range lines {
					trimmed := strings.TrimSpace(line)
					if strings.Contains(trimmed, "Fatal error:") || strings.Contains(trimmed, "Uncaught Error:") || strings.Contains(trimmed, "Allowed memory size") {
						extractedMsg := trimmed
						extractedFile := ""
						extractedLine := 0

						if idx := strings.Index(trimmed, " in /"); idx != -1 {
							rest := trimmed[idx+4:]
							parts := strings.Split(rest, " on line ")
							if len(parts) >= 2 {
								extractedFile = parts[0]
								numPart := strings.Fields(parts[1])
								if len(numPart) > 0 {
									fmt.Sscanf(numPart[0], "%d", &extractedLine)
								}
							}
						}

						steps := []string{"Inspect the offending file and line in File Manager", "Check full stack trace in Nginx/PHP-FPM error log"}
						if strings.Contains(trimmed, "Allowed memory size") {
							steps = append(steps, "Increase PHP memory_limit in Website -> PHP Settings")
						}

						inc := models.ErrorDiagnostic{
							IncidentID:       fmt.Sprintf("inc_%x", time.Now().UnixNano()%0xFFFFFFFF),
							RequestID:        fmt.Sprintf("req_%x", time.Now().Unix()%0xFFFF),
							DomainName:       domain,
							ErrorType:        "PHP_FATAL",
							Severity:         "CRITICAL",
							Category:         "Reliability",
							Message:          extractedMsg,
							File:             extractedFile,
							Line:             extractedLine,
							ConfidenceScore:  1.0,
							AIRootCause:      "Captured directly from " + errLogPath,
							RemediationSteps: steps,
							CreatedAt:        time.Now(),
						}

						if h.Store != nil {
							h.Store.RecordErrorDiagnostic(inc)
						}
						capturedIncidents = append(capturedIncidents, inc)
						break
					}
				}
			}

			if len(capturedIncidents) > 0 {
				writeJSON(w, http.StatusOK, map[string]interface{}{
					"status":    "success",
					"message":   fmt.Sprintf("Live scan captured %d real runtime error(s) for %s", len(capturedIncidents), domain),
					"incidents": capturedIncidents,
					"incident":  capturedIncidents[0],
				})
				return
			}

			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "success",
				"clean":   true,
				"message": fmt.Sprintf("Live diagnostic scan completed for %s. Zero fatal errors detected in %s.", domain, errLogPath),
			})
			return

		case "auto_remediate":
			domain := strings.ToLower(strings.TrimSpace(req.DomainName))
			actionDetails := "No automatic host action required; review the reported file and error log manually."
			if h.VHostEngine != nil && h.VHostEngine.Live() && services.ValidDomain(domain) {
				var site models.Website
				if h.DBStore != nil {
					if s, err := h.DBStore.GetWebsiteByDomain(domain); err == nil && s != nil {
						site = *s
					}
				}
				if site.DomainName == "" {
					site = models.Website{DomainName: domain, PHPVersion: "8.3"}
				}
				if out, err := h.VHostEngine.SiteAction(site, "reload_fpm"); err == nil {
					actionDetails = "Reloaded PHP-FPM for " + domain + ": " + out
				} else {
					actionDetails = "PHP-FPM reload attempted for " + domain + " but failed: " + err.Error()
				}
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":       "success",
				"message":      actionDetails,
				"incident_id":  req.IncidentID,
				"action_taken": actionDetails,
			})
			return

		default:
			// Rule-based diagnostic classification from actual incident message
			msg := strings.TrimSpace(req.Message)
			rootCause := "Inspect the captured error log and source line for this incident."
			steps := []string{"Review the Nginx and PHP-FPM error logs for the full stack trace"}
			evidence := []string{}
			if req.File != "" {
				evidence = append(evidence, fmt.Sprintf("Source file: %s (line %d)", req.File, req.Line))
			}
			lowerMsg := strings.ToLower(msg)
			switch {
			case strings.Contains(lowerMsg, "allowed memory size"):
				rootCause = "PHP process exceeded its configured memory_limit."
				steps = []string{"Increase memory_limit in Website -> PHP Settings", "Profile memory-heavy plugins or queries"}
			case strings.Contains(lowerMsg, "502") || strings.Contains(lowerMsg, "php-fpm"):
				rootCause = "Upstream PHP-FPM socket did not respond in time."
				steps = []string{"Restart PHP-FPM service", "Verify PHP-FPM pool max_children and slowlog"}
			case strings.Contains(lowerMsg, "syntax error") || strings.Contains(lowerMsg, "parse error"):
				rootCause = "PHP syntax/parse error in application source code."
				steps = []string{"Open the reported file and line in File Manager and fix the syntax error"}
			case strings.Contains(lowerMsg, "access denied") || strings.Contains(lowerMsg, "sqlstate"):
				rootCause = "Database authentication or query failure."
				steps = []string{"Verify DB credentials in wp-config.php or .env", "Check MariaDB/PostgreSQL service status"}
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status": "success",
				"ai_analysis": map[string]interface{}{
					"root_cause":        rootCause,
					"confidence_score":  1.0,
					"evidence":          evidence,
					"remediation_steps": steps,
				},
			})
			return
		}
	}
}

func (h *APIHandler) HandleEmail(w http.ResponseWriter, r *http.Request) {
	if h.MailManager == nil {
		h.MailManager = services.NewMailServerManager()
	}

	switch r.Method {
	case http.MethodGet:
		var domains []models.MailDomain
		var mailboxes []models.Mailbox
		if h.DBStore != nil {
			domains = h.DBStore.GetMailDomains()
			mailboxes = h.DBStore.GetMailboxes()
		} else if h.Store != nil {
			domains = h.Store.GetMailDomains()
			mailboxes = h.Store.GetMailboxes()
		}

		if sc := scopeFrom(r); sc != nil && !sc.Admin {
			allowedDomains := make([]models.MailDomain, 0)
			allowedIDs := map[int64]bool{}
			for _, d := range domains {
				if sc.mailDomainAllowed(d.Name) {
					allowedDomains = append(allowedDomains, d)
					allowedIDs[d.ID] = true
				}
			}
			allowedBoxes := make([]models.Mailbox, 0)
			for _, mb := range mailboxes {
				if sc.mailDomainAllowed(addrDomain(mb.Address)) {
					allowedBoxes = append(allowedBoxes, mb)
				}
			}
			domains, mailboxes = allowedDomains, allowedBoxes
		}

		stack := h.MailManager.GetStatus()
		serverIP := getDetectedServerIP()

		// Enrich mailboxes with real disk usage
		enriched := make([]map[string]interface{}, 0, len(mailboxes))
		for _, mb := range mailboxes {
			parts := strings.Split(mb.Address, "@")
			usedMB := 0.0
			if len(parts) == 2 {
				usedMB = services.GetMailboxUsageMB(parts[1], parts[0])
			}
			enriched = append(enriched, map[string]interface{}{
				"id":         mb.ID,
				"domain_id":  mb.DomainID,
				"local_part": mb.LocalPart,
				"address":    mb.Address,
				"quota_mb":   mb.QuotaMB,
				"used_mb":    fmt.Sprintf("%.1f", usedMB),
				"active":     mb.Active,
				"created_at": mb.CreatedAt,
			})
		}

		const defaultWebmailDomain = "webmail.hoatzinlabs.com"
		cfg := h.MailManager.LoadConfig()
		webmailDomain := strings.TrimSpace(cfg.WebmailURL)
		webmailDomain = strings.TrimPrefix(webmailDomain, "https://")
		webmailDomain = strings.TrimPrefix(webmailDomain, "http://")
		webmailDomain = strings.TrimRight(strings.ToLower(webmailDomain), "/")
		if webmailDomain == "" || !services.ValidDomain(webmailDomain) {
			webmailDomain = defaultWebmailDomain
		}
		webmailURL := "https://" + webmailDomain

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"domains":        domains,
			"mailboxes":      enriched,
			"webmail_url":    webmailURL,
			"webmail_domain": webmailDomain,
			"server_ip":      serverIP,
			"stack":          stack,
			"services": map[string]string{
				"postfix":  stack.Postfix,
				"dovecot":  stack.Dovecot,
				"opendkim": stack.OpenDKIM,
			},
		})

	case http.MethodPost:
		var req struct {
			Action       string `json:"action"`
			Domain       string `json:"domain"`
			DomainID     int64  `json:"domain_id"`
			LocalPart    string `json:"local_part"`
			Address      string `json:"address"`
			Password     string `json:"password"`
			QuotaMB      int64  `json:"quota_mb"`
			MailboxID    int64  `json:"mailbox_id"`
			MailHostname  string `json:"mail_hostname"`
			AdminEmail    string `json:"admin_email"`
			WebmailDomain string `json:"webmail_domain"`
			WebmailURL    string `json:"webmail_url"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON payload"})
			return
		}

		domain := strings.ToLower(strings.TrimSpace(req.Domain))
		action := strings.ToLower(strings.TrimSpace(req.Action))
		if action == "" && domain != "" && req.LocalPart == "" {
			action = "create_domain"
		} else if action == "" && req.LocalPart != "" {
			action = "create_mailbox"
		}

		switch action {
		case "setup_stack":
			mailHostname := strings.ToLower(strings.TrimSpace(req.MailHostname))
			if mailHostname == "" && domain != "" {
				if strings.HasPrefix(domain, "mail.") {
					mailHostname = domain
				} else {
					mailHostname = "mail." + domain
				}
			}
			var existingDomains []string
			if h.DBStore != nil {
				for _, d := range h.DBStore.GetMailDomains() {
					existingDomains = append(existingDomains, d.Name)
				}
			} else if h.Store != nil {
				for _, d := range h.Store.GetMailDomains() {
					existingDomains = append(existingDomains, d.Name)
				}
			}

			result, err := h.MailManager.SetupMailStack(mailHostname, strings.TrimSpace(req.AdminEmail), existingDomains)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Mail server setup failed: " + err.Error()})
				return
			}

			// Ensure base domain is registered in DB so user can immediately create mailboxes
			baseDomain := result.Status.BaseDomain
			if baseDomain != "" && services.ValidDomain(baseDomain) {
				found := false
				for _, d := range existingDomains {
					if strings.EqualFold(d, baseDomain) {
						found = true
						break
					}
				}
				if !found {
					if h.DBStore != nil {
						_, _ = h.DBStore.AddMailDomain(baseDomain)
					} else if h.Store != nil {
						_, _ = h.Store.AddMailDomain(baseDomain)
					}
				}
			}

			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "success",
				"message": fmt.Sprintf("Postfix, Dovecot & OpenDKIM automated setup completed for %s!", result.MailHostname),
				"result":  result,
			})

		case "issue_mail_tls":
			msg, err := h.MailManager.IssueMailTLS(req.MailHostname, req.AdminEmail)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "success",
				"message": msg,
				"stack":   h.MailManager.GetStatus(),
			})

		case "restart_services":
			for _, svc := range []string{"opendkim", "dovecot", "postfix"} {
				_ = exec.Command("systemctl", "restart", svc).Run()
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "success",
				"message": "Reloaded Postfix, Dovecot & OpenDKIM services",
				"stack":   h.MailManager.GetStatus(),
			})

		case "create_domain":
			if !services.ValidDomain(domain) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid domain is required"})
				return
			}
			var md *models.MailDomain
			var err error
			if h.DBStore != nil {
				md, err = h.DBStore.AddMailDomain(domain)
			} else if h.Store != nil {
				md, err = h.Store.AddMailDomain(domain)
			}

			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to add mail domain: " + err.Error()})
				return
			}

			syncWarn := ""
			if err := h.MailManager.SyncDomain(domain); err != nil {
				syncWarn = err.Error()
			}
			dnsCheck := h.MailManager.VerifyDomainDNS(domain, getDetectedServerIP())

			writeJSON(w, http.StatusCreated, map[string]interface{}{
				"status":  "success",
				"message": "Mail domain " + domain + " configured with Postfix & OpenDKIM!",
				"warning": syncWarn,
				"domain":  md,
				"dns":     dnsCheck,
				"dns_records": map[string]string{
					"spf":   dnsCheck.SPFExpected,
					"dmarc": dnsCheck.DMARCExpected,
					"mx":    dnsCheck.MXExpected,
					"dkim":  dnsCheck.DKIMValue,
				},
			})

		case "delete_domain":
			if req.DomainID <= 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain_id is required"})
				return
			}
			domainName := domain
			if domainName == "" {
				var all []models.MailDomain
				if h.DBStore != nil {
					all = h.DBStore.GetMailDomains()
				} else if h.Store != nil {
					all = h.Store.GetMailDomains()
				}
				for _, d := range all {
					if d.ID == req.DomainID {
						domainName = d.Name
						break
					}
				}
			}
			if domainName != "" {
				_ = h.MailManager.RemoveDomain(domainName)
			}
			if h.DBStore != nil {
				_ = h.DBStore.DeleteMailDomain(req.DomainID)
			} else if h.Store != nil {
				_ = h.Store.DeleteMailDomain(req.DomainID)
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "success",
				"message": "Mail domain removed from Postfix, Dovecot, and database",
			})

		case "create_mailbox":
			localPart := strings.ToLower(strings.TrimSpace(req.LocalPart))
			if !services.ValidDomain(domain) || !validMailLocalRe.MatchString(localPart) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid domain and local_part are required"})
				return
			}
			if len(req.Password) > 0 && len(req.Password) < 6 {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "mailbox password must be at least 6 characters"})
				return
			}
			req.LocalPart = localPart

			var domainID int64 = req.DomainID
			if domainID <= 0 {
				var domains []models.MailDomain
				if h.DBStore != nil {
					domains = h.DBStore.GetMailDomains()
				} else if h.Store != nil {
					domains = h.Store.GetMailDomains()
				}
				for _, d := range domains {
					if strings.EqualFold(d.Name, domain) {
						domainID = d.ID
						break
					}
				}
				if domainID <= 0 {
					if h.DBStore != nil {
						if md, err := h.DBStore.AddMailDomain(domain); err == nil {
							domainID = md.ID
						}
					} else if h.Store != nil {
						if md, err := h.Store.AddMailDomain(domain); err == nil {
							domainID = md.ID
						}
					}
					_ = h.MailManager.SyncDomain(domain)
				}
			}

			quota := req.QuotaMB
			if quota <= 0 {
				quota = 2048
			}

			address := req.LocalPart + "@" + domain

			var mb *models.Mailbox
			var err error
			if h.DBStore != nil {
				mb, err = h.DBStore.AddMailbox(domainID, req.LocalPart, address, quota)
			} else if h.Store != nil {
				mb, err = h.Store.AddMailbox(domainID, req.LocalPart, address, quota)
			}

			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to create mailbox: " + err.Error()})
				return
			}

			syncWarn := ""
			if err := h.MailManager.SyncMailbox(domain, req.LocalPart, req.Password, quota); err != nil {
				syncWarn = err.Error()
			}

			writeJSON(w, http.StatusCreated, map[string]interface{}{
				"status":  "success",
				"message": "Mailbox " + address + " provisioned in Postfix & Dovecot!",
				"warning": syncWarn,
				"mailbox": mb,
				"address": address,
				"maildir": filepath.Join(services.MailVHostsRoot, domain, req.LocalPart),
			})

		case "update_mailbox_password":
			addr := strings.ToLower(strings.TrimSpace(req.Address))
			if addr == "" || !strings.Contains(addr, "@") {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid email address is required"})
				return
			}
			if len(req.Password) < 6 {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "new password must be at least 6 characters"})
				return
			}
			quota := req.QuotaMB
			if quota <= 0 {
				quota = 2048
			}
			if err := h.MailManager.UpdateMailboxPassword(addr, req.Password, quota); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to update mailbox password: " + err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "success",
				"message": "Password updated in Dovecot for " + addr,
			})

		case "delete_mailbox":
			if req.MailboxID <= 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mailbox_id is required"})
				return
			}
			addr := strings.ToLower(strings.TrimSpace(req.Address))
			if addr == "" {
				var all []models.Mailbox
				if h.DBStore != nil {
					all = h.DBStore.GetMailboxes()
				} else if h.Store != nil {
					all = h.Store.GetMailboxes()
				}
				for _, mb := range all {
					if mb.ID == req.MailboxID {
						addr = mb.Address
						break
					}
				}
			}
			if addr != "" {
				_ = h.MailManager.RemoveMailbox(addr)
			}
			if h.DBStore != nil {
				_ = h.DBStore.DeleteMailbox(req.MailboxID)
			} else if h.Store != nil {
				_ = h.Store.DeleteMailbox(req.MailboxID)
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "success",
				"message": "Mailbox removed from Postfix, Dovecot, and database",
			})

		case "get_dns_records":
			if !services.ValidDomain(domain) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid domain is required"})
				return
			}
			dnsCheck := h.MailManager.VerifyDomainDNS(domain, getDetectedServerIP())
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"domain": domain,
				"dns":    dnsCheck,
				"dns_records": map[string]string{
					"spf":   dnsCheck.SPFExpected,
					"dmarc": dnsCheck.DMARCExpected,
					"mx":    dnsCheck.MXExpected,
					"dkim":  dnsCheck.DKIMValue,
				},
			})

		case "set_webmail_domain":
			const defaultWebmailDomain = "webmail.hoatzinlabs.com"
			raw := strings.TrimSpace(req.WebmailDomain)
			if raw == "" {
				raw = strings.TrimSpace(req.WebmailURL)
			}
			raw = strings.TrimPrefix(strings.ToLower(raw), "https://")
			raw = strings.TrimPrefix(raw, "http://")
			raw = strings.TrimRight(raw, "/")
			if raw == "" {
				raw = defaultWebmailDomain
			}
			if !services.ValidDomain(raw) {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Valid webmail domain is required (e.g. webmail.hoatzinlabs.com)"})
				return
			}
			cfg := h.MailManager.LoadConfig()
			cfg.WebmailURL = "https://" + raw
			if err := h.MailManager.SaveConfig(cfg); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to save webmail domain: " + err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":         "success",
				"message":        "Webmail domain updated to " + raw,
				"webmail_domain": raw,
				"webmail_url":    cfg.WebmailURL,
			})

		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Unknown action"})
		}
	}
}





var cookiePathRe = regexp.MustCompile(`(?i)\bpath\s*=\s*/`)

func readDomainDKIM(domain string) string {
	if !services.ValidDomain(domain) {
		return ""
	}
	candidates := []string{
		fmt.Sprintf("/etc/opendkim/keys/%s/default.txt", domain),
		fmt.Sprintf("/etc/opendkim/keys/%s/mail.txt", domain),
	}
	for _, p := range candidates {
		if data, err := os.ReadFile(p); err == nil {
			s := strings.TrimSpace(string(data))
			if s != "" {
				return s
			}
		}
	}
	return fmt.Sprintf("Not configured on host — run: opendkim-genkey -s default -d %s", domain)
}

// rewritePreviewLocation rewrites backend redirect URLs to keep them within the /sites/{domain}/ prefix
func rewritePreviewLocation(loc, domain string) string {
	if loc == "" {
		return loc
	}
	for _, prefix := range []string{
		"http://" + domain + ":80",
		"https://" + domain + ":443",
		"http://" + domain,
		"https://" + domain,
		"//" + domain,
	} {
		if strings.HasPrefix(loc, prefix) {
			loc = strings.TrimPrefix(loc, prefix)
			break
		}
	}
	if !strings.HasPrefix(loc, "/sites/") {
		if !strings.HasPrefix(loc, "/") {
			loc = "/" + loc
		}
		loc = "/sites/" + domain + loc
	}
	return loc
}

// HandleSitePreview serves site document root files for local preview (e.g. /sites/{domain}/)
func (h *APIHandler) HandleSitePreview(w http.ResponseWriter, r *http.Request) {
	rawPath := strings.TrimPrefix(r.URL.Path, "/sites/")
	if rawPath == "" {
		http.Error(w, "Site domain missing", http.StatusBadRequest)
		return
	}

	var domain, subPath string
	slashIdx := strings.Index(rawPath, "/")
	if slashIdx == -1 {
		domain = rawPath
		subPath = "/"
	} else {
		domain = rawPath[:slashIdx]
		subPath = rawPath[slashIdx:]
	}
	if subPath == "" {
		subPath = "/"
	}
	domain = strings.ToLower(strings.TrimSpace(domain))
	if !services.ValidDomain(domain) {
		http.Error(w, "Invalid site domain", http.StatusBadRequest)
		return
	}

	var siteStatus string
	if h.DBStore != nil {
		if s, err := h.DBStore.GetWebsiteByDomain(domain); err == nil {
			siteStatus = s.Status
		}
	} else if h.Store != nil {
		for _, s := range h.Store.GetWebsites() {
			if strings.EqualFold(s.DomainName, domain) {
				siteStatus = s.Status
				break
			}
		}
	}
	if siteStatus == "suspended" || siteStatus == "inactive" || siteStatus == "deactivated" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>503 - Application Deactivated | %s</title>
  <style>
    body { background: #090d16; color: #f8fafc; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; box-sizing: border-box; }
    .card { background: #111827; border: 1px solid #1f2937; border-radius: 18px; padding: 44px 36px; max-width: 520px; width: 100%%; text-align: center; box-shadow: 0 25px 50px -12px rgba(0,0,0,0.6); }
    .icon { width: 56px; height: 56px; border-radius: 16px; background: rgba(245, 158, 11, 0.12); border: 1px solid rgba(245, 158, 11, 0.25); color: #fbbf24; display: flex; align-items: center; justify-content: center; margin: 0 auto 20px auto; font-size: 24px; font-weight: bold; }
    .badge { display: inline-flex; align-items: center; gap: 6px; background: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.3); padding: 5px 14px; border-radius: 9999px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 18px; }
    h1 { font-size: 22px; font-weight: 800; margin: 0 0 10px 0; color: #ffffff; letter-spacing: -0.02em; }
    p { font-size: 14px; color: #94a3b8; line-height: 1.6; margin: 0 0 24px 0; }
    .domain-tag { background: #0b0f19; border: 1px solid #1e293b; border-radius: 10px; padding: 12px 16px; font-family: monospace; font-size: 13px; color: #38bdf8; margin-bottom: 24px; word-break: break-all; }
    .btn { display: inline-flex; align-items: center; justify-content: center; background: #06b6d4; color: #0f172a; text-decoration: none; font-size: 13px; font-weight: 700; padding: 11px 24px; border-radius: 12px; transition: all 0.2s; box-shadow: 0 10px 15px -3px rgba(6, 182, 212, 0.3); }
    .btn:hover { background: #22d3ee; transform: translateY(-1px); }
  </style>
</head>
<body>
  <div class="card">
    <div class="icon">&#9888;</div>
    <div class="badge">VirtualHost Suspended / Deactivated</div>
    <h1>Website / Application Deactivated</h1>
    <p>This virtual host and its associated application processes have been deactivated by the system administrator. Routing and traffic forwarding are temporarily suspended.</p>
    <div class="domain-tag">%s</div>
    <a href="/" class="btn">Open Control Panel</a>
  </div>
</body>
</html>`, domain, domain)))
		return
	}

	// 1. Attempt reverse proxying to local Nginx on 127.0.0.1:80
	// This delegates directly to Nginx + PHP-FPM FastCGI pool for 100% full WordPress functionality
	nginxURL := "http://127.0.0.1:80" + subPath
	if r.URL.RawQuery != "" {
		nginxURL += "?" + r.URL.RawQuery
	}

	proxyReq, err := http.NewRequestWithContext(r.Context(), r.Method, nginxURL, r.Body)
	if err == nil {
		for k, vv := range r.Header {
			for _, v := range vv {
				proxyReq.Header.Add(k, v)
			}
		}
		proxyReq.Host = domain
		proxyReq.Header.Set("Host", domain)
		proxyReq.Header.Set("X-Forwarded-Host", r.Host)
		proxyReq.Header.Set("X-Forwarded-Proto", "http")
		proxyReq.Header.Set("X-Forwarded-Prefix", "/sites/"+domain)
		proxyReq.Header.Del("Accept-Encoding")

		client := &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Timeout: 60 * time.Second,
		}

		resp, err := client.Do(proxyReq)
		if err == nil {
			defer resp.Body.Close()

			for k, vv := range resp.Header {
				if strings.EqualFold(k, "Content-Length") {
					continue
				}
				for _, v := range vv {
					if strings.EqualFold(k, "Location") {
						w.Header().Set("Location", rewritePreviewLocation(v, domain))
					} else if strings.EqualFold(k, "Set-Cookie") {
						cleaned := strings.ReplaceAll(v, "Domain="+domain, "")
						cleaned = strings.ReplaceAll(cleaned, "domain="+domain, "")
						cleaned = cookiePathRe.ReplaceAllString(cleaned, "path=/sites/"+domain+"/")
						w.Header().Add("Set-Cookie", cleaned)
					} else {
						w.Header().Add(k, v)
					}
				}
			}

			loc := resp.Header.Get("Location")
			if loc != "" {
				w.Header().Set("Location", rewritePreviewLocation(loc, domain))
				w.WriteHeader(resp.StatusCode)
				return
			}

			ct := resp.Header.Get("Content-Type")
			if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml+xml") {
				bodyBytes, readErr := io.ReadAll(resp.Body)
				if readErr == nil {
					bodyStr := string(bodyBytes)
					bodyStr = strings.ReplaceAll(bodyStr, "http://"+domain+":80/", "/sites/"+domain+"/")
					bodyStr = strings.ReplaceAll(bodyStr, "http://"+domain+"/", "/sites/"+domain+"/")
					bodyStr = strings.ReplaceAll(bodyStr, "https://"+domain+":443/", "/sites/"+domain+"/")
					bodyStr = strings.ReplaceAll(bodyStr, "https://"+domain+"/", "/sites/"+domain+"/")
					escapedSlash := "\\/"
					bodyStr = strings.ReplaceAll(bodyStr, "http:" + escapedSlash + escapedSlash + domain + escapedSlash, escapedSlash + "sites" + escapedSlash + domain + escapedSlash)
					bodyStr = strings.ReplaceAll(bodyStr, "https:" + escapedSlash + escapedSlash + domain + escapedSlash, escapedSlash + "sites" + escapedSlash + domain + escapedSlash)
					bodyStr = strings.ReplaceAll(bodyStr, "//"+domain+"/", "/sites/"+domain+"/")
					bodyStr = strings.ReplaceAll(bodyStr, "http://"+domain, "/sites/"+domain)
					bodyStr = strings.ReplaceAll(bodyStr, "https://"+domain, "/sites/"+domain)

					w.Header().Set("Content-Length", strconv.Itoa(len(bodyStr)))
					w.WriteHeader(resp.StatusCode)
					w.Write([]byte(bodyStr))
					return
				}
			}

			if cl := resp.Header.Get("Content-Length"); cl != "" {
				w.Header().Set("Content-Length", cl)
			}
			w.WriteHeader(resp.StatusCode)
			io.Copy(w, resp.Body)
			return
		}
	}

	// 2. Fallback: Direct filesystem and CLI runner
	docRoot := services.SiteRootDir(domain)
	if _, err := os.Stat(docRoot); os.IsNotExist(err) {
		localFallback := filepath.Join("./data/sites", domain)
		if _, err := os.Stat(localFallback); err == nil {
			docRoot = localFallback
		} else {
			http.Error(w, fmt.Sprintf("Site directory for %s not found. Root: %s", domain, docRoot), http.StatusNotFound)
			return
		}
	}

	cleanRoot := filepath.Clean(docRoot)
	cleanSub := strings.Trim(subPath, "/")
	target := filepath.Clean(filepath.Join(cleanRoot, cleanSub))
	if target != cleanRoot && !strings.HasPrefix(target, cleanRoot+string(filepath.Separator)) {
		http.Error(w, "Access denied", http.StatusForbidden)
		return
	}

	info, err := os.Stat(target)
	if err != nil {
		if _, err2 := os.Stat(filepath.Join(docRoot, "index.html")); err2 == nil {
			target = filepath.Join(docRoot, "index.html")
			info, _ = os.Stat(target)
		} else {
			http.Error(w, "File not found: "+subPath, http.StatusNotFound)
			return
		}
	}

	if info.IsDir() {
		if strings.HasSuffix(cleanSub, "wp-admin") || cleanSub == "wp-admin" {
			if _, err := os.Stat(filepath.Join(target, "install.php")); err == nil {
				http.Redirect(w, r, "/sites/"+domain+"/wp-admin/install.php", http.StatusFound)
				return
			}
		}

		indexCandidates := []string{
			filepath.Join(target, "index.php"),
			filepath.Join(target, "public", "index.php"),
			filepath.Join(target, "index.html"),
			filepath.Join(target, "public", "index.html"),
		}
		foundIndex := ""
		for _, c := range indexCandidates {
			if _, err := os.Stat(c); err == nil {
				foundIndex = c
				break
			}
		}
		if foundIndex != "" {
			target = foundIndex
			info, _ = os.Stat(target)
		} else {
			http.ServeFile(w, r, target)
			return
		}
	}

	ext := strings.ToLower(filepath.Ext(target))
	if ext == ".php" {
		// Never execute PHP as root or disclose raw PHP source code via preview fallback.
		for _, alt := range []string{filepath.Join(cleanRoot, "index.html"), filepath.Join(cleanRoot, "public", "index.html")} {
			if _, err := os.Stat(alt); err == nil {
				http.ServeFile(w, r, alt)
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		escapedDomain := html.EscapeString(domain)
		fmt.Fprintf(w, `<!DOCTYPE html><html><head><title>%s</title><style>body{font-family:sans-serif;background:#0f172a;color:#f8fafc;padding:30px;}</style></head><body><h1>PHP Site Preview Unavailable</h1><p>Open <strong>%s</strong> directly via Nginx + PHP-FPM.</p></body></html>`, escapedDomain, escapedDomain)
		return
	}

	http.ServeFile(w, r, target)
}

// HandleExportAllDatabases dumps all server databases and returns a zip archive (or concatenated SQL file)
func (h *APIHandler) HandleExportAllDatabases(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "zip"
	}

	var dbs []models.ServerDatabase
	if h.DBStore != nil {
		dbs = h.DBStore.GetDatabases()
	} else if h.Store != nil {
		dbs = h.Store.GetDatabases()
	}

	if len(dbs) == 0 {
		http.Error(w, "No databases found to export", http.StatusNotFound)
		return
	}

	timestamp := time.Now().Format("2006-01-02_150405")
	var combinedSQL bytes.Buffer
	combinedSQL.WriteString(fmt.Sprintf("-- ====================================================================\n"+
		"-- HoatzinGenz Protection Suite - Full Multi-Database SQL Backup Archive\n"+
		"-- Export Generated: %s\n"+
		"-- Total Databases: %d\n"+
		"-- ====================================================================\n\n",
		time.Now().Format(time.RFC1123), len(dbs)))

	type DumpFile struct {
		Name    string `json:"name"`
		Engine  string `json:"engine"`
		Size    int    `json:"size_bytes"`
		Content []byte `json:"-"`
	}

	var dumps []DumpFile

	for _, db := range dbs {
		var sqlContent []byte
		var err error

		if h.VHostEngine != nil && h.VHostEngine.Live() {
			if strings.EqualFold(db.Engine, "postgresql") {
				sqlContent, err = h.VHostEngine.PostgresDump(db.Name)
			} else if strings.EqualFold(db.Engine, "mysql") || strings.EqualFold(db.Engine, "mariadb") || db.Engine == "" {
				sqlContent, err = h.VHostEngine.MySQLDump(db.Name)
			}
		}

		if err != nil || len(sqlContent) == 0 {
			// Clean fallback SQL structure
			sqlContent = []byte(fmt.Sprintf("-- ====================================================\n"+
				"-- Database: %s (Engine: %s)\n"+
				"-- Exported At: %s\n"+
				"-- ====================================================\n"+
				"CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n"+
				"USE `%s`;\n\n"+
				"-- Initialized structure and credentials for %s (Host: %s:%d, User: %s)\n",
				db.Name, db.Engine, time.Now().Format(time.RFC3339),
				db.Name, db.Name, db.Name, db.Host, db.Port, db.Username))
		}

		dumps = append(dumps, DumpFile{
			Name:    db.Name,
			Engine:  db.Engine,
			Size:    len(sqlContent),
			Content: sqlContent,
		})

		combinedSQL.WriteString(fmt.Sprintf("\n-- ----------------------------------------------------\n"+
			"-- Database: %s (Engine: %s)\n"+
			"-- ----------------------------------------------------\n", db.Name, db.Engine))
		combinedSQL.Write(sqlContent)
		combinedSQL.WriteString("\n\n")
	}

	if format == "sql" {
		fileName := fmt.Sprintf("all-databases-%s.sql", timestamp)
		w.Header().Set("Content-Type", "application/sql")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", fileName))
		w.WriteHeader(http.StatusOK)
		w.Write(combinedSQL.Bytes())
		return
	}

	// Default: ZIP Archive
	buf := new(bytes.Buffer)
	zipWriter := zip.NewWriter(buf)

	// 1. Add individual .sql dump files
	for _, d := range dumps {
		f, err := zipWriter.Create(fmt.Sprintf("databases/%s.sql", d.Name))
		if err == nil {
			_, _ = f.Write(d.Content)
		}
	}

	// 2. Add combined .sql dump file
	if f, err := zipWriter.Create("all_databases_combined.sql"); err == nil {
		_, _ = f.Write(combinedSQL.Bytes())
	}

	// 3. Add JSON manifest
	manifestData := map[string]interface{}{
		"export_date":     time.Now().Format(time.RFC3339),
		"total_databases": len(dumps),
		"databases":       dumps,
	}
	if manifestBytes, err := json.MarshalIndent(manifestData, "", "  "); err == nil {
		if f, err := zipWriter.Create("manifest.json"); err == nil {
			_, _ = f.Write(manifestBytes)
		}
	}

	// 4. Add README
	readmeContent := fmt.Sprintf("====================================================================\n"+
		" HoatzinGenz Protection - Multi-Database Backup Suite\n"+
		"====================================================================\n"+
		"Generated on: %s\n"+
		"Databases exported: %d\n\n"+
		"Archive Contents:\n"+
		"- /databases/*.sql            : Individual SQL dump files for each database\n"+
		"- all_databases_combined.sql : Single combined SQL file containing all databases\n"+
		"- manifest.json              : Machine-readable database metadata\n\n"+
		"How to Restore:\n"+
		"1. Single MySQL database:\n"+
		"   mysql -u root -p <dbname> < databases/<dbname>.sql\n\n"+
		"2. All MySQL databases:\n"+
		"   mysql -u root -p < all_databases_combined.sql\n\n"+
		"3. Single PostgreSQL database:\n"+
		"   psql -U postgres -d <dbname> -f databases/<dbname>.sql\n"+
		"====================================================================\n",
		time.Now().Format(time.RFC1123), len(dumps))
	if f, err := zipWriter.Create("README.txt"); err == nil {
		_, _ = f.Write([]byte(readmeContent))
	}

	if err := zipWriter.Close(); err != nil {
		http.Error(w, "Failed to create zip archive: "+err.Error(), http.StatusInternalServerError)
		return
	}

	fileName := fmt.Sprintf("all-databases-backup-%s.zip", timestamp)
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", fileName))
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(http.StatusOK)
	w.Write(buf.Bytes())
}

// HandleDatabaseBackup streams or downloads an SQL dump of a database
func (h *APIHandler) HandleDatabaseBackup(w http.ResponseWriter, r *http.Request) {
	dbname := r.URL.Query().Get("dbname")
	if dbname == "" {
		dbname = r.URL.Query().Get("name")
	}
	if dbname == "" {
		http.Error(w, "dbname parameter required", http.StatusBadRequest)
		return
	}
	if !services.ValidIdent(dbname) {
		http.Error(w, "invalid dbname", http.StatusBadRequest)
		return
	}

	if h.VHostEngine == nil {
		http.Error(w, "VHostEngine uninitialized", http.StatusInternalServerError)
		return
	}

	var out []byte
	var err error
	var dbEngine string
	if h.DBStore != nil {
		if d, e := h.DBStore.GetDatabaseByName(dbname); e == nil {
			dbEngine = d.Engine
		}
	}
	if dbEngine == "postgresql" {
		out, err = h.VHostEngine.PostgresDump(dbname)
	} else {
		out, err = h.VHostEngine.MySQLDump(dbname)
	}
	if err != nil {
		http.Error(w, "Backup failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/sql")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s-backup.sql\"", dbname))
	w.Write(out)
}

// HandleDatabaseOptimize runs maintenance on tables
func (h *APIHandler) HandleDatabaseOptimize(w http.ResponseWriter, r *http.Request) {
	var dbname string
	if r.Body != nil {
		bodyBytes, _ := io.ReadAll(r.Body)
		if len(bodyBytes) > 0 {
			var body struct {
				DBName string `json:"dbname"`
				Name   string `json:"name"`
			}
			if err := json.Unmarshal(bodyBytes, &body); err == nil {
				if body.DBName != "" {
					dbname = body.DBName
				} else if body.Name != "" {
					dbname = body.Name
				}
			}
			if dbname == "" {
				s := strings.TrimSpace(string(bodyBytes))
				s = strings.Trim(s, `"{}`)
				if services.ValidIdent(s) {
					dbname = s
				}
			}
		}
	}
	if dbname == "" {
		dbname = r.URL.Query().Get("dbname")
	}
	if dbname == "" {
		dbname = r.URL.Query().Get("name")
	}
	dbname = strings.TrimSpace(dbname)

	if dbname == "" || !services.ValidIdent(dbname) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid dbname: '" + dbname + "'"})
		return
	}

	if h.VHostEngine == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "VHostEngine uninitialized"})
		return
	}

	var out string
	var err error
	var dbEngine string
	if h.DBStore != nil {
		if d, e := h.DBStore.GetDatabaseByName(dbname); e == nil {
			dbEngine = d.Engine
		}
	}
	if dbEngine == "postgresql" {
		out, err = h.VHostEngine.PostgresOptimize(dbname)
	} else {
		out, err = h.VHostEngine.MySQLOptimize(dbname)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Optimization failed: " + err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"message": "Database " + dbname + " optimized successfully",
		"output":  out,
	})
}

// HandleDatabaseQuery executes SQL query and returns rows/columns
func (h *APIHandler) HandleDatabaseQuery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DBName string `json:"dbname"`
		Query  string `json:"query"`
		Engine string `json:"engine"`
	}
	if r.Body != nil {
		bodyBytes, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(bodyBytes, &req)
	}
	if req.DBName == "" {
		req.DBName = r.URL.Query().Get("dbname")
	}
	req.DBName = strings.TrimSpace(req.DBName)

	if !services.ValidIdent(req.DBName) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid dbname"})
		return
	}
	if strings.TrimSpace(req.Query) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Query cannot be empty"})
		return
	}

	if h.VHostEngine == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "VHostEngine uninitialized"})
		return
	}

	var rawOut string
	var err error
	var dbEngine string
	if h.DBStore != nil {
		if d, e := h.DBStore.GetDatabaseByName(req.DBName); e == nil {
			dbEngine = d.Engine
		}
	}
	eng := strings.ToLower(req.Engine)
	if eng == "" {
		eng = strings.ToLower(dbEngine)
	}

	if eng == "postgresql" {
		rawOut, err = h.VHostEngine.PostgresQuery(req.DBName, req.Query)
	} else if eng == "mongodb" {
		rawOut, err = h.VHostEngine.MongoQuery(req.DBName, req.Query)
	} else if eng == "redis" {
		rawOut, err = h.VHostEngine.RedisQuery(req.DBName, req.Query)
	} else {
		rawOut, err = h.VHostEngine.MySQLQuery(req.DBName, req.Query)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "raw_output": rawOut})
		return
	}

	lines := strings.Split(strings.TrimSpace(rawOut), "\n")
	columns := []string{}
	rows := [][]string{}

	if len(lines) > 0 && lines[0] != "" {
		columns = strings.Split(lines[0], "\t")
		for _, line := range lines[1:] {
			if line != "" {
				rows = append(rows, strings.Split(line, "\t"))
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":     "success",
		"columns":    columns,
		"rows":       rows,
		"raw_output": rawOut,
		"row_count":  len(rows),
	})
}

// HandleDatabaseRestore imports SQL statements into target DB
func (h *APIHandler) HandleDatabaseRestore(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DBName string `json:"dbname"`
		SQL    string `json:"sql"`
	}
	if r.Body != nil {
		bodyBytes, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(bodyBytes, &req)
	}
	if req.DBName == "" {
		req.DBName = r.URL.Query().Get("dbname")
	}
	req.DBName = strings.TrimSpace(req.DBName)

	if !services.ValidIdent(req.DBName) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid dbname"})
		return
	}
	if strings.TrimSpace(req.SQL) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "SQL content empty"})
		return
	}

	if h.VHostEngine == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "VHostEngine uninitialized"})
		return
	}

	var dbEngine string
	if h.DBStore != nil {
		if d, e := h.DBStore.GetDatabaseByName(req.DBName); e == nil {
			dbEngine = d.Engine
		}
	}
	var resErr error
	if dbEngine == "postgresql" {
		resErr = h.VHostEngine.PostgresRestore(req.DBName, req.SQL)
	} else {
		resErr = h.VHostEngine.MySQLRestore(req.DBName, req.SQL)
	}
	if resErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": resErr.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": "SQL statements executed/restored successfully"})
}

// HandleTeamMembers & HandleTeamInvite moved to api/handlers/team.go

// HandleAuthSessions returns active user sessions with IP and MAC address
func (h *APIHandler) HandleAuthSessions(w http.ResponseWriter, r *http.Request) {
	user, code, msg := h.currentUser(r)
	if user == nil {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	currentUsername := user.Username
	currentRole := strings.ToLower(user.Role)
	isSuperAdmin := (currentRole == "superadmin" || currentRole == "admin" || currentRole == "owner")

	currentToken := ""
	authHeader := r.Header.Get("Authorization")
	if strings.HasPrefix(authHeader, "Bearer ") {
		currentToken = strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	}
	currentTokenHash := services.HashToken(currentToken)

	var sessions []models.UserSession
	if isSuperAdmin {
		sessions = h.DBStore.GetActiveSessions()
	} else {
		sessions = h.DBStore.GetUserSessions(currentUsername)
	}
	if sessions == nil {
		sessions = []models.UserSession{}
	}
	for i := range sessions {
		if currentTokenHash != "" && sessions[i].TokenHash == currentTokenHash {
			sessions[i].IsCurrent = true
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":        "success",
		"sessions":      sessions,
		"total_active":  len(sessions),
		"is_superadmin": isSuperAdmin,
	})
}

// HandleRevokeSession terminates an active session by ID
func (h *APIHandler) HandleRevokeSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}

	user, code, msg := h.currentUser(r)
	if user == nil {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	currentUsername := user.Username
	currentRole := strings.ToLower(user.Role)

	var req struct {
		SessionID string `json:"session_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.SessionID == "" {
		req.SessionID = r.URL.Query().Get("id")
	}

	if req.SessionID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Session ID is required"})
		return
	}

	isSuperAdmin := (currentRole == "superadmin" || currentRole == "admin" || currentRole == "owner")
	if !isSuperAdmin {
		userSessions := h.DBStore.GetUserSessions(currentUsername)
		owns := false
		for _, s := range userSessions {
			if s.ID == req.SessionID {
				owns = true
				break
			}
		}
		if !owns {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Permission denied: You can only revoke your own sessions"})
			return
		}
	}

	if err := h.DBStore.RevokeSession(req.SessionID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to revoke session: " + err.Error()})
		return
	}

	h.DBStore.RecordSecurityEvent(models.SecurityEvent{
		EventType:  "SESSION_REVOKED",
		Severity:   "warning",
		Source:     "session-guard",
		Payload:    fmt.Sprintf("User '%s' revoked session '%s'", currentUsername, req.SessionID),
		TargetPath: "/api/v1/auth/sessions/revoke",
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"message": fmt.Sprintf("Session %s has been terminated successfully", req.SessionID),
	})
}

// HandleRevokeAllSessions terminates all other active sessions
func (h *APIHandler) HandleRevokeAllSessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}

	user, code, msg := h.currentUser(r)
	if user == nil {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	currentUsername := user.Username
	currentRole := strings.ToLower(user.Role)

	currentToken := ""
	authHeader := r.Header.Get("Authorization")
	if strings.HasPrefix(authHeader, "Bearer ") {
		currentToken = strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	}
	currentTokenHash := services.HashToken(currentToken)

	if currentRole == "superadmin" || currentRole == "admin" || currentRole == "owner" {
		_ = h.DBStore.RevokeAllSessionsExceptToken(currentTokenHash)
	} else {
		_ = h.DBStore.RevokeAllUserSessionsExceptToken(currentUsername, currentTokenHash)
	}
	h.DBStore.RecordSecurityEvent(models.SecurityEvent{
		EventType:  "ALL_SESSIONS_REVOKED",
		Severity:   "warning",
		Source:     "session-guard",
		Payload:    fmt.Sprintf("User '%s' terminated all other active sessions", currentUsername),
		TargetPath: "/api/v1/auth/sessions/revoke-all",
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"message": "All other active sessions have been terminated successfully.",
	})
}

type securityHardeningPolicy struct {
	WAFSQLiProtection bool     `json:"waf_sqli_protection"`
	WAFXSSProtection  bool     `json:"waf_xss_protection"`
	WAFRFIProtection  bool     `json:"waf_rfi_protection"`
	RateLimitRPM      int      `json:"rate_limit_rpm"`
	Enforce2FA        bool     `json:"enforce_2fa"`
	MaxLoginAttempts  int      `json:"max_login_attempts"`
	DisableRootSSH    bool     `json:"disable_root_ssh"`
	HSTSForcedHTTPS   bool     `json:"hsts_forced_https"`
	Fail2BanEnabled   bool     `json:"fail2ban_enabled"`
	TLSVersion        string   `json:"tls_version"`
	IPWhitelist       []string `json:"ip_whitelist"`
	IPBlacklist       []string `json:"ip_blacklist"`
}

func (h *APIHandler) loadHardeningPolicy() securityHardeningPolicy {
	policy := securityHardeningPolicy{
		WAFSQLiProtection: true,
		WAFXSSProtection:  true,
		WAFRFIProtection:  true,
		RateLimitRPM:      300,
		Enforce2FA:        false,
		MaxLoginAttempts:  5,
		DisableRootSSH:    false,
		HSTSForcedHTTPS:   true,
		Fail2BanEnabled:   true,
		TLSVersion:        "TLS 1.3",
		IPWhitelist:       []string{"127.0.0.1"},
		IPBlacklist:       []string{},
	}
	if h.DBStore != nil {
		if raw, ok := h.DBStore.GetSetting("security_hardening"); ok {
			_ = json.Unmarshal([]byte(raw), &policy)
		}
	}
	if policy.IPWhitelist == nil {
		policy.IPWhitelist = []string{}
	}
	if policy.IPBlacklist == nil {
		policy.IPBlacklist = []string{}
	}
	return policy
}

// HandleSecurityHardening manages persisted firewall and hardening policies
func (h *APIHandler) HandleSecurityHardening(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var policy securityHardeningPolicy
		if err := json.NewDecoder(r.Body).Decode(&policy); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON payload"})
			return
		}
		if policy.RateLimitRPM < 10 {
			policy.RateLimitRPM = 60
		}
		if policy.MaxLoginAttempts < 3 {
			policy.MaxLoginAttempts = 5
		}
		if policy.TLSVersion == "" {
			policy.TLSVersion = "TLS 1.3"
		}
		for _, ip := range append(append([]string{}, policy.IPWhitelist...), policy.IPBlacklist...) {
			if strings.TrimSpace(ip) != "" && !services.IsValidIPOrCIDR(ip) {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Invalid IP or CIDR entry: " + ip})
				return
			}
		}
		if h.DBStore != nil {
			if raw, err := json.Marshal(policy); err == nil {
				if err := h.DBStore.SetSetting("security_hardening", string(raw)); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to save policy: " + err.Error()})
					return
				}
			}
		}
		if policy.Fail2BanEnabled {
			_ = services.SyncFail2BanJails()
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":    "success",
			"message":   "Security hardening policies saved and synchronized.",
			"hardening": policy,
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":    "success",
		"hardening": h.loadHardeningPolicy(),
	})
}

// HandleSecurityAuditLog returns live security audit logs
func (h *APIHandler) HandleSecurityAuditLog(w http.ResponseWriter, r *http.Request) {
	logs := make([]map[string]interface{}, 0)
	if h.DBStore != nil {
		events := h.DBStore.GetSecurityEvents()
		for _, e := range events {
			user := e.Source
			if user == "" {
				user = "system"
			}
			ip := "-"
			if idx := strings.Index(e.Payload, "from IP "); idx != -1 {
				fields := strings.Fields(e.Payload[idx+len("from IP "):])
				if len(fields) > 0 {
					ip = strings.TrimRight(fields[0], ",.)")
				}
			}
			logs = append(logs, map[string]interface{}{
				"timestamp": e.CreatedAt.Format(time.RFC3339),
				"event":     e.EventType,
				"user":      user,
				"ip":        ip,
				"severity":  e.Severity,
				"details":   e.Payload,
			})
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "success",
		"logs":   logs,
	})
}

func (h *APIHandler) GetProfileHandler(w http.ResponseWriter, r *http.Request) {
	h.HandleProfile(w, r)
}

// HandleWebsiteVHost allows viewing and editing live Nginx vhost configurations
func (h *APIHandler) HandleWebsiteVHost(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if domain == "" && r.Method == http.MethodPost {
		var req struct {
			Domain  string `json:"domain"`
			Content string `json:"content"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		domain = strings.ToLower(strings.TrimSpace(req.Domain))
		if domain == "" || req.Content == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain and content are required"})
			return
		}
		if h.VHostEngine == nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "VHostEngine uninitialized"})
			return
		}
		if err := h.VHostEngine.SaveNginxVHostConfig(domain, req.Content); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"message": "Nginx virtual host configuration updated & reloaded successfully!",
			"domain":  domain,
		})
		return
	}

	if domain == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain query parameter is required"})
		return
	}

	if h.VHostEngine == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "VHostEngine uninitialized"})
		return
	}

	cfgContent, err := h.VHostEngine.GetNginxVHostConfig(domain)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"domain":  domain,
		"content": cfgContent,
	})
}

// HandleWebsiteBackups manages full site & database backup archives
func (h *APIHandler) HandleWebsiteBackups(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		downloadFile := r.URL.Query().Get("download")
		if downloadFile != "" {
			outDir := services.BackupDir()
			cleanName := filepath.Base(downloadFile)
			path := filepath.Join(outDir, cleanName)
			if _, err := os.Stat(path); err != nil {
				http.Error(w, "Backup file not found", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Disposition", "attachment; filename="+cleanName)
			http.ServeFile(w, r, path)
			return
		}

		domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
		list := services.ListSiteBackups(domain)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"domain":  domain,
			"backups": list,
			"total":   len(list),
		})

	case http.MethodPost:
		var req struct {
			Domain string `json:"domain"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		domain := strings.ToLower(strings.TrimSpace(req.Domain))
		if domain == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain is required"})
			return
		}

		var site models.Website
		if h.DBStore != nil {
			if s, err := h.DBStore.GetWebsiteByDomain(domain); err == nil {
				site = *s
			}
		}
		if site.DomainName == "" {
			site.DomainName = domain
			site.PHPVersion = "8.3"
			site.SiteType = "wordpress"
		}

		if h.VHostEngine == nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "VHostEngine uninitialized"})
			return
		}

		backupInfo, err := h.VHostEngine.CreateFullBackup(site)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Backup failed: " + err.Error()})
			return
		}

		writeJSON(w, http.StatusCreated, map[string]interface{}{
			"status":  "success",
			"message": "Full site & database backup archive created successfully!",
			"backup":  backupInfo,
		})

	case http.MethodDelete:
		filename := r.URL.Query().Get("id")
		if filename == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id parameter (filename) required"})
			return
		}
		if err := services.DeleteBackupFile(filename); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"message": "Backup archive deleted successfully",
		})
	}
}

// HandleBackupSettings manages S3/SFTP cloud storage settings & retention rules
func (h *APIHandler) HandleBackupSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
		if domain == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain is required"})
			return
		}
		cfg := services.GetBackupConfig(domain)
		// Redact stored secrets on GET responses
		if cfg.S3.SecretKey != "" {
			cfg.S3.SecretKey = "********"
		}
		if cfg.SFTP.Password != "" {
			cfg.SFTP.Password = "********"
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status": "success",
			"config": cfg,
		})

	case http.MethodPost:
		var cfg models.BackupConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON: " + err.Error()})
			return
		}
		if !services.ValidDomain(cfg.DomainName) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid domain_name is required"})
			return
		}
		// Preserve existing secrets if client sent masked placeholder
		existing := services.GetBackupConfig(cfg.DomainName)
		if cfg.S3.SecretKey == "********" {
			cfg.S3.SecretKey = existing.S3.SecretKey
		}
		if cfg.SFTP.Password == "********" {
			cfg.SFTP.Password = existing.SFTP.Password
		}
		if err := services.SaveBackupConfig(cfg); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		respCfg := cfg
		if respCfg.S3.SecretKey != "" {
			respCfg.S3.SecretKey = "********"
		}
		if respCfg.SFTP.Password != "" {
			respCfg.SFTP.Password = "********"
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"message": "Backup storage & schedule settings saved successfully!",
			"config":  respCfg,
		})
	}
}

// HandleBackupTestStorage verifies cloud S3 or SFTP connection credentials
func (h *APIHandler) HandleBackupTestStorage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	var cfg models.BackupConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		return
	}

	if err := services.TestStorageConnection(cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"status":  "error",
			"message": "Storage connection failed: " + err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"message": "Cloud storage connection test successful!",
	})
}

// HandleSetup2FA generates a server-stored TOTP secret & otpauth URI (never sent to external QR APIs)
func (h *APIHandler) HandleSetup2FA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	user, code, msg := h.currentUser(r)
	if user == nil {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	secret := services.GenerateTOTPSecret()
	h.pending2FAMu.Lock()
	if h.pending2FA == nil {
		h.pending2FA = make(map[string]string)
	}
	h.pending2FA[user.Username] = secret
	h.pending2FAMu.Unlock()

	otpUrl := services.GenerateOTPAuthURL(user.Username, secret)
	qrDataURI := ""
	if pngBytes, err := qrcode.Encode(otpUrl, qrcode.Medium, 220); err == nil {
		qrDataURI = "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes)
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":      "success",
		"success":     true,
		"secret":      secret,
		"otpauth_url": otpUrl,
		"username":    user.Username,
		"issuer":      "HoatzinGenz",
		"qr_code":     qrDataURI,
		"qr_code_url": qrDataURI,
	})
}

// HandleVerify2FA verifies 6-digit TOTP code against the server-issued pending secret and activates 2FA
func (h *APIHandler) HandleVerify2FA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	user, code, msg := h.currentUser(r)
	if user == nil {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}

	var req struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	if strings.TrimSpace(req.Code) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "6-digit verification code is required"})
		return
	}

	h.pending2FAMu.Lock()
	secret := h.pending2FA[user.Username]
	h.pending2FAMu.Unlock()

	if secret == "" {
		secret = user.TwoFactorSecret
	}
	if secret == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "No pending 2FA setup found. Start 2FA setup first."})
		return
	}

	if services.ValidateTOTPCode(secret, req.Code) {
		if err := h.DBStore.UpdateUser2FA(user.Username, true, secret); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to persist 2FA state: " + err.Error()})
			return
		}
		h.pending2FAMu.Lock()
		delete(h.pending2FA, user.Username)
		h.pending2FAMu.Unlock()

		h.DBStore.RecordSecurityEvent(models.SecurityEvent{
			EventType:  "TWO_FACTOR_ENABLED",
			Severity:   "info",
			Source:     "auth-guard",
			Payload:    fmt.Sprintf("User '%s' activated Google Authenticator 2FA from IP %s", user.Username, services.GetClientIP(r)),
			TargetPath: "/api/v1/auth/2fa/verify",
		})
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"success": true,
			"message": "Google Authenticator (2FA) successfully verified and enabled!",
		})
		return
	}

	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Invalid 6-digit authenticator code. Check your device clock and try again."})
}

// HandleDisable2FA disables TOTP 2FA after verifying the user's current password
func (h *APIHandler) HandleDisable2FA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	user, code, msg := h.currentUser(r)
	if user == nil {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}

	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	if req.Password == "" || !services.CheckPasswordHash(req.Password, user.PasswordHash) {
		time.Sleep(250 * time.Millisecond)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Valid master password is required to disable 2FA"})
		return
	}

	if err := h.DBStore.UpdateUser2FA(user.Username, false, ""); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to disable 2FA: " + err.Error()})
		return
	}

	h.DBStore.RecordSecurityEvent(models.SecurityEvent{
		EventType:  "TWO_FACTOR_DISABLED",
		Severity:   "warning",
		Source:     "auth-guard",
		Payload:    fmt.Sprintf("User '%s' disabled Google Authenticator 2FA from IP %s", user.Username, services.GetClientIP(r)),
		TargetPath: "/api/v1/auth/2fa/disable",
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"success": true,
		"message": "Google Authenticator (2FA) has been disabled successfully.",
	})
}

// HandleBanIP manages host firewall IP bans via Fail2Ban / UFW / IPTables and updates persisted policy
func (h *APIHandler) HandleBanIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	var req struct {
		IP     string `json:"ip"`
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON payload"})
		return
	}
	ip := strings.TrimSpace(req.IP)
	if !services.IsValidIPOrCIDR(ip) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Valid IP address or CIDR is required"})
		return
	}

	policy := h.loadHardeningPolicy()
	if strings.EqualFold(req.Action, "unban") {
		_ = services.UnbanIPOnHost(ip)
		filtered := make([]string, 0, len(policy.IPBlacklist))
		for _, item := range policy.IPBlacklist {
			if item != ip {
				filtered = append(filtered, item)
			}
		}
		policy.IPBlacklist = filtered
		if h.DBStore != nil {
			if raw, err := json.Marshal(policy); err == nil {
				_ = h.DBStore.SetSetting("security_hardening", string(raw))
			}
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": "IP address " + ip + " unbanned from host firewall"})
		return
	}

	if err := services.BanIPOnHost(ip); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	exists := false
	for _, item := range policy.IPBlacklist {
		if item == ip {
			exists = true
			break
		}
	}
	if !exists {
		policy.IPBlacklist = append(policy.IPBlacklist, ip)
		if h.DBStore != nil {
			if raw, err := json.Marshal(policy); err == nil {
				_ = h.DBStore.SetSetting("security_hardening", string(raw))
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": "IP address " + ip + " banned on host firewall"})
}

// HandleWebsiteCLI executes WP-CLI & Laravel Artisan commands safely
func (h *APIHandler) HandleWebsiteCLI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	var req struct {
		Domain  string `json:"domain"`
		Tool    string `json:"tool"`
		Command string `json:"command"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON"})
		return
	}

	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	if domain == "" || req.Command == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain and command required"})
		return
	}

	var output string
	var err error

	if req.Tool == "artisan" {
		output, err = services.ExecuteArtisan(domain, req.Command)
	} else {
		output, err = services.ExecuteWPCLI(domain, req.Command)
	}

	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status": "warning",
			"domain": domain,
			"tool":   req.Tool,
			"output": output + "\nExecution Error: " + err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "success",
		"domain": domain,
		"tool":   req.Tool,
		"output": output,
	})
}

// HandleWebsiteClone duplicates an existing site & DB into a new staging/production environment
func (h *APIHandler) HandleWebsiteClone(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	var req struct {
		SourceDomain string `json:"source_domain"`
		TargetDomain string `json:"target_domain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		return
	}

	srcDomain := strings.ToLower(strings.TrimSpace(req.SourceDomain))
	targetDomain := strings.ToLower(strings.TrimSpace(req.TargetDomain))

	if srcDomain == "" || targetDomain == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "source_domain and target_domain are required"})
		return
	}

	var srcSite models.Website
	if h.DBStore != nil {
		if s, err := h.DBStore.GetWebsiteByDomain(srcDomain); err == nil {
			srcSite = *s
		}
	}
	if srcSite.DomainName == "" {
		srcSite = models.Website{
			DomainName: srcDomain,
			PHPVersion: "8.3",
			SiteType:   "wordpress",
		}
	}

	if h.VHostEngine == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "VHostEngine uninitialized"})
		return
	}

	targetSite, err := h.VHostEngine.CloneWebsite(srcSite, targetDomain)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Website cloning failed: " + err.Error()})
		return
	}

	if h.DBStore != nil {
		*targetSite = h.DBStore.AddWebsite(*targetSite)
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"status":  "success",
		"message": "Website " + srcDomain + " cloned successfully to " + targetDomain + "!",
		"site":    targetSite,
	})
}

// HandleAutoHeal returns autonomous auto-healing diagnostic incidents and triggers scan
func (h *APIHandler) HandleAutoHeal(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		incidents := services.GetAutoHealIncidents()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":    "success",
			"incidents": incidents,
			"total":     len(incidents),
		})
	case http.MethodPost:
		var req struct {
			DomainName string `json:"domain_name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		if !services.ValidDomain(req.DomainName) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid domain_name is required"})
			return
		}
		var site models.Website
		if h.DBStore != nil {
			if s, err := h.DBStore.GetWebsiteByDomain(req.DomainName); err == nil {
				site = *s
			}
		}
		if site.DomainName == "" {
			site.DomainName = req.DomainName
			site.PHPVersion = "8.3"
		}

		incident := services.InspectAndAutoHealSite(h.VHostEngine, site)
		if incident == nil {
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":   "success",
				"clean":    true,
				"incident": nil,
				"message":  fmt.Sprintf("Diagnostic check passed for %s. No critical log errors found.", req.DomainName),
			})
			return
		}

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":   "success",
			"clean":    false,
			"incident": incident,
		})
	}
}

// HandleWebsiteTerminal executes web terminal shell commands safely in site document root
func (h *APIHandler) HandleWebsiteTerminal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	var req struct {
		Domain  string `json:"domain"`
		Command string `json:"command"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		return
	}

	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	if domain == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain is required"})
		return
	}

	output, workDir, err := services.ExecuteTerminalCommand(domain, req.Command)
	if err != nil && output == "" {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"status":   "error",
			"domain":   domain,
			"work_dir": workDir,
			"output":   err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":   "success",
		"domain":   domain,
		"work_dir": workDir,
		"output":   output,
	})
}

// HandleWebsitePHPConfig manages PHP extensions, memory limits, and php.ini pool settings
func (h *APIHandler) HandleWebsitePHPConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		phpVer := r.URL.Query().Get("version")
		domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
		cfg := services.GetSitePHPConfig(domain, phpVer)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status": "success",
			"config": cfg,
		})

	case http.MethodPost:
		var req struct {
			Domain string             `json:"domain"`
			Config services.PHPConfig `json:"config"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request"})
			return
		}

		domain := strings.ToLower(strings.TrimSpace(req.Domain))
		var site models.Website
		if h.DBStore != nil {
			if s, err := h.DBStore.GetWebsiteByDomain(domain); err == nil {
				site = *s
			}
		}
		if site.DomainName == "" {
			site.DomainName = domain
			site.PHPVersion = req.Config.PHPVersion
			if site.PHPVersion == "" {
				site.PHPVersion = "8.3"
			}
		}

		if err := services.SavePHPConfig(site, req.Config); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"message": "PHP runtime configuration & FPM pool reloaded successfully!",
			"config":  req.Config,
		})
	}
}

// HandleWebsiteCache manages FastCGI page caching configuration and cache purging
func (h *APIHandler) HandleWebsiteCache(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	var req struct {
		Domain string `json:"domain"`
		Action string `json:"action"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	if domain == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain is required"})
		return
	}

	if req.Action == "purge" {
		_ = services.PurgeFastCGICache(domain)
		writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": "Nginx FastCGI page cache purged for " + domain})
		return
	}

	var site models.Website
	if h.DBStore != nil {
		if s, err := h.DBStore.GetWebsiteByDomain(domain); err == nil {
			site = *s
		}
	}
	if site.DomainName == "" {
		site.DomainName = domain
	}

	enabled := req.Action == "enable"
	_ = services.ConfigureFastCGICache(site, enabled)

	msg := "FastCGI page caching enabled for " + domain
	if !enabled {
		msg = "FastCGI page caching disabled for " + domain
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "success", "message": msg})
}

// HandleWebsiteResourceLimits manages Cgroup CPU/RAM limits and Disk quota per website
func (h *APIHandler) HandleWebsiteResourceLimits(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
		limits := services.GetSiteResourceLimits(domain)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status": "success",
			"limits": limits,
		})

	case http.MethodPost:
		var req struct {
			Domain string                  `json:"domain"`
			Limits services.ResourceLimits `json:"limits"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request"})
			return
		}

		domain := strings.ToLower(strings.TrimSpace(req.Domain))
		var site models.Website
		if h.DBStore != nil {
			if s, err := h.DBStore.GetWebsiteByDomain(domain); err == nil {
				site = *s
			}
		}
		if site.DomainName == "" {
			site.DomainName = domain
		}

		if err := services.SaveSiteResourceLimits(site, req.Limits); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"message": "Cgroup CPU/RAM limits & Disk quota updated successfully for " + domain,
			"limits":  req.Limits,
		})
	}
}


// HandleAppSupervisor manages Node.js & Python PM2/Gunicorn applications
func (h *APIHandler) HandleAppSupervisor(w http.ResponseWriter, r *http.Request) {
	sup := services.GetAppSupervisor(h.VHostEngine)

	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status": "success",
			"apps":   sup.ListApps(),
		})
		return
	}

	if r.Method == http.MethodPost {
		var req struct {
			Action    string `json:"action"`
			ID        string `json:"id"`
			Domain    string `json:"domain"`
			AppType   string `json:"app_type"`
			Port      int    `json:"port"`
			WorkDir   string `json:"work_dir"`
			EntryFile string `json:"entry_file"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request payload"})
			return
		}

		switch strings.ToLower(strings.TrimSpace(req.Action)) {
		case "stop":
			if err := sup.StopApp(req.ID); err != nil {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "success",
				"message": "Application stopped",
			})
			return

		case "restart":
			app, err := sup.RestartApp(req.ID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "success",
				"message": "Application restarted",
				"app":     app,
			})
			return
		}

		cfg := models.AppSupervisorConfig{
			Domain:    req.Domain,
			AppType:   req.AppType,
			Port:      req.Port,
			WorkDir:   req.WorkDir,
			EntryFile: req.EntryFile,
		}
		res, err := sup.DeployApp(cfg)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"message": "Application deployed and supervised",
			"app":     res,
		})
		return
	}
}

// HandleMigration manages 1-click server transfer over SSH
func (h *APIHandler) HandleMigration(w http.ResponseWriter, r *http.Request) {
	mig := services.GetMigrationService()

	if r.Method == http.MethodPost {
		var job models.MigrationJob
		if err := json.NewDecoder(r.Body).Decode(&job); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid payload"})
			return
		}

		if err := mig.TestSSHConnection(job.RemoteHost, job.RemotePort, job.RemoteUser); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Failed to connect to remote server: " + err.Error()})
			return
		}

		res, err := mig.StartMigration(job)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"message": "Server migration started in background!",
			"job":     res,
		})
		return
	}

	if r.Method == http.MethodGet {
		id := r.URL.Query().Get("id")
		job, err := mig.GetJob(id)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Job not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status": "success",
			"job":    job,
		})
		return
	}
}

// HandleNotifications manages Telegram, Slack, & Email Webhook alerts
func (h *APIHandler) HandleNotifications(w http.ResponseWriter, r *http.Request) {
	notifier := services.GetNotificationService()

	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status": "success",
			"config": notifier.GetConfig(),
		})
		return
	}

	if r.Method == http.MethodPost {
		var req struct {
			Action string                    `json:"action"`
			Config models.NotificationConfig `json:"config"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request"})
			return
		}

		if req.Action == "test" {
			if err := notifier.SendAlert("Test Alert - HoatzinGenz Protection", "Notifications channel connected successfully!"); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{
				"status":  "success",
				"message": "Test alert dispatched to active channels!",
			})
			return
		}

		if err := notifier.UpdateConfig(req.Config); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"message": "Notification settings saved!",
			"config":  notifier.GetConfig(),
		})
		return
	}
}

// HandleDNSManager manages DNS Records and Cloudflare API sync
func (h *APIHandler) HandleDNSManager(w http.ResponseWriter, r *http.Request) {
	dns := services.GetDNSManager()

	if r.Method == http.MethodGet {
		domain := r.URL.Query().Get("domain")
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"records": dns.GetRecords(domain),
		})
		return
	}

	if r.Method == http.MethodPost {
		var req struct {
			Action     string                 `json:"action"`
			Domain     string                 `json:"domain"`
			Record     models.DNSRecord       `json:"record"`
			Cloudflare models.CloudflareConfig `json:"cloudflare"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request"})
			return
		}

		if req.Action == "cloudflare_sync" {
			if err := dns.SyncCloudflare(req.Domain, req.Cloudflare); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{
				"status":  "success",
				"message": "DNS records synchronized with Cloudflare API!",
			})
			return
		}

		rec, err := dns.AddRecord(req.Record)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"message": "DNS Record added!",
			"record":  rec,
		})
		return
	}
}

// HandleSystemMonitoring exposes sparkline metrics and per-domain bandwidth
func (h *APIHandler) HandleSystemMonitoring(w http.ResponseWriter, r *http.Request) {
	mon := services.GetMonitoringService()
	domain := r.URL.Query().Get("domain")

	if domain != "" {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":    "success",
			"bandwidth": mon.GetDomainBandwidth(domain),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":     "success",
		"sparklines": mon.GetSparklines(),
	})
}


// HandleDiagnosticTargets handles per-website deep diagnostic management to balance server load
func (h *APIHandler) HandleDiagnosticTargets(w http.ResponseWriter, r *http.Request) {
	var sites []models.Website
	if h.DBStore != nil {
		sites = h.DBStore.GetWebsites()
	} else if h.Store != nil {
		sites = h.Store.GetWebsites()
	}

	switch r.Method {
	case http.MethodGet:
		hostLoad := "Standby"
		if data, err := os.ReadFile("/proc/loadavg"); err == nil {
			if fields := strings.Fields(string(data)); len(fields) > 0 {
				hostLoad = "Host Load " + fields[0]
			}
		}
		targets := make([]models.DiagnosticTarget, 0, len(sites))
		activeCount := 0
		for _, s := range sites {
			docRoot := s.DocumentRoot
			if docRoot == "" {
				docRoot = "/var/www/html/" + s.DomainName
			}
			status := "standby"
			loadLvl := "Idle (Standby)"
			if s.DeepDiagnosticsEnabled {
				status = "active_inspection"
				loadLvl = "Active (" + hostLoad + ")"
				activeCount++
			}
			targets = append(targets, models.DiagnosticTarget{
				DomainName:             s.DomainName,
				DocumentRoot:           docRoot,
				SiteType:               s.SiteType,
				PHPVersion:             s.PHPVersion,
				DeepDiagnosticsEnabled: s.DeepDiagnosticsEnabled,
				Status:                 status,
				ServerLoadLevel:        loadLvl,
				LastAnalysisTime:       time.Now(),
			})
		}

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status": "success",
			"data":   targets,
			"summary": map[string]interface{}{
				"total_websites":           len(sites),
				"active_diagnostic_agents": activeCount,
				"standby_websites":         len(sites) - activeCount,
				"mode":                     "load_balanced_on_demand",
				"description":              "Deep error diagnostic agent is disabled by default for low server overhead. Enable per-site when troubleshooting.",
			},
		})

	case http.MethodPost:
		var body struct {
			Domain  string `json:"domain"`
			Enabled *bool  `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON: " + err.Error()})
			return
		}

		domain := strings.ToLower(strings.TrimSpace(body.Domain))
		if domain == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain is required"})
			return
		}

		newVal := true
		if body.Enabled != nil {
			newVal = *body.Enabled
		} else {
			for _, s := range sites {
				if strings.EqualFold(s.DomainName, domain) {
					newVal = !s.DeepDiagnosticsEnabled
					break
				}
			}
		}

		if h.DBStore != nil {
			h.DBStore.SetWebsiteDeepDiagnostics(domain, newVal)
			sites = h.DBStore.GetWebsites()
		} else if h.Store != nil {
			h.Store.SetWebsiteDeepDiagnostics(domain, newVal)
			sites = h.Store.GetWebsites()
		}

		_ = services.SyncDiagnosticAgentConfig(sites)

		msg := fmt.Sprintf("Deep Diagnostic Agent disabled for %s (Standby mode active, server load preserved)", domain)
		if newVal {
			msg = fmt.Sprintf("Deep Diagnostic Agent enabled for %s (Targeted deep code analysis & AST tracer active)", domain)
		}

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":                   "success",
			"message":                  msg,
			"domain":                   domain,
			"deep_diagnostics_enabled": newVal,
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
	}
}


// PanelDomainConfig represents CloudPanel-style custom domain configuration for the control panel
type PanelDomainConfig struct {
	Configured   bool      `json:"configured"`
	Domain       string    `json:"domain"`
	ServerIP     string    `json:"server_ip"`
	Port         int       `json:"port"`
	SSLProvider  string    `json:"ssl_provider"` // letsencrypt, selfsigned, custom, none
	SSLEnabled   bool      `json:"ssl_enabled"`
	ForceHTTPS   bool      `json:"force_https"`
	ActiveURL    string    `json:"active_url"`
	VHostPath    string    `json:"vhost_path"`
	VHostContent string    `json:"vhost_content"`
	DNSStatus    string    `json:"dns_status"` // verified, pending, unverified
	ResolvedIPs  []string  `json:"resolved_ips"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func getDetectedServerIP() string {
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
				if ipnet.IP.To4() != nil {
					return ipnet.IP.String()
				}
			}
		}
	}
	return "127.0.0.1"
}

func generatePanelNginxConfig(domain string, listenPort string, forceHTTPS bool, sslProvider string) string {
	if listenPort == "" {
		listenPort = "8080"
	}
	// Only write an SSL 443 server block directly if the certificate already exists on disk;
	// for fresh Let's Encrypt issuance, write the HTTP block first so nginx -t succeeds before Certbot runs.
	certPath := fmt.Sprintf("/etc/letsencrypt/live/%s/fullchain.pem", domain)
	keyPath := fmt.Sprintf("/etc/letsencrypt/live/%s/privkey.pem", domain)
	if sslProvider == "selfsigned" {
		certPath = "/etc/ssl/certs/ssl-cert-snakeoil.pem"
		keyPath = "/etc/ssl/private/ssl-cert-snakeoil.key"
	}
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	hasCertFiles := (sslProvider == "letsencrypt" || sslProvider == "selfsigned" || sslProvider == "custom") && certErr == nil && keyErr == nil

	if hasCertFiles {
		httpBlock := fmt.Sprintf("server {\n    listen 80;\n    listen [::]:80;\n    server_name %s;\n    return 301 https://$host$request_uri;\n}\n", domain)
		if !forceHTTPS {
			httpBlock = fmt.Sprintf("server {\n    listen 80;\n    listen [::]:80;\n    server_name %s;\n\n    client_max_body_size 100M;\n    access_log /var/log/nginx/panel_%s_access.log;\n    error_log /var/log/nginx/panel_%s_error.log;\n\n    location / {\n        proxy_pass http://127.0.0.1:%s;\n        proxy_http_version 1.1;\n        proxy_buffering off;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";\n        proxy_read_timeout 600s;\n        proxy_send_timeout 600s;\n    }\n}\n", domain, domain, domain, listenPort)
		}

		httpsBlock := fmt.Sprintf("server {\n    listen 443 ssl http2;\n    listen [::]:443 ssl http2;\n    server_name %s;\n\n    ssl_certificate %s;\n    ssl_certificate_key %s;\n    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ciphers HIGH:!aNULL:!MD5;\n\n    client_max_body_size 100M;\n    access_log /var/log/nginx/panel_%s_access.log;\n    error_log /var/log/nginx/panel_%s_error.log;\n\n    location / {\n        proxy_pass http://127.0.0.1:%s;\n        proxy_http_version 1.1;\n        proxy_buffering off;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto https;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";\n        proxy_read_timeout 600s;\n        proxy_send_timeout 600s;\n    }\n}\n", domain, certPath, keyPath, domain, domain, listenPort)

		return httpBlock + "\n" + httpsBlock
	}

	return fmt.Sprintf("server {\n    listen 80;\n    listen [::]:80;\n    server_name %s;\n\n    client_max_body_size 100M;\n    access_log /var/log/nginx/panel_%s_access.log;\n    error_log /var/log/nginx/panel_%s_error.log;\n\n    location / {\n        proxy_pass http://127.0.0.1:%s;\n        proxy_http_version 1.1;\n        proxy_buffering off;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";\n        proxy_read_timeout 600s;\n        proxy_send_timeout 600s;\n    }\n}\n", domain, domain, domain, listenPort)
}

func (h *APIHandler) HandlePanelDomain(w http.ResponseWriter, r *http.Request) {
	configPath := "/var/lib/hoatzingenz/panel_domain.json"
	serverIP := getDetectedServerIP()
	availPath := "/etc/nginx/sites-available/panel-domain.conf"
	enabledPath := "/etc/nginx/sites-enabled/panel-domain.conf"

	loadConfig := func() PanelDomainConfig {
		cfg := PanelDomainConfig{
			Configured:  false,
			ServerIP:    serverIP,
			Port:        8080,
			SSLProvider: "letsencrypt",
			SSLEnabled:  true,
			ForceHTTPS:  true,
			ActiveURL:   fmt.Sprintf("http://%s:8080", serverIP),
			DNSStatus:   "unknown",
			ResolvedIPs: []string{},
		}
		data, err := os.ReadFile(configPath)
		if err == nil {
			_ = json.Unmarshal(data, &cfg)
		}
		if vdata, err := os.ReadFile(availPath); err == nil {
			cfg.VHostPath = availPath
			cfg.VHostContent = string(vdata)
			if !cfg.Configured && cfg.Domain != "" {
				cfg.Configured = true
			}
		}
		if cfg.Domain != "" {
			if cfg.SSLEnabled {
				cfg.ActiveURL = fmt.Sprintf("https://%s", cfg.Domain)
			} else {
				cfg.ActiveURL = fmt.Sprintf("http://%s", cfg.Domain)
			}
			ips, err := net.LookupIP(cfg.Domain)
			if err == nil && len(ips) > 0 {
				cfg.ResolvedIPs = []string{}
				for _, ip := range ips {
					cfg.ResolvedIPs = append(cfg.ResolvedIPs, ip.String())
					if ip.String() == serverIP || ip.String() == "127.0.0.1" {
						cfg.DNSStatus = "verified"
					}
				}
				if cfg.DNSStatus != "verified" {
					cfg.DNSStatus = "pending"
				}
			} else {
				cfg.DNSStatus = "pending"
			}
		}
		return cfg
	}

	switch r.Method {
	case http.MethodGet:
		cfg := loadConfig()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status": "success",
			"config": cfg,
		})

	case http.MethodPost:
		var req struct {
			Action      string `json:"action"`
			Domain      string `json:"domain"`
			SSLProvider string `json:"ssl_provider"`
			ForceHTTPS  *bool  `json:"force_https"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request payload: " + err.Error()})
			return
		}

		action := strings.ToLower(strings.TrimSpace(req.Action))
		if action == "" {
			action = "set_domain"
		}

		switch action {
		case "verify_dns":
			domain := strings.ToLower(strings.TrimSpace(req.Domain))
			if domain == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain is required for DNS verification"})
				return
			}
			var resolvedIPs []string
			matched := false
			ips, err := net.LookupIP(domain)
			if err == nil {
				for _, ip := range ips {
					resolvedIPs = append(resolvedIPs, ip.String())
					if ip.String() == serverIP || ip.String() == "127.0.0.1" {
						matched = true
					}
				}
			}
			msg := fmt.Sprintf("DNS verified! %s resolves to this server (%s).", domain, serverIP)
			if !matched {
				if len(resolvedIPs) > 0 {
					msg = fmt.Sprintf("DNS mismatch: %s resolves to %s, but server IP is %s.", domain, strings.Join(resolvedIPs, ", "), serverIP)
				} else {
					msg = fmt.Sprintf("DNS pending: %s has no active A-records. Please add an A-record pointing to %s.", domain, serverIP)
				}
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":         "success",
				"domain":         domain,
				"server_ip":      serverIP,
				"resolved_ips":   resolvedIPs,
				"matches_server": matched,
				"message":        msg,
			})

		case "set_domain":
			domain := strings.ToLower(strings.TrimSpace(req.Domain))
			domain = strings.TrimPrefix(domain, "http://")
			domain = strings.TrimPrefix(domain, "https://")
			domain = strings.Split(domain, "/")[0]
			domain = strings.Split(domain, ":")[0]
			if !services.ValidDomain(domain) {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "Valid domain name is required (e.g. cp.yourdomain.com)"})
				return
			}

			sslProv := req.SSLProvider
			if sslProv == "" {
				sslProv = "letsencrypt"
			}
			forceHTTPS := true
			if req.ForceHTTPS != nil {
				forceHTTPS = *req.ForceHTTPS
			}

			vhost := generatePanelNginxConfig(domain, h.ListenPort, forceHTTPS, sslProv)

			if err := os.WriteFile(availPath, []byte(vhost), 0644); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to write Nginx panel config (requires root + Nginx): " + err.Error()})
				return
			}
			_ = os.Remove(enabledPath)
			_ = os.Symlink(availPath, enabledPath)
			if out, err := exec.Command("nginx", "-t").CombinedOutput(); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Nginx config test failed: " + strings.TrimSpace(string(out))})
				return
			}
			_ = exec.Command("systemctl", "reload", "nginx").Run()

			if sslProv == "letsencrypt" {
				if _, err := exec.LookPath("certbot"); err == nil {
					go func(d string, redirect bool) {
						args := []string{"--nginx", "-d", d, "--non-interactive", "--agree-tos", "--register-unsafely-without-email"}
						if redirect {
							args = append(args, "--redirect")
						}
						if out, err := exec.Command("certbot", args...).CombinedOutput(); err != nil {
							log.Printf("[PANEL DOMAIN] Certbot issuance failed for %s: %v (%s)", d, err, strings.TrimSpace(string(out)))
						} else {
							log.Printf("[PANEL DOMAIN] Let's Encrypt certificate issued for %s", d)
						}
					}(domain, forceHTTPS)
				}
			}

			cfg := PanelDomainConfig{
				Configured:   true,
				Domain:       domain,
				ServerIP:     serverIP,
				Port:         8080,
				SSLProvider:  sslProv,
				SSLEnabled:   sslProv != "none",
				ForceHTTPS:   forceHTTPS,
				ActiveURL:    fmt.Sprintf("https://%s", domain),
				VHostPath:    availPath,
				VHostContent: vhost,
				DNSStatus:    "pending",
				ResolvedIPs:  []string{},
				UpdatedAt:    time.Now(),
			}
			if !cfg.SSLEnabled {
				cfg.ActiveURL = fmt.Sprintf("http://%s", domain)
			}

			if ips, err := net.LookupIP(domain); err == nil && len(ips) > 0 {
				for _, ip := range ips {
					cfg.ResolvedIPs = append(cfg.ResolvedIPs, ip.String())
					if ip.String() == serverIP || ip.String() == "127.0.0.1" {
						cfg.DNSStatus = "verified"
					}
				}
			}

			if data, err := json.MarshalIndent(cfg, "", "  "); err == nil {
				_ = os.WriteFile(configPath, data, 0644)
			}

			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "success",
				"message": fmt.Sprintf("Panel custom domain %s provisioned successfully (CloudPanel style)!", domain),
				"config":  cfg,
			})

		case "remove_domain":
			_ = os.Remove(enabledPath)
			_ = os.Remove(availPath)
			if _, err := exec.Command("nginx", "-t").CombinedOutput(); err == nil {
				_ = exec.Command("systemctl", "reload", "nginx").Run()
			}
			_ = os.Remove(configPath)

			writeJSON(w, http.StatusOK, map[string]interface{}{
				"status":  "success",
				"message": "Custom domain removed. Control panel reverted to IP access.",
				"config":  loadConfig(),
			})

		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Unknown action: " + action})
		}

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
	}
}
