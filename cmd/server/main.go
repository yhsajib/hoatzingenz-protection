package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"hoatzingenz-protection/api/handlers"
	"hoatzingenz-protection/api/services"
)

func detectDefaultFPMPoolDir() string {
	for _, ver := range []string{"8.4", "8.3", "8.2", "8.1", "8.0"} {
		dir := fmt.Sprintf("/etc/php/%s/fpm/pool.d", ver)
		if _, err := os.Stat(dir); err == nil {
			return dir
		}
	}
	return "/etc/php/8.3/fpm/pool.d"
}

func main() {
	defaultHost := os.Getenv("HZ_BIND_HOST")
	if defaultHost == "" {
		defaultHost = "0.0.0.0"
	}
	defaultPort := os.Getenv("HZ_PORT")
	if defaultPort == "" {
		defaultPort = "8080"
	}

	host := flag.String("host", defaultHost, "Host/IP address to bind (use 127.0.0.1 behind Nginx TLS reverse proxy)")
	port := flag.String("port", defaultPort, "Port to listen on")
	dbPath := flag.String("db", "/var/lib/hoatzingenz/controlpanel.db", "SQLite database path")
	staticDir := flag.String("static", "web/dist", "Directory containing static web UI files")
	nginxAvail := flag.String("nginx-avail", "/etc/nginx/sites-available", "Nginx sites-available directory")
	nginxEnabled := flag.String("nginx-enabled", "/etc/nginx/sites-enabled", "Nginx sites-enabled directory")
	fpmPool := flag.String("fpm-pool", detectDefaultFPMPoolDir(), "PHP FPM pool directory")
	setupMailHost := flag.String("setup-mail", "", "Run one-shot automated Postfix/Dovecot/OpenDKIM setup for this mail hostname (e.g. mail.hoatzinlabs.com) and exit")
	mailAdminEmail := flag.String("mail-email", "", "Admin email for Let's Encrypt mail TLS certificate notices")
	flag.Parse()

	log.Println("===================================================================")
	log.Println(" Starting HoatzinGenz Protection Server & Control Panel API Engine")
	log.Println("===================================================================")

	actualDBPath := *dbPath
	dbDir := filepath.Dir(actualDBPath)
	if err := os.MkdirAll(dbDir, 0700); err != nil {
		localFallback := "./data/controlpanel.db"
		if mkErr := os.MkdirAll("./data", 0700); mkErr != nil {
			log.Fatalf("[FATAL] Cannot create database directory %s (%v) or fallback ./data (%v)", dbDir, err, mkErr)
		}
		log.Printf("[WARN] Cannot write to %s (%v). Falling back to local DB at %s", actualDBPath, err, localFallback)
		actualDBPath = localFallback
		dbDir = filepath.Dir(actualDBPath)
	}
	services.InitJWTSecret(dbDir)

	dbStore, err := services.NewDBStore(actualDBPath)
	if err != nil {
		log.Fatalf("[FATAL] Failed to initialize SQLite database at %s: %v", actualDBPath, err)
	}
	log.Printf("[INFO] SQLite Database initialized at %s", actualDBPath)
	defer dbStore.Close()

	// One-shot automated mail server provisioning mode (invoked by install.sh --mail-domain or CLI)
	if strings.TrimSpace(*setupMailHost) != "" {
		mailMgr := services.NewMailServerManager()
		var existing []string
		for _, d := range dbStore.GetMailDomains() {
			existing = append(existing, d.Name)
		}
		res, err := mailMgr.SetupMailStack(strings.TrimSpace(*setupMailHost), strings.TrimSpace(*mailAdminEmail), existing)
		if err != nil {
			log.Fatalf("[FATAL] Automated mail server setup failed: %v", err)
		}
		baseDomain := res.Status.BaseDomain
		if baseDomain != "" && services.ValidDomain(baseDomain) {
			found := false
			for _, d := range existing {
				if strings.EqualFold(d, baseDomain) {
					found = true
					break
				}
			}
			if !found {
				_, _ = dbStore.AddMailDomain(baseDomain)
			}
		}
		for _, step := range res.Steps {
			fmt.Printf("  [OK] %s\n", step)
		}
		for _, warn := range res.Warnings {
			fmt.Printf("  [WARN] %s\n", warn)
		}
		if dkimVal, ok := services.ReadCleanDKIMRecord(baseDomain); ok {
			fmt.Printf("\n  [DKIM TXT] Host: default._domainkey.%s\n  [DKIM TXT] Value: %s\n", baseDomain, dkimVal)
		}
		return
	}

	memStore := services.NewMemoryStore()
	vhostEngine := services.NewVHostAutomationEngine(*nginxAvail, *nginxEnabled, *fpmPool)
	if vhostEngine.DryRun {
		log.Printf("[INFO] VHost Engine active in Non-Live mode (%s)", *nginxAvail)
	} else {
		log.Printf("[INFO] VHost Engine active in Live Production mode targeting Nginx at %s", *nginxAvail)
	}

	actualStaticDir := *staticDir
	if _, err := os.Stat(filepath.Join(actualStaticDir, "index.html")); os.IsNotExist(err) {
		candidates := []string{
			"/opt/hoatzingenz-protection/web/dist",
			"./web/dist",
			"./web",
		}
		for _, c := range candidates {
			if _, err := os.Stat(filepath.Join(c, "index.html")); err == nil {
				actualStaticDir = c
				break
			}
		}
	}
	log.Printf("[INFO] Serving Web UI frontend from: %s", actualStaticDir)

	apiHandler := handlers.NewAPIHandler(memStore, dbStore, vhostEngine)
	apiHandler.ListenPort = *port

	// Start real-time per-website CPU/RAM/Traffic resource collector
	services.InitSiteMetricsCollector(dbStore, memStore)

	// Start production background daemons when live
	if vhostEngine.Live() {
		services.StartSSLAutoRenewer(vhostEngine, dbStore.GetWebsites)
		services.StartAutoHealingDaemon(vhostEngine, dbStore.GetWebsites)
	}

	mux := http.NewServeMux()

	// Public endpoints
	mux.HandleFunc("/api/v1/health", apiHandler.HealthCheck)
	mux.HandleFunc("/api/v1/auth/login", apiHandler.HandleLogin)
	mux.HandleFunc("/api/v1/team/invite/verify", apiHandler.HandleTeamInviteVerify)
	mux.HandleFunc("/api/v1/team/invite/accept", apiHandler.HandleTeamInviteAccept)

	// Auth & Session endpoints
	mux.HandleFunc("/api/v1/auth/verify", apiHandler.AuthMiddleware(apiHandler.HandleVerifyAuth))
	mux.HandleFunc("/api/v1/auth/logout", apiHandler.AuthMiddleware(apiHandler.HandleLogout))
	mux.HandleFunc("/api/v1/auth/2fa/setup", apiHandler.AuthMiddleware(apiHandler.HandleSetup2FA))
	mux.HandleFunc("/api/v1/auth/2fa/verify", apiHandler.AuthMiddleware(apiHandler.HandleVerify2FA))
	mux.HandleFunc("/api/v1/auth/2fa/disable", apiHandler.AuthMiddleware(apiHandler.HandleDisable2FA))
	mux.HandleFunc("/api/v1/auth/sessions", apiHandler.AuthMiddleware(apiHandler.HandleAuthSessions))
	mux.HandleFunc("/api/v1/auth/sessions/revoke", apiHandler.AuthMiddleware(apiHandler.HandleRevokeSession))
	mux.HandleFunc("/api/v1/auth/sessions/revoke-all", apiHandler.AuthMiddleware(apiHandler.HandleRevokeAllSessions))

	// Profile & Team endpoints
	mux.HandleFunc("/api/v1/profile", apiHandler.AuthMiddleware(apiHandler.HandleProfile))
	mux.HandleFunc("/api/v1/profile/password", apiHandler.AuthMiddleware(apiHandler.HandleProfilePassword))
	mux.HandleFunc("/api/v1/profile/api-key/rotate", apiHandler.AuthMiddleware(apiHandler.HandleRotateAPIKey))
	mux.HandleFunc("/api/v1/team/members", apiHandler.AuthMiddleware(apiHandler.HandleTeamMembers))
	mux.HandleFunc("/api/v1/team/access", apiHandler.AuthMiddleware(apiHandler.HandleTeamAccess))
	mux.HandleFunc("/api/v1/team/access/me", apiHandler.AuthMiddleware(apiHandler.HandleTeamAccessMe))
	mux.HandleFunc("/api/v1/team/create", apiHandler.AuthMiddleware(apiHandler.HandleTeamCreate))
	mux.HandleFunc("/api/v1/team/invite", apiHandler.AuthMiddleware(apiHandler.HandleTeamInvite))
	mux.HandleFunc("/api/v1/team/invitations", apiHandler.AuthMiddleware(apiHandler.HandleTeamInvitations))
	mux.HandleFunc("/api/v1/team/invitations/resend", apiHandler.AuthMiddleware(apiHandler.HandleTeamInvitationResend))

	// Dashboard & System endpoints
	mux.HandleFunc("/api/v1/stats", apiHandler.AuthMiddleware(apiHandler.DashboardStats))
	mux.HandleFunc("/api/v1/dashboard/stats", apiHandler.AuthMiddleware(apiHandler.DashboardStats))
	mux.HandleFunc("/api/v1/system/status", apiHandler.AuthMiddleware(apiHandler.HandleSystemStatus))
	mux.HandleFunc("/api/v1/system/panel-domain", apiHandler.AuthMiddleware(apiHandler.HandlePanelDomain))
	mux.HandleFunc("/api/v1/services", apiHandler.AuthMiddleware(apiHandler.HandleServices))
	mux.HandleFunc("/api/v1/monitoring/health", apiHandler.AuthMiddleware(apiHandler.HandleSystemMonitoring))
	mux.HandleFunc("/api/v1/monitoring/bandwidth", apiHandler.AuthMiddleware(apiHandler.HandleSystemMonitoring))

	// Security & Diagnostics endpoints
	mux.HandleFunc("/api/v1/security/telemetry", apiHandler.AuthMiddleware(apiHandler.HandleSecurityTelemetry))
	mux.HandleFunc("/api/v1/security/hardening", apiHandler.AuthMiddleware(apiHandler.HandleSecurityHardening))
	mux.HandleFunc("/api/v1/security/audit-log", apiHandler.AuthMiddleware(apiHandler.HandleSecurityAuditLog))
	mux.HandleFunc("/api/v1/security/ban-ip", apiHandler.AuthMiddleware(apiHandler.HandleBanIP))
	mux.HandleFunc("/api/v1/agent/metrics", apiHandler.AuthMiddleware(apiHandler.HandleAgentMetrics))
	mux.HandleFunc("/api/v1/diagnostics", apiHandler.AuthMiddleware(apiHandler.HandleErrorDiagnostics))
	mux.HandleFunc("/api/v1/diagnostics/", apiHandler.AuthMiddleware(apiHandler.HandleErrorDiagnostics))
	mux.HandleFunc("/api/v1/diagnostics/errors", apiHandler.AuthMiddleware(apiHandler.HandleErrorDiagnostics))
	mux.HandleFunc("/api/v1/diagnostics/targets", apiHandler.AuthMiddleware(apiHandler.HandleDiagnosticTargets))
	mux.HandleFunc("/api/v1/diagnostics/auto-heal", apiHandler.AuthMiddleware(apiHandler.HandleAutoHeal))
	mux.HandleFunc("/api/v1/events/stream", apiHandler.AuthMiddleware(apiHandler.HandleEventStream))

	// Database & FTP & Email endpoints
	mux.HandleFunc("/api/v1/databases", apiHandler.AuthMiddleware(apiHandler.HandleDatabases))
	mux.HandleFunc("/api/v1/databases/users", apiHandler.AuthMiddleware(apiHandler.HandleDatabaseUsers))
	mux.HandleFunc("/api/v1/database/users", apiHandler.AuthMiddleware(apiHandler.HandleDatabaseUsers))
	mux.HandleFunc("/api/v1/databases/grants", apiHandler.AuthMiddleware(apiHandler.HandleDatabaseGrants))
	mux.HandleFunc("/api/v1/database/grants", apiHandler.AuthMiddleware(apiHandler.HandleDatabaseGrants))
	mux.HandleFunc("/api/v1/databases/export-all", apiHandler.AuthMiddleware(apiHandler.HandleExportAllDatabases))
	mux.HandleFunc("/api/v1/database/export-all", apiHandler.AuthMiddleware(apiHandler.HandleExportAllDatabases))
	mux.HandleFunc("/api/v1/database/change-password", apiHandler.AuthMiddleware(apiHandler.HandleDatabaseChangePassword))
	mux.HandleFunc("/api/v1/databases/change-password", apiHandler.AuthMiddleware(apiHandler.HandleDatabaseChangePassword))
	mux.HandleFunc("/api/v1/database/backup", apiHandler.AuthMiddleware(apiHandler.HandleDatabaseBackup))
	mux.HandleFunc("/api/v1/database/optimize", apiHandler.AuthMiddleware(apiHandler.HandleDatabaseOptimize))
	mux.HandleFunc("/api/v1/database/query", apiHandler.AuthMiddleware(apiHandler.HandleDatabaseQuery))
	mux.HandleFunc("/api/v1/database/restore", apiHandler.AuthMiddleware(apiHandler.HandleDatabaseRestore))
	mux.HandleFunc("/api/v1/ftp", apiHandler.AuthMiddleware(apiHandler.HandleFTPAccounts))
	mux.HandleFunc("/api/v1/email", apiHandler.AuthMiddleware(apiHandler.HandleEmail))

	// Website management endpoints (singular & plural aliases)
	mux.HandleFunc("/api/v1/websites", apiHandler.AuthMiddleware(apiHandler.HandleWebsites))
	mux.HandleFunc("/api/v1/websites/download-wp-config", apiHandler.AuthMiddleware(apiHandler.HandleDownloadWPConfig))
	mux.HandleFunc("/api/v1/websites/actions", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteActions))
	mux.HandleFunc("/api/v1/website/actions", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteActions))
	mux.HandleFunc("/api/v1/website/action", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteActions))
	mux.HandleFunc("/api/v1/websites/cron", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteCron))
	mux.HandleFunc("/api/v1/website/cron", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteCron))
	mux.HandleFunc("/api/v1/websites/security", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteSecurity))
	mux.HandleFunc("/api/v1/website/security", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteSecurity))
	mux.HandleFunc("/api/v1/websites/ssl", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteSSL))
	mux.HandleFunc("/api/v1/website/ssl", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteSSL))
	mux.HandleFunc("/api/v1/websites/logs", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteLogs))
	mux.HandleFunc("/api/v1/website/logs", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteLogs))
	mux.HandleFunc("/api/v1/websites/files", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteFiles))
	mux.HandleFunc("/api/v1/website/files", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteFiles))
	mux.HandleFunc("/api/v1/websites/vhost", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteVHost))
	mux.HandleFunc("/api/v1/website/vhost", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteVHost))
	mux.HandleFunc("/api/v1/websites/backups", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteBackups))
	mux.HandleFunc("/api/v1/website/backups", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteBackups))
	mux.HandleFunc("/api/v1/website/backup", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteBackups))
	mux.HandleFunc("/api/v1/website/backup/settings", apiHandler.AuthMiddleware(apiHandler.HandleBackupSettings))
	mux.HandleFunc("/api/v1/websites/backup/settings", apiHandler.AuthMiddleware(apiHandler.HandleBackupSettings))
	mux.HandleFunc("/api/v1/website/backup/test-storage", apiHandler.AuthMiddleware(apiHandler.HandleBackupTestStorage))
	mux.HandleFunc("/api/v1/websites/backup/test-storage", apiHandler.AuthMiddleware(apiHandler.HandleBackupTestStorage))
	mux.HandleFunc("/api/v1/websites/cli", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteCLI))
	mux.HandleFunc("/api/v1/website/cli", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteCLI))
	mux.HandleFunc("/api/v1/websites/clone", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteClone))
	mux.HandleFunc("/api/v1/website/clone", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteClone))
	mux.HandleFunc("/api/v1/websites/terminal", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteTerminal))
	mux.HandleFunc("/api/v1/website/terminal", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteTerminal))
	mux.HandleFunc("/api/v1/websites/php-config", apiHandler.AuthMiddleware(apiHandler.HandleWebsitePHPConfig))
	mux.HandleFunc("/api/v1/website/php-config", apiHandler.AuthMiddleware(apiHandler.HandleWebsitePHPConfig))
	mux.HandleFunc("/api/v1/websites/cache", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteCache))
	mux.HandleFunc("/api/v1/website/cache", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteCache))
	mux.HandleFunc("/api/v1/websites/resource-limits", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteResourceLimits))
	mux.HandleFunc("/api/v1/website/resource-limits", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteResourceLimits))
	mux.HandleFunc("/api/v1/websites/metrics", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteMetrics))
	mux.HandleFunc("/api/v1/website/metrics", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteMetrics))
	mux.HandleFunc("/api/v1/websites/metrics/summary", apiHandler.AuthMiddleware(apiHandler.HandleWebsitesMetricsSummary))
	mux.HandleFunc("/api/v1/website/metrics/summary", apiHandler.AuthMiddleware(apiHandler.HandleWebsitesMetricsSummary))

	// Git-to-Laravel Direct Hosting, Releases, Webhooks & Runtime endpoints
	mux.HandleFunc("/api/v1/websites/git", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteGit))
	mux.HandleFunc("/api/v1/websites/git/deploy-key", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteGitDeployKey))
	mux.HandleFunc("/api/v1/websites/git/deploy", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteGitDeploy))
	mux.HandleFunc("/api/v1/websites/git/deployments", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteGitDeployments))
	mux.HandleFunc("/api/v1/websites/git/stream", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteGitStream))
	mux.HandleFunc("/api/v1/websites/git/releases", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteGitReleases))
	mux.HandleFunc("/api/v1/websites/git/rollback", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteGitRollback))
	mux.HandleFunc("/api/v1/websites/laravel/env", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteLaravelEnv))
	mux.HandleFunc("/api/v1/websites/laravel/artisan", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteLaravelArtisan))
	mux.HandleFunc("/api/v1/websites/laravel/runtime", apiHandler.AuthMiddleware(apiHandler.HandleWebsiteLaravelRuntime))
	mux.HandleFunc("/api/v1/webhooks/git/", apiHandler.HandleGitWebhook)

	// Supervisor, Migration, Notifications & DNS endpoints
	mux.HandleFunc("/api/v1/apps/supervisor", apiHandler.AuthMiddleware(apiHandler.HandleAppSupervisor))
	mux.HandleFunc("/api/v1/migration/start", apiHandler.AuthMiddleware(apiHandler.HandleMigration))
	mux.HandleFunc("/api/v1/migration/status", apiHandler.AuthMiddleware(apiHandler.HandleMigration))
	mux.HandleFunc("/api/v1/notifications/config", apiHandler.AuthMiddleware(apiHandler.HandleNotifications))
	mux.HandleFunc("/api/v1/dns/records", apiHandler.AuthMiddleware(apiHandler.HandleDNSManager))
	mux.HandleFunc("/api/v1/dns/cloudflare-sync", apiHandler.AuthMiddleware(apiHandler.HandleDNSManager))

	// Authenticated site preview
	mux.HandleFunc("/sites/", apiHandler.AuthMiddleware(apiHandler.HandleSitePreview))

	// Static React/Vite SPA frontend
	fileServer := http.FileServer(http.Dir(actualStaticDir))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}

		targetFile := filepath.Join(actualStaticDir, filepath.Clean("/"+r.URL.Path))
		info, err := os.Stat(targetFile)
		if os.IsNotExist(err) || (err == nil && info.IsDir() && r.URL.Path != "/") {
			indexPath := filepath.Join(actualStaticDir, "index.html")
			if _, err := os.Stat(indexPath); err == nil {
				http.ServeFile(w, r, indexPath)
				return
			}
		}
		fileServer.ServeHTTP(w, r)
	})

	serverHandler := handlers.SecurityHeadersMiddleware(apiHandler.ScopeGuard(mux))

	listenAddr := fmt.Sprintf("%s:%s", *host, *port)
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           serverHandler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// Graceful shutdown on SIGINT / SIGTERM
	stopCh := make(chan os.Signal, 1)
	signal.Notify(stopCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		log.Printf("[INFO] HoatzinGenz Protection Server listening on http://%s", listenAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[FATAL] Server failed: %v", err)
		}
	}()

	sig := <-stopCh
	log.Printf("[INFO] Received signal %v, shutting down gracefully...", sig)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("[WARN] Graceful shutdown error: %v", err)
	}
	log.Println("[INFO] Server stopped cleanly.")
}
