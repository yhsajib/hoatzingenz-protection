package handlers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hoatzingenz-protection/api/models"
	"hoatzingenz-protection/api/services"
)

func (h *APIHandler) gitStore() services.GitStore {
	if h.DBStore != nil {
		return h.DBStore
	}
	return h.Store
}

func (h *APIHandler) gitEngine() *services.GitDeployEngine {
	if h.GitDeploy == nil {
		h.GitDeploy = services.NewGitDeployEngine(h.VHostEngine, h.gitStore())
	}
	return h.GitDeploy
}

func (h *APIHandler) findWebsiteByDomain(domain string) (models.Website, bool) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	var sites []models.Website
	if h.DBStore != nil {
		sites = h.DBStore.GetWebsites()
	} else if h.Store != nil {
		sites = h.Store.GetWebsites()
	}
	for _, s := range sites {
		if strings.EqualFold(s.DomainName, domain) {
			return s, true
		}
	}
	return models.Website{}, false
}

func sanitizeGitConfigForAPI(cfg models.GitDeploymentConfig, r *http.Request) models.GitDeploymentConfig {
	cfg.HasAccessToken = strings.TrimSpace(cfg.AccessToken) != ""
	cfg.AccessToken = "" // Never expose stored token back to client
	cfg.SSHKeyPath = ""
	if cfg.DomainName != "" {
		scheme := "https"
		if r != nil && r.TLS == nil && r.Header.Get("X-Forwarded-Proto") != "https" {
			scheme = "http"
		}
		host := ""
		if r != nil && r.Host != "" {
			host = r.Host
		}
		if host != "" {
			cfg.WebhookURL = fmt.Sprintf("%s://%s/api/v1/webhooks/git/%s", scheme, host, cfg.DomainName)
		} else {
			cfg.WebhookURL = fmt.Sprintf("/api/v1/webhooks/git/%s", cfg.DomainName)
		}
	}
	return cfg
}

// HandleWebsiteGit handles GET and PUT /api/v1/websites/git?domain=<domain>
func (h *APIHandler) HandleWebsiteGit(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
		if !services.ValidDomain(domain) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid domain query parameter is required"})
			return
		}
		site, ok := h.findWebsiteByDomain(domain)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Website not found"})
			return
		}

		cfg, err := h.gitStore().GetGitConfig(domain)
		if err != nil {
			if err == sql.ErrNoRows {
				def := models.GitDeploymentConfig{
					WebsiteID:       site.ID,
					DomainName:      site.DomainName,
					Branch:          "main",
					AuthType:        "public",
					KeepReleases:    5,
					RunMigrations:   true,
					RunOptimize:     true,
					QueueConnection: "database",
					QueueName:       "default",
					WebhookSecret:   services.GenerateWebhookSecret(),
				}
				writeJSON(w, http.StatusOK, map[string]interface{}{
					"configured":     false,
					"config":         sanitizeGitConfigForAPI(def, r),
					"default_script": services.DefaultLaravelDeployScript(),
				})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"configured":     strings.TrimSpace(cfg.RepoURL) != "",
			"config":         sanitizeGitConfigForAPI(*cfg, r),
			"default_script": services.DefaultLaravelDeployScript(),
		})

	case http.MethodPut, http.MethodPost:
		var req struct {
			DomainName         string `json:"domain_name"`
			Domain             string `json:"domain"`
			RepoURL            string `json:"repo_url"`
			Branch             string `json:"branch"`
			Subdirectory       string `json:"subdirectory"`
			AuthType           string `json:"auth_type"`
			AccessToken        string `json:"access_token"`
			ClearAccessToken   bool   `json:"clear_access_token"`
			ZeroDowntime       bool   `json:"zero_downtime"`
			KeepReleases       int    `json:"keep_releases"`
			AutoDeploy         bool   `json:"auto_deploy"`
			RegenerateSecret   bool   `json:"regenerate_secret"`
			RunMigrations      bool   `json:"run_migrations"`
			RunNpmBuild        bool   `json:"run_npm_build"`
			RunOptimize        bool   `json:"run_optimize"`
			DeployScript       string `json:"deploy_script"`
			QueueConnection    string `json:"queue_connection"`
			QueueName          string `json:"queue_name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
			return
		}
		domain := strings.ToLower(strings.TrimSpace(req.DomainName))
		if domain == "" {
			domain = strings.ToLower(strings.TrimSpace(req.Domain))
		}
		if domain == "" {
			domain = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
		}
		if !services.ValidDomain(domain) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid domain is required"})
			return
		}
		site, ok := h.findWebsiteByDomain(domain)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Website not found"})
			return
		}

		if strings.TrimSpace(req.RepoURL) != "" {
			if err := services.ValidateGitRepoURL(req.RepoURL); err != nil {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
				return
			}
		}
		branch := strings.TrimSpace(req.Branch)
		if branch == "" {
			branch = "main"
		}
		if err := services.ValidateGitBranch(branch); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		if err := services.ValidateSubdirectory(req.Subdirectory); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}

		existing, _ := h.gitStore().GetGitConfig(domain)
		cfg := models.GitDeploymentConfig{
			WebsiteID:  site.ID,
			DomainName: site.DomainName,
		}
		if existing != nil {
			cfg = *existing
		}
		cfg.WebsiteID = site.ID
		cfg.DomainName = site.DomainName
		cfg.RepoURL = strings.TrimSpace(req.RepoURL)
		cfg.Branch = branch
		cfg.Subdirectory = strings.TrimSpace(req.Subdirectory)
		if req.AuthType != "" {
			cfg.AuthType = strings.ToLower(strings.TrimSpace(req.AuthType))
		}
		if req.ClearAccessToken {
			cfg.AccessToken = ""
		} else if strings.TrimSpace(req.AccessToken) != "" {
			cfg.AccessToken = strings.TrimSpace(req.AccessToken)
		}
		cfg.ZeroDowntime = req.ZeroDowntime
		if req.KeepReleases > 0 {
			cfg.KeepReleases = req.KeepReleases
		}
		cfg.AutoDeploy = req.AutoDeploy
		if cfg.WebhookSecret == "" || req.RegenerateSecret {
			cfg.WebhookSecret = services.GenerateWebhookSecret()
		}
		cfg.RunMigrations = req.RunMigrations
		cfg.RunNpmBuild = req.RunNpmBuild
		cfg.RunOptimize = req.RunOptimize
		cfg.DeployScript = req.DeployScript
		if strings.TrimSpace(req.QueueConnection) != "" {
			cfg.QueueConnection = strings.TrimSpace(req.QueueConnection)
		}
		if strings.TrimSpace(req.QueueName) != "" {
			cfg.QueueName = strings.TrimSpace(req.QueueName)
		}

		saved, err := h.gitStore().SaveGitConfig(cfg)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status": "saved",
			"config": sanitizeGitConfigForAPI(saved, r),
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
	}
}

// HandleWebsiteGitDeployKey generates or regenerates an Ed25519 SSH deploy key for a website.
func (h *APIHandler) HandleWebsiteGitDeployKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	var req struct {
		Domain string `json:"domain"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	if domain == "" {
		domain = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	}
	if !services.ValidDomain(domain) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid domain is required"})
		return
	}
	site, ok := h.findWebsiteByDomain(domain)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Website not found"})
		return
	}

	keyPath, pubKey, err := services.GenerateDeployKey(domain)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	existing, _ := h.gitStore().GetGitConfig(domain)
	cfg := models.GitDeploymentConfig{
		WebsiteID:     site.ID,
		DomainName:    site.DomainName,
		Branch:        "main",
		AuthType:      "ssh",
		KeepReleases:  5,
		RunMigrations: true,
		RunOptimize:   true,
		WebhookSecret: services.GenerateWebhookSecret(),
	}
	if existing != nil {
		cfg = *existing
	}
	cfg.AuthType = "ssh"
	cfg.SSHKeyPath = keyPath
	cfg.SSHPublicKey = pubKey
	saved, err := h.gitStore().SaveGitConfig(cfg)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":         "generated",
		"ssh_public_key": pubKey,
		"config":         sanitizeGitConfigForAPI(saved, r),
	})
}

// HandleWebsiteGitDeploy triggers an asynchronous Git-to-Laravel deployment.
func (h *APIHandler) HandleWebsiteGitDeploy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	var req struct {
		Domain string `json:"domain"`
		Branch string `json:"branch"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	if domain == "" {
		domain = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	}
	if !services.ValidDomain(domain) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid domain is required"})
		return
	}
	site, ok := h.findWebsiteByDomain(domain)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Website not found"})
		return
	}

	cfg, err := h.gitStore().GetGitConfig(domain)
	if err != nil || strings.TrimSpace(cfg.RepoURL) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Git repository is not configured for this site yet"})
		return
	}
	if strings.TrimSpace(req.Branch) != "" {
		if err := services.ValidateGitBranch(req.Branch); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		cfg.Branch = strings.TrimSpace(req.Branch)
	}

	rec, err := h.gitEngine().TriggerDeploy(site, *cfg, "manual")
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusAccepted, map[string]interface{}{
		"status":     "queued",
		"deployment": rec,
	})
}

// HandleWebsiteGitDeployments returns deployment history for a domain.
func (h *APIHandler) HandleWebsiteGitDeployments(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if !services.ValidDomain(domain) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid domain is required"})
		return
	}
	limit := 25
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 && l <= 100 {
		limit = l
	}
	history := h.gitStore().GetDeploymentHistory(domain, limit)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"data": history,
	})
}

// HandleWebsiteGitStream streams live deployment logs over Server-Sent Events (SSE).
func (h *APIHandler) HandleWebsiteGitStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	idStr := strings.TrimSpace(r.URL.Query().Get("id"))
	deployID, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || deployID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid deployment id is required"})
		return
	}

	rec, recErr := h.gitStore().GetDeploymentRecord(deployID)
	if recErr != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Deployment not found"})
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if domain != "" && !strings.EqualFold(rec.DomainName, domain) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Deployment does not belong to this domain"})
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	// If already finished, emit stored log and close
	if rec.Status == "success" || rec.Status == "failed" || rec.Status == "rolled_back" {
		for _, line := range strings.Split(strings.TrimRight(rec.LogOutput, "\n"), "\n") {
			if line == "" {
				continue
			}
			b, _ := json.Marshal(services.DeployLogEvent{
				DeploymentID: rec.ID,
				Domain:       rec.DomainName,
				Line:         line,
				Status:       rec.Status,
			})
			fmt.Fprintf(w, "data: %s\n\n", string(b))
		}
		doneEvt, _ := json.Marshal(services.DeployLogEvent{
			DeploymentID: rec.ID,
			Domain:       rec.DomainName,
			Status:       rec.Status,
			Done:         true,
		})
		fmt.Fprintf(w, "data: %s\n\n", string(doneEvt))
		flusher.Flush()
		return
	}

	ch, replay := services.GlobalDeployLogHub.Subscribe(deployID)
	defer services.GlobalDeployLogHub.Unsubscribe(deployID, ch)

	for _, evt := range replay {
		b, _ := json.Marshal(evt)
		fmt.Fprintf(w, "data: %s\n\n", string(b))
		if evt.Done {
			flusher.Flush()
			return
		}
	}
	flusher.Flush()

	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case evt, open := <-ch:
			if !open {
				return
			}
			b, _ := json.Marshal(evt)
			fmt.Fprintf(w, "data: %s\n\n", string(b))
			flusher.Flush()
			if evt.Done {
				return
			}
		case <-heartbeat.C:
			fmt.Fprintf(w, ": heartbeat\n\n")
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

// HandleWebsiteGitReleases lists zero-downtime releases for a domain.
func (h *APIHandler) HandleWebsiteGitReleases(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if !services.ValidDomain(domain) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid domain is required"})
		return
	}
	releases := h.gitEngine().ListReleases(domain)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"data": releases,
	})
}

// HandleWebsiteGitRollback atomically rolls back a zero-downtime site to a previous release.
func (h *APIHandler) HandleWebsiteGitRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	var req struct {
		Domain    string `json:"domain"`
		ReleaseID string `json:"release_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
		return
	}
	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	if domain == "" {
		domain = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	}
	if !services.ValidDomain(domain) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid domain is required"})
		return
	}
	site, ok := h.findWebsiteByDomain(domain)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Website not found"})
		return
	}
	cfg, err := h.gitStore().GetGitConfig(domain)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Git deployment not configured"})
		return
	}

	rec, err := h.gitEngine().RollbackRelease(site, *cfg, req.ReleaseID)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":     "rolled_back",
		"deployment": rec,
	})
}

// HandleGitWebhook handles public push webhooks from GitHub, GitLab, and Bitbucket:
// POST /api/v1/webhooks/git/<domain>
func (h *APIHandler) HandleGitWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	domain := strings.TrimPrefix(r.URL.Path, "/api/v1/webhooks/git/")
	domain = strings.ToLower(strings.Trim(domain, "/ "))
	if !services.ValidDomain(domain) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid domain in webhook URL"})
		return
	}

	site, ok := h.findWebsiteByDomain(domain)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Website not found"})
		return
	}

	cfg, err := h.gitStore().GetGitConfig(domain)
	if err != nil || !cfg.AutoDeploy || strings.TrimSpace(cfg.RepoURL) == "" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Auto-deploy webhook is disabled for this site"})
		return
	}

	payload, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Failed to read webhook body"})
		return
	}

	ghSig := r.Header.Get("X-Hub-Signature-256")
	glTok := r.Header.Get("X-Gitlab-Token")
	genericSec := r.Header.Get("X-Webhook-Secret")
	if genericSec == "" {
		genericSec = r.URL.Query().Get("secret")
	}

	if !services.VerifyGitWebhookSignature(cfg.WebhookSecret, payload, ghSig, glTok, genericSec) {
		log.Printf("[SECURITY] Rejected Git webhook for %s: invalid signature/token", domain)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Invalid webhook signature"})
		return
	}

	// GitHub ping event
	if r.Header.Get("X-GitHub-Event") == "ping" {
		writeJSON(w, http.StatusOK, map[string]string{"status": "pong", "domain": domain})
		return
	}

	pushedBranch := services.ExtractWebhookBranch(payload)
	if pushedBranch != "" && pushedBranch != cfg.Branch {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "ignored",
			"message": fmt.Sprintf("Pushed branch %q does not match tracked branch %q", pushedBranch, cfg.Branch),
		})
		return
	}

	rec, err := h.gitEngine().TriggerDeploy(site, *cfg, "webhook")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusAccepted, map[string]interface{}{
		"status":        "triggered",
		"deployment_id": rec.ID,
		"branch":        cfg.Branch,
	})
}

// ---------------------------------------------------------------------------
// Laravel .env Editor, Quick Artisan Actions & Runtime Controls
// ---------------------------------------------------------------------------

// HandleWebsiteLaravelEnv handles GET and PUT /api/v1/websites/laravel/env
func (h *APIHandler) HandleWebsiteLaravelEnv(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
		if !services.ValidDomain(domain) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid domain is required"})
			return
		}
		if _, ok := h.findWebsiteByDomain(domain); !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Website not found"})
			return
		}
		var zeroDowntime bool
		var subdir string
		if cfg, err := h.gitStore().GetGitConfig(domain); err == nil {
			zeroDowntime = cfg.ZeroDowntime
			subdir = cfg.Subdirectory
		}
		content, envPath, err := services.ReadLaravelEnv(domain, zeroDowntime, subdir)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"domain":   domain,
			"env_path": envPath,
			"content":  content,
		})

	case http.MethodPut, http.MethodPost:
		var req struct {
			Domain  string `json:"domain"`
			Content string `json:"content"`
			Recache bool   `json:"recache"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
			return
		}
		domain := strings.ToLower(strings.TrimSpace(req.Domain))
		if domain == "" {
			domain = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
		}
		if !services.ValidDomain(domain) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid domain is required"})
			return
		}
		site, ok := h.findWebsiteByDomain(domain)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Website not found"})
			return
		}
		var zeroDowntime bool
		var subdir string
		if cfg, err := h.gitStore().GetGitConfig(domain); err == nil {
			zeroDowntime = cfg.ZeroDowntime
			subdir = cfg.Subdirectory
		}
		note, err := services.WriteLaravelEnv(domain, site.PHPVersion, zeroDowntime, subdir, req.Content, req.Recache)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "saved",
			"message": note,
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
	}
}

// HandleWebsiteLaravelArtisan executes allowlisted quick Artisan commands.
func (h *APIHandler) HandleWebsiteLaravelArtisan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	var req struct {
		Domain string `json:"domain"`
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
		return
	}
	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	if domain == "" {
		domain = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	}
	if !services.ValidDomain(domain) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid domain is required"})
		return
	}
	site, ok := h.findWebsiteByDomain(domain)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Website not found"})
		return
	}

	var zeroDowntime bool
	var subdir string
	cfg, cfgErr := h.gitStore().GetGitConfig(domain)
	if cfgErr == nil {
		zeroDowntime = cfg.ZeroDowntime
		subdir = cfg.Subdirectory
	}

	out, err := services.RunLaravelArtisanAction(domain, site.PHPVersion, zeroDowntime, subdir, req.Action)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]interface{}{
			"error":  err.Error(),
			"output": out,
		})
		return
	}

	// Persist maintenance mode toggle if applicable
	if cfgErr == nil && (req.Action == "maintenance_down" || req.Action == "maintenance_up") {
		cfg.MaintenanceMode = req.Action == "maintenance_down"
		_, _ = h.gitStore().SaveGitConfig(*cfg)
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "success",
		"action": req.Action,
		"output": out,
	})
}

// HandleWebsiteLaravelRuntime manages Queue Worker and Laravel Scheduler cron.
func (h *APIHandler) HandleWebsiteLaravelRuntime(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
		if !services.ValidDomain(domain) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid domain is required"})
			return
		}
		if _, ok := h.findWebsiteByDomain(domain); !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Website not found"})
			return
		}
		cfg, _ := h.gitStore().GetGitConfig(domain)
		zeroDowntime := false
		maint := false
		qEnabled := false
		qConn := "database"
		qName := "default"
		if cfg != nil {
			zeroDowntime = cfg.ZeroDowntime
			maint = cfg.MaintenanceMode
			qEnabled = cfg.QueueWorkerEnabled
			qConn = cfg.QueueConnection
			qName = cfg.QueueName
		}

		running, pid, tailLog := services.GetLaravelQueueWorkerStatus(domain, zeroDowntime)

		// Detect scheduler cron in store
		var cronJobs []models.CronJob
		if h.DBStore != nil {
			cronJobs = h.DBStore.GetCronJobs(domain)
		} else if h.Store != nil {
			cronJobs = h.Store.GetCronJobs(domain)
		}
		var schedID int64
		for _, cj := range cronJobs {
			if strings.Contains(cj.Command, "artisan schedule:run") {
				schedID = cj.ID
				break
			}
		}

		writeJSON(w, http.StatusOK, models.LaravelRuntimeStatus{
			DomainName:         domain,
			MaintenanceMode:    maint,
			SchedulerEnabled:   schedID > 0,
			SchedulerCronID:    schedID,
			QueueWorkerEnabled: qEnabled,
			QueueWorkerRunning: running,
			QueueWorkerPID:     pid,
			QueueConnection:    qConn,
			QueueName:          qName,
			QueueWorkerLog:     tailLog,
		})

	case http.MethodPost:
		var req struct {
			Domain          string `json:"domain"`
			Action          string `json:"action"` // start_queue, stop_queue, restart_queue, enable_scheduler, disable_scheduler
			QueueConnection string `json:"queue_connection"`
			QueueName       string `json:"queue_name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
			return
		}
		domain := strings.ToLower(strings.TrimSpace(req.Domain))
		if domain == "" {
			domain = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
		}
		if !services.ValidDomain(domain) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Valid domain is required"})
			return
		}
		site, ok := h.findWebsiteByDomain(domain)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Website not found"})
			return
		}

		cfg, _ := h.gitStore().GetGitConfig(domain)
		if cfg == nil {
			c := models.GitDeploymentConfig{
				WebsiteID:       site.ID,
				DomainName:      site.DomainName,
				Branch:          "main",
				AuthType:        "public",
				KeepReleases:    5,
				RunMigrations:   true,
				RunOptimize:     true,
				QueueConnection: "database",
				QueueName:       "default",
				WebhookSecret:   services.GenerateWebhookSecret(),
			}
			cfg = &c
		}
		if strings.TrimSpace(req.QueueConnection) != "" {
			cfg.QueueConnection = strings.TrimSpace(req.QueueConnection)
		}
		if strings.TrimSpace(req.QueueName) != "" {
			cfg.QueueName = strings.TrimSpace(req.QueueName)
		}

		switch req.Action {
		case "start_queue":
			st, err := services.StartLaravelQueueWorker(domain, site.PHPVersion, cfg.QueueConnection, cfg.QueueName, cfg.ZeroDowntime)
			if err != nil {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
				return
			}
			cfg.QueueWorkerEnabled = true
			_, _ = h.gitStore().SaveGitConfig(*cfg)
			writeJSON(w, http.StatusOK, map[string]interface{}{"status": "started", "worker": st})

		case "stop_queue":
			_ = services.StopLaravelQueueWorker(domain)
			cfg.QueueWorkerEnabled = false
			_, _ = h.gitStore().SaveGitConfig(*cfg)
			writeJSON(w, http.StatusOK, map[string]interface{}{"status": "stopped"})

		case "restart_queue":
			_ = services.StopLaravelQueueWorker(domain)
			st, err := services.StartLaravelQueueWorker(domain, site.PHPVersion, cfg.QueueConnection, cfg.QueueName, cfg.ZeroDowntime)
			if err != nil {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
				return
			}
			cfg.QueueWorkerEnabled = true
			_, _ = h.gitStore().SaveGitConfig(*cfg)
			writeJSON(w, http.StatusOK, map[string]interface{}{"status": "restarted", "worker": st})

		case "enable_scheduler":
			appRoot := services.SiteRootDir(domain)
			if cfg.ZeroDowntime {
				appRoot = appRoot + "/current"
			}
			cmd := fmt.Sprintf("php %s/artisan schedule:run >> /dev/null 2>&1", appRoot)
			job := models.CronJob{
				WebsiteID:  site.ID,
				DomainName: domain,
				Schedule:   "* * * * *",
				Command:    cmd,
				Active:     true,
			}
			var savedJob models.CronJob
			if h.DBStore != nil {
				savedJob = h.DBStore.AddCronJob(job)
				if h.VHostEngine != nil {
					_ = h.VHostEngine.WriteCron(domain, h.DBStore.GetCronJobs(domain))
				}
			} else if h.Store != nil {
				savedJob = h.Store.AddCronJob(job)
			}
			cfg.SchedulerEnabled = true
			_, _ = h.gitStore().SaveGitConfig(*cfg)
			writeJSON(w, http.StatusOK, map[string]interface{}{"status": "enabled", "cron": savedJob})

		case "disable_scheduler":
			var cronJobs []models.CronJob
			if h.DBStore != nil {
				cronJobs = h.DBStore.GetCronJobs(domain)
			} else if h.Store != nil {
				cronJobs = h.Store.GetCronJobs(domain)
			}
			for _, cj := range cronJobs {
				if strings.Contains(cj.Command, "artisan schedule:run") {
					if h.DBStore != nil {
						h.DBStore.DeleteCronJob(cj.ID)
					} else if h.Store != nil {
						h.Store.DeleteCronJob(cj.ID)
					}
				}
			}
			if h.DBStore != nil && h.VHostEngine != nil {
				_ = h.VHostEngine.WriteCron(domain, h.DBStore.GetCronJobs(domain))
			}
			cfg.SchedulerEnabled = false
			_, _ = h.gitStore().SaveGitConfig(*cfg)
			writeJSON(w, http.StatusOK, map[string]interface{}{"status": "disabled"})

		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Unsupported runtime action"})
		}

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
	}
}
