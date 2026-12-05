package services

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"hoatzingenz-protection/api/models"
)

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

var (
	gitBranchRe = regexp.MustCompile(`^[a-zA-Z0-9._/\-]{1,128}$`)
	gitSubdirRe = regexp.MustCompile(`^[a-zA-Z0-9._/\-]{1,128}$`)
	releaseIDRe = regexp.MustCompile(`^[0-9]{8}_[0-9]{6}(?:_[0-9]+)?$`)
)

// ValidateGitRepoURL validates that a Git repository URL is safe (HTTPS/HTTP/SSH)
// and rejects local file paths, git option injection (leading '-'), or shell metacharacters.
func ValidateGitRepoURL(raw string) error {
	u := strings.TrimSpace(raw)
	if u == "" {
		return fmt.Errorf("repository URL is required")
	}
	if len(u) > 512 {
		return fmt.Errorf("repository URL is too long")
	}
	if strings.HasPrefix(u, "-") {
		return fmt.Errorf("invalid repository URL")
	}
	if strings.ContainsAny(u, " \t\r\n;|&$`'\"<>()[]{}\\") {
		return fmt.Errorf("repository URL contains invalid characters")
	}
	lower := strings.ToLower(u)
	validPrefix := strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "ssh://") ||
		strings.HasPrefix(u, "git@")
	if !validPrefix {
		return fmt.Errorf("repository URL must start with https://, ssh://, or git@")
	}
	return nil
}

// ValidateGitBranch checks that a branch name is safe and cannot inject git flags.
func ValidateGitBranch(branch string) error {
	b := strings.TrimSpace(branch)
	if b == "" {
		return fmt.Errorf("branch is required")
	}
	if strings.HasPrefix(b, "-") || strings.Contains(b, "..") || strings.HasPrefix(b, "/") || strings.HasSuffix(b, "/") {
		return fmt.Errorf("invalid branch name")
	}
	if !gitBranchRe.MatchString(b) {
		return fmt.Errorf("branch name contains invalid characters")
	}
	return nil
}

// ValidateSubdirectory ensures an optional monorepo subdirectory is a safe relative path.
func ValidateSubdirectory(sub string) error {
	s := strings.TrimSpace(sub)
	if s == "" {
		return nil
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "-") || strings.Contains(s, "..") {
		return fmt.Errorf("invalid subdirectory path")
	}
	if !gitSubdirRe.MatchString(s) {
		return fmt.Errorf("subdirectory contains invalid characters")
	}
	return nil
}

// DefaultLaravelDeployScript returns the standard editable Laravel build script.
func DefaultLaravelDeployScript() string {
	return strings.TrimSpace(`# Available variables: $APP_DIR, $RELEASE_DIR, $SHARED_DIR, $BRANCH, $PHP_BIN, $COMPOSER_BIN
set -euo pipefail
cd "$APP_DIR"

# Install PHP dependencies
if [ -f composer.json ] && [ -n "${COMPOSER_BIN:-}" ]; then
  COMPOSER_ALLOW_SUPERUSER=1 "$COMPOSER_BIN" install --no-interaction --prefer-dist --optimize-autoloader --no-dev
fi

# Build frontend assets if enabled
if [ "${RUN_NPM_BUILD:-0}" = "1" ] && [ -f package.json ] && command -v npm >/dev/null 2>&1; then
  if [ -f package-lock.json ]; then
    npm ci --no-audit --no-fund
  else
    npm install --no-audit --no-fund
  fi
  npm run build
fi

# Run Laravel Artisan tasks
if [ -f artisan ] && [ -n "${PHP_BIN:-}" ]; then
  "$PHP_BIN" artisan storage:link || true
  if [ "${RUN_MIGRATIONS:-1}" = "1" ]; then
    "$PHP_BIN" artisan migrate --force
  fi
  if [ "${RUN_OPTIMIZE:-1}" = "1" ]; then
    "$PHP_BIN" artisan optimize
  fi
fi
`)
}

// ---------------------------------------------------------------------------
// FIM Deploy Window Tracker (prevents false-positive FIM alerts during deploy)
// ---------------------------------------------------------------------------

type deployWindow struct {
	Domain    string
	RootPath  string
	StartedAt time.Time
	ExpiresAt time.Time
}

var (
	deployWindowMu sync.RWMutex
	deployWindows  = make(map[string]deployWindow)
)

// StartDeployWindow marks a domain's filesystem tree as undergoing an authorized deployment.
func StartDeployWindow(domain, rootPath string, ttl time.Duration) {
	deployWindowMu.Lock()
	defer deployWindowMu.Unlock()
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	now := time.Now()
	deployWindows[strings.ToLower(strings.TrimSpace(domain))] = deployWindow{
		Domain:    strings.ToLower(strings.TrimSpace(domain)),
		RootPath:  filepath.Clean(rootPath),
		StartedAt: now,
		ExpiresAt: now.Add(ttl),
	}
}

// EndDeployWindow removes the active deployment window for a domain (with a short grace period).
func EndDeployWindow(domain string) {
	deployWindowMu.Lock()
	defer deployWindowMu.Unlock()
	key := strings.ToLower(strings.TrimSpace(domain))
	if w, ok := deployWindows[key]; ok {
		// Keep a 10-second grace window for in-flight inotify events
		w.ExpiresAt = time.Now().Add(10 * time.Second)
		deployWindows[key] = w
	}
}

// IsPathInDeployWindow returns true if targetPath is inside an active Git deployment window.
func IsPathInDeployWindow(targetPath string) (bool, string) {
	if strings.TrimSpace(targetPath) == "" {
		return false, ""
	}
	cleanTarget := filepath.Clean(targetPath)
	now := time.Now()

	deployWindowMu.RLock()
	defer deployWindowMu.RUnlock()
	for _, w := range deployWindows {
		if now.After(w.ExpiresAt) {
			continue
		}
		if w.RootPath != "" && (cleanTarget == w.RootPath || strings.HasPrefix(cleanTarget, w.RootPath+string(os.PathSeparator))) {
			return true, w.Domain
		}
	}
	return false, ""
}

// ---------------------------------------------------------------------------
// Real-time Deployment Log Hub (SSE)
// ---------------------------------------------------------------------------

type DeployLogEvent struct {
	DeploymentID int64  `json:"deployment_id"`
	Domain       string `json:"domain"`
	Line         string `json:"line,omitempty"`
	Status       string `json:"status,omitempty"` // running, success, failed, rolled_back
	Done         bool   `json:"done,omitempty"`
	Timestamp    string `json:"timestamp"`
}

type DeployLogHub struct {
	mu          sync.RWMutex
	subscribers map[int64]map[chan DeployLogEvent]bool
	buffers     map[int64][]DeployLogEvent
}

var GlobalDeployLogHub = &DeployLogHub{
	subscribers: make(map[int64]map[chan DeployLogEvent]bool),
	buffers:     make(map[int64][]DeployLogEvent),
}

func (h *DeployLogHub) Subscribe(deploymentID int64) (chan DeployLogEvent, []DeployLogEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := make(chan DeployLogEvent, 128)
	if h.subscribers[deploymentID] == nil {
		h.subscribers[deploymentID] = make(map[chan DeployLogEvent]bool)
	}
	h.subscribers[deploymentID][ch] = true
	replay := make([]DeployLogEvent, len(h.buffers[deploymentID]))
	copy(replay, h.buffers[deploymentID])
	return ch, replay
}

func (h *DeployLogHub) Unsubscribe(deploymentID int64, ch chan DeployLogEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if subs, ok := h.subscribers[deploymentID]; ok {
		if _, exists := subs[ch]; exists {
			delete(subs, ch)
			close(ch)
		}
		if len(subs) == 0 {
			delete(h.subscribers, deploymentID)
		}
	}
}

func (h *DeployLogHub) Publish(evt DeployLogEvent) {
	if evt.Timestamp == "" {
		evt.Timestamp = time.Now().Format("15:04:05")
	}
	h.mu.Lock()
	buf := h.buffers[evt.DeploymentID]
	if len(buf) < 1000 {
		h.buffers[evt.DeploymentID] = append(buf, evt)
	}
	// Trim old buffers if map grows large
	if len(h.buffers) > 50 {
		for k := range h.buffers {
			if k != evt.DeploymentID && len(h.subscribers[k]) == 0 {
				delete(h.buffers, k)
				break
			}
		}
	}
	subs := h.subscribers[evt.DeploymentID]
	for ch := range subs {
		select {
		case ch <- evt:
		default:
		}
	}
	h.mu.Unlock()
}

// ---------------------------------------------------------------------------
// SSH Deploy Key & Webhook Secret Helpers
// ---------------------------------------------------------------------------

func deployKeysDir() string {
	dir := "/var/lib/hoatzingenz/deploy_keys"
	if err := os.MkdirAll(dir, 0700); err != nil {
		dir = "./data/deploy_keys"
		_ = os.MkdirAll(dir, 0700)
	}
	return dir
}

// GenerateWebhookSecret returns a cryptographically random 32-byte hex secret.
func GenerateWebhookSecret() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return "whsec_" + hex.EncodeToString(b)
}

// GenerateLaravelAppKey returns a valid Laravel base64 APP_KEY.
func GenerateLaravelAppKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return "base64:" + base64.StdEncoding.EncodeToString(b)
}

// GenerateDeployKey creates (or regenerates) an Ed25519 SSH deploy keypair for a domain.
func GenerateDeployKey(domain string) (keyPath string, publicKey string, err error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if !ValidDomain(domain) {
		return "", "", fmt.Errorf("invalid domain")
	}
	dir := deployKeysDir()
	keyPath = filepath.Join(dir, domain+"_ed25519")
	pubPath := keyPath + ".pub"

	_ = os.Remove(keyPath)
	_ = os.Remove(pubPath)

	sshKeygen, lookErr := exec.LookPath("ssh-keygen")
	if lookErr != nil {
		return "", "", fmt.Errorf("ssh-keygen binary not installed on server")
	}
	comment := fmt.Sprintf("hoatzingenz-deploy@%s", domain)
	out, runErr := runCmd(15*time.Second, sshKeygen, "-t", "ed25519", "-N", "", "-C", comment, "-f", keyPath)
	if runErr != nil {
		return "", "", fmt.Errorf("ssh-keygen failed: %v (%s)", runErr, out)
	}
	_ = os.Chmod(keyPath, 0600)
	_ = os.Chmod(pubPath, 0644)

	pubBytes, readErr := os.ReadFile(pubPath)
	if readErr != nil {
		return "", "", fmt.Errorf("failed to read generated public key: %w", readErr)
	}
	return keyPath, strings.TrimSpace(string(pubBytes)), nil
}

// VerifyGitWebhookSignature validates GitHub (X-Hub-Signature-256), GitLab (X-Gitlab-Token),
// or generic (X-Webhook-Secret / query secret) webhook authentication.
func VerifyGitWebhookSignature(secret string, payload []byte, githubSig256, gitlabToken, genericSecret string) bool {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return false
	}
	if githubSig256 != "" {
		sig := strings.TrimPrefix(strings.TrimSpace(githubSig256), "sha256=")
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(payload)
		expected := hex.EncodeToString(mac.Sum(nil))
		return hmac.Equal([]byte(strings.ToLower(sig)), []byte(expected))
	}
	if gitlabToken != "" {
		return hmac.Equal([]byte(strings.TrimSpace(gitlabToken)), []byte(secret))
	}
	if genericSecret != "" {
		return hmac.Equal([]byte(strings.TrimSpace(genericSecret)), []byte(secret))
	}
	return false
}

// ExtractWebhookBranch parses the pushed branch name from GitHub, GitLab, or Bitbucket webhook JSON.
func ExtractWebhookBranch(payload []byte) string {
	var body struct {
		Ref  string `json:"ref"`
		Push struct {
			Changes []struct {
				New struct {
					Name string `json:"name"`
				} `json:"new"`
			} `json:"changes"`
		} `json:"push"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		return ""
	}
	if body.Ref != "" {
		return strings.TrimPrefix(body.Ref, "refs/heads/")
	}
	if len(body.Push.Changes) > 0 && body.Push.Changes[0].New.Name != "" {
		return body.Push.Changes[0].New.Name
	}
	return ""
}

// ---------------------------------------------------------------------------
// Laravel Queue Worker Supervisor
// ---------------------------------------------------------------------------

type QueueWorkerState struct {
	Domain     string `json:"domain"`
	PID        int    `json:"pid"`
	Connection string `json:"connection"`
	Queue      string `json:"queue"`
	LogPath    string `json:"log_path"`
	StartedAt  string `json:"started_at"`
}

var (
	queueWorkerMu sync.Mutex
	queueWorkers  = make(map[string]*QueueWorkerState)
)

func resolveLaravelAppRoot(domain string, zeroDowntime bool) string {
	base := SiteRootDir(domain)
	if zeroDowntime {
		cur := filepath.Join(base, "current")
		if info, err := os.Stat(cur); err == nil && info.IsDir() {
			return cur
		}
	}
	return base
}

// StartLaravelQueueWorker starts `php artisan queue:work` in the background for a domain.
func StartLaravelQueueWorker(domain, phpVersion, connection, queueName string, zeroDowntime bool) (*QueueWorkerState, error) {
	queueWorkerMu.Lock()
	defer queueWorkerMu.Unlock()

	key := strings.ToLower(strings.TrimSpace(domain))
	if st, ok := queueWorkers[key]; ok && isProcessAlive(st.PID) {
		return st, nil
	}

	appDir := resolveLaravelAppRoot(key, zeroDowntime)
	artisan := filepath.Join(appDir, "artisan")
	if _, err := os.Stat(artisan); err != nil {
		return nil, fmt.Errorf("artisan file not found in %s (deploy Laravel project first)", appDir)
	}

	phpBin := resolvePHPBinary(phpVersion)
	if phpBin == "" {
		return nil, fmt.Errorf("php binary not found on server")
	}

	if strings.TrimSpace(connection) == "" {
		connection = "database"
	}
	if strings.TrimSpace(queueName) == "" {
		queueName = "default"
	}

	logDir := filepath.Join(appDir, "storage", "logs")
	_ = os.MkdirAll(logDir, 0755)
	logPath := filepath.Join(logDir, "queue-worker.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
	if err != nil {
		return nil, fmt.Errorf("cannot open queue log %s: %w", logPath, err)
	}

	cmd := exec.Command(phpBin, artisan, "queue:work", connection, "--queue="+queueName, "--sleep=3", "--tries=3", "--max-time=3600")
	cmd.Dir = appDir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		logFile.Close()
		return nil, fmt.Errorf("failed to start queue worker: %w", err)
	}

	st := &QueueWorkerState{
		Domain:     key,
		PID:        cmd.Process.Pid,
		Connection: connection,
		Queue:      queueName,
		LogPath:    logPath,
		StartedAt:  time.Now().Format(time.RFC3339),
	}
	queueWorkers[key] = st

	go func() {
		_ = cmd.Wait()
		logFile.Close()
	}()

	return st, nil
}

// StopLaravelQueueWorker stops the running queue worker for a domain.
func StopLaravelQueueWorker(domain string) error {
	queueWorkerMu.Lock()
	defer queueWorkerMu.Unlock()

	key := strings.ToLower(strings.TrimSpace(domain))
	st, ok := queueWorkers[key]
	if !ok {
		return nil
	}
	if st.PID > 0 && isProcessAlive(st.PID) {
		if proc, err := os.FindProcess(st.PID); err == nil {
			_ = proc.Signal(syscall.SIGTERM)
			time.Sleep(300 * time.Millisecond)
			if isProcessAlive(st.PID) {
				_ = proc.Signal(syscall.SIGKILL)
			}
		}
	}
	delete(queueWorkers, key)
	return nil
}

// GetLaravelQueueWorkerStatus returns the live worker status and tail of its log.
func GetLaravelQueueWorkerStatus(domain string, zeroDowntime bool) (running bool, pid int, tailLog string) {
	queueWorkerMu.Lock()
	defer queueWorkerMu.Unlock()

	key := strings.ToLower(strings.TrimSpace(domain))
	if st, ok := queueWorkers[key]; ok {
		if isProcessAlive(st.PID) {
			running = true
			pid = st.PID
		} else {
			delete(queueWorkers, key)
		}
	}

	appDir := resolveLaravelAppRoot(key, zeroDowntime)
	logPath := filepath.Join(appDir, "storage", "logs", "queue-worker.log")
	if b, err := os.ReadFile(logPath); err == nil {
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(lines) > 40 {
			lines = lines[len(lines)-40:]
		}
		tailLog = strings.Join(lines, "\n")
	}
	return running, pid, tailLog
}

// ---------------------------------------------------------------------------
// Git-to-Laravel Deployment Engine
// ---------------------------------------------------------------------------

type GitDeployEngine struct {
	VHost  *VHostAutomationEngine
	Store  GitStore
	mu     sync.Mutex
	locks  map[string]*sync.Mutex
}

func NewGitDeployEngine(vhost *VHostAutomationEngine, store GitStore) *GitDeployEngine {
	return &GitDeployEngine{
		VHost: vhost,
		Store: store,
		locks: make(map[string]*sync.Mutex),
	}
}

func (e *GitDeployEngine) domainLock(domain string) *sync.Mutex {
	key := strings.ToLower(strings.TrimSpace(domain))
	e.mu.Lock()
	defer e.mu.Unlock()
	if m, ok := e.locks[key]; ok {
		return m
	}
	m := &sync.Mutex{}
	e.locks[key] = m
	return m
}

func resolvePHPBinary(phpVersion string) string {
	if phpVersion != "" {
		candidate := "php" + strings.TrimSpace(phpVersion)
		if p, err := exec.LookPath(candidate); err == nil {
			return p
		}
		full := "/usr/bin/" + candidate
		if _, err := os.Stat(full); err == nil {
			return full
		}
	}
	if p, err := exec.LookPath("php"); err == nil {
		return p
	}
	return ""
}

func resolveComposerBinary() string {
	if p, err := exec.LookPath("composer"); err == nil {
		return p
	}
	for _, candidate := range []string{"/usr/local/bin/composer", "/usr/bin/composer"} {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return ""
}

// PrepareGitAuthEnv builds environment variables for git clone/fetch without leaking tokens to .git/config.
// Caller must call cleanup() after git commands complete.
func PrepareGitAuthEnv(cfg models.GitDeploymentConfig) (extraEnv []string, cleanup func(), err error) {
	cleanup = func() {}
	extraEnv = []string{"GIT_TERMINAL_PROMPT=0"}

	switch strings.ToLower(strings.TrimSpace(cfg.AuthType)) {
	case "ssh":
		if cfg.SSHKeyPath == "" {
			return nil, cleanup, fmt.Errorf("SSH deploy key not generated yet for %s", cfg.DomainName)
		}
		if _, statErr := os.Stat(cfg.SSHKeyPath); statErr != nil {
			return nil, cleanup, fmt.Errorf("SSH deploy key missing at %s", cfg.SSHKeyPath)
		}
		extraEnv = append(extraEnv, fmt.Sprintf(
			"GIT_SSH_COMMAND=ssh -i %s -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o BatchMode=yes",
			cfg.SSHKeyPath,
		))
	case "token":
		token := strings.TrimSpace(cfg.AccessToken)
		if token == "" {
			return nil, cleanup, fmt.Errorf("HTTPS access token is empty")
		}
		tmpFile, tmpErr := os.CreateTemp("", "hz-git-askpass-*.sh")
		if tmpErr != nil {
			return nil, cleanup, fmt.Errorf("failed to create git askpass helper: %w", tmpErr)
		}
		script := "#!/bin/sh\ncase \"$1\" in\n*Username*) echo \"x-access-token\" ;;\n*) echo \"$HZ_GIT_TOKEN\" ;;\nesac\n"
		if _, wErr := tmpFile.WriteString(script); wErr != nil {
			tmpFile.Close()
			os.Remove(tmpFile.Name())
			return nil, cleanup, wErr
		}
		tmpFile.Close()
		_ = os.Chmod(tmpFile.Name(), 0700)
		extraEnv = append(extraEnv,
			"GIT_ASKPASS="+tmpFile.Name(),
			"HZ_GIT_TOKEN="+token,
		)
		cleanup = func() {
			_ = os.Remove(tmpFile.Name())
		}
	}
	return extraEnv, cleanup, nil
}

// TriggerDeploy creates a deployment record and runs the build/deploy pipeline asynchronously.
func (e *GitDeployEngine) TriggerDeploy(site models.Website, cfg models.GitDeploymentConfig, trigger string) (models.GitDeploymentRecord, error) {
	if err := ValidateGitRepoURL(cfg.RepoURL); err != nil {
		return models.GitDeploymentRecord{}, err
	}
	if err := ValidateGitBranch(cfg.Branch); err != nil {
		return models.GitDeploymentRecord{}, err
	}
	if err := ValidateSubdirectory(cfg.Subdirectory); err != nil {
		return models.GitDeploymentRecord{}, err
	}

	rec := models.GitDeploymentRecord{
		WebsiteID:  site.ID,
		DomainName: site.DomainName,
		Trigger:    trigger,
		Branch:     cfg.Branch,
		Status:     "queued",
		StartedAt:  time.Now(),
	}
	created, err := e.Store.CreateDeploymentRecord(rec)
	if err != nil {
		return rec, err
	}

	go e.runDeployment(site, cfg, created)
	return created, nil
}

// RunDeploySync runs a deployment synchronously (used by tests or initial provisioning).
func (e *GitDeployEngine) RunDeploySync(site models.Website, cfg models.GitDeploymentConfig, trigger string) (models.GitDeploymentRecord, error) {
	if err := ValidateGitRepoURL(cfg.RepoURL); err != nil {
		return models.GitDeploymentRecord{}, err
	}
	if err := ValidateGitBranch(cfg.Branch); err != nil {
		return models.GitDeploymentRecord{}, err
	}
	if err := ValidateSubdirectory(cfg.Subdirectory); err != nil {
		return models.GitDeploymentRecord{}, err
	}

	rec := models.GitDeploymentRecord{
		WebsiteID:  site.ID,
		DomainName: site.DomainName,
		Trigger:    trigger,
		Branch:     cfg.Branch,
		Status:     "queued",
		StartedAt:  time.Now(),
	}
	created, err := e.Store.CreateDeploymentRecord(rec)
	if err != nil {
		return rec, err
	}

	finalRec := e.runDeployment(site, cfg, created)
	if finalRec.Status == "failed" {
		return finalRec, fmt.Errorf("deployment failed")
	}
	return finalRec, nil
}

func (e *GitDeployEngine) runDeployment(site models.Website, cfg models.GitDeploymentConfig, rec models.GitDeploymentRecord) models.GitDeploymentRecord {
	lock := e.domainLock(site.DomainName)
	lock.Lock()
	defer lock.Unlock()

	startTime := time.Now()
	rec.Status = "running"
	_ = e.Store.UpdateDeploymentRecord(rec)

	var logBuf bytes.Buffer
	redactSecret := strings.TrimSpace(cfg.AccessToken)
	emit := func(format string, args ...interface{}) {
		msg := fmt.Sprintf(format, args...)
		if redactSecret != "" {
			msg = strings.ReplaceAll(msg, redactSecret, "***REDACTED***")
		}
		line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), msg)
		logBuf.WriteString(line + "\n")
		GlobalDeployLogHub.Publish(DeployLogEvent{
			DeploymentID: rec.ID,
			Domain:       site.DomainName,
			Line:         line,
			Status:       "running",
		})
	}

	runStreaming := func(timeout time.Duration, workDir string, extraEnv []string, name string, args ...string) error {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, name, args...)
		if workDir != "" {
			cmd.Dir = workDir
		}
		cmd.Env = append(os.Environ(), extraEnv...)

		pr, pw := io.Pipe()
		cmd.Stdout = pw
		cmd.Stderr = pw

		if err := cmd.Start(); err != nil {
			pw.Close()
			pr.Close()
			return err
		}

		doneRead := make(chan struct{})
		go func() {
			defer close(doneRead)
			scanner := bufio.NewScanner(pr)
			scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
			for scanner.Scan() {
				emit("  %s", scanner.Text())
			}
		}()

		waitErr := cmd.Wait()
		pw.Close()
		<-doneRead
		pr.Close()
		return waitErr
	}

	fail := func(err error) models.GitDeploymentRecord {
		emit("ERROR: %v", err)
		now := time.Now()
		rec.Status = "failed"
		rec.LogOutput = logBuf.String()
		rec.DurationMs = time.Since(startTime).Milliseconds()
		rec.FinishedAt = &now
		_ = e.Store.UpdateDeploymentRecord(rec)

		cfg.LastDeployAt = now.Format(time.RFC3339)
		cfg.LastDeployStatus = "failed"
		_, _ = e.Store.SaveGitConfig(cfg)

		GlobalDeployLogHub.Publish(DeployLogEvent{
			DeploymentID: rec.ID,
			Domain:       site.DomainName,
			Line:         fmt.Sprintf("[%s] Deployment #%d FAILED (%dms)", now.Format("15:04:05"), rec.ID, rec.DurationMs),
			Status:       "failed",
			Done:         true,
		})
		return rec
	}

	siteRoot := SiteRootDir(site.DomainName)
	StartDeployWindow(site.DomainName, siteRoot, 20*time.Minute)
	defer EndDeployWindow(site.DomainName)

	isLaravel := strings.EqualFold(site.SiteType, "laravel")
	stackLabel := strings.ToUpper(strings.TrimSpace(site.SiteType))
	if stackLabel == "" {
		stackLabel = "WEB"
	}
	emit("Starting Git deployment #%d for %s (stack: %s, branch: %s, trigger: %s)", rec.ID, site.DomainName, stackLabel, cfg.Branch, rec.Trigger)
	emit("FIM deploy maintenance window activated for %s", siteRoot)

	gitBin, err := exec.LookPath("git")
	if err != nil {
		return fail(fmt.Errorf("git binary is not installed on server"))
	}

	gitEnv, cleanupAuth, err := PrepareGitAuthEnv(cfg)
	if err != nil {
		return fail(err)
	}
	defer cleanupAuth()

	if err := os.MkdirAll(siteRoot, 0755); err != nil {
		return fail(fmt.Errorf("failed to create site root %s: %w", siteRoot, err))
	}

	var releaseDir string
	var appDir string
	var sharedDir string
	var releaseID string

	if cfg.ZeroDowntime {
		releaseID = time.Now().Format("20060102_150405")
		rec.ReleaseID = releaseID
		releasesRoot := filepath.Join(siteRoot, "releases")
		sharedDir = filepath.Join(siteRoot, "shared")
		releaseDir = filepath.Join(releasesRoot, releaseID)

		emit("Zero-downtime mode enabled: preparing release %s", releaseID)
		zeroDirs := []string{releasesRoot, sharedDir}
		if isLaravel {
			zeroDirs = append(zeroDirs,
				filepath.Join(sharedDir, "storage", "app", "public"),
				filepath.Join(sharedDir, "storage", "framework", "cache", "data"),
				filepath.Join(sharedDir, "storage", "framework", "sessions"),
				filepath.Join(sharedDir, "storage", "framework", "views"),
				filepath.Join(sharedDir, "storage", "logs"),
			)
		}
		for _, d := range zeroDirs {
			if err := os.MkdirAll(d, 0755); err != nil {
				return fail(fmt.Errorf("failed to create release directory %s: %w", d, err))
			}
		}

		emit("Cloning %s (branch %s) into %s...", cfg.RepoURL, cfg.Branch, releaseDir)
		if err := runStreaming(5*time.Minute, "", gitEnv, gitBin, "clone", "--depth", "1", "--branch", cfg.Branch, "--single-branch", cfg.RepoURL, releaseDir); err != nil {
			_ = os.RemoveAll(releaseDir)
			return fail(fmt.Errorf("git clone failed: %w", err))
		}
		appDir = releaseDir
		if strings.TrimSpace(cfg.Subdirectory) != "" {
			appDir = filepath.Join(releaseDir, filepath.Clean(cfg.Subdirectory))
		}
	} else {
		releaseDir = siteRoot
		appDir = siteRoot
		if strings.TrimSpace(cfg.Subdirectory) != "" {
			appDir = filepath.Join(siteRoot, filepath.Clean(cfg.Subdirectory))
		}

		gitMeta := filepath.Join(siteRoot, ".git")
		if _, statErr := os.Stat(gitMeta); statErr == nil {
			emit("Existing Git repository detected; fetching origin/%s...", cfg.Branch)
			_ = runStreaming(1*time.Minute, siteRoot, gitEnv, gitBin, "remote", "set-url", "origin", cfg.RepoURL)
			if err := runStreaming(3*time.Minute, siteRoot, gitEnv, gitBin, "fetch", "--depth", "1", "origin", cfg.Branch); err != nil {
				return fail(fmt.Errorf("git fetch failed: %w", err))
			}
			if err := runStreaming(1*time.Minute, siteRoot, gitEnv, gitBin, "checkout", "-B", cfg.Branch, "FETCH_HEAD"); err != nil {
				return fail(fmt.Errorf("git checkout failed: %w", err))
			}
			if err := runStreaming(1*time.Minute, siteRoot, gitEnv, gitBin, "reset", "--hard", "FETCH_HEAD"); err != nil {
				return fail(fmt.Errorf("git reset failed: %w", err))
			}
		} else {
			// Backup existing .env (and wp-config.php for WordPress) if present before cloning into directory
			var preservedEnv []byte
			if b, readErr := os.ReadFile(filepath.Join(siteRoot, ".env")); readErr == nil {
				preservedEnv = b
			}
			var preservedWPConfig []byte
			if strings.EqualFold(site.SiteType, "wordpress") {
				if b, readErr := os.ReadFile(filepath.Join(siteRoot, "wp-config.php")); readErr == nil {
					preservedWPConfig = b
				}
			}
			// Clean directory contents if non-empty (e.g. skeleton stub from initial provision)
			entries, _ := os.ReadDir(siteRoot)
			for _, ent := range entries {
				_ = os.RemoveAll(filepath.Join(siteRoot, ent.Name()))
			}
			emit("Cloning %s (branch %s) into %s...", cfg.RepoURL, cfg.Branch, siteRoot)
			if err := runStreaming(5*time.Minute, "", gitEnv, gitBin, "clone", "--depth", "1", "--branch", cfg.Branch, "--single-branch", cfg.RepoURL, siteRoot); err != nil {
				return fail(fmt.Errorf("git clone failed: %w", err))
			}
			if len(preservedEnv) > 0 {
				if _, err := os.Stat(filepath.Join(appDir, ".env")); os.IsNotExist(err) {
					_ = os.WriteFile(filepath.Join(appDir, ".env"), preservedEnv, 0640)
					emit("Restored preserved .env file")
				}
			}
			if len(preservedWPConfig) > 0 {
				if _, err := os.Stat(filepath.Join(appDir, "wp-config.php")); os.IsNotExist(err) {
					_ = os.WriteFile(filepath.Join(appDir, "wp-config.php"), preservedWPConfig, 0640)
					emit("Restored preserved wp-config.php file")
				}
			}
		}
	}

	// Capture commit metadata
	if hash, err := runCmd(15*time.Second, gitBin, "-C", releaseDir, "rev-parse", "--short", "HEAD"); err == nil {
		rec.CommitHash = strings.TrimSpace(hash)
	}
	if msg, err := runCmd(15*time.Second, gitBin, "-C", releaseDir, "log", "-1", "--pretty=%s"); err == nil {
		rec.CommitMessage = strings.TrimSpace(msg)
	}
	if author, err := runCmd(15*time.Second, gitBin, "-C", releaseDir, "log", "-1", "--pretty=%an"); err == nil {
		rec.Author = strings.TrimSpace(author)
	}
	emit("Checked out commit %s — %s (by %s)", rec.CommitHash, rec.CommitMessage, rec.Author)

	if _, statErr := os.Stat(appDir); statErr != nil {
		return fail(fmt.Errorf("application directory %s not found after clone", appDir))
	}

	// Ensure .env and shared symlinks
	if cfg.ZeroDowntime {
		if isLaravel {
			sharedEnvPath := filepath.Join(sharedDir, ".env")
			if _, err := os.Stat(sharedEnvPath); os.IsNotExist(err) {
				envContent := e.buildInitialEnv(site, appDir)
				if wErr := os.WriteFile(sharedEnvPath, []byte(envContent), 0640); wErr != nil {
					return fail(fmt.Errorf("failed to write shared .env: %w", wErr))
				}
				emit("Generated shared .env at %s", sharedEnvPath)
			}
			_ = os.Remove(filepath.Join(appDir, ".env"))
			if err := os.Symlink(sharedEnvPath, filepath.Join(appDir, ".env")); err != nil {
				return fail(fmt.Errorf("failed to symlink .env: %w", err))
			}

			// Symlink storage to shared/storage
			releaseStorage := filepath.Join(appDir, "storage")
			sharedStorage := filepath.Join(sharedDir, "storage")
			_ = os.RemoveAll(releaseStorage)
			if err := os.Symlink(sharedStorage, releaseStorage); err != nil {
				return fail(fmt.Errorf("failed to symlink storage: %w", err))
			}
			emit("Linked shared/.env and shared/storage into release %s", releaseID)
		} else {
			sharedEnvPath := filepath.Join(sharedDir, ".env")
			if _, err := os.Stat(sharedEnvPath); err == nil {
				_ = os.Remove(filepath.Join(appDir, ".env"))
				if err := os.Symlink(sharedEnvPath, filepath.Join(appDir, ".env")); err == nil {
					emit("Linked shared/.env into release %s", releaseID)
				}
			}
		}
	} else if isLaravel {
		envPath := filepath.Join(appDir, ".env")
		if _, err := os.Stat(envPath); os.IsNotExist(err) {
			envContent := e.buildInitialEnv(site, appDir)
			if wErr := os.WriteFile(envPath, []byte(envContent), 0640); wErr != nil {
				return fail(fmt.Errorf("failed to write .env: %w", wErr))
			}
			emit("Generated .env configuration with APP_KEY & DB credentials")
		} else {
			emit("Preserving existing .env file at %s", envPath)
		}
	}

	// Ensure writable bootstrap/cache & storage directories exist for Laravel
	if isLaravel {
		for _, d := range []string{"bootstrap/cache", "storage/framework/cache/data", "storage/framework/sessions", "storage/framework/views", "storage/logs"} {
			_ = os.MkdirAll(filepath.Join(appDir, d), 0775)
		}
	}

	phpBin := resolvePHPBinary(site.PHPVersion)
	composerBin := resolveComposerBinary()

	// Run custom deploy script OR default Laravel build pipeline
	script := strings.TrimSpace(cfg.DeployScript)
	if script != "" {
		emit("Executing custom deploy script...")
		scriptEnv := []string{
			"APP_DIR=" + appDir,
			"RELEASE_DIR=" + releaseDir,
			"SHARED_DIR=" + sharedDir,
			"BRANCH=" + cfg.Branch,
			"PHP_BIN=" + phpBin,
			"COMPOSER_BIN=" + composerBin,
			"COMPOSER_ALLOW_SUPERUSER=1",
			fmt.Sprintf("RUN_MIGRATIONS=%d", boolToInt(cfg.RunMigrations)),
			fmt.Sprintf("RUN_NPM_BUILD=%d", boolToInt(cfg.RunNpmBuild)),
			fmt.Sprintf("RUN_OPTIMIZE=%d", boolToInt(cfg.RunOptimize)),
		}
		if err := runStreaming(10*time.Minute, appDir, scriptEnv, "bash", "-c", script); err != nil {
			return fail(fmt.Errorf("deploy script failed: %w", err))
		}
	} else {
		// Built-in Laravel build pipeline
		if _, err := os.Stat(filepath.Join(appDir, "composer.json")); err == nil {
			if composerBin != "" {
				emit("Running composer install --no-dev --optimize-autoloader...")
				if err := runStreaming(6*time.Minute, appDir, []string{"COMPOSER_ALLOW_SUPERUSER=1"}, composerBin, "install", "--no-interaction", "--prefer-dist", "--optimize-autoloader", "--no-dev"); err != nil {
					return fail(fmt.Errorf("composer install failed: %w", err))
				}
			} else {
				emit("WARNING: composer binary not found; skipping composer install")
			}
		}

		if cfg.RunNpmBuild {
			if _, err := os.Stat(filepath.Join(appDir, "package.json")); err == nil {
				if npmBin, err := exec.LookPath("npm"); err == nil {
					if _, lockErr := os.Stat(filepath.Join(appDir, "package-lock.json")); lockErr == nil {
						emit("Running npm ci...")
						if err := runStreaming(5*time.Minute, appDir, nil, npmBin, "ci", "--no-audit", "--no-fund"); err != nil {
							return fail(fmt.Errorf("npm ci failed: %w", err))
						}
					} else {
						emit("Running npm install...")
						if err := runStreaming(5*time.Minute, appDir, nil, npmBin, "install", "--no-audit", "--no-fund"); err != nil {
							return fail(fmt.Errorf("npm install failed: %w", err))
						}
					}
					emit("Running npm run build...")
					if err := runStreaming(5*time.Minute, appDir, nil, npmBin, "run", "build"); err != nil {
						return fail(fmt.Errorf("npm run build failed: %w", err))
					}
				} else {
					emit("WARNING: npm binary not found; skipping frontend build")
				}
			}
		}

		artisanPath := filepath.Join(appDir, "artisan")
		if _, err := os.Stat(artisanPath); err == nil && phpBin != "" {
			emit("Running php artisan storage:link...")
			if err := runStreaming(1*time.Minute, appDir, nil, phpBin, artisanPath, "storage:link"); err != nil {
				emit("Note: storage:link returned: %v", err)
			}
			if cfg.RunMigrations {
				emit("Running php artisan migrate --force...")
				if err := runStreaming(3*time.Minute, appDir, nil, phpBin, artisanPath, "migrate", "--force"); err != nil {
					return fail(fmt.Errorf("artisan migrate failed: %w", err))
				}
			}
			if cfg.RunOptimize {
				emit("Running php artisan optimize...")
				if err := runStreaming(1*time.Minute, appDir, nil, phpBin, artisanPath, "optimize"); err != nil {
					emit("Note: artisan optimize returned: %v", err)
				}
			}
		}
	}

	// Fix web server permissions on writable directories
	if os.Geteuid() == 0 {
		_ = runStreaming(30*time.Second, "", nil, "chown", "-R", "www-data:www-data", siteRoot)
	}
	if isLaravel {
		_ = os.Chmod(filepath.Join(appDir, "bootstrap", "cache"), 0775)
	}

	// Atomic symlink switch for zero-downtime mode
	if cfg.ZeroDowntime {
		targetDir := appDir
		currentLink := filepath.Join(siteRoot, "current")
		tmpLink := filepath.Join(siteRoot, ".current.tmp")
		_ = os.Remove(tmpLink)
		if err := os.Symlink(targetDir, tmpLink); err != nil {
			return fail(fmt.Errorf("failed to create atomic symlink: %w", err))
		}
		if err := os.Rename(tmpLink, currentLink); err != nil {
			_ = os.Remove(tmpLink)
			return fail(fmt.Errorf("failed to swap current symlink: %w", err))
		}
		cfg.CurrentRelease = releaseID
		emit("Atomically switched current -> %s", targetDir)

		// Ensure Nginx points to the active release directory
		if e.VHost != nil && e.VHost.Live() {
			vhostSite := site
			vhostSite.DocumentRoot = currentLink
			nginxCfg := e.VHost.GenerateNginxConfig(vhostSite)
			if err := e.VHost.SaveNginxVHostConfig(site.DomainName, nginxCfg); err == nil {
				if isLaravel {
					emit("Updated Nginx vhost root to %s/public and reloaded Nginx", currentLink)
				} else {
					emit("Updated Nginx vhost root to %s and reloaded Nginx", currentLink)
				}
			}
		}

		// Prune old releases beyond KeepReleases
		e.pruneOldReleases(siteRoot, cfg.KeepReleases, releaseID, emit)
	}

	// Reload PHP-FPM to flush OPcache for PHP stacks
	if needsPHP(site.SiteType) && e.VHost != nil && e.VHost.Live() {
		if _, err := e.VHost.SiteAction(site, "reload_fpm"); err == nil {
			emit("Reloaded PHP %s-FPM (OPcache refreshed)", site.PHPVersion)
		}
	}

	// Signal queue workers to gracefully restart on new code
	if cfg.QueueWorkerEnabled && phpBin != "" {
		artisanPath := filepath.Join(resolveLaravelAppRoot(site.DomainName, cfg.ZeroDowntime), "artisan")
		if _, err := os.Stat(artisanPath); err == nil {
			_, _ = runCmd(30*time.Second, phpBin, artisanPath, "queue:restart")
			emit("Signaled Laravel queue workers to restart")
		}
	}

	now := time.Now()
	rec.Status = "success"
	rec.DurationMs = time.Since(startTime).Milliseconds()
	rec.FinishedAt = &now
	emit("Deployment #%d completed successfully in %dms!", rec.ID, rec.DurationMs)
	rec.LogOutput = logBuf.String()
	_ = e.Store.UpdateDeploymentRecord(rec)

	cfg.LastCommitHash = rec.CommitHash
	cfg.LastCommitMsg = rec.CommitMessage
	cfg.LastDeployAt = now.Format(time.RFC3339)
	cfg.LastDeployStatus = "success"
	_, _ = e.Store.SaveGitConfig(cfg)

	GlobalDeployLogHub.Publish(DeployLogEvent{
		DeploymentID: rec.ID,
		Domain:       site.DomainName,
		Status:       "success",
		Done:         true,
	})
	return rec
}

func (e *GitDeployEngine) buildInitialEnv(site models.Website, appDir string) string {
	if site.AppKey == "" {
		site.AppKey = GenerateLaravelAppKey()
	}
	if e.VHost != nil {
		return e.VHost.GenerateEnvConfig(site)
	}
	// Fallback: copy .env.example if present
	if b, err := os.ReadFile(filepath.Join(appDir, ".env.example")); err == nil {
		content := string(b)
		if !strings.Contains(content, "APP_KEY=base64:") {
			content = strings.Replace(content, "APP_KEY=", "APP_KEY="+site.AppKey, 1)
		}
		return content
	}
	return fmt.Sprintf("APP_NAME=\"%s\"\nAPP_ENV=production\nAPP_KEY=%s\nAPP_DEBUG=false\nAPP_URL=https://%s\n", site.DomainName, site.AppKey, site.DomainName)
}

func (e *GitDeployEngine) pruneOldReleases(siteRoot string, keep int, currentID string, emit func(string, ...interface{})) {
	if keep <= 0 {
		keep = 5
	}
	releasesDir := filepath.Join(siteRoot, "releases")
	entries, err := os.ReadDir(releasesDir)
	if err != nil {
		return
	}
	var dirs []string
	for _, ent := range entries {
		if ent.IsDir() {
			dirs = append(dirs, ent.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(dirs)))
	if len(dirs) <= keep {
		return
	}
	for _, old := range dirs[keep:] {
		if old == currentID {
			continue
		}
		_ = os.RemoveAll(filepath.Join(releasesDir, old))
		emit("Pruned old release %s", old)
	}
}

// ListReleases returns all zero-downtime release directories for a domain.
func (e *GitDeployEngine) ListReleases(domain string) []models.LaravelRelease {
	siteRoot := SiteRootDir(domain)
	releasesDir := filepath.Join(siteRoot, "releases")
	currentTarget, _ := os.Readlink(filepath.Join(siteRoot, "current"))

	entries, err := os.ReadDir(releasesDir)
	if err != nil {
		return []models.LaravelRelease{}
	}

	gitBin, _ := exec.LookPath("git")
	out := make([]models.LaravelRelease, 0, len(entries))
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		fullPath := filepath.Join(releasesDir, ent.Name())
		info, _ := ent.Info()
		var createdAt time.Time
		if info != nil {
			createdAt = info.ModTime()
		}
		isCurrent := currentTarget == fullPath || strings.HasPrefix(currentTarget, fullPath+string(os.PathSeparator))
		commitHash := ""
		if gitBin != "" {
			if h, err := runCmd(5*time.Second, gitBin, "-C", fullPath, "rev-parse", "--short", "HEAD"); err == nil {
				commitHash = strings.TrimSpace(h)
			}
		}
		out = append(out, models.LaravelRelease{
			ReleaseID:  ent.Name(),
			Path:       fullPath,
			IsCurrent:  isCurrent,
			CommitHash: commitHash,
			CreatedAt:  createdAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ReleaseID > out[j].ReleaseID
	})
	return out
}

// RollbackRelease atomically switches the `current` symlink to a previous release.
func (e *GitDeployEngine) RollbackRelease(site models.Website, cfg models.GitDeploymentConfig, releaseID string) (models.GitDeploymentRecord, error) {
	releaseID = strings.TrimSpace(releaseID)
	if !releaseIDRe.MatchString(releaseID) {
		return models.GitDeploymentRecord{}, fmt.Errorf("invalid release_id")
	}

	lock := e.domainLock(site.DomainName)
	lock.Lock()
	defer lock.Unlock()

	siteRoot := SiteRootDir(site.DomainName)
	releaseDir := filepath.Join(siteRoot, "releases", releaseID)
	if info, err := os.Stat(releaseDir); err != nil || !info.IsDir() {
		return models.GitDeploymentRecord{}, fmt.Errorf("release %s not found", releaseID)
	}

	targetDir := releaseDir
	if strings.TrimSpace(cfg.Subdirectory) != "" {
		targetDir = filepath.Join(releaseDir, filepath.Clean(cfg.Subdirectory))
	}

	start := time.Now()
	currentLink := filepath.Join(siteRoot, "current")
	tmpLink := filepath.Join(siteRoot, ".current.tmp")
	_ = os.Remove(tmpLink)
	if err := os.Symlink(targetDir, tmpLink); err != nil {
		return models.GitDeploymentRecord{}, fmt.Errorf("failed to create rollback symlink: %w", err)
	}
	if err := os.Rename(tmpLink, currentLink); err != nil {
		_ = os.Remove(tmpLink)
		return models.GitDeploymentRecord{}, fmt.Errorf("failed to swap symlink: %w", err)
	}

	if e.VHost != nil && e.VHost.Live() {
		_, _ = e.VHost.SiteAction(site, "reload_fpm")
	}

	now := time.Now()
	rec, err := e.Store.CreateDeploymentRecord(models.GitDeploymentRecord{
		WebsiteID:     site.ID,
		DomainName:    site.DomainName,
		Trigger:       "rollback",
		Branch:        cfg.Branch,
		ReleaseID:     releaseID,
		CommitMessage: fmt.Sprintf("Rolled back to release %s", releaseID),
		Status:        "rolled_back",
		LogOutput:     fmt.Sprintf("[%s] Atomically rolled back %s to release %s\n", now.Format("15:04:05"), site.DomainName, releaseID),
		DurationMs:    time.Since(start).Milliseconds(),
		StartedAt:     start,
		FinishedAt:    &now,
	})
	if err != nil {
		log.Printf("[WARN] Failed to record rollback history: %v", err)
	}

	cfg.CurrentRelease = releaseID
	cfg.LastDeployAt = now.Format(time.RFC3339)
	cfg.LastDeployStatus = "rolled_back"
	_, _ = e.Store.SaveGitConfig(cfg)

	return rec, nil
}

// ---------------------------------------------------------------------------
// Laravel .env Editor & Quick Artisan Actions
// ---------------------------------------------------------------------------

// ResolveEnvPath returns the active .env path (shared/.env in zero-downtime mode, else siteRoot/.env).
func ResolveEnvPath(domain string, zeroDowntime bool, subdirectory string) string {
	siteRoot := SiteRootDir(domain)
	if zeroDowntime {
		sharedEnv := filepath.Join(siteRoot, "shared", ".env")
		if _, err := os.Stat(sharedEnv); err == nil {
			return sharedEnv
		}
	}
	if strings.TrimSpace(subdirectory) != "" {
		return filepath.Join(siteRoot, filepath.Clean(subdirectory), ".env")
	}
	return filepath.Join(siteRoot, ".env")
}

// ReadLaravelEnv reads the active .env file for a domain.
func ReadLaravelEnv(domain string, zeroDowntime bool, subdirectory string) (string, string, error) {
	envPath := ResolveEnvPath(domain, zeroDowntime, subdirectory)
	b, err := os.ReadFile(envPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", envPath, nil
		}
		return "", envPath, err
	}
	return string(b), envPath, nil
}

// WriteLaravelEnv updates the active .env file and optionally refreshes Laravel config cache.
func WriteLaravelEnv(domain, phpVersion string, zeroDowntime bool, subdirectory, content string, recache bool) (string, error) {
	envPath := ResolveEnvPath(domain, zeroDowntime, subdirectory)
	if err := os.MkdirAll(filepath.Dir(envPath), 0755); err != nil {
		return "", err
	}
	if err := os.WriteFile(envPath, []byte(content), 0640); err != nil {
		return "", err
	}
	note := "Saved .env"
	if recache {
		appDir := resolveLaravelAppRoot(domain, zeroDowntime)
		if !zeroDowntime && strings.TrimSpace(subdirectory) != "" {
			appDir = filepath.Join(appDir, filepath.Clean(subdirectory))
		}
		artisan := filepath.Join(appDir, "artisan")
		if phpBin := resolvePHPBinary(phpVersion); phpBin != "" {
			if _, err := os.Stat(artisan); err == nil {
				if out, err := runCmd(30*time.Second, phpBin, artisan, "config:cache"); err == nil {
					note = "Saved .env and refreshed config cache"
				} else {
					note = "Saved .env (config:cache note: " + strings.TrimSpace(out) + ")"
				}
			}
		}
	}
	return note, nil
}

// RunLaravelArtisanAction executes a safe allowlisted Artisan command for a Laravel site.
func RunLaravelArtisanAction(domain, phpVersion string, zeroDowntime bool, subdirectory, action string) (string, error) {
	appDir := resolveLaravelAppRoot(domain, zeroDowntime)
	if !zeroDowntime && strings.TrimSpace(subdirectory) != "" {
		appDir = filepath.Join(appDir, filepath.Clean(subdirectory))
	}
	artisan := filepath.Join(appDir, "artisan")
	if _, err := os.Stat(artisan); err != nil {
		return "", fmt.Errorf("artisan not found in %s", appDir)
	}
	phpBin := resolvePHPBinary(phpVersion)
	if phpBin == "" {
		return "", fmt.Errorf("php binary not installed")
	}

	var args []string
	switch action {
	case "optimize":
		args = []string{artisan, "optimize"}
	case "optimize_clear":
		args = []string{artisan, "optimize:clear"}
	case "migrate":
		args = []string{artisan, "migrate", "--force"}
	case "storage_link":
		args = []string{artisan, "storage:link"}
	case "maintenance_down":
		args = []string{artisan, "down", "--refresh=15"}
	case "maintenance_up":
		args = []string{artisan, "up"}
	case "queue_restart":
		args = []string{artisan, "queue:restart"}
	case "schedule_run":
		args = []string{artisan, "schedule:run"}
	default:
		return "", fmt.Errorf("unsupported artisan action %q", action)
	}

	StartDeployWindow(domain, SiteRootDir(domain), 2*time.Minute)
	defer EndDeployWindow(domain)

	out, err := runCmd(2*time.Minute, phpBin, args...)
	if err != nil {
		return out, err
	}
	if strings.TrimSpace(out) == "" {
		out = fmt.Sprintf("Artisan action %q completed successfully.", action)
	}
	return out, nil
}
