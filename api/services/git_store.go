package services

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"hoatzingenz-protection/api/models"
)

// GitStore defines persistence operations for Git-to-Laravel deployments.
type GitStore interface {
	GetGitConfig(domain string) (*models.GitDeploymentConfig, error)
	SaveGitConfig(cfg models.GitDeploymentConfig) (models.GitDeploymentConfig, error)
	DeleteGitConfig(domain string) error
	CreateDeploymentRecord(rec models.GitDeploymentRecord) (models.GitDeploymentRecord, error)
	UpdateDeploymentRecord(rec models.GitDeploymentRecord) error
	GetDeploymentHistory(domain string, limit int) []models.GitDeploymentRecord
	GetDeploymentRecord(id int64) (*models.GitDeploymentRecord, error)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func normalizeGitConfigDefaults(cfg *models.GitDeploymentConfig) {
	cfg.DomainName = strings.ToLower(strings.TrimSpace(cfg.DomainName))
	if strings.TrimSpace(cfg.Branch) == "" {
		cfg.Branch = "main"
	}
	if strings.TrimSpace(cfg.AuthType) == "" {
		cfg.AuthType = "public"
	}
	if cfg.KeepReleases <= 0 {
		cfg.KeepReleases = 5
	}
	if cfg.KeepReleases > 20 {
		cfg.KeepReleases = 20
	}
	if strings.TrimSpace(cfg.QueueConnection) == "" {
		cfg.QueueConnection = "database"
	}
	if strings.TrimSpace(cfg.QueueName) == "" {
		cfg.QueueName = "default"
	}
	cfg.HasAccessToken = strings.TrimSpace(cfg.AccessToken) != ""
}

// ---------------------------------------------------------------------------
// DBStore implementation
// ---------------------------------------------------------------------------

func (s *DBStore) GetGitConfig(domain string) (*models.GitDeploymentConfig, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	row := s.db.QueryRow(`SELECT
		id, website_id, domain_name, repo_url, branch, subdirectory, auth_type,
		access_token, ssh_public_key, ssh_key_path, zero_downtime, keep_releases,
		auto_deploy, webhook_secret, run_migrations, run_npm_build, run_optimize,
		deploy_script, queue_worker_enabled, queue_connection, queue_name,
		scheduler_enabled, maintenance_mode, current_release, last_commit_hash,
		last_commit_msg, last_deploy_at, last_deploy_status, updated_at
		FROM git_deployments_config WHERE LOWER(domain_name) = ?`, domain)

	var cfg models.GitDeploymentConfig
	var zeroDowntime, autoDeploy, runMigrations, runNpmBuild, runOptimize, queueEnabled, schedEnabled, maintMode int
	err := row.Scan(
		&cfg.ID, &cfg.WebsiteID, &cfg.DomainName, &cfg.RepoURL, &cfg.Branch, &cfg.Subdirectory, &cfg.AuthType,
		&cfg.AccessToken, &cfg.SSHPublicKey, &cfg.SSHKeyPath, &zeroDowntime, &cfg.KeepReleases,
		&autoDeploy, &cfg.WebhookSecret, &runMigrations, &runNpmBuild, &runOptimize,
		&cfg.DeployScript, &queueEnabled, &cfg.QueueConnection, &cfg.QueueName,
		&schedEnabled, &maintMode, &cfg.CurrentRelease, &cfg.LastCommitHash,
		&cfg.LastCommitMsg, &cfg.LastDeployAt, &cfg.LastDeployStatus, &cfg.UpdatedAt,
	)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, sql.ErrNoRows
		}
		return nil, err
	}
	cfg.ZeroDowntime = zeroDowntime == 1
	cfg.AutoDeploy = autoDeploy == 1
	cfg.RunMigrations = runMigrations == 1
	cfg.RunNpmBuild = runNpmBuild == 1
	cfg.RunOptimize = runOptimize == 1
	cfg.QueueWorkerEnabled = queueEnabled == 1
	cfg.SchedulerEnabled = schedEnabled == 1
	cfg.MaintenanceMode = maintMode == 1
	normalizeGitConfigDefaults(&cfg)
	return &cfg, nil
}

func (s *DBStore) SaveGitConfig(cfg models.GitDeploymentConfig) (models.GitDeploymentConfig, error) {
	normalizeGitConfigDefaults(&cfg)
	if cfg.DomainName == "" {
		return cfg, fmt.Errorf("domain_name is required")
	}
	cfg.UpdatedAt = time.Now()

	_, err := s.db.Exec(`INSERT INTO git_deployments_config (
		website_id, domain_name, repo_url, branch, subdirectory, auth_type,
		access_token, ssh_public_key, ssh_key_path, zero_downtime, keep_releases,
		auto_deploy, webhook_secret, run_migrations, run_npm_build, run_optimize,
		deploy_script, queue_worker_enabled, queue_connection, queue_name,
		scheduler_enabled, maintenance_mode, current_release, last_commit_hash,
		last_commit_msg, last_deploy_at, last_deploy_status, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(domain_name) DO UPDATE SET
		website_id=excluded.website_id,
		repo_url=excluded.repo_url,
		branch=excluded.branch,
		subdirectory=excluded.subdirectory,
		auth_type=excluded.auth_type,
		access_token=excluded.access_token,
		ssh_public_key=excluded.ssh_public_key,
		ssh_key_path=excluded.ssh_key_path,
		zero_downtime=excluded.zero_downtime,
		keep_releases=excluded.keep_releases,
		auto_deploy=excluded.auto_deploy,
		webhook_secret=excluded.webhook_secret,
		run_migrations=excluded.run_migrations,
		run_npm_build=excluded.run_npm_build,
		run_optimize=excluded.run_optimize,
		deploy_script=excluded.deploy_script,
		queue_worker_enabled=excluded.queue_worker_enabled,
		queue_connection=excluded.queue_connection,
		queue_name=excluded.queue_name,
		scheduler_enabled=excluded.scheduler_enabled,
		maintenance_mode=excluded.maintenance_mode,
		current_release=excluded.current_release,
		last_commit_hash=excluded.last_commit_hash,
		last_commit_msg=excluded.last_commit_msg,
		last_deploy_at=excluded.last_deploy_at,
		last_deploy_status=excluded.last_deploy_status,
		updated_at=excluded.updated_at`,
		cfg.WebsiteID, cfg.DomainName, cfg.RepoURL, cfg.Branch, cfg.Subdirectory, cfg.AuthType,
		cfg.AccessToken, cfg.SSHPublicKey, cfg.SSHKeyPath, boolToInt(cfg.ZeroDowntime), cfg.KeepReleases,
		boolToInt(cfg.AutoDeploy), cfg.WebhookSecret, boolToInt(cfg.RunMigrations), boolToInt(cfg.RunNpmBuild), boolToInt(cfg.RunOptimize),
		cfg.DeployScript, boolToInt(cfg.QueueWorkerEnabled), cfg.QueueConnection, cfg.QueueName,
		boolToInt(cfg.SchedulerEnabled), boolToInt(cfg.MaintenanceMode), cfg.CurrentRelease, cfg.LastCommitHash,
		cfg.LastCommitMsg, cfg.LastDeployAt, cfg.LastDeployStatus, cfg.UpdatedAt,
	)
	if err != nil {
		return cfg, err
	}
	saved, err := s.GetGitConfig(cfg.DomainName)
	if err != nil {
		return cfg, nil
	}
	return *saved, nil
}

func (s *DBStore) DeleteGitConfig(domain string) error {
	domain = strings.ToLower(strings.TrimSpace(domain))
	_, err := s.db.Exec(`DELETE FROM git_deployments_config WHERE LOWER(domain_name) = ?`, domain)
	return err
}

func (s *DBStore) CreateDeploymentRecord(rec models.GitDeploymentRecord) (models.GitDeploymentRecord, error) {
	rec.DomainName = strings.ToLower(strings.TrimSpace(rec.DomainName))
	if rec.StartedAt.IsZero() {
		rec.StartedAt = time.Now()
	}
	if rec.Status == "" {
		rec.Status = "queued"
	}
	if rec.Trigger == "" {
		rec.Trigger = "manual"
	}
	res, err := s.db.Exec(`INSERT INTO git_deployment_history (
		website_id, domain_name, trigger, branch, commit_hash, commit_message,
		author, release_id, status, log_output, duration_ms, started_at, finished_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.WebsiteID, rec.DomainName, rec.Trigger, rec.Branch, rec.CommitHash, rec.CommitMessage,
		rec.Author, rec.ReleaseID, rec.Status, rec.LogOutput, rec.DurationMs, rec.StartedAt, rec.FinishedAt,
	)
	if err != nil {
		return rec, err
	}
	if id, err := res.LastInsertId(); err == nil {
		rec.ID = id
	}
	return rec, nil
}

func (s *DBStore) UpdateDeploymentRecord(rec models.GitDeploymentRecord) error {
	_, err := s.db.Exec(`UPDATE git_deployment_history SET
		branch=?, commit_hash=?, commit_message=?, author=?, release_id=?,
		status=?, log_output=?, duration_ms=?, finished_at=?
		WHERE id=?`,
		rec.Branch, rec.CommitHash, rec.CommitMessage, rec.Author, rec.ReleaseID,
		rec.Status, rec.LogOutput, rec.DurationMs, rec.FinishedAt, rec.ID,
	)
	return err
}

func (s *DBStore) GetDeploymentHistory(domain string, limit int) []models.GitDeploymentRecord {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	rows, err := s.db.Query(`SELECT
		id, website_id, domain_name, trigger, branch, commit_hash, commit_message,
		author, release_id, status, log_output, duration_ms, started_at, finished_at
		FROM git_deployment_history WHERE LOWER(domain_name) = ? ORDER BY id DESC LIMIT ?`, domain, limit)
	if err != nil {
		return []models.GitDeploymentRecord{}
	}
	defer rows.Close()

	out := make([]models.GitDeploymentRecord, 0)
	for rows.Next() {
		var r models.GitDeploymentRecord
		var finished sql.NullTime
		if err := rows.Scan(
			&r.ID, &r.WebsiteID, &r.DomainName, &r.Trigger, &r.Branch, &r.CommitHash, &r.CommitMessage,
			&r.Author, &r.ReleaseID, &r.Status, &r.LogOutput, &r.DurationMs, &r.StartedAt, &finished,
		); err == nil {
			if finished.Valid {
				t := finished.Time
				r.FinishedAt = &t
			}
			out = append(out, r)
		}
	}
	return out
}

func (s *DBStore) GetDeploymentRecord(id int64) (*models.GitDeploymentRecord, error) {
	row := s.db.QueryRow(`SELECT
		id, website_id, domain_name, trigger, branch, commit_hash, commit_message,
		author, release_id, status, log_output, duration_ms, started_at, finished_at
		FROM git_deployment_history WHERE id = ?`, id)
	var r models.GitDeploymentRecord
	var finished sql.NullTime
	err := row.Scan(
		&r.ID, &r.WebsiteID, &r.DomainName, &r.Trigger, &r.Branch, &r.CommitHash, &r.CommitMessage,
		&r.Author, &r.ReleaseID, &r.Status, &r.LogOutput, &r.DurationMs, &r.StartedAt, &finished,
	)
	if err != nil {
		return nil, err
	}
	if finished.Valid {
		t := finished.Time
		r.FinishedAt = &t
	}
	return &r, nil
}

// ---------------------------------------------------------------------------
// MemoryStore implementation
// ---------------------------------------------------------------------------

func (s *MemoryStore) GetGitConfig(domain string) (*models.GitDeploymentConfig, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	domain = strings.ToLower(strings.TrimSpace(domain))
	if s.gitConfigs == nil {
		return nil, sql.ErrNoRows
	}
	cfg, ok := s.gitConfigs[domain]
	if !ok {
		return nil, sql.ErrNoRows
	}
	cp := cfg
	return &cp, nil
}

func (s *MemoryStore) SaveGitConfig(cfg models.GitDeploymentConfig) (models.GitDeploymentConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	normalizeGitConfigDefaults(&cfg)
	if cfg.DomainName == "" {
		return cfg, fmt.Errorf("domain_name is required")
	}
	if s.gitConfigs == nil {
		s.gitConfigs = make(map[string]models.GitDeploymentConfig)
	}
	if existing, ok := s.gitConfigs[cfg.DomainName]; ok {
		cfg.ID = existing.ID
	} else {
		cfg.ID = int64(len(s.gitConfigs) + 1)
	}
	cfg.UpdatedAt = time.Now()
	s.gitConfigs[cfg.DomainName] = cfg
	return cfg, nil
}

func (s *MemoryStore) DeleteGitConfig(domain string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.gitConfigs, strings.ToLower(strings.TrimSpace(domain)))
	return nil
}

func (s *MemoryStore) CreateDeploymentRecord(rec models.GitDeploymentRecord) (models.GitDeploymentRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec.DomainName = strings.ToLower(strings.TrimSpace(rec.DomainName))
	rec.ID = int64(len(s.gitDeployments) + 1)
	if rec.StartedAt.IsZero() {
		rec.StartedAt = time.Now()
	}
	if rec.Status == "" {
		rec.Status = "queued"
	}
	if rec.Trigger == "" {
		rec.Trigger = "manual"
	}
	s.gitDeployments = append(s.gitDeployments, rec)
	return rec, nil
}

func (s *MemoryStore) UpdateDeploymentRecord(rec models.GitDeploymentRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.gitDeployments {
		if s.gitDeployments[i].ID == rec.ID {
			s.gitDeployments[i] = rec
			return nil
		}
	}
	return sql.ErrNoRows
}

func (s *MemoryStore) GetDeploymentHistory(domain string, limit int) []models.GitDeploymentRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	domain = strings.ToLower(strings.TrimSpace(domain))
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	out := make([]models.GitDeploymentRecord, 0)
	for i := len(s.gitDeployments) - 1; i >= 0 && len(out) < limit; i-- {
		if strings.EqualFold(s.gitDeployments[i].DomainName, domain) {
			out = append(out, s.gitDeployments[i])
		}
	}
	return out
}

func (s *MemoryStore) GetDeploymentRecord(id int64) (*models.GitDeploymentRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := range s.gitDeployments {
		if s.gitDeployments[i].ID == id {
			cp := s.gitDeployments[i]
			return &cp, nil
		}
	}
	return nil, sql.ErrNoRows
}
