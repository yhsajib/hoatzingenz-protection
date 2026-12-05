package models

import "time"

// PHPSettings holds php.ini customization per website
type PHPSettings struct {
	MemoryLimit       string `json:"memory_limit"`       // e.g. 256M
	UploadMaxFilesize string `json:"upload_max_filesize"` // e.g. 64M
	MaxExecutionTime  int    `json:"max_execution_time"`  // e.g. 300
	DisplayErrors     bool   `json:"display_errors"`
	OpcacheEnabled    bool   `json:"opcache_enabled"`
}

// SiteSecurityConfig represents WAF, HTTPS, and auth settings for a website
type SiteSecurityConfig struct {
	WebsiteID          int64    `json:"website_id"`
	DomainName         string   `json:"domain_name"`
	WAFEnabled         bool     `json:"waf_enabled"`
	BlockSQLi          bool     `json:"block_sqli"`
	BlockXSS           bool     `json:"block_xss"`
	ForceHTTPS         bool     `json:"force_https"`
	HSTSEnabled        bool     `json:"hsts_enabled"`
	HotlinkProtection bool     `json:"hotlink_protection"`
	BasicAuthEnabled   bool     `json:"basic_auth_enabled"`
	BasicAuthUser      string   `json:"basic_auth_user,omitempty"`
	AllowedIPs         []string `json:"allowed_ips"`
	BlockedIPs         []string `json:"blocked_ips"`
}

// CronJob represents a scheduled task for a website
type CronJob struct {
	ID         int64     `json:"id"`
	WebsiteID  int64     `json:"website_id"`
	DomainName string    `json:"domain_name"`
	Schedule   string    `json:"schedule"` // e.g. "0 * * * *" or "* * * * *"
	Command    string    `json:"command"`  // e.g. "php /var/www/html/domain.com/artisan schedule:run"
	Active     bool      `json:"active"`
	LastRun    string    `json:"last_run"`
	CreatedAt  time.Time `json:"created_at"`
}

// FileItem represents a file or directory in the web file manager
type FileItem struct {
	Name        string    `json:"name"`
	Path        string    `json:"path"`
	IsDir       bool      `json:"is_dir"`
	Size        int64     `json:"size"`
	Permissions string    `json:"permissions"`
	Extension   string    `json:"extension"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Website represents a domain virtual host managed by the panel
type Website struct {
	ID           int64              `json:"id"`
	TeamID       int64              `json:"team_id"`
	DomainName   string             `json:"domain_name"`
	DocumentRoot string             `json:"document_root"`
	PreviewURL   string             `json:"preview_url,omitempty"`
	PHPVersion   string             `json:"php_version"` // 7.4, 8.0, 8.1, 8.2, 8.3, 8.4
	SiteType     string             `json:"site_type"`   // wordpress, laravel, nodejs, python, static, reverse_proxy
	AppPort      int                `json:"app_port"`    // For nodejs, python, proxy apps (e.g. 3000, 8000)
	SSLEnabled   bool               `json:"ssl_enabled"`
	SSLProvider  string             `json:"ssl_provider"` // letsencrypt, custom
	SSLAutoRenew bool               `json:"ssl_auto_renew"`
	SSLExpiresAt string             `json:"ssl_expires_at,omitempty"`
	SSLIssuer    string             `json:"ssl_issuer,omitempty"`
	ForceHTTPS   bool               `json:"force_https"`
	HSTSEnabled  bool               `json:"hsts_enabled"`
	LinkedDBID   int64              `json:"linked_db_id,omitempty"`
	LinkedDBName string             `json:"linked_db_name,omitempty"`
	DeepDiagnosticsEnabled bool           `json:"deep_diagnostics_enabled"` // On-demand deep error diagnostic agent
	Status              string             `json:"status"` // active, suspended, provisioning
	TrackingID          string             `json:"tracking_id"`
	SiteTitle           string             `json:"site_title,omitempty"`
	AdminUser           string             `json:"admin_user,omitempty"`
	AdminPass           string             `json:"admin_pass,omitempty"`
	AdminEmail          string             `json:"admin_email,omitempty"`
	DBName              string             `json:"db_name,omitempty"`
	DBUser              string             `json:"db_user,omitempty"`
	DBPass              string             `json:"db_pass,omitempty"`
	DBHost              string             `json:"db_host,omitempty"`
	DBPort              int                `json:"db_port,omitempty"`
	DBEngine            string             `json:"db_engine,omitempty"`     // mysql, mariadb, pgsql, postgresql, sqlite, none
	DBMode              string             `json:"db_mode,omitempty"`       // new, existing, none
	DBUserMode          string             `json:"db_user_mode,omitempty"`  // new, existing
	DBUserHost          string             `json:"db_user_host,omitempty"`  // localhost, 127.0.0.1, %
	DBPrivileges        string             `json:"db_privileges,omitempty"` // ALL PRIVILEGES, APP_STANDARD, READ_WRITE, READ_ONLY, or custom
	AppKey              string             `json:"app_key,omitempty"`
	NodeVersion         string             `json:"node_version,omitempty"`
	PythonVersion       string             `json:"python_version,omitempty"`
	EntryScript         string             `json:"entry_script,omitempty"`
	ProcessManager      string             `json:"process_manager,omitempty"`
	NginxConfig         string             `json:"nginx_config,omitempty"`
	EnvFileContent      string             `json:"env_file_content,omitempty"`
	SystemdContent      string             `json:"systemd_content,omitempty"`
	FPMPoolContent      string             `json:"fpm_pool_content,omitempty"`
	DeployScriptContent string             `json:"deploy_script_content,omitempty"`
	GitRepoURL          string             `json:"git_repo_url,omitempty"`
	GitBranch           string             `json:"git_branch,omitempty"`
	GitAuthType         string             `json:"git_auth_type,omitempty"` // public, ssh, token
	GitAccessToken      string             `json:"git_access_token,omitempty"`
	GitSubdirectory     string             `json:"git_subdirectory,omitempty"`
	GitZeroDowntime     bool               `json:"git_zero_downtime,omitempty"`
	GitAutoDeploy       bool               `json:"git_auto_deploy,omitempty"`
	GitRunMigrations    *bool              `json:"git_run_migrations,omitempty"`
	GitRunNpmBuild      bool               `json:"git_run_npm_build,omitempty"`
	PHPSettings         PHPSettings        `json:"php_settings"`
	Security            SiteSecurityConfig `json:"security"`
	CreatedAt           time.Time          `json:"created_at"`
}

// MailDomain represents an email domain
type MailDomain struct {
	ID        int64     `json:"id"`
	TeamID    int64     `json:"team_id"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

// Mailbox represents an email account
type Mailbox struct {
	ID        int64     `json:"id"`
	DomainID  int64     `json:"domain_id"`
	LocalPart string    `json:"local_part"`
	Address   string    `json:"address"` // user@domain.com
	QuotaMB   int64     `json:"quota_mb"`
	Active    bool      `json:"active"`
	CreatedAt time.Time `json:"created_at"`
}

// ServerDatabase supports MySQL, MariaDB, PostgreSQL, MongoDB, Redis, and SQLite
type ServerDatabase struct {
	ID            int64           `json:"id"`
	TeamID        int64           `json:"team_id"`
	Name          string          `json:"name"`
	Engine        string          `json:"engine"` // mysql, mariadb, postgresql, mongodb, redis, sqlite
	Host          string          `json:"host"`   // 127.0.0.1 or remote IP
	Port          int             `json:"port"`   // 3306, 5432, 27017, 6379
	Charset       string          `json:"charset"`
	Collate       string          `json:"collate"`
	Username      string          `json:"username"`
	Password      string          `json:"password,omitempty"`
	UserMode      string          `json:"user_mode,omitempty"`  // new, existing, none
	UserHost      string          `json:"user_host,omitempty"`  // localhost, 127.0.0.1, %
	Privileges    string          `json:"privileges,omitempty"` // ALL PRIVILEGES, READ_WRITE, READ_ONLY, or custom comma list
	ConnectionURI string          `json:"connection_uri"`
	SizeMB        float64         `json:"size_mb"`
	Status        string          `json:"status"` // active, maintenance
	AssignedUsers []DatabaseGrant `json:"assigned_users,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
}

// DatabaseGrant maps a database user to a specific database with privileges
type DatabaseGrant struct {
	ID           int64     `json:"id"`
	DatabaseName string    `json:"database_name"`
	Username     string    `json:"username"`
	Engine       string    `json:"engine"`
	Host         string    `json:"host"`
	Privileges   string    `json:"privileges"` // ALL PRIVILEGES, SELECT,INSERT,UPDATE,DELETE, etc.
	CreatedAt    time.Time `json:"created_at"`
}

// DatabaseUser represents a standalone database user for MySQL/MariaDB/PostgreSQL
type DatabaseUser struct {
	ID         int64           `json:"id"`
	TeamID     int64           `json:"team_id,omitempty"`
	DatabaseID int64           `json:"database_id,omitempty"`
	Username   string          `json:"username"`
	Password   string          `json:"password,omitempty"`
	Engine     string          `json:"engine"` // mysql, mariadb, postgresql
	Host       string          `json:"host"`   // localhost, 127.0.0.1, %
	Privileges string          `json:"privileges,omitempty"`
	Status     string          `json:"status"`
	Grants     []DatabaseGrant `json:"grants"`
	CreatedAt  time.Time       `json:"created_at"`
}

// FTPAccount represents an FTP/SFTP account per website
type FTPAccount struct {
	ID         int64     `json:"id"`
	WebsiteID  int64     `json:"website_id"`
	DomainName string    `json:"domain_name"`
	Username   string    `json:"username"`
	Password   string    `json:"password,omitempty"`
	Path       string    `json:"path"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
}

// SystemService represents managed daemon services (Nginx, PHP-FPM, MySQL, Postgres, Redis, Mongo)
type SystemService struct {
	Name     string  `json:"name"`
	Engine   string  `json:"engine"`
	Status   string  `json:"status"` // running, stopped
	Uptime   string  `json:"uptime"`
	MemoryMB float64 `json:"memory_mb"`
}

// SecurityEvent represents real-time FIM / malware / process alerts
type SecurityEvent struct {
	ID            int64     `json:"id"`
	EventType     string    `json:"event_type"` // WEBSHELL_DETECTED, FIM_MODIFIED, SUSPICIOUS_PROCESS
	Severity      string    `json:"severity"`   // low, medium, high, critical
	Source        string    `json:"source"`     // go-agent, php-sdk, wp-plugin
	ServerID      string    `json:"server_id"`
	TargetPath    string    `json:"target_path"`
	Payload       string    `json:"payload"`
	IsQuarantined bool      `json:"is_quarantined"`
	CreatedAt     time.Time `json:"created_at"`
}

// ServerMetric represents periodic CPU, RAM, Disk telemetry
type ServerMetric struct {
	ID          int64     `json:"id"`
	ServerID    string    `json:"server_id"`
	CPUPercent  float64   `json:"cpu_percent"`
	RAMPercent  float64   `json:"ram_percent"`
	DiskPercent float64   `json:"disk_percent"`
	Load1Min    float64   `json:"load_1min"`
	Load5Min    float64   `json:"load_5min"`
	Load15Min   float64   `json:"load_15min"`
	CreatedAt   time.Time `json:"created_at"`
}

// User represents an authenticated administrative user
// UserSession represents an active user login session with hardware & IP tracking
type UserSession struct {
	ID         string    `json:"id"`
	UserID     int64     `json:"user_id"`
	Username   string    `json:"username"`
	Role       string    `json:"role"`
	IPAddress  string    `json:"ip_address"`
	MACAddress string    `json:"mac_address"`
	UserAgent  string    `json:"user_agent"`
	DeviceInfo string    `json:"device_info"`
	Location   string    `json:"location"`
	TokenHash  string    `json:"-"`
	IsActive   bool      `json:"is_active"`
	IsCurrent  bool      `json:"is_current"`
	CreatedAt  time.Time `json:"created_at"`
	LastActive string    `json:"last_active"`
}

// User represents an authenticated administrative user
type User struct {
	ID               int64     `json:"id"`
	Username         string    `json:"username"`
	PasswordHash     string    `json:"-"`
	Role             string    `json:"role"` // admin, operator, developer, viewer
	TwoFactorEnabled bool      `json:"two_factor_enabled"`
	TwoFactorSecret  string    `json:"-"`
	CreatedAt        time.Time `json:"created_at"`
}

// TeamInvitation represents a pending or completed invite link for a new panel user
type TeamInvitation struct {
	ID         int64     `json:"id"`
	TokenHash  string    `json:"-"`
	Name       string    `json:"name"`
	Username   string    `json:"username"`
	Email      string    `json:"email"`
	Role       string    `json:"role"`
	InvitedBy  string    `json:"invited_by"`
	Status     string    `json:"status"` // pending, accepted, revoked, expired
	ExpiresAt  time.Time `json:"expires_at"`
	AcceptedAt time.Time `json:"accepted_at,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// AuthRequest handles login payload
type AuthRequest struct {
	Username      string `json:"username"`
	Password      string `json:"password"`
	TwoFactorCode string `json:"two_factor_code,omitempty"`
}

// AuthResponse returns token and user details
type AuthResponse struct {
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at"`
	User      User   `json:"user"`
}

// ErrorDiagnostic represents an incident for Advanced Error Analysis
type DiagnosticTarget struct {
	DomainName             string    `json:"domain_name"`
	DocumentRoot           string    `json:"document_root"`
	SiteType               string    `json:"site_type"`
	PHPVersion             string    `json:"php_version"`
	DeepDiagnosticsEnabled bool      `json:"deep_diagnostics_enabled"`
	Status                 string    `json:"status"`
	LastAnalysisTime       time.Time `json:"last_analysis_time,omitempty"`
	IncidentCount          int       `json:"incident_count"`
	ServerLoadLevel        string    `json:"server_load_level"`
}

type ErrorDiagnostic struct {
	ID                 int64     `json:"id"`
	IncidentID         string    `json:"incident_id"`
	RequestID          string    `json:"request_id"`
	DomainName         string    `json:"domain_name"`
	ErrorType          string    `json:"error_type"` // PHP_FATAL, HTTP_500, MEMORY_EXHAUSTED, SLOW_QUERY
	Severity           string    `json:"severity"`   // CRITICAL, ERROR, WARNING
	Category           string    `json:"category"`   // Reliability, Performance, Security
	Message            string    `json:"message"`
	File               string    `json:"file"`
	Line               int       `json:"line"`
	StackTrace         string    `json:"stack_trace"`
	ConfidenceScore    float64   `json:"confidence_score"`
	AIRootCause        string    `json:"ai_root_cause"`
	RemediationSteps   []string  `json:"remediation_steps"`
	CreatedAt          time.Time `json:"created_at"`
}

// APIKey represents daemon/SDK secret keys
type APIKey struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	KeyHash   string    `json:"-"`
	Prefix    string    `json:"prefix"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
}



// S3Config holds S3/MinIO cloud backup credentials
type S3Config struct {
	Endpoint   string `json:"endpoint"`
	Region     string `json:"region"`
	Bucket     string `json:"bucket"`
	AccessKey  string `json:"access_key"`
	SecretKey  string `json:"secret_key,omitempty"`
	PathPrefix string `json:"path_prefix"`
}

// SFTPConfig holds remote SFTP backup credentials
type SFTPConfig struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Username  string `json:"username"`
	Password  string `json:"password,omitempty"`
	RemoteDir string `json:"remote_dir"`
}

// BackupConfig manages scheduled automated backups & retention settings
type BackupConfig struct {
	DomainName     string     `json:"domain_name"`
	Enabled        bool       `json:"enabled"`
	Schedule       string     `json:"schedule"`        // daily, weekly, monthly
	RetentionCount int        `json:"retention_count"` // e.g. 7
	StorageType    string     `json:"storage_type"`    // local, s3, sftp
	S3             S3Config   `json:"s3"`
	SFTP           SFTPConfig `json:"sftp"`
	UpdatedAt      time.Time  `json:"updated_at"`
}


// AppSupervisorConfig defines Node.js / Python app runner settings
type AppSupervisorConfig struct {
	ID          string    `json:"id"`
	Domain      string    `json:"domain"`
	AppType     string    `json:"app_type"` // nodejs, python
	Port        int       `json:"port"`
	EntryFile   string    `json:"entry_file"` // app.js or main.py
	WorkDir     string    `json:"work_dir"`
	Status      string    `json:"status"` // running, stopped, error
	ProcessID   int       `json:"process_id"`
	EnvVars     string    `json:"env_vars"`
	CreatedAt   time.Time `json:"created_at"`
}

// MigrationJob defines automated server transfer over SSH
type MigrationJob struct {
	ID             string    `json:"id"`
	RemoteHost     string    `json:"remote_host"`
	RemotePort     int       `json:"remote_port"`
	RemoteUser     string    `json:"remote_user"`
	SSHKeyOrPass   string    `json:"-"`
	TransferSites  bool      `json:"transfer_sites"`
	TransferDBs    bool      `json:"transfer_dbs"`
	TransferSSL    bool      `json:"transfer_ssl"`
	Status         string    `json:"status"` // pending, in_progress, completed, failed
	ProgressLog    []string  `json:"progress_log"`
	StartedAt      time.Time `json:"started_at"`
}

// NotificationConfig defines alert channels (Telegram, Slack, Email)
type NotificationConfig struct {
	TelegramEnabled bool   `json:"telegram_enabled"`
	TelegramToken   string `json:"telegram_token"`
	TelegramChatID  string `json:"telegram_chat_id"`
	SlackEnabled    bool   `json:"slack_enabled"`
	SlackWebhookURL string `json:"slack_webhook_url"`
	EmailEnabled    bool   `json:"email_enabled"`
	EmailSMTP       string `json:"email_smtp"`
	EmailTo         string `json:"email_to"`
	AlertOnFail2Ban bool   `json:"alert_on_fail2ban"`
	AlertOnAutoHeal bool   `json:"alert_on_autoheal"`
	AlertOnBackup   bool   `json:"alert_on_backup"`
}

// DNSRecord represents a local / Cloudflare DNS entry
type DNSRecord struct {
	ID        string `json:"id"`
	Domain    string `json:"domain"`
	Type      string `json:"type"` // A, AAAA, CNAME, MX, TXT
	Name      string `json:"name"` // e.g. @, www, mail
	Value     string `json:"value"`
	TTL       int    `json:"ttl"`
	Proxied   bool   `json:"proxied"`
}

type CloudflareConfig struct {
	Enabled  bool   `json:"enabled"`
	APIToken string `json:"api_token"`
	ZoneID   string `json:"zone_id"`
}

// SystemSparklinePoint defines real-time system metrics history
type SystemSparklinePoint struct {
	Timestamp int64   `json:"timestamp"`
	CPU       float64 `json:"cpu"`
	RAM       float64 `json:"ram"`
	DiskIO    float64 `json:"disk_io"`
	NetworkTx float64 `json:"network_tx"`
	NetworkRx float64 `json:"network_rx"`
}

// DomainBandwidth holds bandwidth usage stats parsed from web logs
type DomainBandwidth struct {
	Domain      string `json:"domain"`
	BytesSent   int64  `json:"bytes_sent"`
	HumanSize   string `json:"human_size"`
	RequestCnt  int64  `json:"request_count"`
}

// GitDeploymentConfig stores Git-to-Laravel repository, build, webhook, and runtime settings
type GitDeploymentConfig struct {
	ID                 int64     `json:"id"`
	WebsiteID          int64     `json:"website_id"`
	DomainName         string    `json:"domain_name"`
	RepoURL            string    `json:"repo_url"`
	Branch             string    `json:"branch"`
	Subdirectory       string    `json:"subdirectory,omitempty"`
	AuthType           string    `json:"auth_type"` // public, ssh, token
	AccessToken        string    `json:"access_token,omitempty"`
	HasAccessToken     bool      `json:"has_access_token"`
	SSHPublicKey       string    `json:"ssh_public_key,omitempty"`
	SSHKeyPath         string    `json:"-"`
	ZeroDowntime       bool      `json:"zero_downtime"`
	KeepReleases       int       `json:"keep_releases"`
	AutoDeploy         bool      `json:"auto_deploy"`
	WebhookSecret      string    `json:"webhook_secret,omitempty"`
	WebhookURL         string    `json:"webhook_url,omitempty"`
	RunMigrations      bool      `json:"run_migrations"`
	RunNpmBuild        bool      `json:"run_npm_build"`
	RunOptimize        bool      `json:"run_optimize"`
	DeployScript       string    `json:"deploy_script,omitempty"`
	QueueWorkerEnabled bool      `json:"queue_worker_enabled"`
	QueueConnection    string    `json:"queue_connection,omitempty"`
	QueueName          string    `json:"queue_name,omitempty"`
	SchedulerEnabled   bool      `json:"scheduler_enabled"`
	MaintenanceMode    bool      `json:"maintenance_mode"`
	CurrentRelease     string    `json:"current_release,omitempty"`
	LastCommitHash     string    `json:"last_commit_hash,omitempty"`
	LastCommitMsg      string    `json:"last_commit_msg,omitempty"`
	LastDeployAt       string    `json:"last_deploy_at,omitempty"`
	LastDeployStatus   string    `json:"last_deploy_status,omitempty"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// GitDeploymentRecord tracks an individual deployment execution and its full output log
type GitDeploymentRecord struct {
	ID            int64      `json:"id"`
	WebsiteID     int64      `json:"website_id"`
	DomainName    string     `json:"domain_name"`
	Trigger       string     `json:"trigger"` // manual, webhook, initial, rollback
	Branch        string     `json:"branch"`
	CommitHash    string     `json:"commit_hash,omitempty"`
	CommitMessage string     `json:"commit_message,omitempty"`
	Author        string     `json:"author,omitempty"`
	ReleaseID     string     `json:"release_id,omitempty"`
	Status        string     `json:"status"` // queued, running, success, failed, rolled_back
	LogOutput     string     `json:"log_output"`
	DurationMs    int64      `json:"duration_ms"`
	StartedAt     time.Time  `json:"started_at"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
}

// LaravelRelease represents a release directory in zero-downtime deployment mode
type LaravelRelease struct {
	ReleaseID  string    `json:"release_id"`
	Path       string    `json:"path"`
	IsCurrent  bool      `json:"is_current"`
	CommitHash string    `json:"commit_hash,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// LaravelRuntimeStatus reports queue worker, scheduler, and maintenance state for a Laravel site
type LaravelRuntimeStatus struct {
	DomainName         string `json:"domain_name"`
	MaintenanceMode    bool   `json:"maintenance_mode"`
	SchedulerEnabled   bool   `json:"scheduler_enabled"`
	SchedulerCronID    int64  `json:"scheduler_cron_id,omitempty"`
	QueueWorkerEnabled bool   `json:"queue_worker_enabled"`
	QueueWorkerRunning bool   `json:"queue_worker_running"`
	QueueWorkerPID     int    `json:"queue_worker_pid,omitempty"`
	QueueConnection    string `json:"queue_connection"`
	QueueName          string `json:"queue_name"`
	QueueWorkerLog     string `json:"queue_worker_log,omitempty"`
}
