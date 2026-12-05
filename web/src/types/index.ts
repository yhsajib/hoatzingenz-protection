export interface Website {
  id: string;
  domain: string;
  document_root: string;
  stack_type: 'wordpress' | 'nodejs' | 'reverse_proxy' | 'static' | 'python';
  php_version: string;
  node_version?: string;
  reverse_proxy_target?: string;
  ssl_enabled: boolean;
  ssl_issuer?: string;
  ssl_auto_renew?: boolean;
  deep_diagnostics_enabled?: boolean;
  status: 'active' | 'deploying' | 'error' | 'suspended' | 'inactive' | 'deactivated';
  created_at: string;
  db_name?: string;
  db_user?: string;
}

export interface DatabaseTable {
  name: string;
  rows: number;
  size_kb: number;
  engine?: string;
  collation?: string;
}

export interface TableColumn {
  name: string;
  type: string;
  nullable: boolean;
  key: string;
  default: string | null;
  extra: string;
}

export interface DatabaseItem {
  id: string;
  name: string;
  engine: 'MySQL' | 'PostgreSQL' | 'MongoDB' | 'Redis';
  size_mb: number;
  tables_count: number;
  host?: string;
  port?: number;
  username?: string;
  password?: string;
  created_at: string;
}

export interface ErrorDiagnostic {
  id: string;
  timestamp: string;
  service: string;
  severity: 'critical' | 'warning' | 'info';
  message: string;
  raw_log: string;
  suggested_fix?: string;
}

export interface ServiceStatus {
  name: string;
  engine: string;
  status: 'running' | 'stopped' | 'degraded';
  memory_mb: number;
  cpu_percent: number;
  uptime: string;
}

export interface TeamMember {
  id: string | number;
  name: string;
  email: string;
  username: string;
  role: string;
  raw_role?: string;
  permissions: string[];
  two_factor_enabled: boolean;
  status: 'active' | 'invited' | 'disabled';
  last_login: string;
  avatar?: string;
}

export interface TeamInvitation {
  id: number;
  name: string;
  username: string;
  email: string;
  role: string;
  raw_role: string;
  permissions: string[];
  invited_by: string;
  status: 'invited' | 'expired' | 'accepted' | 'revoked';
  raw_status?: string;
  expires_at: string;
  created_at: string;
}

export interface ActiveSession {
  id: string;
  ip: string;
  location: string;
  user_agent: string;
  device: string;
  auth_type: string;
  is_current: boolean;
  created_at: string;
  last_active: string;
}

export interface HardeningConfig {
  waf_enabled: boolean;
  sql_injection_shield: boolean;
  xss_filter: boolean;
  ip_rate_limiting: boolean;
  two_factor_enforced: boolean;
  ssh_root_disabled: boolean;
  failed_login_ban_threshold: number;
  banned_ips: string[];
}

export interface GitDeploymentConfig {
  id?: number;
  website_id?: number;
  domain_name: string;
  repo_url: string;
  branch: string;
  subdirectory?: string;
  auth_type: 'public' | 'ssh' | 'token';
  access_token?: string;
  has_access_token?: boolean;
  ssh_public_key?: string;
  zero_downtime: boolean;
  keep_releases: number;
  auto_deploy: boolean;
  webhook_secret?: string;
  webhook_url?: string;
  run_migrations: boolean;
  run_npm_build: boolean;
  run_optimize: boolean;
  deploy_script?: string;
  queue_worker_enabled?: boolean;
  queue_connection?: string;
  queue_name?: string;
  scheduler_enabled?: boolean;
  maintenance_mode?: boolean;
  current_release?: string;
  last_commit_hash?: string;
  last_commit_msg?: string;
  last_deploy_at?: string;
  last_deploy_status?: string;
}

export interface GitDeploymentRecord {
  id: number;
  website_id: number;
  domain_name: string;
  trigger: 'manual' | 'webhook' | 'initial' | 'rollback' | string;
  branch: string;
  commit_hash?: string;
  commit_message?: string;
  author?: string;
  release_id?: string;
  status: 'queued' | 'running' | 'success' | 'failed' | 'rolled_back' | string;
  log_output: string;
  duration_ms: number;
  started_at: string;
  finished_at?: string;
}

export interface LaravelRelease {
  release_id: string;
  path: string;
  is_current: boolean;
  commit_hash?: string;
  created_at: string;
}

export interface LaravelRuntimeStatus {
  domain_name: string;
  maintenance_mode: boolean;
  scheduler_enabled: boolean;
  scheduler_cron_id?: number;
  queue_worker_enabled: boolean;
  queue_worker_running: boolean;
  queue_worker_pid?: number;
  queue_connection: string;
  queue_name: string;
  queue_worker_log?: string;
}

export interface SecurityAuditLog {
  id: string;
  timestamp: string;
  action: string;
  user: string;
  ip: string;
  severity: 'critical' | 'warning' | 'info';
  details: string;
}

export interface FTPAccount {
  id: string;
  username: string;
  path: string;
  status: string;
}

export interface MailDomain {
  id: number;
  team_id?: number;
  name: string;
  status: string;
  created_at: string;
}

export interface Mailbox {
  id: number;
  domain_id: number;
  local_part: string;
  address: string;
  quota_mb: number;
  active: boolean;
  created_at: string;
}
