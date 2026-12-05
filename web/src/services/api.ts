import { Website, DatabaseItem, TeamMember, ActiveSession, HardeningConfig, SecurityAuditLog, ServiceStatus } from '../types';

export const API_BASE = '';

function authHeaders(json = false): Record<string, string> {
  const h: Record<string, string> = {};
  const token = localStorage.getItem('hz_token');
  if (token) h['Authorization'] = `Bearer ${token}`;
  if (json) h['Content-Type'] = 'application/json';
  return h;
}

export async function fetchWebsites(): Promise<Website[]> {
  const res = await fetch(`${API_BASE}/api/v1/websites`, { headers: authHeaders() });
  if (!res.ok) throw new Error('Failed to fetch websites');
  const payload = await res.json();
  return Array.isArray(payload) ? payload : (payload.data || []);
}

export async function fetchDatabases(): Promise<DatabaseItem[]> {
  const res = await fetch(`${API_BASE}/api/v1/databases`, { headers: authHeaders() });
  if (!res.ok) throw new Error('Failed to fetch databases');
  const payload = await res.json();
  return Array.isArray(payload) ? payload : (payload.data || []);
}

export async function exportAllDatabases(format: 'zip' | 'sql' = 'zip'): Promise<Blob> {
  const res = await fetch(`${API_BASE}/api/v1/databases/export-all?format=${format}`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error('Failed to export all databases');
  return res.blob();
}

export async function fetchServices(): Promise<ServiceStatus[]> {
  const res = await fetch(`${API_BASE}/api/v1/services`, { headers: authHeaders() });
  if (!res.ok) throw new Error('Failed to fetch services');
  const payload = await res.json();
  return Array.isArray(payload) ? payload : (payload.data || []);
}

export async function fetchTeamMembers(): Promise<TeamMember[]> {
  const res = await fetch(`${API_BASE}/api/v1/team/members`, { headers: authHeaders() });
  if (!res.ok) return [];
  const payload = await res.json();
  return Array.isArray(payload) ? payload : (payload.members || []);
}

export async function fetchActiveSessions(): Promise<ActiveSession[]> {
  const res = await fetch(`${API_BASE}/api/v1/auth/sessions`, { headers: authHeaders() });
  if (!res.ok) return [];
  const payload = await res.json();
  return Array.isArray(payload) ? payload : (payload.sessions || []);
}

export async function fetchHardeningConfig(): Promise<HardeningConfig | null> {
  const res = await fetch(`${API_BASE}/api/v1/security/hardening`, { headers: authHeaders() });
  if (!res.ok) return null;
  const payload = await res.json();
  return payload.hardening || payload;
}

export async function saveHardeningConfig(config: any): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/security/hardening`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify(config),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to save hardening policy');
  return data;
}

export async function fetchAuditLogs(): Promise<SecurityAuditLog[]> {
  const res = await fetch(`${API_BASE}/api/v1/security/audit-log`, { headers: authHeaders() });
  if (!res.ok) return [];
  const payload = await res.json();
  return Array.isArray(payload) ? payload : (payload.logs || []);
}

export async function fetchVHostConfig(domain: string): Promise<string> {
  const res = await fetch(`${API_BASE}/api/v1/website/vhost?domain=${encodeURIComponent(domain)}`, { headers: authHeaders() });
  if (!res.ok) throw new Error('Failed to fetch vhost config');
  const data = await res.json();
  return data.content || '';
}

export async function saveVHostConfig(domain: string, content: string): Promise<void> {
  const res = await fetch(`${API_BASE}/api/v1/website/vhost`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ domain, content }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to save vhost config');
}

export async function fetchBackups(domain: string): Promise<any[]> {
  const res = await fetch(`${API_BASE}/api/v1/website/backups?domain=${encodeURIComponent(domain)}`, { headers: authHeaders() });
  if (!res.ok) return [];
  const data = await res.json();
  return data.backups || [];
}

export async function downloadBackupFile(filename: string): Promise<Blob> {
  const res = await fetch(`${API_BASE}/api/v1/website/backups?download=${encodeURIComponent(filename)}`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error('Failed to download backup archive');
  return res.blob();
}

export async function createBackup(domain: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/website/backup`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ domain }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to create backup');
  return data.backup;
}

export async function deleteBackup(id: string): Promise<void> {
  const res = await fetch(`${API_BASE}/api/v1/website/backup?id=${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error('Failed to delete backup archive');
}

export async function fetchBackupSettings(domain: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/website/backup/settings?domain=${encodeURIComponent(domain)}`, { headers: authHeaders() });
  if (!res.ok) throw new Error('Failed to fetch backup settings');
  const data = await res.json();
  return data.config;
}

export async function saveBackupSettings(config: any): Promise<void> {
  const res = await fetch(`${API_BASE}/api/v1/website/backup/settings`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify(config),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to save backup settings');
}

export async function testStorageConnection(config: any): Promise<void> {
  const res = await fetch(`${API_BASE}/api/v1/website/backup/test-storage`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify(config),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.message || data.error || 'Storage connection test failed');
}

export async function setup2FA(): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/auth/2fa/setup`, { method: 'POST', headers: authHeaders() });
  if (!res.ok) throw new Error('Failed to setup 2FA');
  return res.json();
}

export async function verify2FA(secret: string, code: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/auth/2fa/verify`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ secret, code }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Verification failed');
  return data;
}

export async function banIPAddress(ip: string, action: 'ban' | 'unban' = 'ban'): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/security/ban-ip`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ ip, action }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to update IP firewall status');
  return data;
}

export async function fetchWebsiteSecurity(domain: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/website/security?domain=${encodeURIComponent(domain)}`, { headers: authHeaders() });
  if (!res.ok) throw new Error('Failed to fetch website security config');
  return res.json();
}

export async function saveWebsiteSecurity(cfg: any): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/website/security`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify(cfg),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to save website security rules');
  return data;
}

export async function executeWebCLI(domain: string, tool: 'wp' | 'artisan', command: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/website/cli`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ domain, tool, command }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'CLI execution failed');
  return data;
}

export async function cloneWebsite(sourceDomain: string, targetDomain: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/website/clone`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ source_domain: sourceDomain, target_domain: targetDomain }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Site cloning failed');
  return data;
}

export async function fetchAutoHealIncidents(): Promise<any[]> {
  const res = await fetch(`${API_BASE}/api/v1/diagnostics/auto-heal`, { headers: authHeaders() });
  if (!res.ok) return [];
  const data = await res.json();
  return data.incidents || [];
}

export async function triggerAutoHealScan(domain_name: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/diagnostics/auto-heal`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ domain_name }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Diagnostic scan failed');
  return data.incident;
}

export async function executeTerminalCommand(domain: string, command: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/website/terminal`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ domain, command }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok && !data.output) throw new Error(data.error || 'Command failed');
  return data;
}

export async function fetchPHPConfig(version: string = '8.3', domain?: string): Promise<any> {
  const q = new URLSearchParams({ version });
  if (domain) q.set('domain', domain);
  const res = await fetch(`${API_BASE}/api/v1/website/php-config?${q.toString()}`, { headers: authHeaders() });
  if (!res.ok) throw new Error('Failed to fetch PHP config');
  const data = await res.json();
  return data.config;
}

export async function savePHPConfig(domain: string, config: any): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/website/php-config`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ domain, config }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to save PHP config');
  return data;
}

export async function configureFastCGICache(domain: string, action: 'purge' | 'enable' | 'disable'): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/website/cache`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ domain, action }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Cache action failed');
  return data;
}

export async function fetchResourceLimits(domain: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/website/resource-limits?domain=${encodeURIComponent(domain)}`, { headers: authHeaders() });
  if (!res.ok) throw new Error('Failed to fetch resource limits');
  const data = await res.json();
  return data.limits;
}

export async function saveResourceLimits(domain: string, limits: any): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/website/resource-limits`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ domain, limits }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to update resource limits');
  return data;
}

export async function fetchAppSupervisor(): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/apps/supervisor`, { headers: authHeaders() });
  if (!res.ok) return { apps: [] };
  return res.json();
}

export async function deployAppSupervisor(cfg: any): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/apps/supervisor`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify(cfg),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to deploy app');
  return data;
}

export async function appSupervisorAction(action: 'stop' | 'restart', id: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/apps/supervisor`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ action, id }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Failed to ${action} app`);
  return data;
}

export async function startServerMigration(job: any): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/migration/start`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify(job),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Migration failed to start');
  return data;
}

export async function fetchMigrationJob(id: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/migration/status?id=${encodeURIComponent(id)}`, { headers: authHeaders() });
  if (!res.ok) throw new Error('Failed to fetch migration status');
  return res.json();
}

export async function fetchNotificationConfig(): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/notifications/config`, { headers: authHeaders() });
  if (!res.ok) return { config: {} };
  return res.json();
}

export async function saveNotificationConfig(action: string, config: any): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/notifications/config`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ action, config }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to save notifications');
  return data;
}

export async function fetchDNSRecords(domain: string = ''): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/dns/records?domain=${encodeURIComponent(domain)}`, { headers: authHeaders() });
  if (!res.ok) return { records: [] };
  return res.json();
}

export async function addDNSRecord(domain: string, record: any): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/dns/records`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ domain, record }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to add DNS record');
  return data;
}

export async function syncCloudflareDNS(domain: string, cloudflare: any): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/dns/cloudflare-sync`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ action: 'cloudflare_sync', domain, cloudflare }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Cloudflare sync failed');
  return data;
}

export async function fetchSystemSparklines(): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/monitoring/health`, { headers: authHeaders() });
  if (!res.ok) return { sparklines: [] };
  return res.json();
}

export async function fetchDomainBandwidth(domain: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/monitoring/bandwidth?domain=${encodeURIComponent(domain)}`, { headers: authHeaders() });
  if (!res.ok) throw new Error('Failed to fetch domain bandwidth');
  return res.json();
}

export async function changeDatabasePassword(name: string, password: string, username?: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/database/change-password`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ name, password, username }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || 'Failed to change database password');
  }
  return res.json();
}

// ---------------------------------------------------------------------------
// Git-to-Laravel Direct Hosting, Releases, Webhooks & Runtime APIs
// ---------------------------------------------------------------------------

export async function fetchWebsiteGitConfig(domain: string): Promise<{ configured: boolean; config: any; default_script: string }> {
  const res = await fetch(`${API_BASE}/api/v1/websites/git?domain=${encodeURIComponent(domain)}`, { headers: authHeaders() });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to load Git deployment config');
  return data;
}

export async function saveWebsiteGitConfig(payload: any): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/websites/git`, {
    method: 'PUT',
    headers: authHeaders(true),
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to save Git deployment config');
  return data;
}

export async function generateWebsiteGitDeployKey(domain: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/websites/git/deploy-key`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ domain }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to generate SSH deploy key');
  return data;
}

export async function triggerWebsiteGitDeploy(domain: string, branch?: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/websites/git/deploy`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ domain, branch }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to trigger deployment');
  return data;
}

export async function fetchWebsiteGitDeployments(domain: string, limit = 25): Promise<any[]> {
  const res = await fetch(`${API_BASE}/api/v1/websites/git/deployments?domain=${encodeURIComponent(domain)}&limit=${limit}`, {
    headers: authHeaders(),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to load deployment history');
  return data.data || [];
}

export async function fetchWebsiteGitReleases(domain: string): Promise<any[]> {
  const res = await fetch(`${API_BASE}/api/v1/websites/git/releases?domain=${encodeURIComponent(domain)}`, {
    headers: authHeaders(),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) return [];
  return data.data || [];
}

export async function rollbackWebsiteGitRelease(domain: string, release_id: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/websites/git/rollback`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ domain, release_id }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Rollback failed');
  return data;
}

export async function fetchLaravelEnv(domain: string): Promise<{ domain: string; env_path: string; content: string }> {
  const res = await fetch(`${API_BASE}/api/v1/websites/laravel/env?domain=${encodeURIComponent(domain)}`, {
    headers: authHeaders(),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to read .env');
  return data;
}

export async function saveLaravelEnv(domain: string, content: string, recache = true): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/websites/laravel/env`, {
    method: 'PUT',
    headers: authHeaders(true),
    body: JSON.stringify({ domain, content, recache }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to save .env');
  return data;
}

export async function runLaravelArtisanAction(domain: string, action: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/websites/laravel/artisan`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ domain, action }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Artisan action failed');
  return data;
}

export async function fetchLaravelRuntimeStatus(domain: string): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/websites/laravel/runtime?domain=${encodeURIComponent(domain)}`, {
    headers: authHeaders(),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to load Laravel runtime status');
  return data;
}

export async function controlLaravelRuntime(
  domain: string,
  action: 'start_queue' | 'stop_queue' | 'restart_queue' | 'enable_scheduler' | 'disable_scheduler',
  queue_connection?: string,
  queue_name?: string
): Promise<any> {
  const res = await fetch(`${API_BASE}/api/v1/websites/laravel/runtime`, {
    method: 'POST',
    headers: authHeaders(true),
    body: JSON.stringify({ domain, action, queue_connection, queue_name }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Runtime control failed');
  return data;
}

export function getGitDeployStreamUrl(domain: string, deploymentId: number): string {
  const token = typeof window !== 'undefined' ? (localStorage.getItem('hz_token') || '') : '';
  const base = `${API_BASE}/api/v1/websites/git/stream?domain=${encodeURIComponent(domain)}&id=${deploymentId}`;
  return token ? `${base}&token=${encodeURIComponent(token)}` : base;
}
