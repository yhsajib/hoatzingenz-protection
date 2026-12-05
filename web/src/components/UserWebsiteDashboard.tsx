import React from 'react';
import {
  Activity,
  Cpu,
  Globe,
  HardDrive,
  Layers,
  Mail,
  RefreshCw,
  Shield,
  ArrowUpRight,
  Lock,
  BarChart3,
  Settings,
  Plus,
} from 'lucide-react';
import { MiniSparkline, WebsiteMiniMetrics } from './WebsiteResourceGraphs';

interface ScopedWebsite {
  id: number | string;
  domain_name: string;
  site_type?: string;
  php_version?: string;
  ssl_enabled?: boolean;
  status?: string;
}

interface UserWebsiteDashboardProps {
  websites: ScopedWebsite[];
  siteMetricsSummary: Record<string, WebsiteMiniMetrics>;
  stats: any;
  myAccess: any;
  loading: boolean;
  onRefresh: () => void;
  onOpenWebsitesTab: () => void;
  onOpenEmailTab: () => void;
  onManageSite: (site: any, initialTab?: 'overview' | 'metrics') => void;
  onCreateWebsite?: () => void;
}

function formatMB(mb: number): string {
  if (!Number.isFinite(mb) || mb <= 0) return '0 MB';
  if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`;
  return `${mb.toFixed(1)} MB`;
}

export const UserWebsiteDashboard: React.FC<UserWebsiteDashboardProps> = ({
  websites,
  siteMetricsSummary,
  stats,
  myAccess,
  loading,
  onRefresh,
  onOpenWebsitesTab,
  onOpenEmailTab,
  onManageSite,
  onCreateWebsite,
}) => {
  const statsSites: Record<string, WebsiteMiniMetrics> = stats?.site_resources?.sites || {};
  const mergedMetrics: Record<string, WebsiteMiniMetrics> = { ...statsSites, ...siteMetricsSummary };

  const activeCount = websites.filter((w) => (w.status || '').toLowerCase() === 'active').length;
  const activePct = websites.length > 0 ? Math.round((activeCount / websites.length) * 100) : 0;

  // Aggregate strictly across the user's assigned websites
  let totalCPU = 0;
  let totalRAMMB = 0;
  let totalDiskMB = 0;
  let totalProcs = 0;

  for (const w of websites) {
    const key = w.domain_name.toLowerCase();
    const m = mergedMetrics[key];
    if (m) {
      totalCPU += m.cpu_percent || 0;
      totalRAMMB += m.ram_mb || 0;
      totalDiskMB += m.disk_mb || 0;
      totalProcs += m.processes || 0;
    }
  }

  const mailEnabled = !!myAccess?.mail?.enabled;
  const mailDomains: string[] = myAccess?.mail?.domains || [];
  const totalMailboxes = typeof stats?.total_mailboxes === 'number' ? stats.total_mailboxes : 0;
  const maxMailboxes = myAccess?.mail?.max_mailboxes || 0;
  const roleLabel = (myAccess?.role || 'member').toUpperCase();
  const canCreateSites = !!myAccess?.can_create_sites && myAccess?.role !== 'viewer';
  const maxWebsites: number = myAccess?.max_websites || 0;
  const siteLimitReached = canCreateSites && maxWebsites > 0 && websites.length >= maxWebsites;

  return (
    <div className="space-y-6 animate-fade-in">
      {/* Header Banner */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-gradient-to-r from-slate-900/90 via-slate-900/80 to-slate-950 p-6 rounded-2xl border border-slate-800/80 shadow-2xl backdrop-blur-xl">
        <div>
          <div className="flex items-center gap-3 flex-wrap">
            <h2 className="text-2xl font-extrabold text-white flex items-center gap-3">
              <Globe className="w-7 h-7 text-cyan-400" />
              <span>My Websites &amp; Resource Dashboard</span>
            </h2>
            <span className="bg-cyan-500/10 text-cyan-300 text-xs font-mono font-bold px-3 py-1 rounded-full border border-cyan-500/30 flex items-center gap-1.5">
              <Shield className="w-3.5 h-3.5" />
              {roleLabel}
            </span>
          </div>
          <p className="text-sm text-slate-400 mt-1">
            Live CPU, RAM, disk, and process usage for your assigned websites only
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={onRefresh}
            className="bg-slate-800 hover:bg-slate-700 text-slate-200 font-semibold px-4 py-2 rounded-xl text-xs border border-slate-700 transition-all cursor-pointer flex items-center gap-2 shadow-sm"
          >
            <RefreshCw className={`w-4 h-4 text-cyan-400 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh Resources</span>
          </button>
          {canCreateSites && onCreateWebsite && (
            <button
              onClick={onCreateWebsite}
              disabled={siteLimitReached}
              title={siteLimitReached ? `Website limit reached (${websites.length}/${maxWebsites})` : 'Deploy a new website'}
              className="bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 disabled:opacity-50 disabled:cursor-not-allowed text-slate-950 font-bold px-4 py-2 rounded-xl text-xs transition-all shadow-lg shadow-cyan-500/25 flex items-center gap-2 cursor-pointer"
            >
              <Plus className="w-4 h-4" />
              <span>
                Deploy Website{maxWebsites > 0 ? ` (${websites.length}/${maxWebsites})` : ''}
              </span>
            </button>
          )}
        </div>
      </div>

      {/* KPI Metrics Cards Grid (Assigned Websites Only) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        {/* Metric 1: Assigned Websites */}
        <div className="bg-slate-900/80 border border-slate-800 p-5 rounded-2xl space-y-3 shadow-xl hover:border-slate-700/80 transition-all">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Assigned Websites</span>
            <div className="w-9 h-9 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
              <Globe className="w-4 h-4" />
            </div>
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-white">
              {websites.length}
              {canCreateSites && maxWebsites > 0 && (
                <span className="text-base font-mono text-slate-400"> / {maxWebsites}</span>
              )}
            </span>
            <span className="text-xs text-emerald-400 font-semibold">
              {websites.length > 0 ? `${activeCount} Active (${activePct}%)` : 'None assigned'}
            </span>
          </div>
          <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-xs text-slate-400">
            <span>Scoped to your account</span>
            <button
              onClick={onOpenWebsitesTab}
              className="text-cyan-400 hover:underline flex items-center gap-1 font-semibold cursor-pointer"
            >
              Open ↗
            </button>
          </div>
        </div>

        {/* Metric 2: Assigned Sites CPU */}
        <div className="bg-slate-900/80 border border-slate-800 p-5 rounded-2xl space-y-3 shadow-xl hover:border-slate-700/80 transition-all">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">My Sites CPU</span>
            <div className="w-9 h-9 rounded-xl bg-indigo-500/10 border border-indigo-500/30 flex items-center justify-center text-indigo-400">
              <Cpu className="w-4 h-4" />
            </div>
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-white">{totalCPU.toFixed(1)}%</span>
            <span className="text-xs text-indigo-400 font-mono">{totalProcs} {totalProcs === 1 ? 'proc' : 'procs'}</span>
          </div>
          <div className="w-full bg-slate-950 rounded-full h-2 overflow-hidden border border-slate-800">
            <div
              className="bg-gradient-to-r from-cyan-500 to-indigo-500 h-full rounded-full transition-all"
              style={{ width: `${Math.min(100, totalCPU)}%` }}
            />
          </div>
        </div>

        {/* Metric 3: Assigned Sites RAM */}
        <div className="bg-slate-900/80 border border-slate-800 p-5 rounded-2xl space-y-3 shadow-xl hover:border-slate-700/80 transition-all">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">My Sites RAM</span>
            <div className="w-9 h-9 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
              <Activity className="w-4 h-4" />
            </div>
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-white">{formatMB(totalRAMMB)}</span>
          </div>
          <div className="pt-2 border-t border-slate-800/80 text-xs text-slate-400">
            Active PHP-FPM / app worker memory
          </div>
        </div>

        {/* Metric 4: Assigned Sites Disk */}
        <div className="bg-slate-900/80 border border-slate-800 p-5 rounded-2xl space-y-3 shadow-xl hover:border-slate-700/80 transition-all">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">My Sites Disk</span>
            <div className="w-9 h-9 rounded-xl bg-amber-500/10 border border-amber-500/30 flex items-center justify-center text-amber-400">
              <HardDrive className="w-4 h-4" />
            </div>
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-white">{formatMB(totalDiskMB)}</span>
          </div>
          <div className="pt-2 border-t border-slate-800/80 text-xs text-slate-400">
            Combined website document roots
          </div>
        </div>
      </div>

      {/* Per-Website Resource Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-6 space-y-4 shadow-xl lg:col-span-2">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-lg font-bold text-white flex items-center gap-2.5">
              <BarChart3 className="w-5 h-5 text-cyan-400" />
              <span>Website Resource Utilization</span>
            </h3>
            <span className="text-xs text-slate-400 font-mono">Live (5s)</span>
          </div>

          {websites.length === 0 ? (
            <div className="py-10 text-center space-y-2">
              <Globe className="w-10 h-10 text-slate-600 mx-auto" />
              <p className="text-sm font-semibold text-slate-300">No websites assigned yet</p>
              <p className="text-xs text-slate-500 max-w-md mx-auto">
                Ask an administrator to assign one or more websites to your account from Team &amp; RBAC.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead className="text-slate-400 border-b border-slate-800 uppercase tracking-wider">
                  <tr>
                    <th className="py-2.5 pr-3">Website</th>
                    <th className="py-2.5 px-3">CPU</th>
                    <th className="py-2.5 px-3">RAM</th>
                    <th className="py-2.5 px-3">Disk</th>
                    <th className="py-2.5 px-3">Procs</th>
                    <th className="py-2.5 pl-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 text-slate-200">
                  {websites.map((site) => {
                    const m = mergedMetrics[site.domain_name.toLowerCase()];
                    const isActive = (site.status || '').toLowerCase() === 'active';
                    return (
                      <tr key={site.id} className="hover:bg-slate-800/30 transition-colors">
                        <td className="py-3 pr-3">
                          <div className="flex items-center gap-2">
                            <span className={`w-2 h-2 rounded-full ${isActive ? 'bg-emerald-400' : 'bg-amber-400'}`} />
                            <div>
                              <div className="font-bold text-white flex items-center gap-1.5">
                                {site.domain_name}
                                {site.ssl_enabled && <Lock className="w-3 h-3 text-emerald-400" />}
                              </div>
                              <div className="text-[10px] text-slate-500">
                                {site.site_type || 'web'}{site.php_version ? ` • PHP ${site.php_version}` : ''}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="py-3 px-3">
                          <div className="flex items-center gap-2">
                            <span className="text-cyan-300 font-bold">{(m?.cpu_percent || 0).toFixed(1)}%</span>
                            {m?.cpu_spark && m.cpu_spark.length > 1 && (
                              <MiniSparkline values={m.cpu_spark} color="#22d3ee" width={48} height={18} />
                            )}
                          </div>
                        </td>
                        <td className="py-3 px-3">
                          <div className="flex items-center gap-2">
                            <span className="text-emerald-300 font-bold">{formatMB(m?.ram_mb || 0)}</span>
                            {m?.ram_spark && m.ram_spark.length > 1 && (
                              <MiniSparkline values={m.ram_spark} color="#34d399" width={48} height={18} />
                            )}
                          </div>
                        </td>
                        <td className="py-3 px-3 text-amber-300 font-bold">{formatMB(m?.disk_mb || 0)}</td>
                        <td className="py-3 px-3 text-slate-300">{m?.processes || 0}</td>
                        <td className="py-3 pl-3 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              onClick={() => onManageSite(site, 'metrics')}
                              className="px-2.5 py-1 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 text-[11px] font-sans font-semibold cursor-pointer"
                            >
                              Graphs
                            </button>
                            <button
                              onClick={() => onManageSite(site, 'overview')}
                              className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-[11px] font-sans font-semibold cursor-pointer flex items-center gap-1"
                            >
                              <Settings className="w-3 h-3" /> Manage
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Right Column: Assigned Stacks + Email Access */}
        <div className="space-y-6">
          <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-6 space-y-4 shadow-xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-base font-bold text-white flex items-center gap-2">
                <Layers className="w-5 h-5 text-indigo-400" />
                <span>My Web Stacks</span>
              </h3>
              <span className="text-xs text-slate-400">{websites.length} total</span>
            </div>

            <div className="space-y-3 text-xs">
              {[
                { name: 'WordPress', type: 'wordpress', color: 'bg-cyan-500', count: websites.filter((s) => s.site_type === 'wordpress').length },
                { name: 'Laravel', type: 'laravel', color: 'bg-rose-500', count: websites.filter((s) => s.site_type === 'laravel').length },
                { name: 'Node.js', type: 'nodejs', color: 'bg-emerald-500', count: websites.filter((s) => s.site_type === 'nodejs').length },
                { name: 'Python', type: 'python', color: 'bg-amber-500', count: websites.filter((s) => s.site_type === 'python').length },
                { name: 'Static / Other', type: 'static', color: 'bg-indigo-500', count: websites.filter((s) => !['wordpress', 'laravel', 'nodejs', 'python'].includes(s.site_type || '')).length },
              ].map((st) => (
                <div key={st.type} className="space-y-1">
                  <div className="flex items-center justify-between font-semibold">
                    <span className="text-slate-300">{st.name}</span>
                    <span className="text-slate-400 font-mono">{st.count}</span>
                  </div>
                  <div className="w-full bg-slate-950 rounded-full h-1.5 overflow-hidden border border-slate-800">
                    <div
                      className={`${st.color} h-full rounded-full transition-all`}
                      style={{ width: `${(st.count / (websites.length || 1)) * 100}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>

            <div className="pt-3 border-t border-slate-800">
              <button
                onClick={onOpenWebsitesTab}
                className="w-full bg-slate-800 hover:bg-slate-700 text-cyan-400 font-bold py-2 rounded-xl text-xs transition-all cursor-pointer border border-slate-700 flex items-center justify-center gap-1.5"
              >
                <span>Open My Websites</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {mailEnabled && (
            <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-6 space-y-3 shadow-xl">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <h3 className="text-base font-bold text-white flex items-center gap-2">
                  <Mail className="w-5 h-5 text-purple-400" />
                  <span>Email Quota</span>
                </h3>
                <span className="text-xs font-mono text-purple-300">
                  {totalMailboxes} / {maxMailboxes > 0 ? maxMailboxes : '∞'} boxes
                </span>
              </div>
              <div className="text-xs text-slate-400 space-y-1.5">
                <div>
                  Domains:{' '}
                  <span className="text-slate-200 font-mono">
                    {mailDomains.length > 0 ? mailDomains.join(', ') : 'None'}
                  </span>
                </div>
                {myAccess?.mail?.max_quota_mb > 0 && (
                  <div>
                    Max per mailbox: <span className="text-slate-200 font-mono">{formatMB(myAccess.mail.max_quota_mb)}</span>
                  </div>
                )}
                {myAccess?.mail?.max_total_quota_mb > 0 && (
                  <div>
                    Max total storage: <span className="text-slate-200 font-mono">{formatMB(myAccess.mail.max_total_quota_mb)}</span>
                  </div>
                )}
              </div>
              <button
                onClick={onOpenEmailTab}
                className="w-full bg-slate-800 hover:bg-slate-700 text-purple-300 font-bold py-2 rounded-xl text-xs transition-all cursor-pointer border border-slate-700 flex items-center justify-center gap-1.5"
              >
                <span>Manage Mailboxes</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
