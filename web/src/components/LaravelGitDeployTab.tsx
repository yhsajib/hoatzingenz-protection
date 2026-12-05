import React, { useEffect, useRef, useState } from 'react';
import {
  GitBranch,
  Rocket,
  Key,
  Copy,
  Check,
  RefreshCw,
  Terminal,
  Webhook,
  History,
  RotateCcw,
  FileCode,
  Play,
  Square,
  Clock,
  ShieldAlert,
  Wrench,
  Save,
  CheckCircle2,
  XCircle,
  Loader2,
  Layers,
  Sparkles,
} from 'lucide-react';
import {
  GitDeploymentConfig,
  GitDeploymentRecord,
  LaravelRelease,
  LaravelRuntimeStatus,
} from '../types';
import {
  fetchWebsiteGitConfig,
  saveWebsiteGitConfig,
  generateWebsiteGitDeployKey,
  triggerWebsiteGitDeploy,
  fetchWebsiteGitDeployments,
  fetchWebsiteGitReleases,
  rollbackWebsiteGitRelease,
  fetchLaravelEnv,
  saveLaravelEnv,
  runLaravelArtisanAction,
  fetchLaravelRuntimeStatus,
  controlLaravelRuntime,
  getGitDeployStreamUrl,
} from '../services/api';

interface LaravelGitDeployTabProps {
  domain: string;
  siteType: string;
  readOnly?: boolean;
  showToast: (msg: string) => void;
}

type SubSection = 'repo' | 'webhooks' | 'history' | 'runtime';

export const LaravelGitDeployTab: React.FC<LaravelGitDeployTabProps> = ({
  domain,
  siteType,
  readOnly = false,
  showToast,
}) => {
  const [section, setSection] = useState<SubSection>('repo');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [deploying, setDeploying] = useState(false);
  const [generatingKey, setGeneratingKey] = useState(false);

  const [configured, setConfigured] = useState(false);
  const [defaultScript, setDefaultScript] = useState('');
  const [config, setConfig] = useState<GitDeploymentConfig>({
    domain_name: domain,
    repo_url: '',
    branch: 'main',
    subdirectory: '',
    auth_type: 'public',
    access_token: '',
    has_access_token: false,
    ssh_public_key: '',
    zero_downtime: false,
    keep_releases: 5,
    auto_deploy: false,
    webhook_secret: '',
    webhook_url: '',
    run_migrations: true,
    run_npm_build: false,
    run_optimize: true,
    deploy_script: '',
    queue_connection: 'database',
    queue_name: 'default',
  });
  const [tokenInput, setTokenInput] = useState('');

  // Deployments & Releases
  const [history, setHistory] = useState<GitDeploymentRecord[]>([]);
  const [releases, setReleases] = useState<LaravelRelease[]>([]);
  const [rollingBackId, setRollingBackId] = useState<string | null>(null);

  // Live SSE console
  const [activeStreamId, setActiveStreamId] = useState<number | null>(null);
  const [streamStatus, setStreamStatus] = useState<string>('');
  const [streamLines, setStreamLines] = useState<string[]>([]);
  const logEndRef = useRef<HTMLDivElement | null>(null);
  const eventSourceRef = useRef<EventSource | null>(null);

  // Runtime & .env
  const [runtime, setRuntime] = useState<LaravelRuntimeStatus | null>(null);
  const [envContent, setEnvContent] = useState('');
  const [envPath, setEnvPath] = useState('');
  const [envRecache, setEnvRecache] = useState(true);
  const [savingEnv, setSavingEnv] = useState(false);
  const [artisanBusy, setArtisanBusy] = useState<string | null>(null);
  const [artisanOutput, setArtisanOutput] = useState('');
  const [runtimeBusy, setRuntimeBusy] = useState(false);

  // Copy feedback
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copyText = (text: string, label: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedKey(label);
    showToast(`${label} copied to clipboard`);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  const loadAll = async () => {
    setLoading(true);
    try {
      const [gitRes, histRes, relRes] = await Promise.all([
        fetchWebsiteGitConfig(domain),
        fetchWebsiteGitDeployments(domain, 25).catch(() => []),
        fetchWebsiteGitReleases(domain).catch(() => []),
      ]);
      setConfigured(gitRes.configured);
      setDefaultScript(gitRes.default_script || '');
      if (gitRes.config) {
        setConfig((prev) => ({ ...prev, ...gitRes.config }));
      }
      setHistory(histRes);
      setReleases(relRes);

      // Load runtime & .env in background
      fetchLaravelRuntimeStatus(domain).then(setRuntime).catch(() => {});
      fetchLaravelEnv(domain)
        .then((res) => {
          setEnvContent(res.content || '');
          setEnvPath(res.env_path || '');
        })
        .catch(() => {});
    } catch (err: any) {
      showToast(err.message || 'Failed to load Git deploy settings');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
    return () => {
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }
    };
  }, [domain]);

  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [streamLines]);

  const openLogStream = (deploymentId: number) => {
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }
    setActiveStreamId(deploymentId);
    setStreamStatus('running');
    setStreamLines([]);

    const url = getGitDeployStreamUrl(domain, deploymentId);
    const es = new EventSource(url);
    eventSourceRef.current = es;

    es.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data);
        if (data.line) {
          setStreamLines((prev) => [...prev, data.line]);
        }
        if (data.status) {
          setStreamStatus(data.status);
        }
        if (data.done) {
          es.close();
          eventSourceRef.current = null;
          setDeploying(false);
          loadAll();
        }
      } catch {
        // ignore malformed heartbeat
      }
    };

    es.onerror = () => {
      es.close();
      eventSourceRef.current = null;
      setDeploying(false);
      loadAll();
    };
  };

  const handleSaveConfig = async (regenerateSecret = false) => {
    if (readOnly) return;
    setSaving(true);
    try {
      const payload: any = {
        ...config,
        domain_name: domain,
        regenerate_secret: regenerateSecret,
      };
      if (tokenInput.trim()) {
        payload.access_token = tokenInput.trim();
      }
      const res = await saveWebsiteGitConfig(payload);
      if (res.config) {
        setConfig((prev) => ({ ...prev, ...res.config }));
        setConfigured(Boolean(res.config.repo_url));
      }
      setTokenInput('');
      showToast(regenerateSecret ? 'Webhook secret regenerated' : 'Git deployment configuration saved');
    } catch (err: any) {
      showToast(err.message || 'Failed to save Git config');
    } finally {
      setSaving(false);
    }
  };

  const handleGenerateDeployKey = async () => {
    if (readOnly) return;
    setGeneratingKey(true);
    try {
      const res = await generateWebsiteGitDeployKey(domain);
      if (res.config) {
        setConfig((prev) => ({ ...prev, ...res.config, auth_type: 'ssh' }));
      }
      showToast('Ed25519 SSH Deploy Key generated — add the public key to your repository');
    } catch (err: any) {
      showToast(err.message || 'Failed to generate deploy key');
    } finally {
      setGeneratingKey(false);
    }
  };

  const handleDeployNow = async () => {
    if (readOnly) return;
    if (!config.repo_url.trim()) {
      showToast('Please enter and save a Git Repository URL first');
      return;
    }
    setDeploying(true);
    try {
      // Save latest settings before deploying
      await saveWebsiteGitConfig({
        ...config,
        domain_name: domain,
        ...(tokenInput.trim() ? { access_token: tokenInput.trim() } : {}),
      });
      setTokenInput('');
      const res = await triggerWebsiteGitDeploy(domain, config.branch);
      const depId = res.deployment?.id;
      showToast(`Deployment #${depId} started for ${domain}`);
      if (depId) {
        openLogStream(depId);
      }
    } catch (err: any) {
      setDeploying(false);
      showToast(err.message || 'Failed to trigger deployment');
    }
  };

  const handleRollback = async (releaseId: string) => {
    if (readOnly) return;
    if (!confirm(`Roll back ${domain} to release ${releaseId}?`)) return;
    setRollingBackId(releaseId);
    try {
      await rollbackWebsiteGitRelease(domain, releaseId);
      showToast(`Rolled back ${domain} to release ${releaseId}`);
      await loadAll();
    } catch (err: any) {
      showToast(err.message || 'Rollback failed');
    } finally {
      setRollingBackId(null);
    }
  };

  const handleSaveEnv = async () => {
    if (readOnly) return;
    setSavingEnv(true);
    try {
      const res = await saveLaravelEnv(domain, envContent, envRecache);
      showToast(res.message || '.env saved successfully');
    } catch (err: any) {
      showToast(err.message || 'Failed to save .env');
    } finally {
      setSavingEnv(false);
    }
  };

  const handleArtisanAction = async (action: string, label: string) => {
    if (readOnly) return;
    setArtisanBusy(action);
    try {
      const res = await runLaravelArtisanAction(domain, action);
      setArtisanOutput(res.output || `${label} completed.`);
      showToast(`${label} completed`);
      fetchLaravelRuntimeStatus(domain).then(setRuntime).catch(() => {});
    } catch (err: any) {
      setArtisanOutput(err.message || `${label} failed`);
      showToast(err.message || `${label} failed`);
    } finally {
      setArtisanBusy(null);
    }
  };

  const handleRuntimeControl = async (
    action: 'start_queue' | 'stop_queue' | 'restart_queue' | 'enable_scheduler' | 'disable_scheduler'
  ) => {
    if (readOnly) return;
    setRuntimeBusy(true);
    try {
      await controlLaravelRuntime(domain, action, config.queue_connection, config.queue_name);
      showToast(`Runtime action "${action.replace('_', ' ')}" applied`);
      const st = await fetchLaravelRuntimeStatus(domain);
      setRuntime(st);
    } catch (err: any) {
      showToast(err.message || 'Runtime control failed');
    } finally {
      setRuntimeBusy(false);
    }
  };

  const statusBadge = (status?: string) => {
    switch (status) {
      case 'success':
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
            <CheckCircle2 className="w-3 h-3" /> SUCCESS
          </span>
        );
      case 'running':
      case 'queued':
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-cyan-500/15 text-cyan-400 border border-cyan-500/30">
            <Loader2 className="w-3 h-3 animate-spin" /> DEPLOYING
          </span>
        );
      case 'failed':
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-rose-500/15 text-rose-400 border border-rose-500/30">
            <XCircle className="w-3 h-3" /> FAILED
          </span>
        );
      case 'rolled_back':
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-amber-500/15 text-amber-400 border border-amber-500/30">
            <RotateCcw className="w-3 h-3" /> ROLLED BACK
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-slate-800 text-slate-400 border border-slate-700">
            NOT DEPLOYED
          </span>
        );
    }
  };

  if (loading) {
    return (
      <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-10 flex items-center justify-center gap-3 text-slate-400 text-xs font-mono">
        <Loader2 className="w-4 h-4 animate-spin text-cyan-400" />
        Loading Git-to-Laravel deployment engine for {domain}...
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* Top Status & Quick Deploy Header */}
      <div className="bg-slate-900/80 border border-slate-800 p-5 rounded-2xl flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="p-1.5 rounded-lg bg-rose-500/15 text-rose-400 border border-rose-500/30">
              <GitBranch className="w-4 h-4" />
            </span>
            <h3 className="text-base font-bold text-white">Git-to-Laravel Direct Hosting</h3>
            {statusBadge(config.last_deploy_status)}
            {config.zero_downtime && (
              <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-indigo-500/15 text-indigo-300 border border-indigo-500/30">
                ZERO-DOWNTIME
              </span>
            )}
            {runtime?.maintenance_mode && (
              <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-amber-500/15 text-amber-400 border border-amber-500/30">
                MAINTENANCE MODE
              </span>
            )}
          </div>
          <div className="text-xs font-mono text-slate-400 flex flex-wrap items-center gap-x-4 gap-y-1">
            <span>
              Repo:{' '}
              <span className="text-slate-200">
                {configured && config.repo_url ? config.repo_url : 'Not connected yet'}
              </span>
            </span>
            <span>
              Branch: <span className="text-cyan-400">{config.branch || 'main'}</span>
            </span>
            {config.last_commit_hash && (
              <span>
                Commit: <span className="text-emerald-400">{config.last_commit_hash}</span>
                {config.last_commit_msg ? ` — ${config.last_commit_msg}` : ''}
              </span>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!readOnly && (
            <button
              onClick={handleDeployNow}
              disabled={deploying || !config.repo_url.trim()}
              className="bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-bold text-xs px-4 py-2.5 rounded-xl shadow-lg shadow-cyan-500/20 flex items-center gap-2 cursor-pointer transition-all"
            >
              {deploying ? <Loader2 className="w-4 h-4 animate-spin" /> : <Rocket className="w-4 h-4" />}
              <span>{deploying ? 'Deploying...' : 'Deploy Now'}</span>
            </button>
          )}
          <button
            onClick={loadAll}
            className="bg-slate-800 hover:bg-slate-700 text-slate-200 font-bold text-xs px-3 py-2.5 rounded-xl border border-slate-700 flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>
      </div>

      {/* Live SSE Deployment Console */}
      {activeStreamId !== null && (
        <div className="bg-slate-950 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
          <div className="px-4 py-2.5 bg-slate-900 border-b border-slate-800 flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-200">
              <Terminal className="w-4 h-4 text-cyan-400" />
              <span>Live Deployment Console — Run #{activeStreamId}</span>
              {statusBadge(streamStatus)}
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => copyText(streamLines.join('\n'), 'Deploy Logs')}
                className="text-[11px] font-mono text-slate-400 hover:text-cyan-400 flex items-center gap-1 cursor-pointer"
              >
                <Copy className="w-3.5 h-3.5" /> Copy
              </button>
              <button
                onClick={() => setActiveStreamId(null)}
                className="text-[11px] font-mono text-slate-500 hover:text-slate-300 cursor-pointer px-1.5"
              >
                ✕ Close
              </button>
            </div>
          </div>
          <div className="p-4 max-h-72 overflow-y-auto font-mono text-[11px] leading-relaxed text-slate-300 space-y-0.5">
            {streamLines.length === 0 ? (
              <div className="text-slate-500 italic">Waiting for build output...</div>
            ) : (
              streamLines.map((line, i) => (
                <div
                  key={i}
                  className={
                    line.includes('ERROR:') || line.includes('FAILED')
                      ? 'text-rose-400 font-bold'
                      : line.includes('completed successfully')
                      ? 'text-emerald-400 font-bold'
                      : 'text-slate-300'
                  }
                >
                  {line}
                </div>
              ))
            )}
            <div ref={logEndRef} />
          </div>
        </div>
      )}

      {/* Section Switcher */}
      <div className="flex flex-wrap gap-2">
        {[
          { id: 'repo' as SubSection, label: 'Repository & Pipeline', icon: GitBranch },
          { id: 'webhooks' as SubSection, label: 'Auto-Deploy Webhooks', icon: Webhook },
          { id: 'history' as SubSection, label: `Deployments & Rollback (${history.length})`, icon: History },
          { id: 'runtime' as SubSection, label: 'Laravel Runtime & .env', icon: Wrench },
        ].map((item) => {
          const Icon = item.icon;
          const active = section === item.id;
          return (
            <button
              key={item.id}
              onClick={() => setSection(item.id)}
              className={`px-3.5 py-2 rounded-xl text-xs font-bold flex items-center gap-2 cursor-pointer transition-all ${
                active
                  ? 'bg-cyan-500/15 text-cyan-400 border border-cyan-500/30'
                  : 'bg-slate-900/60 text-slate-400 border border-slate-800 hover:text-slate-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {item.label}
            </button>
          );
        })}
      </div>

      {/* SECTION 1: REPOSITORY & BUILD PIPELINE */}
      {section === 'repo' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {/* Left: Git Repo & Auth */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-5 space-y-4">
            <h4 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <GitBranch className="w-4 h-4 text-cyan-400" /> Git Repository & Authentication
            </h4>

            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Repository URL (HTTPS or SSH)</label>
                <input
                  type="text"
                  disabled={readOnly}
                  placeholder="https://github.com/username/laravel-app.git or git@github.com:user/repo.git"
                  value={config.repo_url}
                  onChange={(e) => setConfig({ ...config, repo_url: e.target.value })}
                  className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500 rounded-xl px-3 py-2 font-mono text-white outline-none"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1">Branch</label>
                  <input
                    type="text"
                    disabled={readOnly}
                    placeholder="main"
                    value={config.branch}
                    onChange={(e) => setConfig({ ...config, branch: e.target.value })}
                    className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500 rounded-xl px-3 py-2 font-mono text-cyan-400 outline-none"
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Subdirectory (Monorepo, optional)</label>
                  <input
                    type="text"
                    disabled={readOnly}
                    placeholder="e.g. backend"
                    value={config.subdirectory || ''}
                    onChange={(e) => setConfig({ ...config, subdirectory: e.target.value })}
                    className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500 rounded-xl px-3 py-2 font-mono text-white outline-none"
                  />
                </div>
              </div>

              <div>
                <label className="block text-slate-400 mb-1.5">Authentication Mode</label>
                <div className="grid grid-cols-3 gap-2">
                  {[
                    { id: 'public', label: 'Public Repo' },
                    { id: 'ssh', label: 'SSH Deploy Key' },
                    { id: 'token', label: 'HTTPS Token (PAT)' },
                  ].map((m) => (
                    <button
                      key={m.id}
                      type="button"
                      disabled={readOnly}
                      onClick={() => setConfig({ ...config, auth_type: m.id as any })}
                      className={`py-2 px-2 rounded-xl text-[11px] font-bold border cursor-pointer transition-all ${
                        config.auth_type === m.id
                          ? 'bg-cyan-500/15 text-cyan-400 border-cyan-500/40'
                          : 'bg-slate-950 text-slate-400 border-slate-800 hover:text-slate-200'
                      }`}
                    >
                      {m.label}
                    </button>
                  ))}
                </div>
              </div>

              {config.auth_type === 'ssh' && (
                <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-bold text-slate-300 flex items-center gap-1.5">
                      <Key className="w-3.5 h-3.5 text-amber-400" /> Per-Site Ed25519 Deploy Key
                    </span>
                    {!readOnly && (
                      <button
                        type="button"
                        onClick={handleGenerateDeployKey}
                        disabled={generatingKey}
                        className="text-[11px] font-bold text-cyan-400 hover:text-cyan-300 cursor-pointer flex items-center gap-1"
                      >
                        {generatingKey ? <Loader2 className="w-3 h-3 animate-spin" /> : <Key className="w-3 h-3" />}
                        {config.ssh_public_key ? 'Regenerate Key' : 'Generate Key'}
                      </button>
                    )}
                  </div>
                  {config.ssh_public_key ? (
                    <div className="space-y-1.5">
                      <textarea
                        readOnly
                        rows={3}
                        value={config.ssh_public_key}
                        className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2 font-mono text-[10px] text-emerald-400 outline-none"
                      />
                      <button
                        type="button"
                        onClick={() => copyText(config.ssh_public_key || '', 'SSH Public Key')}
                        className="text-[11px] text-cyan-400 hover:text-cyan-300 font-bold flex items-center gap-1 cursor-pointer"
                      >
                        {copiedKey === 'SSH Public Key' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                        Copy Public Key (add to GitHub/GitLab Deploy Keys)
                      </button>
                    </div>
                  ) : (
                    <p className="text-[11px] text-slate-500">
                      Click "Generate Key" to create a dedicated SSH deploy keypair for this site.
                    </p>
                  )}
                </div>
              )}

              {config.auth_type === 'token' && (
                <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 space-y-2">
                  <label className="block text-[11px] text-slate-300 font-bold">
                    Personal Access Token (GitHub / GitLab / Bitbucket)
                  </label>
                  <input
                    type="password"
                    disabled={readOnly}
                    placeholder={
                      config.has_access_token
                        ? '•••••••••••••••• (Token stored securely — enter new token to replace)'
                        : 'ghp_xxxxxxxxxxxx or glpat-xxxxxxxxxxxx'
                    }
                    value={tokenInput}
                    onChange={(e) => setTokenInput(e.target.value)}
                    className="w-full bg-slate-900 border border-slate-800 focus:border-cyan-500 rounded-lg px-3 py-1.5 font-mono text-xs text-white outline-none"
                  />
                  <p className="text-[10px] text-slate-500">
                    Injected via ephemeral GIT_ASKPASS during clone/fetch — never saved to .git/config or logs.
                  </p>
                </div>
              )}

              {/* Pipeline Toggles */}
              <div className="pt-2 border-t border-slate-800 space-y-2.5">
                <div className="text-[11px] font-bold text-slate-300 uppercase tracking-wider">
                  Build & Release Options
                </div>
                <label className="flex items-center justify-between bg-slate-950 p-2.5 rounded-xl border border-slate-800 cursor-pointer">
                  <div>
                    <div className="text-xs font-bold text-white flex items-center gap-1.5">
                      <Layers className="w-3.5 h-3.5 text-indigo-400" /> Zero-Downtime Atomic Releases
                    </div>
                    <div className="text-[10px] text-slate-500">
                      Uses releases/&lt;timestamp&gt;, shared/.env, shared/storage & atomic current symlink + 1-click rollback
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    disabled={readOnly}
                    checked={config.zero_downtime}
                    onChange={(e) => setConfig({ ...config, zero_downtime: e.target.checked })}
                    className="accent-cyan-500 w-4 h-4"
                  />
                </label>

                {config.zero_downtime && (
                  <div className="flex items-center justify-between bg-slate-950 px-3 py-2 rounded-xl border border-slate-800">
                    <span className="text-xs text-slate-400">Keep last N releases</span>
                    <input
                      type="number"
                      min={2}
                      max={20}
                      disabled={readOnly}
                      value={config.keep_releases || 5}
                      onChange={(e) => setConfig({ ...config, keep_releases: Number(e.target.value) || 5 })}
                      className="w-16 bg-slate-900 border border-slate-700 rounded-lg px-2 py-1 text-center font-mono text-white"
                    />
                  </div>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <label className="flex items-center gap-2 bg-slate-950 p-2.5 rounded-xl border border-slate-800 cursor-pointer">
                    <input
                      type="checkbox"
                      disabled={readOnly}
                      checked={config.run_migrations}
                      onChange={(e) => setConfig({ ...config, run_migrations: e.target.checked })}
                      className="accent-cyan-500"
                    />
                    <span className="text-[11px] font-bold text-slate-300">Auto Migrate</span>
                  </label>
                  <label className="flex items-center gap-2 bg-slate-950 p-2.5 rounded-xl border border-slate-800 cursor-pointer">
                    <input
                      type="checkbox"
                      disabled={readOnly}
                      checked={config.run_npm_build}
                      onChange={(e) => setConfig({ ...config, run_npm_build: e.target.checked })}
                      className="accent-cyan-500"
                    />
                    <span className="text-[11px] font-bold text-slate-300">NPM / Vite Build</span>
                  </label>
                  <label className="flex items-center gap-2 bg-slate-950 p-2.5 rounded-xl border border-slate-800 cursor-pointer">
                    <input
                      type="checkbox"
                      disabled={readOnly}
                      checked={config.run_optimize}
                      onChange={(e) => setConfig({ ...config, run_optimize: e.target.checked })}
                      className="accent-cyan-500"
                    />
                    <span className="text-[11px] font-bold text-slate-300">Artisan Optimize</span>
                  </label>
                </div>
              </div>

              {!readOnly && (
                <button
                  onClick={() => handleSaveConfig(false)}
                  disabled={saving}
                  className="w-full bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 font-bold text-xs py-2.5 rounded-xl flex items-center justify-center gap-2 cursor-pointer"
                >
                  {saving ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}
                  Save Git & Pipeline Configuration
                </button>
              )}
            </div>
          </div>

          {/* Right: Custom Deploy Script */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-5 flex flex-col space-y-3">
            <div className="flex items-center justify-between">
              <h4 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
                <FileCode className="w-4 h-4 text-cyan-400" /> Custom Deploy Script (Optional)
              </h4>
              {!readOnly && (
                <button
                  type="button"
                  onClick={() => setConfig({ ...config, deploy_script: defaultScript })}
                  className="text-[11px] font-bold text-cyan-400 hover:text-cyan-300 cursor-pointer"
                >
                  Load Default Laravel Script
                </button>
              )}
            </div>
            <p className="text-[11px] text-slate-400">
              Leave blank to use the built-in Laravel pipeline (Composer, optional NPM/Vite, storage:link, migrate, optimize, PHP-FPM reload). Or customize your exact bash script below:
            </p>
            <textarea
              disabled={readOnly}
              rows={15}
              placeholder={defaultScript || '# Leave blank for automatic Laravel build pipeline'}
              value={config.deploy_script || ''}
              onChange={(e) => setConfig({ ...config, deploy_script: e.target.value })}
              className="flex-1 w-full bg-slate-950 border border-slate-800 focus:border-cyan-500 rounded-xl p-3 font-mono text-[11px] text-cyan-300 outline-none resize-none"
            />
            <div className="text-[10px] font-mono text-slate-500 bg-slate-950 p-2.5 rounded-xl border border-slate-800/80 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>
                Kernel FIM Deploy Window is automatically activated during every deployment so file changes from Composer/Git do not trigger false security alerts.
              </span>
            </div>
          </div>
        </div>
      )}

      {/* SECTION 2: WEBHOOKS & AUTO-DEPLOY */}
      {section === 'webhooks' && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h4 className="text-sm font-bold text-white flex items-center gap-2">
                <Webhook className="w-4 h-4 text-cyan-400" /> Push-to-Deploy Webhooks (GitHub / GitLab / Bitbucket)
              </h4>
              <p className="text-xs text-slate-400 mt-0.5">
                Automatically deploy whenever code is pushed to <span className="font-mono text-cyan-400">{config.branch || 'main'}</span>.
              </p>
            </div>
            <label className="flex items-center gap-2.5 bg-slate-950 px-3.5 py-2 rounded-xl border border-slate-800 cursor-pointer">
              <span className="text-xs font-bold text-slate-200">Enable Auto-Deploy</span>
              <input
                type="checkbox"
                disabled={readOnly}
                checked={config.auto_deploy}
                onChange={(e) => setConfig({ ...config, auto_deploy: e.target.checked })}
                className="accent-cyan-500 w-4 h-4"
              />
            </label>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
            <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-1.5">
              <div className="text-[10px] text-slate-500 uppercase">Payload URL (POST)</div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-cyan-400 truncate">{config.webhook_url || `/api/v1/webhooks/git/${domain}`}</span>
                <button
                  onClick={() => copyText(config.webhook_url || `/api/v1/webhooks/git/${domain}`, 'Webhook URL')}
                  className="text-slate-400 hover:text-cyan-400 shrink-0 cursor-pointer"
                >
                  <Copy className="w-4 h-4" />
                </button>
              </div>
            </div>

            <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-[10px] text-slate-500 uppercase">Webhook Secret (HMAC-SHA256)</span>
                {!readOnly && (
                  <button
                    onClick={() => handleSaveConfig(true)}
                    className="text-[10px] text-amber-400 hover:text-amber-300 font-bold cursor-pointer"
                  >
                    ↻ Regenerate
                  </button>
                )}
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-amber-400 truncate">{config.webhook_secret || 'Save config to generate secret'}</span>
                {config.webhook_secret && (
                  <button
                    onClick={() => copyText(config.webhook_secret || '', 'Webhook Secret')}
                    className="text-slate-400 hover:text-cyan-400 shrink-0 cursor-pointer"
                  >
                    <Copy className="w-4 h-4" />
                  </button>
                )}
              </div>
            </div>
          </div>

          <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 text-xs text-slate-400 space-y-1.5">
            <div className="font-bold text-slate-200">Quick Setup Guide:</div>
            <ul className="list-disc list-inside space-y-1">
              <li>
                <strong className="text-slate-300">GitHub:</strong> Repo Settings → Webhooks → Add webhook → Content type: <code className="text-cyan-400">application/json</code> → Paste Payload URL & Secret (verified via <code className="text-cyan-400">X-Hub-Signature-256</code>).
              </li>
              <li>
                <strong className="text-slate-300">GitLab:</strong> Settings → Webhooks → Paste URL & Secret Token (verified via <code className="text-cyan-400">X-Gitlab-Token</code>) → Trigger: Push events.
              </li>
            </ul>
          </div>

          {!readOnly && (
            <button
              onClick={() => handleSaveConfig(false)}
              disabled={saving}
              className="bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs px-5 py-2.5 rounded-xl flex items-center gap-2 cursor-pointer"
            >
              {saving ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}
              Save Webhook Settings
            </button>
          )}
        </div>
      )}

      {/* SECTION 3: DEPLOYMENT HISTORY & ZERO-DOWNTIME ROLLBACK */}
      {section === 'history' && (
        <div className="space-y-5">
          {/* Zero-Downtime Releases */}
          {releases.length > 0 && (
            <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-5 space-y-3">
              <h4 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
                <Layers className="w-4 h-4 text-indigo-400" /> Atomic Releases & 1-Click Rollback
              </h4>
              <div className="divide-y divide-slate-800">
                {releases.map((rel) => (
                  <div key={rel.release_id} className="py-2.5 flex items-center justify-between gap-3 text-xs font-mono">
                    <div className="flex items-center gap-3">
                      <span className="text-white font-bold">{rel.release_id}</span>
                      {rel.commit_hash && <span className="text-cyan-400">{rel.commit_hash}</span>}
                      {rel.is_current && (
                        <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                          ACTIVE
                        </span>
                      )}
                    </div>
                    {!rel.is_current && !readOnly && (
                      <button
                        onClick={() => handleRollback(rel.release_id)}
                        disabled={rollingBackId === rel.release_id}
                        className="bg-amber-500/15 hover:bg-amber-500/25 text-amber-400 border border-amber-500/30 font-bold text-[11px] px-3 py-1 rounded-lg flex items-center gap-1.5 cursor-pointer"
                      >
                        {rollingBackId === rel.release_id ? (
                          <Loader2 className="w-3 h-3 animate-spin" />
                        ) : (
                          <RotateCcw className="w-3 h-3" />
                        )}
                        Rollback
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Deployment History */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-5 space-y-3">
            <h4 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <History className="w-4 h-4 text-cyan-400" /> Deployment History
            </h4>
            {history.length === 0 ? (
              <div className="text-xs text-slate-500 py-6 text-center font-mono">
                No deployments yet. Configure your Git repo and click "Deploy Now".
              </div>
            ) : (
              <div className="space-y-2">
                {history.map((rec) => (
                  <div
                    key={rec.id}
                    className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                  >
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="font-mono font-bold text-white">#{rec.id}</span>
                        {statusBadge(rec.status)}
                        <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-800">
                          {rec.trigger}
                        </span>
                        <span className="font-mono text-cyan-400">{rec.branch}</span>
                        {rec.commit_hash && (
                          <span className="font-mono text-emerald-400">{rec.commit_hash}</span>
                        )}
                      </div>
                      <div className="text-xs text-slate-300">
                        {rec.commit_message || 'Deployment run'}
                        {rec.author ? <span className="text-slate-500"> · by {rec.author}</span> : null}
                      </div>
                      <div className="text-[10px] font-mono text-slate-500">
                        Started: {new Date(rec.started_at).toLocaleString()} · Duration:{' '}
                        {rec.duration_ms ? `${(rec.duration_ms / 1000).toFixed(1)}s` : '—'}
                        {rec.release_id ? ` · Release: ${rec.release_id}` : ''}
                      </div>
                    </div>
                    <button
                      onClick={() => openLogStream(rec.id)}
                      className="bg-slate-900 hover:bg-slate-800 text-cyan-400 border border-slate-700 font-bold text-xs px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer shrink-0"
                    >
                      <Terminal className="w-3.5 h-3.5" /> View Logs
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* SECTION 4: LARAVEL RUNTIME & .ENV EDITOR */}
      {section === 'runtime' && (
        <div className="space-y-5">
          {/* Quick Artisan Actions */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-5 space-y-3">
            <h4 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-rose-400" /> Quick Artisan Actions ({siteType.toUpperCase()})
            </h4>
            <div className="flex flex-wrap gap-2">
              {[
                { id: 'optimize', label: 'Optimize (Cache All)' },
                { id: 'optimize_clear', label: 'Clear All Caches' },
                { id: 'migrate', label: 'Run Migrations' },
                { id: 'storage_link', label: 'Storage Link' },
                { id: 'queue_restart', label: 'Restart Queues' },
                { id: 'schedule_run', label: 'Run Scheduler Now' },
                {
                  id: runtime?.maintenance_mode ? 'maintenance_up' : 'maintenance_down',
                  label: runtime?.maintenance_mode ? 'Disable Maintenance (Up)' : 'Maintenance Mode (Down)',
                },
              ].map((btn) => (
                <button
                  key={btn.id}
                  disabled={readOnly || artisanBusy !== null}
                  onClick={() => handleArtisanAction(btn.id, btn.label)}
                  className={`px-3 py-2 rounded-xl text-xs font-bold border cursor-pointer flex items-center gap-1.5 transition-all disabled:opacity-50 ${
                    btn.id === 'maintenance_down'
                      ? 'bg-amber-500/15 text-amber-400 border-amber-500/30 hover:bg-amber-500/25'
                      : btn.id === 'maintenance_up'
                      ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30 hover:bg-emerald-500/25'
                      : 'bg-slate-950 text-slate-200 border-slate-800 hover:border-cyan-500/40 hover:text-cyan-400'
                  }`}
                >
                  {artisanBusy === btn.id && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  {btn.label}
                </button>
              ))}
            </div>
            {artisanOutput && (
              <pre className="bg-slate-950 border border-slate-800 rounded-xl p-3 font-mono text-[11px] text-emerald-300 overflow-x-auto max-h-40">
                {artisanOutput}
              </pre>
            )}
          </div>

          {/* Queue Worker & Scheduler */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            {/* Queue Worker */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
                  <Play className="w-4 h-4 text-emerald-400" /> Laravel Queue Worker
                </h4>
                <span
                  className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                    runtime?.queue_worker_running
                      ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
                      : 'bg-slate-800 text-slate-400 border-slate-700'
                  }`}
                >
                  {runtime?.queue_worker_running ? `RUNNING (PID ${runtime.queue_worker_pid})` : 'STOPPED'}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-2 text-xs">
                <div>
                  <label className="block text-slate-500 mb-1">Connection</label>
                  <input
                    type="text"
                    disabled={readOnly}
                    value={config.queue_connection || 'database'}
                    onChange={(e) => setConfig({ ...config, queue_connection: e.target.value })}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 font-mono text-white"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 mb-1">Queue Name</label>
                  <input
                    type="text"
                    disabled={readOnly}
                    value={config.queue_name || 'default'}
                    onChange={(e) => setConfig({ ...config, queue_name: e.target.value })}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 font-mono text-white"
                  />
                </div>
              </div>
              {!readOnly && (
                <div className="flex gap-2">
                  <button
                    disabled={runtimeBusy}
                    onClick={() => handleRuntimeControl('start_queue')}
                    className="flex-1 bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-400 border border-emerald-500/30 font-bold text-xs py-2 rounded-xl flex items-center justify-center gap-1.5 cursor-pointer"
                  >
                    <Play className="w-3.5 h-3.5" /> Start
                  </button>
                  <button
                    disabled={runtimeBusy}
                    onClick={() => handleRuntimeControl('restart_queue')}
                    className="flex-1 bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-400 border border-cyan-500/30 font-bold text-xs py-2 rounded-xl flex items-center justify-center gap-1.5 cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" /> Restart
                  </button>
                  <button
                    disabled={runtimeBusy}
                    onClick={() => handleRuntimeControl('stop_queue')}
                    className="flex-1 bg-rose-500/15 hover:bg-rose-500/25 text-rose-400 border border-rose-500/30 font-bold text-xs py-2 rounded-xl flex items-center justify-center gap-1.5 cursor-pointer"
                  >
                    <Square className="w-3.5 h-3.5" /> Stop
                  </button>
                </div>
              )}
              {runtime?.queue_worker_log && (
                <pre className="bg-slate-950 border border-slate-800 rounded-xl p-2.5 font-mono text-[10px] text-slate-400 max-h-28 overflow-y-auto">
                  {runtime.queue_worker_log}
                </pre>
              )}
            </div>

            {/* Laravel Scheduler Cron */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-5 flex flex-col justify-between space-y-3">
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
                    <Clock className="w-4 h-4 text-cyan-400" /> Laravel Task Scheduler
                  </h4>
                  <span
                    className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                      runtime?.scheduler_enabled
                        ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
                        : 'bg-slate-800 text-slate-400 border-slate-700'
                    }`}
                  >
                    {runtime?.scheduler_enabled ? 'ACTIVE' : 'DISABLED'}
                  </span>
                </div>
                <p className="text-xs text-slate-400">
                  Automatically configures the minute-by-minute cron entry required by Laravel's task scheduler:
                </p>
                <div className="bg-slate-950 border border-slate-800 rounded-xl p-2.5 font-mono text-[11px] text-cyan-400">
                  * * * * * php /var/www/html/{domain}/{config.zero_downtime ? 'current/' : ''}artisan schedule:run
                </div>
              </div>
              {!readOnly && (
                <button
                  disabled={runtimeBusy}
                  onClick={() =>
                    handleRuntimeControl(runtime?.scheduler_enabled ? 'disable_scheduler' : 'enable_scheduler')
                  }
                  className={`w-full font-bold text-xs py-2.5 rounded-xl border cursor-pointer transition-all ${
                    runtime?.scheduler_enabled
                      ? 'bg-rose-500/15 hover:bg-rose-500/25 text-rose-400 border-rose-500/30'
                      : 'bg-cyan-500 hover:bg-cyan-400 text-slate-950 border-cyan-400'
                  }`}
                >
                  {runtime?.scheduler_enabled ? 'Disable Scheduler Cron' : 'Enable Laravel Scheduler (1-Click)'}
                </button>
              )}
            </div>
          </div>

          {/* .env Editor */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h4 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
                  <FileCode className="w-4 h-4 text-amber-400" /> Environment File (.env Editor)
                </h4>
                {envPath && <div className="text-[10px] font-mono text-slate-500 mt-0.5">{envPath}</div>}
              </div>
              <div className="flex items-center gap-3">
                <label className="flex items-center gap-1.5 text-xs text-slate-400 cursor-pointer">
                  <input
                    type="checkbox"
                    disabled={readOnly}
                    checked={envRecache}
                    onChange={(e) => setEnvRecache(e.target.checked)}
                    className="accent-cyan-500"
                  />
                  Auto <code className="text-cyan-400">config:cache</code>
                </label>
                {!readOnly && (
                  <button
                    onClick={handleSaveEnv}
                    disabled={savingEnv}
                    className="bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 font-bold text-xs px-4 py-2 rounded-xl flex items-center gap-1.5 cursor-pointer"
                  >
                    {savingEnv ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Save className="w-3.5 h-3.5" />}
                    Save .env
                  </button>
                )}
              </div>
            </div>
            <textarea
              disabled={readOnly}
              rows={14}
              value={envContent}
              onChange={(e) => setEnvContent(e.target.value)}
              placeholder="APP_NAME=Laravel&#10;APP_ENV=production&#10;APP_KEY=base64:..."
              className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500 rounded-xl p-3.5 font-mono text-xs text-emerald-300 outline-none"
            />
          </div>
        </div>
      )}
    </div>
  );
};
