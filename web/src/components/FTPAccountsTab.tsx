import React, { useMemo, useState } from 'react';
import {
  Folder,
  FolderOpen,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  KeyRound,
  Edit3,
  Copy,
  Check,
  Eye,
  EyeOff,
  Sparkles,
  Pause,
  Play,
  Terminal,
  Server,
  Globe,
  ShieldCheck,
  X,
  AlertTriangle,
} from 'lucide-react';

export interface FTPAccountItem {
  id: number;
  website_id?: number;
  domain_name: string;
  username: string;
  path: string;
  status: string;
  created_at?: string;
}

export interface FTPMeta {
  web_root_base?: string;
  server_host?: string;
  sftp_port?: number;
  sftp_active?: boolean;
  ftp_port?: number;
  ftp_active?: boolean;
}

interface WebsiteOption {
  id: number;
  domain_name: string;
  document_root?: string;
}

interface FTPAccountsTabProps {
  ftpAccounts: FTPAccountItem[];
  ftpMeta?: FTPMeta | null;
  websites: WebsiteOption[];
  onRefresh: () => void;
  getHeaders: () => Record<string, string>;
  apiBase: string;
  showToast: (msg: string) => void;
}

const generateStrongPassword = (length = 18): string => {
  const charset = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%_-';
  const bytes = new Uint8Array(length);
  window.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => charset[b % charset.length]).join('');
};

const QUICK_SUBPATHS = [
  { label: 'Site Root (/)', value: '' },
  { label: 'public', value: 'public' },
  { label: 'public_html', value: 'public_html' },
  { label: 'wp-content', value: 'wp-content' },
  { label: 'wp-content/uploads', value: 'wp-content/uploads' },
];

const computePreviewPath = (webRootBase: string, domain: string, rawSubpath: string): string => {
  const baseRoot = (webRootBase || '/var/www/html').replace(/\/+$/, '');
  const trimmed = rawSubpath.trim();
  const scopeBase = domain && domain !== 'custom' ? `${baseRoot}/${domain}` : baseRoot;

  if (!trimmed || trimmed === '/') {
    return scopeBase;
  }
  if (trimmed === scopeBase || trimmed.startsWith(`${scopeBase}/`)) {
    return trimmed.replace(/\/+$/, '');
  }
  const rel = trimmed.replace(/^\/+/, '').replace(/\/+$/, '');
  return rel ? `${scopeBase}/${rel}` : scopeBase;
};

export const FTPAccountsTab: React.FC<FTPAccountsTabProps> = ({
  ftpAccounts,
  ftpMeta,
  websites,
  onRefresh,
  getHeaders,
  apiBase,
  showToast,
}) => {
  const webRootBase = ftpMeta?.web_root_base || '/var/www/html';
  const serverHost = ftpMeta?.server_host || window.location.hostname;
  const sftpPort = ftpMeta?.sftp_port || 22;
  const sftpActive = ftpMeta?.sftp_active !== false;
  const ftpActive = Boolean(ftpMeta?.ftp_active);
  const ftpPort = ftpMeta?.ftp_port || 21;

  // Filters & copy feedback
  const [search, setSearch] = useState('');
  const [domainFilter, setDomainFilter] = useState('all');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Create modal state
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [createDomain, setCreateDomain] = useState<string>('');
  const [createUsername, setCreateUsername] = useState('');
  const [createPassword, setCreatePassword] = useState('');
  const [showCreatePassword, setShowCreatePassword] = useState(false);
  const [createPath, setCreatePath] = useState('');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState('');

  // Edit path modal state
  const [editAccount, setEditAccount] = useState<FTPAccountItem | null>(null);
  const [editDomain, setEditDomain] = useState('');
  const [editPath, setEditPath] = useState('');
  const [savingEdit, setSavingEdit] = useState(false);
  const [editError, setEditError] = useState('');

  // Change password modal state
  const [pwAccount, setPwAccount] = useState<FTPAccountItem | null>(null);
  const [newPassword, setNewPassword] = useState('');
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [savingPw, setSavingPw] = useState(false);
  const [pwError, setPwError] = useState('');

  // Connection info modal state
  const [connectAccount, setConnectAccount] = useState<FTPAccountItem | null>(null);

  // Delete confirmation modal state
  const [deleteAccount, setDeleteAccount] = useState<FTPAccountItem | null>(null);
  const [deleting, setDeleting] = useState(false);

  // Status toggle loading state
  const [togglingId, setTogglingId] = useState<number | null>(null);

  const copyText = (text: string, key: string, label = 'Copied') => {
    navigator.clipboard.writeText(text).then(() => {
      setCopiedKey(key);
      showToast(`${label} copied to clipboard`);
      setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
    });
  };

  const openCreateModal = () => {
    const defaultDomain = websites.length > 0 ? websites[0].domain_name : 'custom';
    setCreateDomain(defaultDomain);
    setCreateUsername('');
    setCreatePassword(generateStrongPassword(16));
    setShowCreatePassword(true);
    setCreatePath('');
    setCreateError('');
    setShowCreateModal(true);
  };

  const suggestUsernameFromDomain = (domain: string) => {
    if (!domain || domain === 'custom') {
      setCreateUsername('ftp_files');
      return;
    }
    const clean = domain
      .toLowerCase()
      .replace(/\.[a-z]{2,}$/i, '')
      .replace(/[^a-z0-9]/g, '_')
      .replace(/_+/g, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, 22);
    setCreateUsername(`ftp_${clean || 'site'}`);
  };

  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreateError('');

    const username = createUsername.trim().toLowerCase();
    if (!/^[a-z][a-z0-9_-]{2,30}$/.test(username)) {
      setCreateError('Username must be 3–31 chars, start with a lowercase letter, and use only a-z, 0-9, _, or -.');
      return;
    }
    if (createPassword.trim().length < 8) {
      setCreateError('Password must be at least 8 characters.');
      return;
    }

    setCreating(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/ftp`, {
        method: 'POST',
        headers: { ...getHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain_name: createDomain === 'custom' ? '' : createDomain,
          username,
          password: createPassword.trim(),
          path: createPath.trim(),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setCreateError(data?.error || `Failed to create FTP account (${res.status})`);
        return;
      }
      showToast(`FTP account "${username}" created for ${data.path || computePreviewPath(webRootBase, createDomain, createPath)}`);
      setShowCreateModal(false);
      onRefresh();
    } catch (err: any) {
      setCreateError(err?.message || 'Network error while creating FTP account');
    } finally {
      setCreating(false);
    }
  };

  const openEditModal = (acc: FTPAccountItem) => {
    setEditAccount(acc);
    const domainVal = acc.domain_name && acc.domain_name !== 'custom' ? acc.domain_name : 'custom';
    setEditDomain(domainVal);
    setEditPath(acc.path || '');
    setEditError('');
  };

  const handleEditSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editAccount) return;
    setEditError('');
    setSavingEdit(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/ftp`, {
        method: 'PUT',
        headers: { ...getHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: editAccount.id,
          username: editAccount.username,
          domain_name: editDomain,
          path: editPath.trim(),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setEditError(data?.error || `Failed to update access path (${res.status})`);
        return;
      }
      showToast(`Updated access path for "${editAccount.username}" to ${data.path}`);
      setEditAccount(null);
      onRefresh();
    } catch (err: any) {
      setEditError(err?.message || 'Network error while updating FTP account');
    } finally {
      setSavingEdit(false);
    }
  };

  const openPasswordModal = (acc: FTPAccountItem) => {
    setPwAccount(acc);
    setNewPassword(generateStrongPassword(16));
    setShowNewPassword(true);
    setPwError('');
  };

  const handlePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pwAccount) return;
    setPwError('');
    if (newPassword.trim().length < 8) {
      setPwError('Password must be at least 8 characters.');
      return;
    }
    setSavingPw(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/ftp`, {
        method: 'PUT',
        headers: { ...getHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: pwAccount.id,
          username: pwAccount.username,
          password: newPassword.trim(),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setPwError(data?.error || `Failed to update password (${res.status})`);
        return;
      }
      showToast(`Password updated for "${pwAccount.username}"`);
      setPwAccount(null);
    } catch (err: any) {
      setPwError(err?.message || 'Network error while updating password');
    } finally {
      setSavingPw(false);
    }
  };

  const handleToggleStatus = async (acc: FTPAccountItem) => {
    const nextStatus = acc.status === 'suspended' ? 'active' : 'suspended';
    setTogglingId(acc.id);
    try {
      const res = await fetch(`${apiBase}/api/v1/ftp`, {
        method: 'PUT',
        headers: { ...getHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: acc.id,
          username: acc.username,
          status: nextStatus,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showToast(data?.error || 'Failed to update account status');
        return;
      }
      showToast(`FTP account "${acc.username}" is now ${nextStatus.toUpperCase()}`);
      onRefresh();
    } catch (err: any) {
      showToast(err?.message || 'Network error');
    } finally {
      setTogglingId(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteAccount) return;
    setDeleting(true);
    try {
      const params = new URLSearchParams({
        id: String(deleteAccount.id),
        username: deleteAccount.username,
      });
      const res = await fetch(`${apiBase}/api/v1/ftp?${params.toString()}`, {
        method: 'DELETE',
        headers: getHeaders(),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showToast(data?.error || 'Failed to delete FTP account');
        return;
      }
      showToast(`Deleted FTP account "${deleteAccount.username}"`);
      setDeleteAccount(null);
      onRefresh();
    } catch (err: any) {
      showToast(err?.message || 'Network error while deleting FTP account');
    } finally {
      setDeleting(false);
    }
  };

  const availableDomainFilters = useMemo(() => {
    const set = new Set<string>();
    ftpAccounts.forEach((a) => {
      if (a.domain_name) set.add(a.domain_name);
    });
    return Array.from(set).sort();
  }, [ftpAccounts]);

  const filteredAccounts = useMemo(() => {
    const q = search.trim().toLowerCase();
    return ftpAccounts.filter((acc) => {
      if (domainFilter !== 'all' && acc.domain_name !== domainFilter) return false;
      if (!q) return true;
      return (
        acc.username.toLowerCase().includes(q) ||
        (acc.domain_name || '').toLowerCase().includes(q) ||
        (acc.path || '').toLowerCase().includes(q)
      );
    });
  }, [ftpAccounts, search, domainFilter]);

  const createPreviewPath = computePreviewPath(webRootBase, createDomain, createPath);
  const editPreviewPath = computePreviewPath(webRootBase, editDomain, editPath);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white flex items-center gap-3">
            <Folder className="w-7 h-7 text-amber-400" />
            <span>FTP Accounts & File Access</span>
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Create isolated SFTP/FTP accounts, assign custom directory access paths, and manage credentials
          </p>
        </div>
        <div className="flex items-center gap-2.5 self-start sm:self-auto">
          <button
            onClick={onRefresh}
            className="bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-semibold px-3.5 py-2.5 rounded-xl flex items-center gap-2 cursor-pointer transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5 text-cyan-400" />
            Refresh
          </button>
          <button
            onClick={openCreateModal}
            className="bg-gradient-to-r from-amber-500 to-orange-500 hover:from-amber-400 hover:to-orange-400 text-slate-950 font-bold text-xs px-4 py-2.5 rounded-xl flex items-center gap-2 cursor-pointer shadow-lg shadow-amber-500/20 transition-all"
          >
            <Plus className="w-4 h-4" />
            Create FTP Account
          </button>
        </div>
      </div>

      {/* Connection Overview Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-4 flex items-center justify-between">
          <div className="min-w-0">
            <p className="text-[11px] uppercase tracking-wider text-slate-400 font-semibold">Server Host</p>
            <p className="text-sm font-mono font-bold text-cyan-400 truncate mt-1">{serverHost}</p>
          </div>
          <button
            onClick={() => copyText(serverHost, 'host', 'Server host')}
            className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 cursor-pointer shrink-0"
            title="Copy Host"
          >
            {copiedKey === 'host' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
          </button>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-4 flex items-center justify-between">
          <div>
            <p className="text-[11px] uppercase tracking-wider text-slate-400 font-semibold">SFTP Protocol</p>
            <p className="text-sm font-mono font-bold text-white mt-1">
              Port {sftpPort}
              {ftpActive && <span className="text-slate-400 font-normal"> / FTP {ftpPort}</span>}
            </p>
          </div>
          <span
            className={`text-[10px] font-bold px-2.5 py-1 rounded-full border ${
              sftpActive
                ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                : 'bg-rose-500/10 text-rose-400 border-rose-500/30'
            }`}
          >
            {sftpActive ? 'SFTP ACTIVE' : 'OFFLINE'}
          </span>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-4 flex items-center justify-between">
          <div className="min-w-0">
            <p className="text-[11px] uppercase tracking-wider text-slate-400 font-semibold">Web Root Base</p>
            <p className="text-sm font-mono font-bold text-slate-200 truncate mt-1">{webRootBase}</p>
          </div>
          <FolderOpen className="w-5 h-5 text-amber-400 shrink-0" />
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-4 flex items-center justify-between">
          <div>
            <p className="text-[11px] uppercase tracking-wider text-slate-400 font-semibold">FTP Accounts</p>
            <p className="text-lg font-mono font-bold text-white mt-0.5">
              {ftpAccounts.length}{' '}
              <span className="text-xs font-normal text-emerald-400">
                ({ftpAccounts.filter((a) => a.status !== 'suspended').length} active)
              </span>
            </p>
          </div>
          <ShieldCheck className="w-5 h-5 text-cyan-400 shrink-0" />
        </div>
      </div>

      {/* Search & Filter Bar */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by username, domain, or access path..."
            className="w-full bg-slate-900/80 border border-slate-800 rounded-xl pl-10 pr-4 py-2.5 text-sm text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500/60"
          />
        </div>
        {availableDomainFilters.length > 0 && (
          <select
            value={domainFilter}
            onChange={(e) => setDomainFilter(e.target.value)}
            className="bg-slate-900/80 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-slate-200 focus:outline-none focus:border-cyan-500/60"
          >
            <option value="all">All Websites ({ftpAccounts.length})</option>
            {availableDomainFilters.map((d) => (
              <option key={d} value={d}>
                {d === 'custom' ? 'Custom Path' : d}
              </option>
            ))}
          </select>
        )}
      </div>

      {/* Accounts Table / Empty State */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
        {filteredAccounts.length === 0 ? (
          <div className="p-12 text-center flex flex-col items-center justify-center gap-3">
            <div className="w-14 h-14 rounded-2xl bg-amber-500/10 border border-amber-500/30 flex items-center justify-center text-amber-400">
              <FolderOpen className="w-7 h-7" />
            </div>
            <h3 className="text-base font-bold text-white">
              {ftpAccounts.length === 0 ? 'No FTP Accounts Created Yet' : 'No Matching FTP Accounts'}
            </h3>
            <p className="text-sm text-slate-400 max-w-md">
              {ftpAccounts.length === 0
                ? 'Create an isolated FTP/SFTP user and define the exact website directory or subfolder path they can access.'
                : 'Try adjusting your search query or domain filter.'}
            </p>
            {ftpAccounts.length === 0 && (
              <button
                onClick={openCreateModal}
                className="mt-2 bg-gradient-to-r from-amber-500 to-orange-500 hover:from-amber-400 hover:to-orange-400 text-slate-950 font-bold text-xs px-4 py-2.5 rounded-xl flex items-center gap-2 cursor-pointer shadow-lg shadow-amber-500/20"
              >
                <Plus className="w-4 h-4" />
                Create Your First FTP Account
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 uppercase tracking-wider">
                <tr>
                  <th className="p-3.5">Username</th>
                  <th className="p-3.5">Website / Scope</th>
                  <th className="p-3.5">Access Path</th>
                  <th className="p-3.5">Status</th>
                  <th className="p-3.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-200">
                {filteredAccounts.map((acc) => {
                  const isSuspended = acc.status === 'suspended';
                  return (
                    <tr key={acc.id} className="hover:bg-slate-800/30 transition-colors">
                      <td className="p-3.5">
                        <div className="flex items-center gap-2">
                          <span className="text-cyan-400 font-bold">{acc.username}</span>
                          <button
                            onClick={() => copyText(acc.username, `user-${acc.id}`, 'Username')}
                            className="text-slate-500 hover:text-slate-200 cursor-pointer"
                            title="Copy username"
                          >
                            {copiedKey === `user-${acc.id}` ? (
                              <Check className="w-3.5 h-3.5 text-emerald-400" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </div>
                      </td>
                      <td className="p-3.5">
                        <span className="inline-flex items-center gap-1.5 text-slate-300">
                          <Globe className="w-3.5 h-3.5 text-slate-500" />
                          {acc.domain_name === 'custom' ? (
                            <span className="text-amber-300">Custom Path</span>
                          ) : (
                            acc.domain_name
                          )}
                        </span>
                      </td>
                      <td className="p-3.5">
                        <div className="flex items-center gap-2 max-w-md">
                          <span className="text-slate-300 bg-slate-950/80 border border-slate-800 px-2.5 py-1 rounded-lg truncate">
                            {acc.path}
                          </span>
                          <button
                            onClick={() => copyText(acc.path, `path-${acc.id}`, 'Access path')}
                            className="text-slate-500 hover:text-slate-200 cursor-pointer shrink-0"
                            title="Copy access path"
                          >
                            {copiedKey === `path-${acc.id}` ? (
                              <Check className="w-3.5 h-3.5 text-emerald-400" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </div>
                      </td>
                      <td className="p-3.5">
                        <span
                          className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[10px] font-bold border ${
                            isSuspended
                              ? 'bg-rose-500/10 text-rose-400 border-rose-500/30'
                              : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                          }`}
                        >
                          {(acc.status || 'active').toUpperCase()}
                        </span>
                      </td>
                      <td className="p-3.5">
                        <div className="flex items-center justify-end gap-1.5">
                          <button
                            onClick={() => setConnectAccount(acc)}
                            className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-400 border border-slate-700 cursor-pointer flex items-center gap-1"
                            title="Connection Details"
                          >
                            <Terminal className="w-3.5 h-3.5" />
                            <span className="hidden xl:inline">Connect</span>
                          </button>
                          <button
                            onClick={() => openEditModal(acc)}
                            className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-amber-400 border border-slate-700 cursor-pointer flex items-center gap-1"
                            title="Edit Access Path"
                          >
                            <Edit3 className="w-3.5 h-3.5" />
                            <span className="hidden xl:inline">Path</span>
                          </button>
                          <button
                            onClick={() => openPasswordModal(acc)}
                            className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-indigo-400 border border-slate-700 cursor-pointer flex items-center gap-1"
                            title="Change Password"
                          >
                            <KeyRound className="w-3.5 h-3.5" />
                            <span className="hidden xl:inline">Password</span>
                          </button>
                          <button
                            disabled={togglingId === acc.id}
                            onClick={() => handleToggleStatus(acc)}
                            className={`p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 cursor-pointer disabled:opacity-50 ${
                              isSuspended ? 'text-emerald-400' : 'text-amber-300'
                            }`}
                            title={isSuspended ? 'Activate Account' : 'Suspend Account'}
                          >
                            {isSuspended ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
                          </button>
                          <button
                            onClick={() => setDeleteAccount(acc)}
                            className="p-1.5 rounded-lg bg-slate-800 hover:bg-rose-950/60 text-rose-400 border border-slate-700 hover:border-rose-500/40 cursor-pointer"
                            title="Delete Account"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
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

      {/* CREATE FTP ACCOUNT MODAL */}
      {showCreateModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-xl shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-950/60">
              <div className="flex items-center gap-2.5">
                <Folder className="w-5 h-5 text-amber-400" />
                <h3 className="text-base font-bold text-white">Create FTP / SFTP Account</h3>
              </div>
              <button
                onClick={() => setShowCreateModal(false)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleCreateSubmit} className="p-6 space-y-4">
              {createError && (
                <div className="bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs rounded-xl px-4 py-3 flex items-start gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{createError}</span>
                </div>
              )}

              {/* Website / Scope */}
              <div>
                <label className="block text-xs font-semibold text-slate-300 mb-1.5">
                  Website / Scope
                </label>
                <select
                  value={createDomain}
                  onChange={(e) => {
                    setCreateDomain(e.target.value);
                    setCreatePath('');
                  }}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-amber-500/60"
                >
                  {websites.map((w) => (
                    <option key={w.id} value={w.domain_name}>
                      {w.domain_name} ({webRootBase}/{w.domain_name})
                    </option>
                  ))}
                  <option value="custom">Custom Path (under {webRootBase})</option>
                </select>
              </div>

              {/* Username */}
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="block text-xs font-semibold text-slate-300">FTP Username</label>
                  <button
                    type="button"
                    onClick={() => suggestUsernameFromDomain(createDomain)}
                    className="text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer flex items-center gap-1"
                  >
                    <Sparkles className="w-3 h-3" /> Suggest from domain
                  </button>
                </div>
                <input
                  type="text"
                  required
                  value={createUsername}
                  onChange={(e) => setCreateUsername(e.target.value.toLowerCase().replace(/[^a-z0-9_-]/g, ''))}
                  placeholder="e.g. ftp_mysite or deploy_user"
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm font-mono text-white placeholder:text-slate-600 focus:outline-none focus:border-amber-500/60"
                />
                <p className="text-[11px] text-slate-500 mt-1">
                  3–31 lowercase characters (a-z, 0-9, _, -), starting with a letter.
                </p>
              </div>

              {/* Password */}
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="block text-xs font-semibold text-slate-300">Password</label>
                  <div className="flex items-center gap-3">
                    <button
                      type="button"
                      onClick={() => {
                        setCreatePassword(generateStrongPassword(16));
                        setShowCreatePassword(true);
                      }}
                      className="text-[11px] text-amber-400 hover:text-amber-300 cursor-pointer flex items-center gap-1"
                    >
                      <Sparkles className="w-3 h-3" /> Generate
                    </button>
                    {createPassword && (
                      <button
                        type="button"
                        onClick={() => copyText(createPassword, 'create-pw', 'Password')}
                        className="text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer flex items-center gap-1"
                      >
                        {copiedKey === 'create-pw' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                        Copy
                      </button>
                    )}
                  </div>
                </div>
                <div className="relative">
                  <input
                    type={showCreatePassword ? 'text' : 'password'}
                    required
                    minLength={8}
                    value={createPassword}
                    onChange={(e) => setCreatePassword(e.target.value)}
                    placeholder="Minimum 8 characters"
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl pl-3.5 pr-10 py-2.5 text-sm font-mono text-white placeholder:text-slate-600 focus:outline-none focus:border-amber-500/60"
                  />
                  <button
                    type="button"
                    onClick={() => setShowCreatePassword((v) => !v)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white cursor-pointer"
                  >
                    {showCreatePassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              {/* Access Path */}
              <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-3">
                <div>
                  <label className="block text-xs font-semibold text-slate-200 mb-1">
                    Directory Access Path
                  </label>
                  <p className="text-[11px] text-slate-400">
                    Leave blank for the full root, or enter a subfolder (e.g. <code className="text-amber-300">wp-content/uploads</code>) or full path inside the root.
                  </p>
                </div>

                <input
                  type="text"
                  value={createPath}
                  onChange={(e) => setCreatePath(e.target.value)}
                  placeholder={
                    createDomain === 'custom'
                      ? `${webRootBase}/shared-files`
                      : 'Leave blank for site root, or e.g. public_html / wp-content/uploads'
                  }
                  className="w-full bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2 text-sm font-mono text-white placeholder:text-slate-500 focus:outline-none focus:border-cyan-500/60"
                />

                {createDomain !== 'custom' && (
                  <div className="flex flex-wrap gap-1.5">
                    {QUICK_SUBPATHS.map((preset) => (
                      <button
                        key={preset.label}
                        type="button"
                        onClick={() => setCreatePath(preset.value)}
                        className={`text-[11px] font-mono px-2.5 py-1 rounded-lg border cursor-pointer transition-colors ${
                          createPath === preset.value
                            ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40'
                            : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200'
                        }`}
                      >
                        {preset.label}
                      </button>
                    ))}
                  </div>
                )}

                <div className="pt-2 border-t border-slate-800/80">
                  <span className="text-[10px] uppercase tracking-wider text-slate-500 font-semibold">
                    Resolved Access Path
                  </span>
                  <div className="mt-1 text-xs font-mono text-emerald-400 bg-slate-900 border border-emerald-500/20 rounded-lg px-3 py-2 break-all">
                    {createPreviewPath}
                  </div>
                  <p className="text-[11px] text-slate-500 mt-1">
                    Directory will be created automatically if it does not exist yet.
                  </p>
                </div>
              </div>

              <div className="flex items-center justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={creating}
                  className="px-5 py-2 rounded-xl bg-gradient-to-r from-amber-500 to-orange-500 hover:from-amber-400 hover:to-orange-400 text-slate-950 font-bold text-xs cursor-pointer disabled:opacity-50"
                >
                  {creating ? 'Creating...' : 'Create FTP Account'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* EDIT ACCESS PATH MODAL */}
      {editAccount && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-lg shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-950/60">
              <div className="flex items-center gap-2.5">
                <Edit3 className="w-5 h-5 text-amber-400" />
                <h3 className="text-base font-bold text-white">
                  Edit Access Path — <span className="text-cyan-400 font-mono">{editAccount.username}</span>
                </h3>
              </div>
              <button onClick={() => setEditAccount(null)} className="text-slate-400 hover:text-white cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleEditSubmit} className="p-6 space-y-4">
              {editError && (
                <div className="bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs rounded-xl px-4 py-3">
                  {editError}
                </div>
              )}

              <div>
                <label className="block text-xs font-semibold text-slate-300 mb-1.5">Website / Scope</label>
                <select
                  value={editDomain}
                  onChange={(e) => {
                    setEditDomain(e.target.value);
                    setEditPath('');
                  }}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-amber-500/60"
                >
                  {websites.map((w) => (
                    <option key={w.id} value={w.domain_name}>
                      {w.domain_name}
                    </option>
                  ))}
                  {editDomain && editDomain !== 'custom' && !websites.some((w) => w.domain_name === editDomain) && (
                    <option value={editDomain}>{editDomain}</option>
                  )}
                  <option value="custom">Custom Path (under {webRootBase})</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-300 mb-1.5">Access Path / Subfolder</label>
                <input
                  type="text"
                  value={editPath}
                  onChange={(e) => setEditPath(e.target.value)}
                  placeholder="Leave blank for root, or enter subfolder / full path"
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm font-mono text-white focus:outline-none focus:border-amber-500/60"
                />
              </div>

              <div>
                <span className="text-[10px] uppercase tracking-wider text-slate-500 font-semibold">
                  Resolved Access Path
                </span>
                <div className="mt-1 text-xs font-mono text-emerald-400 bg-slate-950 border border-emerald-500/20 rounded-lg px-3 py-2 break-all">
                  {editPreviewPath}
                </div>
              </div>

              <div className="flex items-center justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setEditAccount(null)}
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingEdit}
                  className="px-5 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs cursor-pointer disabled:opacity-50"
                >
                  {savingEdit ? 'Saving...' : 'Save Access Path'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* CHANGE PASSWORD MODAL */}
      {pwAccount && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-md shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-950/60">
              <div className="flex items-center gap-2.5">
                <KeyRound className="w-5 h-5 text-indigo-400" />
                <h3 className="text-base font-bold text-white">
                  Reset Password — <span className="text-cyan-400 font-mono">{pwAccount.username}</span>
                </h3>
              </div>
              <button onClick={() => setPwAccount(null)} className="text-slate-400 hover:text-white cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handlePasswordSubmit} className="p-6 space-y-4">
              {pwError && (
                <div className="bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs rounded-xl px-4 py-3">
                  {pwError}
                </div>
              )}

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="block text-xs font-semibold text-slate-300">New Password</label>
                  <div className="flex items-center gap-3">
                    <button
                      type="button"
                      onClick={() => {
                        setNewPassword(generateStrongPassword(16));
                        setShowNewPassword(true);
                      }}
                      className="text-[11px] text-amber-400 hover:text-amber-300 cursor-pointer flex items-center gap-1"
                    >
                      <Sparkles className="w-3 h-3" /> Generate
                    </button>
                    {newPassword && (
                      <button
                        type="button"
                        onClick={() => copyText(newPassword, 'reset-pw', 'Password')}
                        className="text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer flex items-center gap-1"
                      >
                        {copiedKey === 'reset-pw' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                        Copy
                      </button>
                    )}
                  </div>
                </div>
                <div className="relative">
                  <input
                    type={showNewPassword ? 'text' : 'password'}
                    required
                    minLength={8}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl pl-3.5 pr-10 py-2.5 text-sm font-mono text-white focus:outline-none focus:border-indigo-500/60"
                  />
                  <button
                    type="button"
                    onClick={() => setShowNewPassword((v) => !v)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white cursor-pointer"
                  >
                    {showNewPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              <div className="flex items-center justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setPwAccount(null)}
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingPw}
                  className="px-5 py-2 rounded-xl bg-indigo-500 hover:bg-indigo-400 text-white font-bold text-xs cursor-pointer disabled:opacity-50"
                >
                  {savingPw ? 'Updating...' : 'Update Password'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* CONNECTION DETAILS MODAL */}
      {connectAccount && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-lg shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-950/60">
              <div className="flex items-center gap-2.5">
                <Server className="w-5 h-5 text-cyan-400" />
                <h3 className="text-base font-bold text-white">SFTP / FTP Connection Details</h3>
              </div>
              <button onClick={() => setConnectAccount(null)} className="text-slate-400 hover:text-white cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-6 space-y-4 text-xs font-mono">
              <div className="grid grid-cols-2 gap-3">
                <div className="bg-slate-950 border border-slate-800 rounded-xl p-3">
                  <span className="text-[10px] text-slate-500 uppercase">Protocol</span>
                  <div className="text-emerald-400 font-bold mt-1">SFTP (SSH File Transfer)</div>
                </div>
                <div className="bg-slate-950 border border-slate-800 rounded-xl p-3">
                  <span className="text-[10px] text-slate-500 uppercase">Port</span>
                  <div className="text-white font-bold mt-1">{sftpPort}</div>
                </div>
                <div className="bg-slate-950 border border-slate-800 rounded-xl p-3">
                  <span className="text-[10px] text-slate-500 uppercase">Host</span>
                  <div className="text-cyan-400 font-bold mt-1 truncate">{serverHost}</div>
                </div>
                <div className="bg-slate-950 border border-slate-800 rounded-xl p-3">
                  <span className="text-[10px] text-slate-500 uppercase">Username</span>
                  <div className="text-cyan-400 font-bold mt-1">{connectAccount.username}</div>
                </div>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-xl p-3">
                <span className="text-[10px] text-slate-500 uppercase">Default Remote Path</span>
                <div className="text-amber-300 mt-1 break-all">{connectAccount.path}</div>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 flex items-center justify-between gap-2">
                <div className="truncate text-slate-300">
                  sftp -P {sftpPort} {connectAccount.username}@{serverHost}
                </div>
                <button
                  onClick={() =>
                    copyText(
                      `sftp -P ${sftpPort} ${connectAccount.username}@${serverHost}`,
                      'sftp-cmd',
                      'SFTP command'
                    )
                  }
                  className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-400 cursor-pointer shrink-0 flex items-center gap-1"
                >
                  {copiedKey === 'sftp-cmd' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  Copy
                </button>
              </div>

              <div className="flex justify-end pt-1">
                <button
                  onClick={() => setConnectAccount(null)}
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 font-sans font-semibold cursor-pointer"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* DELETE CONFIRMATION MODAL */}
      {deleteAccount && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-md shadow-2xl overflow-hidden">
            <div className="p-6 space-y-4">
              <div className="flex items-start gap-3">
                <div className="w-10 h-10 rounded-xl bg-rose-500/10 border border-rose-500/30 flex items-center justify-center text-rose-400 shrink-0">
                  <Trash2 className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-white">Delete FTP Account?</h3>
                  <p className="text-xs text-slate-400 mt-1">
                    Are you sure you want to delete <span className="text-cyan-400 font-mono font-bold">{deleteAccount.username}</span>?
                    The system user will be removed, while files inside{' '}
                    <span className="text-slate-200 font-mono">{deleteAccount.path}</span> will be preserved.
                  </p>
                </div>
              </div>

              <div className="flex items-center justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setDeleteAccount(null)}
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={deleting}
                  onClick={handleConfirmDelete}
                  className="px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-500 text-white font-bold text-xs cursor-pointer disabled:opacity-50"
                >
                  {deleting ? 'Deleting...' : 'Delete Account'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
