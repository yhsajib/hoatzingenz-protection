import React, { useState, useMemo } from 'react';
import {
  Users,
  UserPlus,
  Shield,
  Key,
  Database,
  Trash2,
  Link2,
  X,
  Check,
  Copy,
  Eye,
  EyeOff,
  Search,
  RefreshCw,
  AlertTriangle,
  Sparkles,
  Lock,
  Globe,
  Edit3,
} from 'lucide-react';

export interface DatabaseGrantItem {
  id: number;
  database_name: string;
  username: string;
  engine: string;
  host: string;
  privileges: string;
  created_at?: string;
}

export interface DatabaseUserItem {
  id: number;
  username: string;
  password?: string;
  engine: string;
  host: string;
  status: string;
  grants: DatabaseGrantItem[];
  created_at?: string;
}

export interface BasicDatabaseInfo {
  id: number;
  name: string;
  engine: string;
  host: string;
  port: number;
  username?: string;
}

interface DatabaseUsersPanelProps {
  apiBase: string;
  databases: BasicDatabaseInfo[];
  users: DatabaseUserItem[];
  loading: boolean;
  onRefreshAll: () => void;
  showToast: (msg: string) => void;
  /** Optional external trigger to open Create User modal */
  openCreateSignal?: number;
  /** Optional external trigger to open Assign User modal for a specific DB */
  assignTargetDb?: BasicDatabaseInfo | null;
  onClearAssignTarget?: () => void;
}

const ALL_GRANULAR_PRIVILEGES = [
  'SELECT',
  'INSERT',
  'UPDATE',
  'DELETE',
  'CREATE',
  'DROP',
  'ALTER',
  'INDEX',
  'REFERENCES',
  'CREATE TEMPORARY TABLES',
  'LOCK TABLES',
  'EXECUTE',
  'CREATE VIEW',
  'SHOW VIEW',
  'TRIGGER',
];

const PRIVILEGE_PRESETS = [
  { id: 'ALL PRIVILEGES', label: 'All Privileges', desc: 'Full database control (DDL + DML)' },
  { id: 'APP_STANDARD', label: 'App Standard', desc: 'SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX' },
  { id: 'READ_WRITE', label: 'Read & Write', desc: 'SELECT, INSERT, UPDATE, DELETE only' },
  { id: 'READ_ONLY', label: 'Read Only', desc: 'SELECT only (analytics / reporting)' },
  { id: 'CUSTOM', label: 'Custom', desc: 'Pick exact SQL privileges' },
];

function generateStrongPassword(len = 20): string {
  const chars = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*';
  const arr = new Uint8Array(len);
  window.crypto.getRandomValues(arr);
  return Array.from(arr, (b) => chars[b % chars.length]).join('');
}

function authHeaders(json = false): Record<string, string> {
  const h: Record<string, string> = {};
  const token = localStorage.getItem('hz_token');
  if (token) h['Authorization'] = `Bearer ${token}`;
  if (json) h['Content-Type'] = 'application/json';
  return h;
}

function normalizeEngine(eng: string): string {
  const e = (eng || 'mysql').toLowerCase();
  if (e === 'pgsql' || e === 'postgres' || e === 'postgresql') return 'postgresql';
  if (e === 'mariadb') return 'mariadb';
  return e;
}

function enginesCompatible(a: string, b: string): boolean {
  const na = normalizeEngine(a);
  const nb = normalizeEngine(b);
  if (na === nb) return true;
  if ((na === 'mysql' || na === 'mariadb') && (nb === 'mysql' || nb === 'mariadb')) return true;
  return false;
}

function formatPrivBadge(privs: string): { label: string; color: string } {
  const up = (privs || '').toUpperCase().trim();
  if (up === 'ALL PRIVILEGES' || up === 'ALL') {
    return { label: 'ALL PRIVILEGES', color: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' };
  }
  if (up === 'SELECT') {
    return { label: 'READ ONLY', color: 'bg-sky-500/15 text-sky-300 border-sky-500/30' };
  }
  if (up === 'SELECT, INSERT, UPDATE, DELETE') {
    return { label: 'READ & WRITE', color: 'bg-amber-500/15 text-amber-300 border-amber-500/30' };
  }
  const cnt = up.split(',').filter(Boolean).length;
  return { label: `${cnt} PRIVILEGES`, color: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30' };
}

export const DatabaseUsersPanel: React.FC<DatabaseUsersPanelProps> = ({
  apiBase,
  databases,
  users,
  loading,
  onRefreshAll,
  showToast,
  openCreateSignal = 0,
  assignTargetDb = null,
  onClearAssignTarget,
}) => {
  const [search, setSearch] = useState('');
  const [revealedIds, setRevealedIds] = useState<Set<number>>(new Set());
  const [busy, setBusy] = useState(false);

  // Create User Modal
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState(() => generateStrongPassword(18));
  const [newEngine, setNewEngine] = useState<'mysql' | 'mariadb' | 'postgresql'>('mysql');
  const [newHostMode, setNewHostMode] = useState<'localhost' | '%' | 'custom'>('localhost');
  const [newCustomHost, setNewCustomHost] = useState('');
  const [initialDbName, setInitialDbName] = useState('');
  const [initialPrivPreset, setInitialPrivPreset] = useState('ALL PRIVILEGES');

  // Assign / Edit Grant Modal
  const [grantModal, setGrantModal] = useState<{
    username: string;
    host: string;
    engine: string;
    databaseName: string;
    preset: string;
    customPrivs: Set<string>;
  } | null>(null);

  // Change Password Modal
  const [pwModal, setPwModal] = useState<{ user: DatabaseUserItem; newPass: string } | null>(null);

  // Delete User Confirm Modal
  const [deleteUserModal, setDeleteUserModal] = useState<DatabaseUserItem | null>(null);

  // React to external triggers
  React.useEffect(() => {
    if (openCreateSignal > 0) {
      setNewUsername('');
      setNewPassword(generateStrongPassword(18));
      setInitialDbName('');
      setInitialPrivPreset('ALL PRIVILEGES');
      setShowCreateModal(true);
    }
  }, [openCreateSignal]);

  React.useEffect(() => {
    if (assignTargetDb) {
      const compatUsers = users.filter((u) => enginesCompatible(u.engine, assignTargetDb.engine));
      const firstUser = compatUsers[0];
      setGrantModal({
        username: firstUser?.username || '',
        host: firstUser?.host || 'localhost',
        engine: normalizeEngine(assignTargetDb.engine),
        databaseName: assignTargetDb.name,
        preset: 'ALL PRIVILEGES',
        customPrivs: new Set(['SELECT', 'INSERT', 'UPDATE', 'DELETE']),
      });
    }
  }, [assignTargetDb, users]);

  const sqlDatabases = useMemo(
    () => databases.filter((d) => ['mysql', 'mariadb', 'postgresql', 'pgsql'].includes((d.engine || 'mysql').toLowerCase())),
    [databases]
  );

  const allGrants = useMemo(() => {
    const list: DatabaseGrantItem[] = [];
    for (const u of users) {
      for (const g of u.grants || []) {
        list.push(g);
      }
    }
    return list;
  }, [users]);

  const filteredUsers = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return users;
    return users.filter(
      (u) =>
        u.username.toLowerCase().includes(q) ||
        u.engine.toLowerCase().includes(q) ||
        u.host.toLowerCase().includes(q) ||
        (u.grants || []).some((g) => g.database_name.toLowerCase().includes(q))
    );
  }, [users, search]);

  const mysqlUserCount = useMemo(
    () => users.filter((u) => u.engine === 'mysql' || u.engine === 'mariadb').length,
    [users]
  );
  const pgUserCount = useMemo(() => users.filter((u) => u.engine === 'postgresql').length, [users]);

  const openAssignModalForUser = (user: DatabaseUserItem, existingGrant?: DatabaseGrantItem) => {
    const compatDbs = sqlDatabases.filter((d) => enginesCompatible(d.engine, user.engine));
    let preset = 'ALL PRIVILEGES';
    let customSet = new Set<string>(['SELECT', 'INSERT', 'UPDATE', 'DELETE']);

    if (existingGrant) {
      const up = existingGrant.privileges.toUpperCase().trim();
      if (up === 'ALL PRIVILEGES' || up === 'ALL') preset = 'ALL PRIVILEGES';
      else if (up === 'SELECT') preset = 'READ_ONLY';
      else if (up === 'SELECT, INSERT, UPDATE, DELETE') preset = 'READ_WRITE';
      else {
        preset = 'CUSTOM';
        customSet = new Set(up.split(',').map((s) => s.trim()).filter(Boolean));
      }
    }

    setGrantModal({
      username: user.username,
      host: user.host,
      engine: user.engine,
      databaseName: existingGrant?.database_name || compatDbs[0]?.name || '',
      preset,
      customPrivs: customSet,
    });
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    const uname = newUsername.trim();
    if (!uname) return;
    const resolvedHost =
      newEngine === 'postgresql'
        ? 'localhost'
        : newHostMode === 'custom'
        ? newCustomHost.trim() || 'localhost'
        : newHostMode;

    setBusy(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/databases/users`, {
        method: 'POST',
        headers: authHeaders(true),
        body: JSON.stringify({
          username: uname,
          password: newPassword,
          engine: newEngine,
          host: resolvedHost,
          database_name: initialDbName,
          privileges: initialPrivPreset,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showToast(`Error: ${data?.error || res.status}`);
        return;
      }
      showToast(data?.message || `Created user ${uname}`);
      setShowCreateModal(false);
      setNewUsername('');
      setInitialDbName('');
      onRefreshAll();
    } catch {
      showToast('Error: could not reach server API');
    } finally {
      setBusy(false);
    }
  };

  const handleSaveGrant = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!grantModal || !grantModal.username || !grantModal.databaseName) {
      showToast('Select both a database and a user.');
      return;
    }
    const privileges =
      grantModal.preset === 'CUSTOM'
        ? Array.from(grantModal.customPrivs).join(', ')
        : grantModal.preset;
    if (!privileges) {
      showToast('Select at least one SQL privilege.');
      return;
    }

    setBusy(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/databases/grants`, {
        method: 'POST',
        headers: authHeaders(true),
        body: JSON.stringify({
          database_name: grantModal.databaseName,
          username: grantModal.username,
          engine: grantModal.engine,
          host: grantModal.host,
          privileges,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showToast(`Error: ${data?.error || res.status}`);
        return;
      }
      showToast(data?.message || 'Privileges updated');
      setGrantModal(null);
      if (onClearAssignTarget) onClearAssignTarget();
      onRefreshAll();
    } catch {
      showToast('Error: could not assign user');
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeGrant = async (grant: DatabaseGrantItem) => {
    setBusy(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/databases/grants?id=${grant.id}`, {
        method: 'DELETE',
        headers: authHeaders(),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showToast(`Error: ${data?.error || res.status}`);
        return;
      }
      showToast(data?.message || `Revoked ${grant.username} from ${grant.database_name}`);
      onRefreshAll();
    } catch {
      showToast('Error: could not revoke access');
    } finally {
      setBusy(false);
    }
  };

  const handleUpdatePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pwModal || pwModal.newPass.trim().length < 6) {
      showToast('Password must be at least 6 characters.');
      return;
    }
    setBusy(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/databases/users`, {
        method: 'PUT',
        headers: authHeaders(true),
        body: JSON.stringify({
          username: pwModal.user.username,
          engine: pwModal.user.engine,
          host: pwModal.user.host,
          password: pwModal.newPass.trim(),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showToast(`Error: ${data?.error || res.status}`);
        return;
      }
      showToast(data?.message || 'Password updated');
      setPwModal(null);
      onRefreshAll();
    } catch {
      showToast('Error: password update failed');
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteUser = async () => {
    if (!deleteUserModal) return;
    setBusy(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/databases/users?id=${deleteUserModal.id}`, {
        method: 'DELETE',
        headers: authHeaders(),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showToast(`Error: ${data?.error || res.status}`);
        return;
      }
      showToast(data?.message || `Deleted user ${deleteUserModal.username}`);
      setDeleteUserModal(null);
      onRefreshAll();
    } catch {
      showToast('Error: failed to delete user');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* KPI Overview Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-4 flex items-center justify-between">
          <div>
            <div className="text-[11px] font-bold uppercase text-slate-400">Total DB Users</div>
            <div className="text-2xl font-extrabold text-white font-mono mt-1">{users.length}</div>
          </div>
          <div className="w-10 h-10 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
            <Users className="w-5 h-5" />
          </div>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-4 flex items-center justify-between">
          <div>
            <div className="text-[11px] font-bold uppercase text-slate-400">Active Grants</div>
            <div className="text-2xl font-extrabold text-emerald-400 font-mono mt-1">{allGrants.length}</div>
          </div>
          <div className="w-10 h-10 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
            <Shield className="w-5 h-5" />
          </div>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-4 flex items-center justify-between">
          <div>
            <div className="text-[11px] font-bold uppercase text-slate-400">MySQL / MariaDB</div>
            <div className="text-2xl font-extrabold text-amber-400 font-mono mt-1">{mysqlUserCount}</div>
          </div>
          <div className="w-10 h-10 rounded-xl bg-amber-500/15 border border-amber-500/30 flex items-center justify-center text-amber-400">
            <Database className="w-5 h-5" />
          </div>
        </div>
        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-4 flex items-center justify-between">
          <div>
            <div className="text-[11px] font-bold uppercase text-slate-400">PostgreSQL Roles</div>
            <div className="text-2xl font-extrabold text-indigo-400 font-mono mt-1">{pgUserCount}</div>
          </div>
          <div className="w-10 h-10 rounded-xl bg-indigo-500/15 border border-indigo-500/30 flex items-center justify-center text-indigo-400">
            <Lock className="w-5 h-5" />
          </div>
        </div>
      </div>

      {/* Action & Search Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-900/60 border border-slate-800 rounded-2xl p-4">
        <div className="relative flex-1 min-w-[220px] max-w-md">
          <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by username, database, host, or engine..."
            className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500 text-white placeholder:text-slate-500 text-xs rounded-xl pl-10 pr-8 py-2.5 outline-none"
          />
          {search && (
            <button onClick={() => setSearch('')} className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-white cursor-pointer">
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => {
              const firstUser = users[0];
              const firstDb = sqlDatabases[0];
              setGrantModal({
                username: firstUser?.username || '',
                host: firstUser?.host || 'localhost',
                engine: firstUser?.engine || firstDb?.engine || 'mysql',
                databaseName: firstDb?.name || '',
                preset: 'ALL PRIVILEGES',
                customPrivs: new Set(['SELECT', 'INSERT', 'UPDATE', 'DELETE']),
              });
            }}
            disabled={users.length === 0 || sqlDatabases.length === 0}
            className="bg-emerald-500/15 hover:bg-emerald-500/25 disabled:opacity-40 text-emerald-300 border border-emerald-500/30 text-xs font-bold px-3.5 py-2.5 rounded-xl flex items-center gap-1.5 cursor-pointer transition-all"
          >
            <Link2 className="w-3.5 h-3.5" /> Assign User to DB
          </button>
          <button
            onClick={() => {
              setNewUsername('');
              setNewPassword(generateStrongPassword(18));
              setInitialDbName('');
              setInitialPrivPreset('ALL PRIVILEGES');
              setShowCreateModal(true);
            }}
            className="bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-slate-950 text-xs font-extrabold px-4 py-2.5 rounded-xl flex items-center gap-1.5 cursor-pointer shadow-lg shadow-cyan-500/20 transition-all"
          >
            <UserPlus className="w-4 h-4" /> Create Database User
          </button>
          <button
            onClick={onRefreshAll}
            title="Refresh users & grants"
            className="p-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 cursor-pointer"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
          </button>
        </div>
      </div>

      {/* USERS & ASSIGNED DATABASES TABLE */}
      <div className="bg-slate-900/85 border border-slate-800 rounded-2xl overflow-hidden shadow-2xl">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/90 text-slate-400 border-b border-slate-800 uppercase tracking-wider font-mono text-[11px]">
              <tr>
                <th className="py-3.5 px-5">Database User</th>
                <th className="py-3.5 px-4">Engine &amp; Host</th>
                <th className="py-3.5 px-4">Credentials</th>
                <th className="py-3.5 px-4">Assigned Databases &amp; Privileges</th>
                <th className="py-3.5 px-5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-200">
              {filteredUsers.length === 0 ? (
                <tr>
                  <td colSpan={5} className="p-12 text-center">
                    <Users className="w-10 h-10 text-slate-600 mx-auto mb-3" />
                    <p className="text-sm font-bold text-slate-300">No database users found</p>
                    <p className="text-xs text-slate-500 mt-1">
                      Create a database user to assign granular SQL privileges to one or more databases.
                    </p>
                  </td>
                </tr>
              ) : (
                filteredUsers.map((user) => {
                  const revealed = revealedIds.has(user.id);
                  return (
                    <tr key={user.id} className="hover:bg-slate-800/35 transition-colors">
                      {/* Username */}
                      <td className="py-4 px-5">
                        <div className="flex items-center gap-3">
                          <div className="w-9 h-9 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-cyan-400 font-bold shrink-0">
                            <Key className="w-4 h-4" />
                          </div>
                          <div>
                            <div className="font-mono font-bold text-sm text-white flex items-center gap-1.5">
                              <span>{user.username}</span>
                              <button
                                onClick={() => {
                                  navigator.clipboard.writeText(user.username);
                                  showToast(`Copied username: ${user.username}`);
                                }}
                                className="text-slate-500 hover:text-cyan-400 cursor-pointer"
                                title="Copy username"
                              >
                                <Copy className="w-3 h-3" />
                              </button>
                            </div>
                            <span className="text-[10px] font-mono text-emerald-400 uppercase">{user.status || 'active'}</span>
                          </div>
                        </div>
                      </td>

                      {/* Engine & Host */}
                      <td className="py-4 px-4 font-mono">
                        <div className="space-y-1">
                          <span
                            className={`inline-block text-[10px] font-extrabold uppercase px-2 py-0.5 rounded-md border ${
                              user.engine === 'postgresql'
                                ? 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30'
                                : 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                            }`}
                          >
                            {user.engine}
                          </span>
                          <div className="text-[11px] text-slate-400 flex items-center gap-1">
                            <Globe className="w-3 h-3 text-slate-500" />
                            <span>@{user.host}</span>
                          </div>
                        </div>
                      </td>

                      {/* Password */}
                      <td className="py-4 px-4 font-mono">
                        <div className="flex items-center gap-1.5 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 w-fit">
                          <span className="text-amber-300 text-[11px]">
                            {revealed ? user.password || '(not stored)' : '••••••••••'}
                          </span>
                          <button
                            onClick={() =>
                              setRevealedIds((prev) => {
                                const next = new Set(prev);
                                if (next.has(user.id)) next.delete(user.id);
                                else next.add(user.id);
                                return next;
                              })
                            }
                            className="text-slate-500 hover:text-white cursor-pointer"
                            title={revealed ? 'Hide password' : 'Reveal password'}
                          >
                            {revealed ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                          </button>
                          {user.password && (
                            <button
                              onClick={() => {
                                navigator.clipboard.writeText(user.password || '');
                                showToast('Copied user password');
                              }}
                              className="text-slate-500 hover:text-cyan-400 cursor-pointer"
                              title="Copy password"
                            >
                              <Copy className="w-3 h-3" />
                            </button>
                          )}
                        </div>
                      </td>

                      {/* Assigned Databases & Grants */}
                      <td className="py-4 px-4">
                        {(user.grants || []).length === 0 ? (
                          <span className="text-slate-500 italic text-[11px]">No databases assigned yet</span>
                        ) : (
                          <div className="flex flex-wrap gap-1.5">
                            {(user.grants || []).map((g) => {
                              const badge = formatPrivBadge(g.privileges);
                              return (
                                <div
                                  key={g.id}
                                  className="inline-flex items-center gap-1.5 bg-slate-950 border border-slate-800 rounded-lg pl-2.5 pr-1 py-1 font-mono text-[11px]"
                                  title={`Privileges: ${g.privileges}`}
                                >
                                  <Database className="w-3 h-3 text-cyan-400 shrink-0" />
                                  <span className="text-white font-bold">{g.database_name}</span>
                                  <button
                                    onClick={() => openAssignModalForUser(user, g)}
                                    className={`text-[9px] font-bold px-1.5 py-0.5 rounded border cursor-pointer hover:brightness-125 ${badge.color}`}
                                    title="Click to edit privileges"
                                  >
                                    {badge.label}
                                  </button>
                                  <button
                                    onClick={() => handleRevokeGrant(g)}
                                    className="p-0.5 text-slate-500 hover:text-rose-400 cursor-pointer"
                                    title={`Revoke ${user.username} from ${g.database_name}`}
                                  >
                                    <X className="w-3 h-3" />
                                  </button>
                                </div>
                              );
                            })}
                          </div>
                        )}
                      </td>

                      {/* Actions */}
                      <td className="py-4 px-5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            onClick={() => openAssignModalForUser(user)}
                            className="bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 font-bold px-2.5 py-1.5 rounded-lg text-[11px] flex items-center gap-1 cursor-pointer"
                            title="Assign this user to a database"
                          >
                            <Link2 className="w-3 h-3" /> Assign DB
                          </button>
                          <button
                            onClick={() => setPwModal({ user, newPass: generateStrongPassword(18) })}
                            className="bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 font-semibold px-2.5 py-1.5 rounded-lg text-[11px] flex items-center gap-1 cursor-pointer"
                            title="Change password"
                          >
                            <Edit3 className="w-3 h-3 text-amber-400" /> Password
                          </button>
                          <button
                            onClick={() => setDeleteUserModal(user)}
                            className="p-1.5 rounded-lg bg-slate-950 hover:bg-rose-500/20 text-slate-400 hover:text-rose-400 border border-slate-800 hover:border-rose-500/40 cursor-pointer"
                            title="Delete database user"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* ==================== CREATE DATABASE USER MODAL ==================== */}
      {showCreateModal && (
        <div className="fixed inset-0 bg-slate-950/85 backdrop-blur-md z-50 flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateUser}
            className="bg-slate-900 border border-slate-700/80 w-full max-w-lg rounded-2xl p-6 space-y-4 shadow-2xl"
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="font-bold text-base text-white flex items-center gap-2">
                <UserPlus className="w-5 h-5 text-cyan-400" />
                <span>Create Database User</span>
              </h3>
              <button type="button" onClick={() => setShowCreateModal(false)} className="text-slate-400 hover:text-white cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div>
                <label className="block text-slate-300 font-semibold mb-1.5">Username</label>
                <input
                  type="text"
                  required
                  autoFocus
                  placeholder="e.g. app_user"
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-500 rounded-xl px-3.5 py-2.5 font-mono text-white outline-none"
                />
              </div>

              <div>
                <label className="block text-slate-300 font-semibold mb-1.5">Database Engine</label>
                <select
                  value={newEngine}
                  onChange={(e) => {
                    setNewEngine(e.target.value as 'mysql' | 'mariadb' | 'postgresql');
                    setInitialDbName('');
                  }}
                  className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-500 rounded-xl px-3 py-2.5 text-white outline-none"
                >
                  <option value="mysql">MySQL / MariaDB</option>
                  <option value="postgresql">PostgreSQL</option>
                </select>
              </div>
            </div>

            <div className="text-xs">
              <label className="flex items-center justify-between text-slate-300 font-semibold mb-1.5">
                <span>Password</span>
                <button
                  type="button"
                  onClick={() => setNewPassword(generateStrongPassword(20))}
                  className="text-cyan-400 hover:text-cyan-300 font-bold flex items-center gap-1 cursor-pointer"
                >
                  <Sparkles className="w-3 h-3" /> Generate Strong
                </button>
              </label>
              <input
                type="text"
                required
                minLength={6}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-500 rounded-xl px-3.5 py-2.5 font-mono text-emerald-400 font-bold outline-none"
              />
            </div>

            {newEngine !== 'postgresql' && (
              <div className="text-xs space-y-2">
                <label className="block text-slate-300 font-semibold">Allowed Connection Host</label>
                <div className="grid grid-cols-3 gap-2">
                  {[
                    { id: 'localhost' as const, label: 'Local Only', sub: 'localhost + 127.0.0.1' },
                    { id: '%' as const, label: 'Remote (%)', sub: 'Any IP address' },
                    { id: 'custom' as const, label: 'Custom IP', sub: 'Specific host' },
                  ].map((h) => (
                    <button
                      key={h.id}
                      type="button"
                      onClick={() => setNewHostMode(h.id)}
                      className={`p-2 rounded-xl border text-left cursor-pointer transition-all ${
                        newHostMode === h.id
                          ? 'bg-cyan-500/15 border-cyan-500/50 text-white'
                          : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                      }`}
                    >
                      <div className="font-bold text-[11px]">{h.label}</div>
                      <div className="text-[10px] text-slate-500 font-mono">{h.sub}</div>
                    </button>
                  ))}
                </div>
                {newHostMode === 'custom' && (
                  <input
                    type="text"
                    placeholder="e.g. 192.168.1.50 or 10.0.0.%"
                    value={newCustomHost}
                    onChange={(e) => setNewCustomHost(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-500 rounded-xl px-3.5 py-2 font-mono text-white outline-none"
                  />
                )}
              </div>
            )}

            {/* Optional Immediate Assignment */}
            <div className="bg-slate-950/90 border border-slate-800 rounded-xl p-3.5 space-y-3 text-xs">
              <div className="font-bold text-slate-300 flex items-center gap-1.5">
                <Link2 className="w-3.5 h-3.5 text-emerald-400" />
                <span>Assign to Database Immediately (Optional)</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <select
                  value={initialDbName}
                  onChange={(e) => setInitialDbName(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 font-mono text-white outline-none"
                >
                  <option value="">-- Don't assign yet --</option>
                  {sqlDatabases
                    .filter((d) => enginesCompatible(d.engine, newEngine))
                    .map((d) => (
                      <option key={d.id} value={d.name}>
                        {d.name} ({d.engine})
                      </option>
                    ))}
                </select>
                <select
                  value={initialPrivPreset}
                  disabled={!initialDbName}
                  onChange={(e) => setInitialPrivPreset(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-700 disabled:opacity-40 rounded-lg px-3 py-2 text-white outline-none"
                >
                  <option value="ALL PRIVILEGES">All Privileges (Full)</option>
                  <option value="APP_STANDARD">App Standard</option>
                  <option value="READ_WRITE">Read &amp; Write</option>
                  <option value="READ_ONLY">Read Only (SELECT)</option>
                </select>
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowCreateModal(false)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold px-4 py-2.5 rounded-xl cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={busy || !newUsername.trim()}
                className="bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-slate-950 text-xs font-extrabold px-5 py-2.5 rounded-xl cursor-pointer flex items-center gap-1.5"
              >
                <Check className="w-4 h-4" /> {busy ? 'Creating...' : 'Create User'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* ==================== ASSIGN USER TO DATABASE / PRIVILEGES MODAL ==================== */}
      {grantModal && (
        <div className="fixed inset-0 bg-slate-950/85 backdrop-blur-md z-50 flex items-center justify-center p-4">
          <form
            onSubmit={handleSaveGrant}
            className="bg-slate-900 border border-slate-700/80 w-full max-w-xl rounded-2xl p-6 space-y-4 shadow-2xl max-h-[90vh] overflow-y-auto"
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="font-bold text-base text-white flex items-center gap-2">
                <Shield className="w-5 h-5 text-emerald-400" />
                <span>Assign User &amp; Configure SQL Privileges</span>
              </h3>
              <button
                type="button"
                onClick={() => {
                  setGrantModal(null);
                  if (onClearAssignTarget) onClearAssignTarget();
                }}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div>
                <label className="block text-slate-300 font-semibold mb-1.5">Database</label>
                <select
                  required
                  value={grantModal.databaseName}
                  onChange={(e) => {
                    const db = sqlDatabases.find((d) => d.name === e.target.value);
                    setGrantModal({
                      ...grantModal,
                      databaseName: e.target.value,
                      engine: db ? normalizeEngine(db.engine) : grantModal.engine,
                    });
                  }}
                  className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-500 rounded-xl px-3 py-2.5 font-mono text-white outline-none"
                >
                  <option value="">-- Select database --</option>
                  {sqlDatabases.map((d) => (
                    <option key={d.id} value={d.name}>
                      [{d.engine.toUpperCase()}] {d.name}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-slate-300 font-semibold mb-1.5">Database User</label>
                <select
                  required
                  value={`${grantModal.username}|${grantModal.host}`}
                  onChange={(e) => {
                    const [u, h] = e.target.value.split('|');
                    const found = users.find((x) => x.username === u && x.host === h);
                    setGrantModal({
                      ...grantModal,
                      username: u || '',
                      host: h || 'localhost',
                      engine: found?.engine || grantModal.engine,
                    });
                  }}
                  className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-500 rounded-xl px-3 py-2.5 font-mono text-white outline-none"
                >
                  <option value="|">-- Select user --</option>
                  {users
                    .filter((u) => !grantModal.databaseName || enginesCompatible(u.engine, grantModal.engine))
                    .map((u) => (
                      <option key={u.id} value={`${u.username}|${u.host}`}>
                        {u.username}@{u.host} ({u.engine})
                      </option>
                    ))}
                </select>
              </div>
            </div>

            {/* Privilege Preset Cards */}
            <div className="space-y-2 text-xs">
              <label className="block text-slate-300 font-semibold">Privilege Level</label>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {PRIVILEGE_PRESETS.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => setGrantModal({ ...grantModal, preset: p.id })}
                    className={`p-2.5 rounded-xl border text-left cursor-pointer transition-all ${
                      grantModal.preset === p.id
                        ? 'bg-emerald-500/15 border-emerald-500/50 text-white'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                    }`}
                  >
                    <div className="font-bold text-xs">{p.label}</div>
                    <div className="text-[10px] text-slate-500 mt-0.5">{p.desc}</div>
                  </button>
                ))}
              </div>
            </div>

            {/* Custom Granular SQL Privilege Checkboxes */}
            {grantModal.preset === 'CUSTOM' && (
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 space-y-2">
                <div className="flex items-center justify-between text-[11px] font-bold text-slate-400">
                  <span>Select Granular SQL Privileges</span>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => setGrantModal({ ...grantModal, customPrivs: new Set(ALL_GRANULAR_PRIVILEGES) })}
                      className="text-cyan-400 hover:underline cursor-pointer"
                    >
                      Select All
                    </button>
                    <button
                      type="button"
                      onClick={() => setGrantModal({ ...grantModal, customPrivs: new Set() })}
                      className="text-slate-500 hover:text-white cursor-pointer"
                    >
                      Clear
                    </button>
                  </div>
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 pt-1">
                  {ALL_GRANULAR_PRIVILEGES.map((priv) => {
                    const checked = grantModal.customPrivs.has(priv);
                    return (
                      <label
                        key={priv}
                        className={`flex items-center gap-2 text-[11px] font-mono px-2.5 py-1.5 rounded-lg border cursor-pointer ${
                          checked
                            ? 'bg-cyan-500/10 border-cyan-500/40 text-cyan-200'
                            : 'bg-slate-900 border-slate-800 text-slate-400'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => {
                            const next = new Set(grantModal.customPrivs);
                            if (next.has(priv)) next.delete(priv);
                            else next.add(priv);
                            setGrantModal({ ...grantModal, customPrivs: next });
                          }}
                          className="accent-cyan-500 cursor-pointer"
                        />
                        <span className="truncate">{priv}</span>
                      </label>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => {
                  setGrantModal(null);
                  if (onClearAssignTarget) onClearAssignTarget();
                }}
                className="bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold px-4 py-2.5 rounded-xl cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={busy || !grantModal.username || !grantModal.databaseName}
                className="bg-emerald-500 hover:bg-emerald-400 disabled:opacity-40 text-slate-950 text-xs font-extrabold px-5 py-2.5 rounded-xl cursor-pointer flex items-center gap-1.5"
              >
                <Check className="w-4 h-4" /> {busy ? 'Applying...' : 'Save Privileges'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* ==================== CHANGE USER PASSWORD MODAL ==================== */}
      {pwModal && (
        <div className="fixed inset-0 bg-slate-950/85 backdrop-blur-md z-50 flex items-center justify-center p-4">
          <form
            onSubmit={handleUpdatePassword}
            className="bg-slate-900 border border-slate-700 w-full max-w-md rounded-2xl p-6 space-y-4 shadow-2xl"
          >
            <div className="flex items-center justify-between">
              <h3 className="font-bold text-sm text-white flex items-center gap-2">
                <Key className="w-4 h-4 text-amber-400" />
                <span>Update Password — {pwModal.user.username}@{pwModal.user.host}</span>
              </h3>
              <button type="button" onClick={() => setPwModal(null)} className="text-slate-400 hover:text-white cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-1.5 text-xs">
              <label className="flex items-center justify-between text-slate-300 font-semibold">
                <span>New Password</span>
                <button
                  type="button"
                  onClick={() => setPwModal({ ...pwModal, newPass: generateStrongPassword(20) })}
                  className="text-cyan-400 hover:underline cursor-pointer"
                >
                  Generate
                </button>
              </label>
              <input
                type="text"
                required
                minLength={6}
                value={pwModal.newPass}
                onChange={(e) => setPwModal({ ...pwModal, newPass: e.target.value })}
                className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-500 rounded-xl px-3.5 py-2.5 font-mono text-emerald-400 font-bold outline-none"
              />
            </div>

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setPwModal(null)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold px-4 py-2 rounded-xl cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={busy}
                className="bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-extrabold px-4 py-2 rounded-xl cursor-pointer"
              >
                {busy ? 'Updating...' : 'Update Password'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* ==================== DELETE USER CONFIRMATION MODAL ==================== */}
      {deleteUserModal && (
        <div className="fixed inset-0 bg-slate-950/85 backdrop-blur-md z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-rose-500/40 w-full max-w-md rounded-2xl p-6 space-y-4 shadow-2xl">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-rose-500/15 border border-rose-500/30 flex items-center justify-center text-rose-400 shrink-0">
                <AlertTriangle className="w-5 h-5" />
              </div>
              <div>
                <h3 className="font-bold text-sm text-white">Delete Database User?</h3>
                <p className="text-xs text-slate-400">
                  Drops <code className="text-rose-300">{deleteUserModal.username}@{deleteUserModal.host}</code> from{' '}
                  {deleteUserModal.engine.toUpperCase()} and revokes all {(deleteUserModal.grants || []).length} grant(s).
                </p>
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setDeleteUserModal(null)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold px-4 py-2 rounded-xl cursor-pointer"
              >
                Cancel
              </button>
              <button
                disabled={busy}
                onClick={handleDeleteUser}
                className="bg-rose-600 hover:bg-rose-500 text-white text-xs font-bold px-4 py-2 rounded-xl cursor-pointer"
              >
                {busy ? 'Deleting...' : 'Drop User'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
