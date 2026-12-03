import React from 'react';
import { Database, Users, Shield, Sparkles, Link2 } from 'lucide-react';
import type { DatabaseUserItem, DatabaseGrantItem } from './DatabaseUsersPanel';

export interface SiteDbOption {
  id: number;
  name: string;
  engine: string;
  host: string;
  port: number;
  username?: string;
  assigned_users?: DatabaseGrantItem[];
}

export interface SiteDbConfig {
  mode: 'new' | 'existing' | 'none';
  engine: 'mysql' | 'mariadb' | 'pgsql' | 'sqlite';
  dbName: string;
  existingDbName: string;
  host: string;
  port: number;
  userMode: 'new' | 'existing';
  username: string;
  password: string;
  existingUserKey: string; // "username|host"
  userHost: 'localhost' | '%';
  privileges: string;
}

interface WebsiteDatabaseSelectorProps {
  stack: 'wordpress' | 'laravel';
  domain: string;
  config: SiteDbConfig;
  onChange: (next: SiteDbConfig) => void;
  databases: SiteDbOption[];
  dbUsers: DatabaseUserItem[];
}

function enginesMatch(a: string, b: string): boolean {
  const norm = (x: string) => {
    const l = (x || 'mysql').toLowerCase();
    if (l === 'pgsql' || l === 'postgres' || l === 'postgresql') return 'postgresql';
    if (l === 'mysql' || l === 'mariadb') return 'mysql';
    return l;
  };
  return norm(a) === norm(b);
}

function randomDbPass(len = 18): string {
  const chars = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%';
  const arr = new Uint8Array(len);
  window.crypto.getRandomValues(arr);
  return Array.from(arr, (b) => chars[b % chars.length]).join('');
}

export const WebsiteDatabaseSelector: React.FC<WebsiteDatabaseSelectorProps> = ({
  stack,
  domain,
  config,
  onChange,
  databases,
  dbUsers,
}) => {
  const isWP = stack === 'wordpress';
  const cleanDomain = (domain.trim() || (isWP ? 'mysite' : 'app')).replace(/[^a-z0-9]/gi, '_').toLowerCase();

  // Filter existing databases compatible with this stack
  const compatibleDbs = databases.filter((d) => {
    const e = (d.engine || 'mysql').toLowerCase();
    if (isWP) return e === 'mysql' || e === 'mariadb';
    return e === 'mysql' || e === 'mariadb' || e === 'postgresql' || e === 'pgsql' || e === 'sqlite';
  });

  const selectedExistingDb = compatibleDbs.find((d) => d.name === config.existingDbName);
  const activeEngine =
    config.mode === 'existing' && selectedExistingDb
      ? (selectedExistingDb.engine === 'postgresql' ? 'pgsql' : (selectedExistingDb.engine as SiteDbConfig['engine']))
      : config.engine;

  const isSqlite = activeEngine === 'sqlite';
  const isPg = activeEngine === 'pgsql';

  const compatibleUsers = dbUsers.filter((u) => enginesMatch(u.engine, activeEngine));

  const isUserAssignedToSelectedDb = (u: DatabaseUserItem): boolean => {
    if (!selectedExistingDb) return false;
    return (u.grants || []).some(
      (g) => g.database_name.toLowerCase() === selectedExistingDb.name.toLowerCase()
    );
  };

  const modes: { id: 'new' | 'existing' | 'none'; label: string; desc: string }[] = isWP
    ? [
        { id: 'new', label: 'Create New DB', desc: 'Auto-provision MySQL' },
        { id: 'existing', label: 'Use Existing DB', desc: `${compatibleDbs.length} available` },
      ]
    : [
        { id: 'new', label: 'Create New DB', desc: 'Auto-provision' },
        { id: 'existing', label: 'Use Existing DB', desc: `${compatibleDbs.length} available` },
        { id: 'none', label: 'No Database', desc: 'Skip DB setup' },
      ];

  return (
    <div className="space-y-3 pt-2 border-t border-slate-800/80 text-xs">
      {/* Header + Mode Switcher */}
      <div className="flex items-center justify-between">
        <span className="text-[11px] font-bold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
          <Database className="w-3.5 h-3.5 text-cyan-400" />
          <span>Database &amp; User Assignment</span>
        </span>
        <span className="text-[10px] font-mono text-slate-500">
          Synced with Database Users &amp; Grants
        </span>
      </div>

      <div className={`grid gap-2 ${modes.length === 2 ? 'grid-cols-2' : 'grid-cols-3'}`}>
        {modes.map((m) => (
          <button
            key={m.id}
            type="button"
            onClick={() => {
              const next: SiteDbConfig = { ...config, mode: m.id };
              if (m.id === 'existing' && !next.existingDbName && compatibleDbs[0]) {
                const first = compatibleDbs[0];
                next.existingDbName = first.name;
                const firstGrant = first.assigned_users?.[0];
                if (firstGrant) {
                  next.userMode = 'existing';
                  next.existingUserKey = `${firstGrant.username}|${firstGrant.host}`;
                }
              }
              onChange(next);
            }}
            className={`p-2.5 rounded-xl border text-left transition-all cursor-pointer ${
              config.mode === m.id
                ? 'bg-cyan-500/15 border-cyan-500/50 text-white shadow-md shadow-cyan-500/10'
                : 'bg-slate-900/70 border-slate-800 text-slate-400 hover:border-slate-700 hover:text-slate-200'
            }`}
          >
            <div className="text-xs font-bold">{m.label}</div>
            <div className="text-[10px] text-slate-500 font-mono mt-0.5">{m.desc}</div>
          </button>
        ))}
      </div>

      {/* MODE: NO DATABASE (Laravel only) */}
      {config.mode === 'none' && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-3 text-slate-400">
          No database will be created or linked. Database variables in <code className="text-cyan-300">.env</code> will be commented out.
        </div>
      )}

      {/* MODE: CREATE NEW DATABASE */}
      {config.mode === 'new' && (
        <div className="space-y-3 bg-slate-900/60 border border-slate-800/80 rounded-xl p-3.5">
          {/* Engine Picker (Laravel supports 4 engines; WP uses MySQL/MariaDB) */}
          {!isWP && (
            <div>
              <label className="block text-[11px] text-slate-400 font-semibold mb-1.5">Database Engine</label>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                {[
                  { id: 'mysql' as const, name: 'MySQL', port: 3306, tag: 'Default' },
                  { id: 'mariadb' as const, name: 'MariaDB', port: 3306, tag: 'Drop-in' },
                  { id: 'pgsql' as const, name: 'PostgreSQL', port: 5432, tag: 'PGSQL' },
                  { id: 'sqlite' as const, name: 'SQLite', port: 0, tag: 'Zero-config' },
                ].map((eng) => (
                  <button
                    key={eng.id}
                    type="button"
                    onClick={() =>
                      onChange({
                        ...config,
                        engine: eng.id,
                        port: eng.port,
                        existingUserKey: '',
                      })
                    }
                    className={`px-2.5 py-2 rounded-lg border text-left transition-all cursor-pointer ${
                      config.engine === eng.id
                        ? 'bg-emerald-500/15 border-emerald-500/50 text-emerald-300'
                        : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <div className="text-xs font-bold flex items-center justify-between">
                      <span>{eng.name}</span>
                      <span className="text-[9px] font-mono opacity-75">{eng.port ? `:${eng.port}` : 'file'}</span>
                    </div>
                    <div className="text-[10px] text-slate-500 mt-0.5">{eng.tag}</div>
                  </button>
                ))}
              </div>
            </div>
          )}

          {isSqlite ? (
            <div className="bg-slate-950 border border-emerald-500/30 rounded-lg p-3 font-mono text-emerald-300 space-y-1">
              <div className="text-[10px] uppercase text-slate-400 font-sans font-bold">SQLite Database Path</div>
              <div className="truncate">/var/www/html/{domain.trim() || 'your-domain.com'}/database/database.sqlite</div>
              <div className="text-[10px] text-slate-500 font-sans">
                File will be initialized automatically with www-data permissions and linked in .env.
              </div>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-400 mb-1">Database Name</label>
                <input
                  type="text"
                  placeholder={`${isWP ? 'wp' : 'lrv'}_${cleanDomain}`}
                  value={config.dbName}
                  onChange={(e) => onChange({ ...config, dbName: e.target.value })}
                  className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500 rounded-lg px-3 py-1.5 font-mono text-white outline-none"
                />
              </div>
              <div className="grid grid-cols-3 gap-2">
                <div className="col-span-2">
                  <label className="block text-slate-400 mb-1">Host</label>
                  <input
                    type="text"
                    value={config.host}
                    onChange={(e) => onChange({ ...config, host: e.target.value })}
                    className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500 rounded-lg px-2.5 py-1.5 font-mono text-white outline-none"
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Port</label>
                  <input
                    type="number"
                    value={config.port}
                    onChange={(e) => onChange({ ...config, port: parseInt(e.target.value, 10) || (isPg ? 5432 : 3306) })}
                    className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500 rounded-lg px-2.5 py-1.5 font-mono text-cyan-300 outline-none"
                  />
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* MODE: USE EXISTING DATABASE */}
      {config.mode === 'existing' && (
        <div className="space-y-3 bg-slate-900/60 border border-slate-800/80 rounded-xl p-3.5">
          <div>
            <label className="block text-slate-400 mb-1.5 font-semibold">Select Existing Server Database</label>
            {compatibleDbs.length === 0 ? (
              <div className="bg-amber-500/10 border border-amber-500/30 text-amber-300 rounded-lg p-3">
                No compatible databases found yet. Switch to <strong>Create New DB</strong> to auto-provision one.
              </div>
            ) : (
              <select
                value={config.existingDbName}
                onChange={(e) => {
                  const chosen = compatibleDbs.find((d) => d.name === e.target.value);
                  const firstGrant = chosen?.assigned_users?.[0];
                  onChange({
                    ...config,
                    existingDbName: e.target.value,
                    existingUserKey: firstGrant ? `${firstGrant.username}|${firstGrant.host}` : '',
                    userMode: firstGrant ? 'existing' : config.userMode,
                  });
                }}
                className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-500 rounded-lg px-3 py-2 font-mono text-white outline-none"
              >
                <option value="">-- Choose an existing database --</option>
                {compatibleDbs.map((db) => (
                  <option key={db.id} value={db.name}>
                    [{db.engine.toUpperCase()}] {db.name} ({db.host || '127.0.0.1'}{db.port ? `:${db.port}` : ''})
                    {db.assigned_users && db.assigned_users.length > 0 ? ` — ${db.assigned_users.length} user(s)` : ''}
                  </option>
                ))}
              </select>
            )}
          </div>
        </div>
      )}

      {/* UNIFIED DATABASE USER & PRIVILEGES SELECTOR (for SQL engines when mode != none) */}
      {config.mode !== 'none' && !isSqlite && (config.mode === 'new' || selectedExistingDb) && (
        <div className="space-y-3 bg-slate-900/60 border border-slate-800/80 rounded-xl p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-bold text-slate-300 flex items-center gap-1.5">
              <Users className="w-3.5 h-3.5 text-emerald-400" />
              <span>Database User &amp; Privileges</span>
            </span>
            <div className="flex bg-slate-950 p-0.5 rounded-lg border border-slate-800">
              <button
                type="button"
                onClick={() => onChange({ ...config, userMode: 'new' })}
                className={`px-2.5 py-1 rounded-md text-[11px] font-bold cursor-pointer transition-all ${
                  config.userMode === 'new' ? 'bg-cyan-500 text-slate-950' : 'text-slate-400 hover:text-white'
                }`}
              >
                + Create New User
              </button>
              <button
                type="button"
                onClick={() => onChange({ ...config, userMode: 'existing' })}
                className={`px-2.5 py-1 rounded-md text-[11px] font-bold cursor-pointer transition-all ${
                  config.userMode === 'existing' ? 'bg-emerald-500 text-slate-950' : 'text-slate-400 hover:text-white'
                }`}
              >
                Use Existing User ({compatibleUsers.length})
              </button>
            </div>
          </div>

          {config.userMode === 'new' ? (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-400 mb-1">DB Username</label>
                <input
                  type="text"
                  placeholder="Auto-generated if empty"
                  value={config.username}
                  onChange={(e) => onChange({ ...config, username: e.target.value })}
                  className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500 rounded-lg px-3 py-1.5 font-mono text-white outline-none"
                />
              </div>
              <div>
                <label className="flex items-center justify-between text-slate-400 mb-1">
                  <span>DB Password</span>
                  <button
                    type="button"
                    onClick={() => onChange({ ...config, password: randomDbPass(18) })}
                    className="text-[10px] text-cyan-400 hover:underline font-bold flex items-center gap-0.5 cursor-pointer"
                  >
                    <Sparkles className="w-2.5 h-2.5" /> Generate
                  </button>
                </label>
                <input
                  type="text"
                  value={config.password}
                  onChange={(e) => onChange({ ...config, password: e.target.value })}
                  className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500 rounded-lg px-3 py-1.5 font-mono text-emerald-400 font-bold outline-none"
                />
              </div>
              {!isPg && (
                <div>
                  <label className="block text-slate-400 mb-1">Allowed User Host</label>
                  <select
                    value={config.userHost}
                    onChange={(e) => onChange({ ...config, userHost: e.target.value as 'localhost' | '%' })}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 font-mono text-white outline-none"
                  >
                    <option value="localhost">Local Only (localhost + 127.0.0.1)</option>
                    <option value="%">Remote Access (%)</option>
                  </select>
                </div>
              )}
              <div>
                <label className="block text-slate-400 mb-1 flex items-center gap-1">
                  <Shield className="w-3 h-3 text-emerald-400" /> SQL Privileges
                </label>
                <select
                  value={config.privileges}
                  onChange={(e) => onChange({ ...config, privileges: e.target.value })}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-white outline-none"
                >
                  <option value="ALL PRIVILEGES">All Privileges (Recommended)</option>
                  <option value="APP_STANDARD">App Standard (CRUD + Schema)</option>
                  <option value="READ_WRITE">Read &amp; Write Only</option>
                  <option value="READ_ONLY">Read Only (SELECT)</option>
                </select>
              </div>
            </div>
          ) : (
            <div className="space-y-2.5">
              {compatibleUsers.length === 0 ? (
                <div className="bg-amber-500/10 border border-amber-500/30 text-amber-300 rounded-lg p-2.5">
                  No existing {activeEngine.toUpperCase()} users found. Switch to <strong>+ Create New User</strong> above.
                </div>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-400 mb-1 flex items-center gap-1">
                      <Link2 className="w-3 h-3 text-cyan-400" /> Select Existing DB User
                    </label>
                    <select
                      value={config.existingUserKey}
                      onChange={(e) => onChange({ ...config, existingUserKey: e.target.value })}
                      className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-500 rounded-lg px-3 py-2 font-mono text-white outline-none"
                    >
                      <option value="">-- Choose existing user --</option>
                      {compatibleUsers.map((u) => {
                        const assigned = isUserAssignedToSelectedDb(u);
                        return (
                          <option key={u.id} value={`${u.username}|${u.host}`}>
                            {u.username}@{u.host} ({u.engine}){assigned ? ' ★ Assigned' : ''}
                          </option>
                        );
                      })}
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-400 mb-1 flex items-center gap-1">
                      <Shield className="w-3 h-3 text-emerald-400" /> Privileges on this DB
                    </label>
                    <select
                      value={config.privileges}
                      onChange={(e) => onChange({ ...config, privileges: e.target.value })}
                      className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-white outline-none"
                    >
                      <option value="ALL PRIVILEGES">All Privileges (Full Access)</option>
                      <option value="APP_STANDARD">App Standard (CRUD + Schema)</option>
                      <option value="READ_WRITE">Read &amp; Write Only</option>
                      <option value="READ_ONLY">Read Only (SELECT)</option>
                    </select>
                  </div>
                </div>
              )}
              {config.existingUserKey && (
                <div className="text-[11px] text-slate-400 bg-slate-950 border border-slate-800 rounded-lg px-3 py-2">
                  The selected user&apos;s stored password will be written automatically to{' '}
                  <code className="text-cyan-300">{isWP ? 'wp-config.php' : '.env'}</code>, and the chosen SQL privileges will be granted on this database.
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
