import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Code2,
  Eye,
  Globe,
  KeyRound,
  Mail,
  Search,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  UserCog,
  Users,
  Activity,
  X,
} from 'lucide-react';

export interface TeamMemberRow {
  id: number | string;
  name?: string;
  username: string;
  email?: string;
  role: string;
  raw_role?: string;
  permissions?: string[];
  two_factor_enabled?: boolean;
  status?: string;
  last_login?: string;
  access?: {
    sites?: string[];
    can_create_sites?: boolean;
    max_websites?: number;
    mail_enabled?: boolean;
    mail_domains?: string[];
    max_mailboxes?: number;
    max_quota_mb?: number;
    max_total_quota_mb?: number;
  };
}

interface TeamMembersTableProps {
  members: TeamMemberRow[];
  currentUsername: string;
  onEditRole: (member: TeamMemberRow) => void;
  onEditAccess: (member: TeamMemberRow) => void;
  onResetPassword: (member: TeamMemberRow) => void;
  onRevokeMember: (member: TeamMemberRow) => void;
}

function normalizeRole(m: TeamMemberRow): 'admin' | 'developer' | 'operator' | 'viewer' {
  const r = (m.raw_role || m.role || '').toLowerCase();
  if (r.includes('admin') || r.includes('owner')) return 'admin';
  if (r.includes('oper')) return 'operator';
  if (r.includes('view')) return 'viewer';
  return 'developer';
}

function formatActivityTime(raw?: string): string {
  if (!raw) return 'No login recorded';
  if (raw.startsWith('0001-01-01')) return 'No login recorded';
  const d = new Date(raw);
  if (Number.isNaN(d.getTime()) || d.getUTCFullYear() <= 1970) return 'No login recorded';
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

const ROLE_META: Record<
  'admin' | 'developer' | 'operator' | 'viewer',
  {
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    badge: string;
    avatar: string;
  }
> = {
  admin: {
    label: 'Super Admin',
    icon: ShieldCheck,
    badge: 'bg-purple-500/10 text-purple-300 border-purple-500/30',
    avatar: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
  },
  developer: {
    label: 'Developer',
    icon: Code2,
    badge: 'bg-cyan-500/10 text-cyan-300 border-cyan-500/30',
    avatar: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  },
  operator: {
    label: 'Security Operator',
    icon: Activity,
    badge: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
    avatar: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  },
  viewer: {
    label: 'Viewer',
    icon: Eye,
    badge: 'bg-slate-800 text-slate-300 border-slate-700',
    avatar: 'bg-slate-800 text-slate-300 border-slate-700',
  },
};

export const TeamMembersTable: React.FC<TeamMembersTableProps> = ({
  members,
  currentUsername,
  onEditRole,
  onEditAccess,
  onResetPassword,
  onRevokeMember,
}) => {
  const [search, setSearch] = useState('');
  const [roleFilter, setRoleFilter] = useState<'all' | 'admin' | 'developer' | 'operator' | 'viewer'>('all');

  const counts = useMemo(() => {
    const c = { all: members.length, admin: 0, developer: 0, operator: 0, viewer: 0 };
    for (const m of members) {
      c[normalizeRole(m)]++;
    }
    return c;
  }, [members]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return members.filter((m) => {
      const r = normalizeRole(m);
      if (roleFilter !== 'all' && r !== roleFilter) return false;
      if (!q) return true;
      return (
        (m.name || '').toLowerCase().includes(q) ||
        (m.username || '').toLowerCase().includes(q) ||
        (m.email || '').toLowerCase().includes(q) ||
        ROLE_META[r].label.toLowerCase().includes(q)
      );
    });
  }, [members, search, roleFilter]);

  return (
    <div className="bg-slate-900/80 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
      {/* Toolbar: Search + Role Filter Pills */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-5 py-4 border-b border-slate-800/80 bg-slate-950/40">
        <div className="relative flex-1 max-w-sm">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search member by name, username, or email..."
            className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500/60 rounded-xl pl-9 pr-8 py-2 text-xs text-slate-200 placeholder:text-slate-500 outline-none transition-colors"
          />
          {search && (
            <button
              onClick={() => setSearch('')}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-200 cursor-pointer"
              title="Clear search"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        <div className="flex items-center gap-1.5 flex-wrap">
          {(
            [
              { id: 'all', label: 'All' },
              { id: 'admin', label: 'Super Admin' },
              { id: 'developer', label: 'Developer' },
              { id: 'operator', label: 'Operator' },
              { id: 'viewer', label: 'Viewer' },
            ] as const
          ).map((tab) => {
            const active = roleFilter === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setRoleFilter(tab.id)}
                className={`px-2.5 py-1.5 rounded-lg text-xs font-semibold transition-all cursor-pointer inline-flex items-center gap-1.5 border ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40'
                    : 'bg-slate-950/60 text-slate-400 border-slate-800 hover:text-slate-200 hover:border-slate-700'
                }`}
              >
                <span>{tab.label}</span>
                <span className={`text-[10px] font-mono px-1.5 rounded-full ${active ? 'bg-cyan-500/20 text-cyan-200' : 'bg-slate-800 text-slate-400'}`}>
                  {counts[tab.id]}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Responsive Table */}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-950/70 text-slate-400 border-b border-slate-800 text-[11px] uppercase tracking-wider font-semibold">
            <tr>
              <th className="py-3.5 px-5">Member</th>
              <th className="py-3.5 px-4">Role</th>
              <th className="py-3.5 px-4">Access &amp; Quotas</th>
              <th className="py-3.5 px-4">Security &amp; Status</th>
              <th className="py-3.5 px-5 text-right">Actions</th>
            </tr>
          </thead>

          <tbody className="divide-y divide-slate-800/60 text-slate-200">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-12 px-5 text-center">
                  <Users className="w-8 h-8 text-slate-600 mx-auto mb-2" />
                  <p className="text-sm font-semibold text-slate-300">No team members match your filter</p>
                  <p className="text-xs text-slate-500 mt-0.5">Try clearing your search or switching the role filter.</p>
                </td>
              </tr>
            ) : (
              filtered.map((m) => {
                const roleKey = normalizeRole(m);
                const meta = ROLE_META[roleKey];
                const RoleIcon = meta.icon;
                const isAdmin = roleKey === 'admin';
                const isSelf = m.username === currentUsername;

                const sites = m.access?.sites || [];
                const canCreate = !!m.access?.can_create_sites && roleKey !== 'viewer';
                const maxSites = m.access?.max_websites || 0;
                const mailEnabled = !!m.access?.mail_enabled;
                const mailDomains = m.access?.mail_domains || [];
                const maxBoxes = m.access?.max_mailboxes || 0;

                const initials = (m.name || m.username || '?')
                  .split(/\s+/)
                  .map((w) => w[0])
                  .join('')
                  .slice(0, 2)
                  .toUpperCase();

                return (
                  <tr key={m.id} className="hover:bg-slate-800/35 transition-colors">
                    {/* Member */}
                    <td className="py-4 px-5">
                      <div className="flex items-center gap-3 min-w-[200px]">
                        <div className={`w-9 h-9 rounded-full border flex items-center justify-center text-xs font-bold shrink-0 ${meta.avatar}`}>
                          {initials}
                        </div>
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="font-bold text-white text-sm truncate">
                              {m.name || m.username}
                            </span>
                            {isSelf && (
                              <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 whitespace-nowrap">
                                You
                              </span>
                            )}
                          </div>
                          <div className="text-[11px] text-slate-400 truncate flex items-center gap-1.5 mt-0.5">
                            <span className="font-mono text-slate-400">@{m.username}</span>
                            {m.email && (
                              <>
                                <span className="text-slate-600">•</span>
                                <span className="truncate">{m.email}</span>
                              </>
                            )}
                          </div>
                        </div>
                      </div>
                    </td>

                    {/* Role */}
                    <td className="py-4 px-4 whitespace-nowrap">
                      <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-bold border whitespace-nowrap ${meta.badge}`}>
                        <RoleIcon className="w-3.5 h-3.5 shrink-0" />
                        <span>{meta.label}</span>
                      </span>
                    </td>

                    {/* Access & Quotas */}
                    <td className="py-4 px-4">
                      {isAdmin ? (
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-semibold bg-purple-500/10 text-purple-300 border border-purple-500/25 whitespace-nowrap">
                            <Shield className="w-3.5 h-3.5 shrink-0" />
                            Full Server Access
                          </span>
                          <span className="text-[11px] text-slate-500">All websites, mail, security &amp; team</span>
                        </div>
                      ) : (
                        <div className="flex items-center gap-2 flex-wrap min-w-[230px]">
                          <button
                            type="button"
                            onClick={() => onEditAccess(m)}
                            title={sites.length > 0 ? `Assigned websites: ${sites.join(', ')}` : 'Click to assign websites'}
                            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-semibold border transition-all cursor-pointer whitespace-nowrap ${
                              sites.length > 0 || canCreate
                                ? 'bg-cyan-500/10 text-cyan-300 border-cyan-500/30 hover:bg-cyan-500/20'
                                : 'bg-slate-950/60 text-slate-400 border-slate-800 hover:border-slate-700'
                            }`}
                          >
                            <Globe className="w-3.5 h-3.5 shrink-0" />
                            <span>
                              {canCreate
                                ? `${sites.length}/${maxSites > 0 ? maxSites : '∞'} sites`
                                : sites.length > 0
                                ? `${sites.length} ${sites.length === 1 ? 'site' : 'sites'}`
                                : 'No sites'}
                            </span>
                            {canCreate && (
                              <span className="text-[10px] px-1.5 py-0.2 rounded bg-cyan-500/20 text-cyan-200 font-bold">
                                +Create
                              </span>
                            )}
                          </button>

                          <button
                            type="button"
                            onClick={() => onEditAccess(m)}
                            title={mailEnabled ? `Mail domains: ${mailDomains.join(', ')}` : 'Click to configure email access'}
                            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-semibold border transition-all cursor-pointer whitespace-nowrap ${
                              mailEnabled
                                ? 'bg-purple-500/10 text-purple-300 border-purple-500/30 hover:bg-purple-500/20'
                                : 'bg-slate-950/60 text-slate-500 border-slate-800 hover:border-slate-700'
                            }`}
                          >
                            <Mail className="w-3.5 h-3.5 shrink-0" />
                            <span>
                              {mailEnabled
                                ? `${mailDomains.length} ${mailDomains.length === 1 ? 'domain' : 'domains'} • ${maxBoxes > 0 ? maxBoxes : '∞'} ${maxBoxes === 1 ? 'box' : 'boxes'}`
                                : 'No email'}
                            </span>
                          </button>

                          {roleKey === 'viewer' && (
                            <span className="inline-flex items-center px-2 py-0.5 rounded-md text-[10px] font-semibold bg-slate-800 text-slate-400 border border-slate-700 whitespace-nowrap">
                              Read-only
                            </span>
                          )}
                        </div>
                      )}
                    </td>

                    {/* Security & Status */}
                    <td className="py-4 px-4 whitespace-nowrap">
                      <div className="space-y-1">
                        <div className="flex items-center gap-2">
                          <span
                            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold uppercase border ${
                              (m.status || 'active') === 'active'
                                ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                                : 'bg-amber-500/10 text-amber-400 border-amber-500/30'
                            }`}
                          >
                            <span className={`w-1.5 h-1.5 rounded-full ${(m.status || 'active') === 'active' ? 'bg-emerald-400' : 'bg-amber-400'}`} />
                            {m.status || 'active'}
                          </span>

                          {m.two_factor_enabled ? (
                            <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold text-[11px]">
                              <CheckCircle2 className="w-3.5 h-3.5" /> 2FA On
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-amber-400 font-medium text-[11px]">
                              <AlertTriangle className="w-3.5 h-3.5" /> 2FA Off
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] text-slate-500">
                          {formatActivityTime(m.last_login)}
                        </div>
                      </div>
                    </td>

                    {/* Actions */}
                    <td className="py-4 px-5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center justify-end gap-1.5">
                        {!isAdmin && (
                          <button
                            type="button"
                            onClick={() => onEditAccess(m)}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 font-semibold text-xs transition-all cursor-pointer whitespace-nowrap"
                            title="Assign websites, creation limits & email access"
                          >
                            <SlidersHorizontal className="w-3.5 h-3.5" />
                            <span>Access</span>
                          </button>
                        )}
                        {!isAdmin && (
                          <button
                            type="button"
                            onClick={() => onEditRole(m)}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 font-semibold text-xs transition-all cursor-pointer whitespace-nowrap"
                            title="Edit member role"
                          >
                            <UserCog className="w-3.5 h-3.5" />
                            <span>Role</span>
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => onResetPassword(m)}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-amber-300 border border-slate-700 font-semibold text-xs transition-all cursor-pointer whitespace-nowrap"
                          title="Reset password"
                        >
                          <KeyRound className="w-3.5 h-3.5" />
                          <span>Password</span>
                        </button>
                        {!isSelf && (
                          <button
                            type="button"
                            onClick={() => onRevokeMember(m)}
                            className="inline-flex items-center justify-center p-1.5 rounded-lg bg-slate-900 hover:bg-rose-500/15 text-slate-400 hover:text-rose-400 border border-slate-800 hover:border-rose-500/30 transition-all cursor-pointer"
                            title={`Revoke access and remove ${m.username}`}
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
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
  );
};
