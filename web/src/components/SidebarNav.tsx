import React, { useState, useMemo } from 'react';
import {
  Activity,
  Globe,
  Bug,
  Database,
  Folder,
  Server,
  Mail,
  Users,
  ShieldCheck,
  Code,
  Cloud,
  Bell,
  UserCheck,
  Search,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Plus,
  X,
} from 'lucide-react';

export interface SidebarNavProps {
  activeTab: string;
  hasActiveManageSite: boolean;
  hasActiveManageDb: boolean;
  counts: {
    websites: number;
    errors: number;
    databases: number;
    mailboxes: number;
    teamMembers: number;
  };
  username: string;
  onSelectTab: (tab: string) => void;
  onQuickAddWebsite: () => void;
  /** When set, only these tab ids are shown (non-admin members). null/undefined = everything. */
  allowedTabs?: string[] | null;
  /** Whether the quick "+ New Website" button is shown. Defaults to !allowedTabs. */
  canCreateWebsite?: boolean;
}

interface NavItem {
  id: string;
  label: string;
  keywords: string;
  icon: React.ComponentType<{ className?: string }>;
  accentClass: string;
  hoverAccentClass: string;
  badge?: string | number;
  badgeTone?: 'cyan' | 'emerald' | 'rose' | 'slate' | 'purple' | 'indigo';
  liveDot?: boolean;
  isActive: () => boolean;
}

interface NavSection {
  id: string;
  title: string;
  items: NavItem[];
}

export const SidebarNav: React.FC<SidebarNavProps> = ({
  activeTab,
  hasActiveManageSite,
  hasActiveManageDb,
  counts,
  username,
  onSelectTab,
  onQuickAddWebsite,
  allowedTabs,
  canCreateWebsite,
}) => {
  const showQuickAdd = canCreateWebsite !== undefined ? canCreateWebsite : !allowedTabs;
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    try {
      return localStorage.getItem('hz_sidebar_collapsed') === 'true';
    } catch {
      return false;
    }
  });
  const [query, setQuery] = useState('');
  const [collapsedSections, setCollapsedSections] = useState<Record<string, boolean>>({});

  const toggleCollapsed = () => {
    setCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem('hz_sidebar_collapsed', String(next));
      } catch {
        // ignore storage errors
      }
      return next;
    });
  };

  const toggleSection = (id: string) => {
    setCollapsedSections((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const sections: NavSection[] = useMemo(
    () => [
      {
        id: 'overview',
        title: 'Overview',
        items: [
          {
            id: 'dashboard',
            label: 'Dashboard',
            keywords: 'home overview stats monitor cpu ram live',
            icon: Activity,
            accentClass: 'text-cyan-400',
            hoverAccentClass: 'group-hover:text-cyan-400',
            liveDot: true,
            isActive: () => activeTab === 'dashboard' && !hasActiveManageSite,
          },
          {
            id: 'error_analysis',
            label: 'Error Analysis',
            keywords: 'bugs diagnostics logs crash trace debug',
            icon: Bug,
            accentClass: 'text-amber-400',
            hoverAccentClass: 'group-hover:text-amber-400',
            badge: counts.errors > 0 ? counts.errors : undefined,
            badgeTone: 'rose',
            isActive: () => activeTab === 'error_analysis' && !hasActiveManageSite,
          },
        ],
      },
      {
        id: 'hosting',
        title: 'Hosting & Data',
        items: [
          {
            id: 'websites',
            label: 'Websites',
            keywords: 'domains vhost wordpress laravel nginx ssl sites',
            icon: Globe,
            accentClass: 'text-cyan-400',
            hoverAccentClass: 'group-hover:text-cyan-400',
            badge: counts.websites,
            badgeTone: 'cyan',
            isActive: () => activeTab === 'websites' || hasActiveManageSite,
          },
          {
            id: 'databases',
            label: 'Databases',
            keywords: 'mysql mariadb postgresql sqlite sql users grants tables',
            icon: Database,
            accentClass: 'text-indigo-400',
            hoverAccentClass: 'group-hover:text-indigo-400',
            badge: counts.databases,
            badgeTone: 'slate',
            isActive: () => activeTab === 'databases' && !hasActiveManageSite,
          },
          {
            id: 'ftp',
            label: 'FTP & Files',
            keywords: 'sftp file manager storage upload',
            icon: Folder,
            accentClass: 'text-amber-400',
            hoverAccentClass: 'group-hover:text-amber-400',
            isActive: () => activeTab === 'ftp' && !hasActiveManageSite,
          },
          {
            id: 'email',
            label: 'Email & Webmail',
            keywords: 'mailboxes smtp imap postfix dovecot roundcube',
            icon: Mail,
            accentClass: 'text-purple-400',
            hoverAccentClass: 'group-hover:text-purple-400',
            badge: counts.mailboxes > 0 ? counts.mailboxes : undefined,
            badgeTone: 'purple',
            isActive: () => activeTab === 'email' && !hasActiveManageSite,
          },
          {
            id: 'dns',
            label: 'DNS & Cloudflare',
            keywords: 'records zone cloudflare cname a record',
            icon: Globe,
            accentClass: 'text-amber-400',
            hoverAccentClass: 'group-hover:text-amber-400',
            isActive: () => activeTab === 'dns' && !hasActiveManageSite,
          },
        ],
      },
      {
        id: 'infrastructure',
        title: 'Infrastructure',
        items: [
          {
            id: 'services',
            label: 'Services',
            keywords: 'systemd nginx php-fpm mariadb daemon restart',
            icon: Server,
            accentClass: 'text-emerald-400',
            hoverAccentClass: 'group-hover:text-emerald-400',
            isActive: () => activeTab === 'services' && !hasActiveManageSite,
          },
          {
            id: 'supervisor',
            label: 'App Supervisor',
            keywords: 'pm2 nodejs python workers processes queue',
            icon: Code,
            accentClass: 'text-cyan-400',
            hoverAccentClass: 'group-hover:text-cyan-400',
            badge: 'PM2',
            badgeTone: 'slate',
            isActive: () => activeTab === 'supervisor' && !hasActiveManageSite,
          },
          {
            id: 'migration',
            label: 'SSH Migration',
            keywords: 'import transfer clone server backup remote',
            icon: Cloud,
            accentClass: 'text-indigo-400',
            hoverAccentClass: 'group-hover:text-indigo-400',
            isActive: () => activeTab === 'migration' && !hasActiveManageSite,
          },
        ],
      },
      {
        id: 'security_admin',
        title: 'Security & Admin',
        items: [
          {
            id: 'security',
            label: 'Security & WAF',
            keywords: 'firewall ufw fail2ban ban ip audit hardening',
            icon: ShieldCheck,
            accentClass: 'text-emerald-400',
            hoverAccentClass: 'group-hover:text-emerald-400',
            liveDot: true,
            isActive: () => activeTab === 'security' && !hasActiveManageSite && !hasActiveManageDb,
          },
          {
            id: 'notifications',
            label: 'Alerts & Webhooks',
            keywords: 'slack telegram discord email alert webhook',
            icon: Bell,
            accentClass: 'text-emerald-400',
            hoverAccentClass: 'group-hover:text-emerald-400',
            isActive: () => activeTab === 'notifications' && !hasActiveManageSite,
          },
          {
            id: 'team',
            label: 'Team & RBAC',
            keywords: 'members roles permissions invite users',
            icon: Users,
            accentClass: 'text-cyan-400',
            hoverAccentClass: 'group-hover:text-cyan-400',
            badge: counts.teamMembers > 0 ? counts.teamMembers : undefined,
            badgeTone: 'slate',
            isActive: () => activeTab === 'team' && !hasActiveManageSite && !hasActiveManageDb,
          },
          {
            id: 'profile',
            label: 'Profile & Settings',
            keywords: 'account 2fa totp password panel domain sessions',
            icon: UserCheck,
            accentClass: 'text-cyan-400',
            hoverAccentClass: 'group-hover:text-cyan-400',
            isActive: () => activeTab === 'profile' && !hasActiveManageSite && !hasActiveManageDb,
          },
        ],
      },
    ],
    [activeTab, hasActiveManageSite, hasActiveManageDb, counts]
  );

  const permittedSections = useMemo(() => {
    if (!allowedTabs) return sections;
    return sections
      .map((sec) => ({ ...sec, items: sec.items.filter((item) => allowedTabs.includes(item.id)) }))
      .filter((sec) => sec.items.length > 0);
  }, [sections, allowedTabs]);

  const filteredSections = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return permittedSections;
    return permittedSections
      .map((sec) => ({
        ...sec,
        items: sec.items.filter(
          (item) =>
            item.label.toLowerCase().includes(q) ||
            item.keywords.toLowerCase().includes(q) ||
            sec.title.toLowerCase().includes(q)
        ),
      }))
      .filter((sec) => sec.items.length > 0);
  }, [permittedSections, query]);

  const badgeStyle = (tone: NavItem['badgeTone'], active: boolean) => {
    if (active && tone === 'cyan') return 'bg-cyan-500/25 text-cyan-200 border-cyan-400/40';
    switch (tone) {
      case 'cyan':
        return 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30';
      case 'emerald':
        return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
      case 'rose':
        return 'bg-rose-500/20 text-rose-300 border-rose-500/30';
      case 'purple':
        return 'bg-purple-500/15 text-purple-300 border-purple-500/30';
      case 'indigo':
        return 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30';
      default:
        return 'bg-slate-800/90 text-slate-300 border-slate-700/80';
    }
  };

  return (
    <aside
      className={`${
        collapsed ? 'w-[72px]' : 'w-64'
      } border-r border-slate-800/80 bg-slate-950/75 backdrop-blur-xl flex flex-col shrink-0 transition-all duration-200 select-none overflow-hidden`}
    >
      {/* Top Quick Search & Quick Action */}
      <div className={`p-3 border-b border-slate-800/70 space-y-2.5 ${collapsed ? 'flex flex-col items-center' : ''}`}>
        {!collapsed ? (
          <>
            {showQuickAdd && (
            <button
              onClick={onQuickAddWebsite}
              className="w-full bg-gradient-to-r from-cyan-500/20 to-indigo-500/20 hover:from-cyan-500/30 hover:to-indigo-500/30 text-cyan-200 hover:text-white border border-cyan-500/35 rounded-xl px-3 py-2 text-xs font-bold flex items-center justify-center gap-2 cursor-pointer transition-all shadow-sm shadow-cyan-500/10"
            >
              <Plus className="w-3.5 h-3.5 text-cyan-400" />
              <span>New Website</span>
            </button>
            )}

            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Quick jump..."
                className="w-full bg-slate-900/90 border border-slate-800 focus:border-cyan-500/60 rounded-xl pl-8 pr-7 py-1.5 text-xs text-slate-200 placeholder:text-slate-500 outline-none transition-colors"
              />
              {query && (
                <button
                  onClick={() => setQuery('')}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-white cursor-pointer"
                >
                  <X className="w-3 h-3" />
                </button>
              )}
            </div>
          </>
        ) : (
          showQuickAdd ? (
          <button
            onClick={onQuickAddWebsite}
            title="New Website"
            className="w-10 h-10 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-300 flex items-center justify-center cursor-pointer transition-all"
          >
            <Plus className="w-4 h-4" />
          </button>
          ) : null
        )}
      </div>

      {/* Scrollable Categorized Menu */}
      <nav className="flex-1 overflow-y-auto px-2.5 py-3 space-y-4">
        {filteredSections.length === 0 ? (
          <div className="px-3 py-6 text-center text-xs text-slate-500 font-mono">
            No menu match for "{query}"
          </div>
        ) : (
          filteredSections.map((sec) => {
            const isFolded = !query && !!collapsedSections[sec.id];
            return (
              <div key={sec.id} className="space-y-1">
                {!collapsed ? (
                  <button
                    type="button"
                    onClick={() => toggleSection(sec.id)}
                    className="w-full flex items-center justify-between px-2.5 py-1 text-[10px] font-bold uppercase tracking-widest text-slate-500 hover:text-slate-300 transition-colors cursor-pointer"
                  >
                    <span>{sec.title}</span>
                    <ChevronDown
                      className={`w-3 h-3 transition-transform duration-150 ${isFolded ? '-rotate-90' : ''}`}
                    />
                  </button>
                ) : (
                  <div className="h-px bg-slate-800/70 mx-2 my-1.5" />
                )}

                {(!isFolded || collapsed) && (
                  <div className="space-y-0.5">
                    {sec.items.map((item) => {
                      const Icon = item.icon;
                      const active = item.isActive();

                      return (
                        <button
                          key={item.id}
                          type="button"
                          onClick={() => onSelectTab(item.id)}
                          title={collapsed ? item.label : undefined}
                          className={`group relative w-full flex items-center ${
                            collapsed ? 'justify-center px-2 py-2.5' : 'justify-between px-3 py-2'
                          } rounded-xl text-[13px] transition-all cursor-pointer ${
                            active
                              ? 'bg-gradient-to-r from-cyan-500/15 via-cyan-500/10 to-transparent text-white font-semibold border border-cyan-500/30 shadow-sm shadow-cyan-500/10'
                              : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/55 border border-transparent font-medium'
                          }`}
                        >
                          {/* Active Left Pill Indicator */}
                          {active && (
                            <span className="absolute left-0 top-1/2 -translate-y-1/2 w-1 h-5 rounded-r-full bg-cyan-400 shadow-[0_0_8px_rgba(34,211,238,0.8)]" />
                          )}

                          <div className={`flex items-center ${collapsed ? '' : 'gap-2.5 min-w-0'}`}>
                            <div
                              className={`w-7 h-7 rounded-lg flex items-center justify-center shrink-0 transition-colors ${
                                active
                                  ? 'bg-cyan-500/15'
                                  : 'bg-slate-900/70 group-hover:bg-slate-800/90'
                              }`}
                            >
                              <Icon
                                className={`w-4 h-4 transition-colors ${
                                  active ? item.accentClass : `text-slate-400 ${item.hoverAccentClass}`
                                }`}
                              />
                            </div>
                            {!collapsed && <span className="truncate">{item.label}</span>}
                          </div>

                          {/* Right Badge / Live Dot */}
                          {!collapsed && (
                            <div className="flex items-center gap-1.5 shrink-0 ml-2">
                              {item.liveDot && (
                                <span className="relative flex h-2 w-2" title="Active">
                                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-70" />
                                  <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-400" />
                                </span>
                              )}
                              {item.badge !== undefined && (
                                <span
                                  className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded-full border leading-none ${badgeStyle(
                                    item.badgeTone,
                                    active
                                  )}`}
                                >
                                  {item.badge}
                                </span>
                              )}
                            </div>
                          )}

                          {/* Compact Dot Indicator when Collapsed */}
                          {collapsed && (item.liveDot || (typeof item.badge === 'number' && item.badge > 0)) && (
                            <span
                              className={`absolute top-1.5 right-2 w-1.5 h-1.5 rounded-full ${
                                item.badgeTone === 'rose'
                                  ? 'bg-rose-400'
                                  : item.liveDot
                                  ? 'bg-emerald-400'
                                  : 'bg-cyan-400'
                              }`}
                            />
                          )}
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })
        )}
      </nav>

      {/* Pinned Footer: User Identity & Collapse Toggle */}
      <div className="p-2.5 border-t border-slate-800/80 bg-slate-950/90 flex items-center justify-between gap-2">
        {!collapsed && (
          <button
            type="button"
            onClick={() => onSelectTab('profile')}
            className="flex items-center gap-2.5 min-w-0 flex-1 px-2 py-1.5 rounded-xl hover:bg-slate-800/60 transition-colors cursor-pointer text-left"
            title="Open Profile & Settings"
          >
            <div className="w-7 h-7 rounded-lg bg-gradient-to-tr from-cyan-500 to-indigo-500 flex items-center justify-center text-slate-950 font-extrabold text-xs shrink-0">
              {(username || 'A').charAt(0).toUpperCase()}
            </div>
            <div className="min-w-0">
              <div className="text-xs font-bold text-slate-100 truncate">{username || 'User'}</div>
              <div className="text-[10px] font-mono text-cyan-400 uppercase leading-tight">Control Panel</div>
            </div>
          </button>
        )}

        <button
          type="button"
          onClick={toggleCollapsed}
          title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          className={`${
            collapsed ? 'w-full justify-center' : ''
          } p-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-slate-400 hover:text-cyan-300 border border-slate-800 transition-colors cursor-pointer flex items-center`}
        >
          {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
        </button>
      </div>
    </aside>
  );
};
