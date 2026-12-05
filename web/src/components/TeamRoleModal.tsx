import React, { useEffect, useState } from 'react';
import { ShieldCheck, Code2, Eye, Activity, X, Save, AlertTriangle, CheckCircle2 } from 'lucide-react';

interface TeamRoleModalProps {
  open: boolean;
  member: { username: string; name?: string; raw_role?: string } | null;
  isSelf: boolean;
  apiBase: string;
  getHeaders: (json?: boolean) => Record<string, string>;
  onClose: () => void;
  onSaved: () => void;
  showToast: (msg: string) => void;
}

const ROLES: { id: string; title: string; icon: React.ComponentType<{ className?: string }>; tone: string; summary: string; can: string[] }[] = [
  {
    id: 'admin',
    title: 'Super Admin',
    icon: ShieldCheck,
    tone: 'purple',
    summary: 'Full control of the server and panel.',
    can: ['All websites, databases, email and DNS', 'Security, services and team management', 'Terminal, CLI and server settings'],
  },
  {
    id: 'developer',
    title: 'Developer',
    icon: Code2,
    tone: 'cyan',
    summary: 'Works only on assigned websites.',
    can: ['Manage files, logs, SSL, backups, cron on assigned sites', 'Email only if enabled for them', 'No server-level or team access'],
  },
  {
    id: 'operator',
    title: 'Security Operator',
    icon: Activity,
    tone: 'amber',
    summary: 'Operates assigned websites and email.',
    can: ['Same delegated access as Developer', 'Limited to assigned websites / mail domains', 'No server-level or team access'],
  },
  {
    id: 'viewer',
    title: 'Viewer',
    icon: Eye,
    tone: 'slate',
    summary: 'Read-only access to assigned items.',
    can: ['View assigned websites and mailboxes', 'Cannot change, create or delete anything'],
  },
];

const toneClasses: Record<string, string> = {
  purple: 'border-purple-500/50 bg-purple-500/10',
  cyan: 'border-cyan-500/50 bg-cyan-500/10',
  amber: 'border-amber-500/50 bg-amber-500/10',
  slate: 'border-slate-500/50 bg-slate-500/10',
};

export const TeamRoleModal: React.FC<TeamRoleModalProps> = ({ open, member, isSelf, apiBase, getHeaders, onClose, onSaved, showToast }) => {
  const [role, setRole] = useState('developer');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (open && member) {
      setRole((member.raw_role || 'developer').toLowerCase());
      setError('');
    }
  }, [open, member?.username, member?.raw_role]);

  if (!open || !member) return null;

  const current = (member.raw_role || '').toLowerCase();
  const changed = role !== current;
  const promotingToAdmin = changed && role === 'admin';
  const demotingAdmin = changed && current === 'admin';

  const save = async () => {
    if (promotingToAdmin && !confirm(`Give ${member.username} FULL administrator access to the whole server?`)) return;
    setSaving(true);
    setError('');
    try {
      const res = await fetch(`${apiBase}/api/v1/team/members`, {
        method: 'PUT',
        headers: getHeaders(true),
        body: JSON.stringify({ username: member.username, role }),
      });
      const d = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(d.error || res.statusText);
        return;
      }
      showToast(d.message || 'Role updated');
      onSaved();
      onClose();
    } catch (e: any) {
      setError(e?.message || 'Network error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="w-full max-w-2xl max-h-[90vh] overflow-y-auto bg-slate-900 border border-slate-700 rounded-2xl shadow-2xl">
        <div className="flex items-start justify-between p-5 border-b border-slate-800">
          <div>
            <h3 className="text-lg font-bold text-white">Edit Role</h3>
            <p className="text-xs text-slate-400 mt-1">
              {member.name || member.username} <span className="font-mono text-slate-500">({member.username})</span>
            </p>
          </div>
          <button onClick={onClose} className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400 cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          {isSelf && (
            <div className="text-xs text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded-lg px-3 py-2 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" /> You cannot change your own role. Ask another administrator.
            </div>
          )}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {ROLES.map((r) => {
              const Icon = r.icon;
              const selected = role === r.id;
              return (
                <button
                  key={r.id}
                  type="button"
                  disabled={isSelf}
                  onClick={() => setRole(r.id)}
                  className={`text-left rounded-xl border p-3.5 transition-all cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed ${
                    selected ? toneClasses[r.tone] : 'border-slate-800 bg-slate-950 hover:border-slate-600'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="flex items-center gap-2 text-sm font-bold text-white">
                      <Icon className="w-4 h-4" /> {r.title}
                    </span>
                    {selected && <CheckCircle2 className="w-4 h-4 text-emerald-400" />}
                  </div>
                  <p className="text-[11px] text-slate-400 mt-1">{r.summary}</p>
                  <ul className="mt-2 space-y-0.5 text-[10px] text-slate-500 list-disc pl-4">
                    {r.can.map((c) => (
                      <li key={c}>{c}</li>
                    ))}
                  </ul>
                </button>
              );
            })}
          </div>

          {promotingToAdmin && (
            <div className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded-lg px-3 py-2">
              Super Admin bypasses all website and email restrictions.
            </div>
          )}
          {demotingAdmin && (
            <div className="text-xs text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded-lg px-3 py-2">
              After demotion this member only reaches what you assign under “Site &amp; Email Access”. The change applies immediately.
            </div>
          )}
          {error && <div className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded-lg px-3 py-2">{error}</div>}
        </div>

        <div className="flex items-center justify-end gap-2 p-5 border-t border-slate-800">
          <button onClick={onClose} className="px-4 py-2 rounded-xl text-xs font-bold bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 cursor-pointer">
            Cancel
          </button>
          <button
            onClick={save}
            disabled={saving || isSelf || !changed}
            className="px-4 py-2 rounded-xl text-xs font-bold bg-gradient-to-r from-cyan-500 to-indigo-600 text-white flex items-center gap-2 disabled:opacity-50 cursor-pointer"
          >
            <Save className="w-4 h-4" /> {saving ? 'Saving…' : 'Save role'}
          </button>
        </div>
      </div>
    </div>
  );
};
