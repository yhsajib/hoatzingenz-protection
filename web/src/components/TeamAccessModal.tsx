import React, { useEffect, useState } from 'react';
import { Globe, Mail, Shield, X, Save, AlertTriangle } from 'lucide-react';

interface TeamAccessModalProps {
  open: boolean;
  member: { username: string; name?: string; raw_role?: string } | null;
  apiBase: string;
  getHeaders: (json?: boolean) => Record<string, string>;
  onClose: () => void;
  onSaved: () => void;
  showToast: (msg: string) => void;
}

const toggle = (list: string[], v: string) => (list.includes(v) ? list.filter((x) => x !== v) : [...list, v]);

export const TeamAccessModal: React.FC<TeamAccessModalProps> = ({ open, member, apiBase, getHeaders, onClose, onSaved, showToast }) => {
  const [allSites, setAllSites] = useState<string[]>([]);
  const [allMailDomains, setAllMailDomains] = useState<string[]>([]);
  const [sites, setSites] = useState<string[]>([]);
  const [canCreateSites, setCanCreateSites] = useState(false);
  const [maxWebsites, setMaxWebsites] = useState(3);
  const [mailEnabled, setMailEnabled] = useState(false);
  const [mailDomains, setMailDomains] = useState<string[]>([]);
  const [maxMailboxes, setMaxMailboxes] = useState(5);
  const [maxQuota, setMaxQuota] = useState(1024);
  const [maxTotal, setMaxTotal] = useState(5120);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!open || !member) return;
    let cancelled = false;
    setLoading(true);
    setError('');
    (async () => {
      try {
        const [accRes, siteRes, mailRes] = await Promise.all([
          fetch(`${apiBase}/api/v1/team/access?username=${encodeURIComponent(member.username)}`, { headers: getHeaders() }).then((r) => r.json()),
          fetch(`${apiBase}/api/v1/websites`, { headers: getHeaders() }).then((r) => r.json()),
          fetch(`${apiBase}/api/v1/email`, { headers: getHeaders() }).then((r) => r.json()).catch(() => ({})),
        ]);
        if (cancelled) return;
        setAllSites((siteRes?.data || []).map((s: any) => s.domain_name));
        setAllMailDomains((mailRes?.domains || []).map((d: any) => d.name));
        const a = accRes?.access || {};
        setSites(a.sites || []);
        setCanCreateSites(!!a.can_create_sites);
        setMaxWebsites(a.max_websites ?? 3);
        setMailEnabled(!!a.mail_enabled);
        setMailDomains(a.mail_domains || []);
        setMaxMailboxes(a.max_mailboxes ?? 5);
        setMaxQuota(a.max_quota_mb ?? 1024);
        setMaxTotal(a.max_total_quota_mb ?? 5120);
      } catch (e: any) {
        if (!cancelled) setError(e?.message || 'Failed to load access settings');
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, member?.username]);

  if (!open || !member) return null;

  const save = async () => {
    setSaving(true);
    setError('');
    try {
      const res = await fetch(`${apiBase}/api/v1/team/access`, {
        method: 'PUT',
        headers: getHeaders(true),
        body: JSON.stringify({
          username: member.username,
          sites,
          can_create_sites: member.raw_role !== 'viewer' && canCreateSites,
          max_websites: member.raw_role !== 'viewer' && canCreateSites ? Math.max(0, Number(maxWebsites) || 0) : 0,
          mail_enabled: mailEnabled,
          mail_domains: mailEnabled ? mailDomains : [],
          max_mailboxes: Math.max(0, Number(maxMailboxes) || 0),
          max_quota_mb: Math.max(0, Number(maxQuota) || 0),
          max_total_quota_mb: Math.max(0, Number(maxTotal) || 0),
        }),
      });
      const d = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(d.error || res.statusText);
        return;
      }
      showToast(d.message || 'Access updated');
      onSaved();
      onClose();
    } catch (e: any) {
      setError(e?.message || 'Network error');
    } finally {
      setSaving(false);
    }
  };

  const numInput = (label: string, hint: string, value: number, set: (n: number) => void) => (
    <label className="block">
      <span className="text-[11px] font-bold text-slate-300">{label}</span>
      <input
        type="number"
        min={0}
        value={value}
        onChange={(e) => set(Number(e.target.value))}
        className="mt-1 w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-white font-mono focus:outline-none focus:border-cyan-500"
      />
      <span className="text-[10px] text-slate-500">{hint}</span>
    </label>
  );

  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="w-full max-w-2xl max-h-[90vh] overflow-y-auto bg-slate-900 border border-slate-700 rounded-2xl shadow-2xl">
        <div className="flex items-start justify-between p-5 border-b border-slate-800">
          <div>
            <h3 className="text-lg font-bold text-white flex items-center gap-2">
              <Shield className="w-5 h-5 text-cyan-400" /> Site &amp; Email Access
            </h3>
            <p className="text-xs text-slate-400 mt-1">
              {member.name || member.username} <span className="font-mono text-slate-500">({member.username})</span> — role{' '}
              <span className="text-cyan-300 font-mono">{member.raw_role}</span>
            </p>
          </div>
          <button onClick={onClose} className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400 cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>

        {loading ? (
          <div className="p-8 text-center text-xs text-slate-400">Loading…</div>
        ) : (
          <div className="p-5 space-y-6">
            <section>
              <h4 className="text-sm font-bold text-white flex items-center gap-2 mb-2">
                <Globe className="w-4 h-4 text-cyan-400" /> Assigned websites
                <span className="text-[10px] font-mono text-slate-500">({sites.length} selected)</span>
              </h4>
              <p className="text-[11px] text-slate-500 mb-2">This member can only see and manage the websites ticked here. Nothing is accessible by default.</p>
              {allSites.length === 0 ? (
                <p className="text-xs text-slate-500">No websites exist yet.</p>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-48 overflow-y-auto">
                  {allSites.map((d) => (
                    <label key={d} className="flex items-center gap-2 bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 cursor-pointer hover:border-cyan-500/40">
                      <input type="checkbox" checked={sites.includes(d)} onChange={() => setSites(toggle(sites, d))} />
                      {d}
                    </label>
                  ))}
                </div>
              )}

              {(member.raw_role || '').toLowerCase() !== 'viewer' && (
                <div className="mt-4 bg-slate-950/80 border border-cyan-500/25 rounded-xl p-4 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-bold text-cyan-300">Website Creation &amp; Limit</span>
                    <span className="text-[10px] font-mono text-slate-400">
                      {canCreateSites ? (maxWebsites > 0 ? `Max ${maxWebsites} sites` : 'Unlimited') : 'Disabled'}
                    </span>
                  </div>
                  <label className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={canCreateSites}
                      onChange={(e) => setCanCreateSites(e.target.checked)}
                    />
                    Allow this member to create new websites
                  </label>
                  {canCreateSites && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      {numInput('Max websites limit', '0 = unlimited (includes assigned sites)', maxWebsites, setMaxWebsites)}
                    </div>
                  )}
                </div>
              )}
            </section>

            <section>
              <h4 className="text-sm font-bold text-white flex items-center gap-2 mb-2">
                <Mail className="w-4 h-4 text-purple-400" /> Email access
              </h4>
              <label className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer mb-3">
                <input type="checkbox" checked={mailEnabled} onChange={(e) => setMailEnabled(e.target.checked)} />
                Allow this member to manage mailboxes
              </label>
              {mailEnabled && (
                <div className="space-y-4">
                  <div>
                    <p className="text-[11px] text-slate-400 mb-2">Mail domains they may manage:</p>
                    {allMailDomains.length === 0 ? (
                      <p className="text-xs text-amber-400 flex items-center gap-1">
                        <AlertTriangle className="w-3.5 h-3.5" /> Add a mail domain in Email first.
                      </p>
                    ) : (
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                        {allMailDomains.map((d) => (
                          <label key={d} className="flex items-center gap-2 bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 cursor-pointer hover:border-purple-500/40">
                            <input type="checkbox" checked={mailDomains.includes(d)} onChange={() => setMailDomains(toggle(mailDomains, d))} />
                            {d}
                          </label>
                        ))}
                      </div>
                    )}
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    {numInput('Max mailboxes', '0 = unlimited', maxMailboxes, setMaxMailboxes)}
                    {numInput('Max size per mailbox (MB)', '0 = unlimited', maxQuota, setMaxQuota)}
                    {numInput('Max total storage (MB)', '0 = unlimited', maxTotal, setMaxTotal)}
                  </div>
                  <p className="text-[10px] text-slate-500">Limits are enforced by the server across all of the member’s assigned mail domains.</p>
                </div>
              )}
            </section>

            {error && <div className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded-lg px-3 py-2">{error}</div>}
          </div>
        )}

        <div className="flex items-center justify-end gap-2 p-5 border-t border-slate-800">
          <button onClick={onClose} className="px-4 py-2 rounded-xl text-xs font-bold bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 cursor-pointer">
            Cancel
          </button>
          <button
            onClick={save}
            disabled={saving || loading}
            className="px-4 py-2 rounded-xl text-xs font-bold bg-gradient-to-r from-cyan-500 to-indigo-600 text-white flex items-center gap-2 disabled:opacity-50 cursor-pointer"
          >
            <Save className="w-4 h-4" /> {saving ? 'Saving…' : 'Save access'}
          </button>
        </div>
      </div>
    </div>
  );
};
