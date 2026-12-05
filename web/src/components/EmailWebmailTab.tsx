import React, { useState } from 'react';
import {
  Mail,
  Server,
  Lock,
  Globe,
  Plus,
  Search,
  ExternalLink,
  Trash2,
  Shield,
  Check,
  Copy,
  HardDrive,
  RefreshCw,
  KeyRound,
  Wrench,
  CheckCircle2,
  AlertTriangle,
  X,
  Settings,
  Pencil,
  Sparkles,
} from 'lucide-react';

interface MailStackStatus {
  configured?: boolean;
  mail_hostname?: string;
  base_domain?: string;
  postfix?: string;
  dovecot?: string;
  opendkim?: string;
  vmail_ready?: boolean;
  tls_mode?: string;
  tls_issuer?: string;
  tls_expires_at?: string;
  tls_days_left?: number;
  queue_count?: number;
  ports?: Record<string, boolean>;
}

interface EmailWebmailTabProps {
  mailDomains: any[];
  mailboxes: any[];
  webmailUrl: string;
  mailServices: { postfix: string; dovecot: string; opendkim?: string };
  mailStack?: MailStackStatus | null;
  mailServerIP?: string;
  onRefresh: () => void;
  getHeaders: () => Record<string, string>;
  apiBase: string;
  showToast: (msg: string) => void;
  myAccess?: any;
}

const generateStrongPassword = (length = 18): string => {
  const charset = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%_-';
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => charset[b % charset.length]).join('');
};

export const EmailWebmailTab: React.FC<EmailWebmailTabProps> = ({
  mailDomains,
  mailboxes,
  webmailUrl,
  mailServices,
  mailStack,
  mailServerIP,
  onRefresh,
  getHeaders,
  apiBase,
  showToast,
  myAccess,
}) => {
  const [activeSubTab, setActiveSubTab] = useState<'email' | 'domains' | 'settings'>('email');
  const [mailboxSearch, setMailboxSearch] = useState<string>('');
  const [domainSearch, setDomainSearch] = useState<string>('');
  const [selectedDomainFilter, setSelectedDomainFilter] = useState<string>('all');
  const [showAddMailDomainModal, setShowAddMailDomainModal] = useState<boolean>(false);
  const [showAddMailboxModal, setShowAddMailboxModal] = useState<boolean>(false);
  const [showDnsRecordsModal, setShowDnsRecordsModal] = useState<boolean>(false);
  const [showSetupModal, setShowSetupModal] = useState<boolean>(false);
  const [passwordModalMailbox, setPasswordModalMailbox] = useState<any | null>(null);
  const [resetPasswordInput, setResetPasswordInput] = useState<string>('');
  const [selectedDnsDomain, setSelectedDnsDomain] = useState<string>(mailDomains[0]?.name || '');

  // Fixed Webmail Domain setting (default: webmail.hoatzinlabs.com)
  const DEFAULT_WEBMAIL_DOMAIN = 'webmail.hoatzinlabs.com';
  const currentWebmailDomain = (webmailUrl || `https://${DEFAULT_WEBMAIL_DOMAIN}`)
    .replace(/^https?:\/\//i, '')
    .replace(/\/+$/, '') || DEFAULT_WEBMAIL_DOMAIN;
  const effectiveWebmailUrl = `https://${currentWebmailDomain}`;
  const [editingWebmailDomain, setEditingWebmailDomain] = useState<boolean>(false);
  const [webmailDomainInput, setWebmailDomainInput] = useState<string>(currentWebmailDomain);
  const [savingWebmailDomain, setSavingWebmailDomain] = useState<boolean>(false);

  const handleSaveWebmailDomain = async (domainToSave?: string) => {
    const raw = (domainToSave ?? webmailDomainInput).trim().replace(/^https?:\/\//i, '').replace(/\/+$/, '');
    const target = raw || DEFAULT_WEBMAIL_DOMAIN;
    setSavingWebmailDomain(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/email`, {
        method: 'POST',
        headers: { ...getHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'set_webmail_domain', webmail_domain: target }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        showToast(data.message || `Webmail domain set to ${target}`);
        setWebmailDomainInput(data.webmail_domain || target);
        setEditingWebmailDomain(false);
        onRefresh();
      } else {
        showToast(data.error || 'Failed to update webmail domain');
      }
    } catch {
      showToast('Error updating webmail domain');
    } finally {
      setSavingWebmailDomain(false);
    }
  };

  const [dnsLoading, setDnsLoading] = useState<boolean>(false);
  const [dnsDetails, setDnsDetails] = useState<any | null>(null);
  const [copiedDnsKey, setCopiedDnsKey] = useState<string | null>(null);

  const [newMailDomainInput, setNewMailDomainInput] = useState<string>('');
  const [newMailboxDomain, setNewMailboxDomain] = useState<string>(mailDomains[0]?.name || '');
  const [newMailboxLocalPart, setNewMailboxLocalPart] = useState<string>('');
  const [newMailboxPassword, setNewMailboxPassword] = useState<string>('');
  const [newMailboxQuota, setNewMailboxQuota] = useState<number>(2048);

  // Automated Mail Stack Setup modal state
  const [setupMailHostname, setSetupMailHostname] = useState<string>(mailStack?.mail_hostname || 'mail.hoatzinlabs.com');
  const [setupAdminEmail, setSetupAdminEmail] = useState<string>('admin@hoatzinlabs.com');
  const [setupRunning, setSetupRunning] = useState<boolean>(false);
  const [setupResult, setSetupResult] = useState<{ steps: string[]; warnings?: string[] } | null>(null);
  const [tlsIssuing, setTlsIssuing] = useState<boolean>(false);
  const [restartingMail, setRestartingMail] = useState<boolean>(false);

  const totalQuotaMB = mailboxes.reduce((acc, mb) => acc + (mb.quota_mb || 2048), 0);
  const totalQuotaGB = (totalQuotaMB / 1024).toFixed(1);

  const filteredMailboxes = mailboxes.filter((mb) => {
    const matchesSearch = !mailboxSearch || mb.address.toLowerCase().includes(mailboxSearch.toLowerCase());
    const matchesDomain = selectedDomainFilter === 'all' || mb.address.endsWith('@' + selectedDomainFilter);
    return matchesSearch && matchesDomain;
  });

  const filteredDomains = mailDomains.filter((d) =>
    !domainSearch || d.name.toLowerCase().includes(domainSearch.toLowerCase())
  );

  const copyToClipboard = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedDnsKey(key);
    setTimeout(() => setCopiedDnsKey(null), 2000);
  };

  const openDnsModalForDomain = async (domainName: string) => {
    setSelectedDnsDomain(domainName);
    setDnsDetails(null);
    setShowDnsRecordsModal(true);
    setDnsLoading(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/email`, {
        method: 'POST',
        headers: { ...getHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'get_dns_records', domain: domainName }),
      });
      const data = await res.json();
      if (res.ok && data.dns) {
        setDnsDetails(data.dns);
      }
    } catch {
      // Fallback handled cleanly in modal
    } finally {
      setDnsLoading(false);
    }
  };

  const handleAutoSetupMailStack = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!setupMailHostname.trim()) return;
    setSetupRunning(true);
    setSetupResult(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/email`, {
        method: 'POST',
        headers: { ...getHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'setup_stack',
          mail_hostname: setupMailHostname.trim(),
          admin_email: setupAdminEmail.trim(),
        }),
      });
      const data = await res.json();
      if (res.ok) {
        setSetupResult({
          steps: data.result?.steps || [],
          warnings: data.result?.warnings || [],
        });
        onRefresh();
        showToast(data.message || 'Postfix, Dovecot & OpenDKIM configured!');
      } else {
        showToast(data.error || 'Automated mail setup failed');
      }
    } catch {
      showToast('Network error during mail server setup');
    } finally {
      setSetupRunning(false);
    }
  };

  const handleIssueMailTLS = async () => {
    setTlsIssuing(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/email`, {
        method: 'POST',
        headers: { ...getHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'issue_mail_tls',
          mail_hostname: mailStack?.mail_hostname || setupMailHostname,
          admin_email: setupAdminEmail,
        }),
      });
      const data = await res.json();
      if (res.ok) {
        onRefresh();
        showToast(data.message || "Let's Encrypt mail TLS issued!");
      } else {
        showToast(data.error || 'Failed to issue Mail TLS');
      }
    } catch {
      showToast('Error issuing Mail TLS certificate');
    } finally {
      setTlsIssuing(false);
    }
  };

  const handleRestartMailServices = async () => {
    setRestartingMail(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/email`, {
        method: 'POST',
        headers: { ...getHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'restart_services' }),
      });
      const data = await res.json();
      if (res.ok) {
        onRefresh();
        showToast(data.message || 'Mail services restarted');
      } else {
        showToast(data.error || 'Failed to restart mail services');
      }
    } catch {
      showToast('Error restarting mail services');
    } finally {
      setRestartingMail(false);
    }
  };

  const handleCreateDomain = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newMailDomainInput.trim()) return;
    try {
      const res = await fetch(`${apiBase}/api/v1/email`, {
        method: 'POST',
        headers: { ...getHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'create_domain', domain: newMailDomainInput.trim() }),
      });
      const data = await res.json();
      if (res.ok) {
        const added = newMailDomainInput.trim();
        setNewMailDomainInput('');
        setShowAddMailDomainModal(false);
        onRefresh();
        showToast(data.message || `Mail domain ${added} configured with DKIM!`);
      } else {
        showToast(data.error || 'Failed to add mail domain');
      }
    } catch {
      showToast('Error creating mail domain');
    }
  };

  const handleCreateMailbox = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newMailboxLocalPart.trim() || !newMailboxDomain) return;
    try {
      const res = await fetch(`${apiBase}/api/v1/email`, {
        method: 'POST',
        headers: { ...getHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'create_mailbox',
          domain: newMailboxDomain,
          local_part: newMailboxLocalPart.trim(),
          password: newMailboxPassword,
          quota_mb: newMailboxQuota || 2048,
        }),
      });
      const data = await res.json();
      if (res.ok) {
        const addr = `${newMailboxLocalPart.trim()}@${newMailboxDomain}`;
        setNewMailboxLocalPart('');
        setNewMailboxPassword('');
        setShowAddMailboxModal(false);
        onRefresh();
        showToast(data.message || `Mailbox ${addr} created in Postfix & Dovecot!`);
      } else {
        showToast(data.error || 'Failed to create mailbox');
      }
    } catch {
      showToast('Error creating mailbox');
    }
  };

  const handleUpdateMailboxPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!passwordModalMailbox || resetPasswordInput.length < 6) return;
    try {
      const res = await fetch(`${apiBase}/api/v1/email`, {
        method: 'POST',
        headers: { ...getHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'update_mailbox_password',
          address: passwordModalMailbox.address,
          password: resetPasswordInput,
          quota_mb: passwordModalMailbox.quota_mb || 2048,
        }),
      });
      const data = await res.json();
      if (res.ok) {
        setPasswordModalMailbox(null);
        setResetPasswordInput('');
        showToast(data.message || 'Mailbox password updated');
      } else {
        showToast(data.error || 'Failed to update password');
      }
    } catch {
      showToast('Error updating mailbox password');
    }
  };

  const handleDeleteMailbox = async (mb: any) => {
    if (!confirm(`Delete mailbox ${mb.address}? This removes it from Postfix & Dovecot.`)) return;
    try {
      const res = await fetch(`${apiBase}/api/v1/email`, {
        method: 'POST',
        headers: { ...getHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'delete_mailbox', mailbox_id: mb.id, address: mb.address }),
      });
      if (res.ok) {
        onRefresh();
        showToast(`Mailbox ${mb.address} deleted`);
      } else {
        const d = await res.json().catch(() => ({}));
        showToast(d.error || 'Failed to delete mailbox');
      }
    } catch {
      showToast('Error deleting mailbox');
    }
  };

  const handleDeleteDomain = async (d: any) => {
    if (!confirm(`Delete mail domain ${d.name} and all its Postfix/Dovecot accounts?`)) return;
    try {
      const res = await fetch(`${apiBase}/api/v1/email`, {
        method: 'POST',
        headers: { ...getHeaders(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'delete_domain', domain_id: d.id, domain: d.name }),
      });
      if (res.ok) {
        onRefresh();
        showToast(`Mail domain ${d.name} deleted`);
      } else {
        const errData = await res.json().catch(() => ({}));
        showToast(errData.error || 'Failed to delete domain');
      }
    } catch {
      showToast('Error deleting domain');
    }
  };

  const openCreateMailboxModal = () => {
    if (createMailboxDisabled) return;
    if (mailDomains.length > 0 && !newMailboxDomain) {
      setNewMailboxDomain(mailDomains[0].name);
    }
    if (maxQuotaMB > 0 && newMailboxQuota > maxQuotaMB) {
      setNewMailboxQuota(maxQuotaMB);
    }
    setActiveSubTab('email');
    setShowAddMailboxModal(true);
  };

  const postfixActive = (mailStack?.postfix || mailServices.postfix) === 'active';
  const dovecotActive = (mailStack?.dovecot || mailServices.dovecot) === 'active';
  const opendkimActive = (mailStack?.opendkim || mailServices.opendkim) === 'active';
  const mailStackReady = postfixActive && dovecotActive;
  const activeMailHost = mailStack?.mail_hostname || (mailDomains[0] ? `mail.${mailDomains[0].name}` : 'mail.hoatzinlabs.com');

  const isScopedUser = !!(myAccess && myAccess.is_admin === false);
  const isViewer = isScopedUser && myAccess?.role === 'viewer';
  const maxMailboxes: number = isScopedUser ? (myAccess?.mail?.max_mailboxes || 0) : 0;
  const maxQuotaMB: number = isScopedUser ? (myAccess?.mail?.max_quota_mb || 0) : 0;
  const maxTotalQuotaMB: number = isScopedUser ? (myAccess?.mail?.max_total_quota_mb || 0) : 0;
  const allocatedQuotaMB = mailboxes.reduce((sum, mb) => sum + (Number(mb.quota_mb) || 0), 0);
  const mailboxCountLimitReached = isScopedUser && maxMailboxes > 0 && mailboxes.length >= maxMailboxes;
  const storageLimitReached = isScopedUser && maxTotalQuotaMB > 0 && allocatedQuotaMB >= maxTotalQuotaMB;
  const createMailboxDisabled = isViewer || mailboxCountLimitReached || storageLimitReached;
  const createMailboxDisabledReason = isViewer
    ? 'Viewer accounts are read-only'
    : mailboxCountLimitReached
    ? `Mailbox limit reached (${mailboxes.length}/${maxMailboxes})`
    : storageLimitReached
    ? `Total mail storage limit reached (${allocatedQuotaMB}/${maxTotalQuotaMB} MB)`
    : '';

  const tlsLabel =
    mailStack?.tls_mode === 'letsencrypt'
      ? "Let's Encrypt"
      : mailStack?.tls_mode === 'selfsigned'
      ? 'Self-Signed'
      : 'No TLS';

  return (
    <div className="space-y-6 animate-fade-in">
      {/* 1. CLEAN PAGE HEADER */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-start gap-3.5">
          <div className="w-11 h-11 rounded-2xl bg-purple-500/10 border border-purple-500/25 flex items-center justify-center text-purple-400 shrink-0 mt-0.5">
            <Mail className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2.5 flex-wrap">
              <h2 className="text-2xl font-bold text-white tracking-tight">Email &amp; Webmail</h2>
              <span
                className={`inline-flex items-center gap-1.5 text-[11px] font-semibold px-2.5 py-0.5 rounded-full border ${
                  mailStackReady
                    ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'
                    : 'bg-amber-500/10 text-amber-400 border-amber-500/25'
                }`}
              >
                <span className={`w-1.5 h-1.5 rounded-full ${mailStackReady ? 'bg-emerald-400' : 'bg-amber-400'}`} />
                {mailStackReady ? 'Mail Server Online' : 'Setup Required'}
              </span>
            </div>
            <p className="text-sm text-slate-400 mt-0.5">
              Manage virtual mailboxes, mail domains, DNS deliverability, and webmail access
            </p>
          </div>
        </div>

        {/* Primary & Secondary Actions */}
        <div className="flex items-center gap-2.5 flex-wrap">
          {!mailStackReady && (
            <button
              onClick={() => {
                setSetupResult(null);
                if (mailStack?.mail_hostname) setSetupMailHostname(mailStack.mail_hostname);
                setShowSetupModal(true);
              }}
              className="px-4 py-2.5 rounded-xl text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white transition-colors flex items-center gap-2 cursor-pointer shadow-lg shadow-emerald-600/20"
            >
              <Wrench className="w-3.5 h-3.5" />
              <span>Auto-Setup Mail Server</span>
            </button>
          )}
          <a
            href={effectiveWebmailUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="px-3.5 py-2.5 rounded-xl text-xs font-semibold bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700/80 transition-colors inline-flex items-center gap-2"
          >
            <ExternalLink className="w-3.5 h-3.5 text-purple-400" />
            <span>Open Webmail</span>
          </a>
          {!isScopedUser && (
            <button
              onClick={() => {
                setActiveSubTab('domains');
                setShowAddMailDomainModal(true);
              }}
              className="px-3.5 py-2.5 rounded-xl text-xs font-semibold bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700/80 transition-colors flex items-center gap-2 cursor-pointer"
            >
              <Globe className="w-3.5 h-3.5 text-cyan-400" />
              <span>Add Domain</span>
            </button>
          )}
          <button
            onClick={openCreateMailboxModal}
            disabled={createMailboxDisabled}
            title={createMailboxDisabledReason || 'Create Mailbox'}
            className="px-4 py-2.5 rounded-xl text-xs font-semibold bg-gradient-to-r from-purple-600 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 disabled:opacity-50 disabled:cursor-not-allowed text-white transition-all shadow-lg shadow-purple-600/20 flex items-center gap-2 cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            <span>
              {mailboxCountLimitReached || storageLimitReached
                ? `Limit Reached${maxMailboxes > 0 ? ` (${mailboxes.length}/${maxMailboxes})` : ''}`
                : `New Mailbox${isScopedUser && maxMailboxes > 0 ? ` (${mailboxes.length}/${maxMailboxes})` : ''}`}
            </span>
          </button>
        </div>
      </div>

      {/* Setup Banner (only shown when mail stack is not yet running) */}
      {!mailStackReady && (
        <div className="bg-amber-500/10 border border-amber-500/25 rounded-2xl p-4 sm:p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
            <div>
              <h3 className="text-sm font-semibold text-amber-200">
                Mail stack is not provisioned yet
              </h3>
              <p className="text-xs text-amber-200/75 mt-0.5 leading-relaxed">
                Run Automated Mail Setup to configure Postfix (SMTP 25/465/587), Dovecot (IMAPS 993), OpenDKIM 2048-bit signing, Let&apos;s Encrypt TLS, Fail2Ban, and UFW rules.
              </p>
            </div>
          </div>
          <button
            onClick={() => setShowSetupModal(true)}
            className="px-4 py-2 bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs rounded-xl shrink-0 cursor-pointer transition-colors"
          >
            Launch Setup
          </button>
        </div>
      )}

      {/* 2. BALANCED 3-CARD OVERVIEW STRIP */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {/* Card 1: Mailboxes & Storage */}
        <div
          onClick={() => setActiveSubTab('email')}
          className="bg-slate-900/70 border border-slate-800/90 hover:border-slate-700 rounded-2xl p-5 flex flex-col justify-between gap-3 transition-colors cursor-pointer"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Mailboxes &amp; Quota</span>
            <div className="w-8 h-8 rounded-lg bg-purple-500/10 border border-purple-500/20 flex items-center justify-center text-purple-400">
              <HardDrive className="w-4 h-4" />
            </div>
          </div>
          <div className="flex items-baseline gap-2.5">
            <span className="text-2xl font-bold text-white tracking-tight">{mailboxes.length}</span>
            <span className="text-xs text-slate-400">
              {mailboxes.length === 1 ? 'mailbox' : 'mailboxes'} • <span className="text-slate-200 font-medium">{totalQuotaGB} GB</span> allocated
            </span>
          </div>
          <div className="text-xs text-slate-500 flex items-center justify-between pt-2 border-t border-slate-800/70">
            <span>Across {mailDomains.length} {mailDomains.length === 1 ? 'domain' : 'domains'}</span>
            <span className="font-mono text-slate-400">Queue: {mailStack?.queue_count ?? 0}</span>
          </div>
        </div>

        {/* Card 2: Mail Services & TLS */}
        <div className="bg-slate-900/70 border border-slate-800/90 rounded-2xl p-5 flex flex-col justify-between gap-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Mail Stack Health</span>
            <div className="flex items-center gap-1.5">
              {mailStackReady && (
                <button
                  onClick={handleRestartMailServices}
                  disabled={restartingMail}
                  title="Restart Postfix, Dovecot & OpenDKIM"
                  className="px-2 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] font-medium flex items-center gap-1 cursor-pointer transition-colors disabled:opacity-50"
                >
                  <RefreshCw className={`w-3 h-3 text-cyan-400 ${restartingMail ? 'animate-spin' : ''}`} />
                  <span>Restart</span>
                </button>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-medium border ${
              postfixActive
                ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/20'
                : 'bg-rose-500/10 text-rose-300 border-rose-500/20'
            }`}>
              <span className={`w-1.5 h-1.5 rounded-full ${postfixActive ? 'bg-emerald-400' : 'bg-rose-400'}`} />
              Postfix
            </span>
            <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-medium border ${
              dovecotActive
                ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/20'
                : 'bg-rose-500/10 text-rose-300 border-rose-500/20'
            }`}>
              <span className={`w-1.5 h-1.5 rounded-full ${dovecotActive ? 'bg-emerald-400' : 'bg-rose-400'}`} />
              Dovecot
            </span>
            <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-medium border ${
              opendkimActive
                ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/20'
                : 'bg-amber-500/10 text-amber-300 border-amber-500/20'
            }`}>
              <span className={`w-1.5 h-1.5 rounded-full ${opendkimActive ? 'bg-emerald-400' : 'bg-amber-400'}`} />
              OpenDKIM
            </span>
          </div>

          <div className="flex items-center justify-between gap-2 pt-2 border-t border-slate-800/70 text-xs">
            <span className="text-slate-400 truncate">
              TLS: <strong className="text-slate-200 font-medium">{tlsLabel}</strong>
              {mailStack?.tls_days_left ? <span className="text-slate-500"> ({mailStack.tls_days_left}d)</span> : null}
            </span>
            {mailStackReady && (
              <button
                onClick={handleIssueMailTLS}
                disabled={tlsIssuing}
                className="text-[11px] font-semibold text-purple-400 hover:text-purple-300 disabled:opacity-50 cursor-pointer shrink-0"
              >
                {tlsIssuing ? 'Issuing...' : 'Renew TLS'}
              </button>
            )}
          </div>
        </div>

        {/* Card 3: Webmail & Mail Host */}
        <div className="bg-slate-900/70 border border-slate-800/90 rounded-2xl p-5 flex flex-col justify-between gap-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Webmail &amp; Mail Host</span>
            {!isScopedUser && !editingWebmailDomain && (
              <button
                type="button"
                onClick={() => {
                  setWebmailDomainInput(currentWebmailDomain);
                  setEditingWebmailDomain(true);
                }}
                className="text-[11px] font-medium text-slate-400 hover:text-white flex items-center gap-1 cursor-pointer transition-colors"
                title="Change Webmail Domain"
              >
                <Pencil className="w-3 h-3" />
                <span>Edit</span>
              </button>
            )}
          </div>

          {!editingWebmailDomain ? (
            <div className="min-w-0">
              <a
                href={effectiveWebmailUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="text-sm font-mono font-semibold text-purple-300 hover:text-purple-200 inline-flex items-center gap-1.5 max-w-full"
              >
                <span className="truncate">{currentWebmailDomain}</span>
                <ExternalLink className="w-3.5 h-3.5 shrink-0" />
              </a>
            </div>
          ) : (
            <div className="space-y-2">
              <div className="flex items-center bg-slate-950 border border-slate-700 rounded-lg overflow-hidden focus-within:border-purple-500">
                <span className="px-2 py-1 text-[11px] font-mono text-slate-500 border-r border-slate-800">https://</span>
                <input
                  type="text"
                  value={webmailDomainInput}
                  onChange={(e) => setWebmailDomainInput(e.target.value)}
                  placeholder={DEFAULT_WEBMAIL_DOMAIN}
                  className="bg-transparent px-2 py-1 text-xs font-mono text-white placeholder-slate-500 focus:outline-none w-full"
                />
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  disabled={savingWebmailDomain}
                  onClick={() => handleSaveWebmailDomain()}
                  className="px-2.5 py-1 rounded-lg bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white font-semibold text-[11px] cursor-pointer"
                >
                  {savingWebmailDomain ? 'Saving...' : 'Save'}
                </button>
                <button
                  type="button"
                  disabled={savingWebmailDomain}
                  onClick={() => {
                    setWebmailDomainInput(DEFAULT_WEBMAIL_DOMAIN);
                    handleSaveWebmailDomain(DEFAULT_WEBMAIL_DOMAIN);
                  }}
                  className="px-2 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] cursor-pointer"
                >
                  Reset
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setWebmailDomainInput(currentWebmailDomain);
                    setEditingWebmailDomain(false);
                  }}
                  className="px-2 py-1 text-slate-400 hover:text-white text-[11px] cursor-pointer"
                >
                  Cancel
                </button>
              </div>
            </div>
          )}

          <div className="flex items-center justify-between gap-2 pt-2 border-t border-slate-800/70 text-xs">
            <span className="font-mono text-slate-400 truncate" title={activeMailHost}>
              Host: <span className="text-slate-200">{activeMailHost}</span>
            </span>
            <button
              type="button"
              onClick={() => setActiveSubTab('settings')}
              className="text-[11px] font-semibold text-cyan-400 hover:text-cyan-300 cursor-pointer shrink-0"
            >
              IMAP / SMTP →
            </button>
          </div>
        </div>
      </div>

      {/* 3. UNIFIED WORKSPACE CARD (TABS + TOOLBAR + CONTENT) */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
        {/* Card Top Navigation & Context Toolbar */}
        <div className="px-5 py-3.5 border-b border-slate-800/80 bg-slate-950/60 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          {/* Segmented Tab Switcher */}
          <div className="inline-flex items-center p-1 bg-slate-950 border border-slate-800/80 rounded-xl self-start">
            <button
              type="button"
              onClick={() => setActiveSubTab('email')}
              className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                activeSubTab === 'email'
                  ? 'bg-slate-900 text-white shadow-sm border border-slate-700/80'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <Mail className={`w-3.5 h-3.5 ${activeSubTab === 'email' ? 'text-purple-400' : 'text-slate-500'}`} />
              <span>Email Accounts</span>
              <span className={`px-1.5 py-0.5 rounded-md text-[10px] font-mono ${
                activeSubTab === 'email' ? 'bg-purple-500/15 text-purple-300' : 'bg-slate-800 text-slate-400'
              }`}>
                {mailboxes.length}
              </span>
            </button>

            <button
              type="button"
              onClick={() => setActiveSubTab('domains')}
              className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                activeSubTab === 'domains'
                  ? 'bg-slate-900 text-white shadow-sm border border-slate-700/80'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <Globe className={`w-3.5 h-3.5 ${activeSubTab === 'domains' ? 'text-cyan-400' : 'text-slate-500'}`} />
              <span>Mail Domains</span>
              <span className={`px-1.5 py-0.5 rounded-md text-[10px] font-mono ${
                activeSubTab === 'domains' ? 'bg-cyan-500/15 text-cyan-300' : 'bg-slate-800 text-slate-400'
              }`}>
                {mailDomains.length}
              </span>
            </button>

            <button
              type="button"
              onClick={() => setActiveSubTab('settings')}
              className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                activeSubTab === 'settings'
                  ? 'bg-slate-900 text-white shadow-sm border border-slate-700/80'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <Settings className={`w-3.5 h-3.5 ${activeSubTab === 'settings' ? 'text-emerald-400' : 'text-slate-500'}`} />
              <span>Client Config</span>
            </button>
          </div>

          {/* Right Context Controls */}
          {activeSubTab === 'email' && (
            <div className="flex items-center gap-2.5 flex-wrap">
              {mailDomains.length > 1 && (
                <select
                  value={selectedDomainFilter}
                  onChange={(e) => setSelectedDomainFilter(e.target.value)}
                  className="bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-purple-500/60 cursor-pointer"
                >
                  <option value="all">All Domains ({mailDomains.length})</option>
                  {mailDomains.map((d) => (
                    <option key={d.id} value={d.name}>@{d.name}</option>
                  ))}
                </select>
              )}
              <div className="relative flex-1 sm:flex-initial">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  placeholder="Search mailboxes..."
                  value={mailboxSearch}
                  onChange={(e) => setMailboxSearch(e.target.value)}
                  className="bg-slate-950 border border-slate-800 rounded-xl pl-8 pr-3.5 py-2 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-purple-500/60 w-full sm:w-56"
                />
              </div>
            </div>
          )}

          {activeSubTab === 'domains' && (
            <div className="flex items-center gap-2.5 flex-wrap">
              <div className="relative flex-1 sm:flex-initial">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  placeholder="Search domains..."
                  value={domainSearch}
                  onChange={(e) => setDomainSearch(e.target.value)}
                  className="bg-slate-950 border border-slate-800 rounded-xl pl-8 pr-3.5 py-2 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500/60 w-full sm:w-56"
                />
              </div>
            </div>
          )}
        </div>

        {/* TAB 1: EMAIL ACCOUNTS */}
        {activeSubTab === 'email' && (
          <div className="overflow-x-auto">
            {filteredMailboxes.length === 0 ? (
              <div className="py-16 px-6 text-center flex flex-col items-center justify-center gap-3">
                <div className="w-12 h-12 rounded-2xl bg-purple-500/10 border border-purple-500/20 flex items-center justify-center text-purple-400">
                  <Mail className="w-6 h-6" />
                </div>
                <div className="space-y-1">
                  <p className="text-sm font-semibold text-white">
                    {mailboxes.length === 0 ? 'No mailboxes yet' : 'No matching mailboxes'}
                  </p>
                  <p className="text-xs text-slate-400 max-w-sm">
                    {mailboxes.length === 0
                      ? 'Create your first virtual mailbox to start sending and receiving email via Webmail, IMAP, or SMTP.'
                      : 'Try clearing your search or selecting a different domain filter.'}
                  </p>
                </div>
                {mailboxes.length === 0 && !createMailboxDisabled && (
                  <button
                    onClick={openCreateMailboxModal}
                    className="mt-1 px-4 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer transition-colors"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>Create First Mailbox</span>
                  </button>
                )}
              </div>
            ) : (
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800/80 text-[11px] font-semibold text-slate-400 uppercase tracking-wider bg-slate-950/60">
                    <th className="py-3 px-5">Mailbox</th>
                    <th className="py-3 px-4">Domain</th>
                    <th className="py-3 px-4">Storage Usage</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 text-xs">
                  {filteredMailboxes.map((mb) => {
                    const domain = mb.address.split('@')[1] || '';
                    const localPart = mb.local_part || mb.address.split('@')[0] || '';
                    const quotaMB = mb.quota_mb || 2048;
                    const usedMB = parseFloat(mb.used_mb || '0') || 0;
                    const usedPct = Math.min(100, Math.round((usedMB / quotaMB) * 100));
                    const copyKey = `mb-${mb.id}`;

                    return (
                      <tr key={mb.id} className="bg-slate-900 hover:bg-slate-800/40 transition-colors group">
                        <td className="py-3.5 px-5">
                          <div className="flex items-center gap-3">
                            <div className="w-9 h-9 rounded-xl bg-purple-500/10 border border-purple-500/20 flex items-center justify-center text-purple-300 font-bold text-xs uppercase shrink-0">
                              {localPart.slice(0, 2) || 'MB'}
                            </div>
                            <div className="min-w-0">
                              <div className="flex items-center gap-2">
                                <span
                                  className="font-mono font-semibold text-sm text-white group-hover:text-purple-300 transition-colors truncate"
                                  title={`/var/mail/vhosts/${domain}/${localPart}`}
                                >
                                  {mb.address}
                                </span>
                                <button
                                  type="button"
                                  onClick={() => {
                                    copyToClipboard(mb.address, copyKey);
                                    showToast(`Copied ${mb.address}`);
                                  }}
                                  className="text-slate-600 hover:text-slate-300 transition-colors cursor-pointer"
                                  title="Copy email address"
                                >
                                  {copiedDnsKey === copyKey ? (
                                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                                  ) : (
                                    <Copy className="w-3.5 h-3.5" />
                                  )}
                                </button>
                              </div>
                            </div>
                          </div>
                        </td>

                        <td className="py-3.5 px-4">
                          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-mono text-slate-300 bg-slate-950/70 border border-slate-800">
                            {domain}
                          </span>
                        </td>

                        <td className="py-3.5 px-4">
                          <div className="w-36 space-y-1.5">
                            <div className="flex items-center justify-between text-[11px] font-mono">
                              <span className="text-slate-300">{usedMB.toFixed(1)} / {quotaMB} MB</span>
                              <span className="text-slate-500">{usedPct}%</span>
                            </div>
                            <div className="w-full bg-slate-700 h-1.5 rounded-full overflow-hidden">
                              <div
                                className={`h-full rounded-full ${
                                  usedPct > 85
                                    ? 'bg-rose-500'
                                    : usedPct > 65
                                    ? 'bg-amber-500'
                                    : 'bg-gradient-to-r from-purple-500 to-indigo-500'
                                }`}
                                style={{ width: `${Math.max(usedPct, 3)}%` }}
                              />
                            </div>
                          </div>
                        </td>

                        <td className="py-3.5 px-4">
                          <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-medium bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                            Active
                          </span>
                        </td>

                        <td className="py-3.5 px-5 text-right">
                          <div className="flex items-center justify-end gap-1.5">
                            <button
                              onClick={() => {
                                setPasswordModalMailbox(mb);
                                setResetPasswordInput('');
                              }}
                              title="Change Password"
                              className="px-2.5 py-1.5 bg-slate-800/80 hover:bg-slate-700 text-slate-200 font-medium rounded-lg border border-slate-700/80 text-xs transition-colors inline-flex items-center gap-1.5 cursor-pointer"
                            >
                              <KeyRound className="w-3.5 h-3.5 text-amber-400" />
                              <span className="hidden sm:inline">Password</span>
                            </button>
                            {effectiveWebmailUrl && (
                              <a
                                href={effectiveWebmailUrl}
                                target="_blank"
                                rel="noreferrer"
                                title="Open Webmail"
                                className="px-2.5 py-1.5 bg-purple-500/10 hover:bg-purple-500/20 text-purple-300 font-medium rounded-lg border border-purple-500/25 text-xs transition-colors inline-flex items-center gap-1.5"
                              >
                                <span className="hidden sm:inline">Webmail</span>
                                <ExternalLink className="w-3.5 h-3.5" />
                              </a>
                            )}
                            <button
                              onClick={() => handleDeleteMailbox(mb)}
                              title="Delete Mailbox"
                              className="p-1.5 rounded-lg text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 transition-colors cursor-pointer"
                            >
                              <Trash2 className="w-4 h-4" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        )}

        {/* TAB 2: MAIL DOMAINS */}
        {activeSubTab === 'domains' && (
          <div className="overflow-x-auto">
            {filteredDomains.length === 0 ? (
              <div className="py-16 px-6 text-center flex flex-col items-center justify-center gap-3">
                <div className="w-12 h-12 rounded-2xl bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center text-cyan-400">
                  <Globe className="w-6 h-6" />
                </div>
                <div className="space-y-1">
                  <p className="text-sm font-semibold text-white">
                    {mailDomains.length === 0 ? 'No mail domains configured' : 'No matching domains'}
                  </p>
                  <p className="text-xs text-slate-400 max-w-sm">
                    Add a domain to provision Postfix virtual routing and auto-generate 2048-bit OpenDKIM signing keys.
                  </p>
                </div>
                {!isScopedUser && mailDomains.length === 0 && (
                  <button
                    onClick={() => setShowAddMailDomainModal(true)}
                    className="mt-1 px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer transition-colors"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>Add First Mail Domain</span>
                  </button>
                )}
              </div>
            ) : (
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800/80 text-[11px] font-semibold text-slate-400 uppercase tracking-wider bg-slate-950/60">
                    <th className="py-3 px-5">Domain</th>
                    <th className="py-3 px-4">Mailboxes</th>
                    <th className="py-3 px-4">Added</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 text-xs">
                  {filteredDomains.map((d) => {
                    const boxCount = mailboxes.filter((mb) => mb.address.endsWith('@' + d.name)).length;
                    return (
                      <tr key={d.id} className="bg-slate-900 hover:bg-slate-800/40 transition-colors group">
                        <td className="py-3.5 px-5">
                          <div className="flex items-center gap-3">
                            <div className="w-9 h-9 rounded-xl bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center text-cyan-400 shrink-0">
                              <Globe className="w-4 h-4" />
                            </div>
                            <div>
                              <div className="font-mono font-semibold text-sm text-white group-hover:text-cyan-300 transition-colors">
                                {d.name}
                              </div>
                              <div className="text-[11px] text-slate-500 font-mono">{activeMailHost}</div>
                            </div>
                          </div>
                        </td>

                        <td className="py-3.5 px-4">
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedDomainFilter(d.name);
                              setActiveSubTab('email');
                            }}
                            className="text-slate-300 hover:text-purple-300 font-mono font-medium cursor-pointer transition-colors"
                          >
                            {boxCount} {boxCount === 1 ? 'account' : 'accounts'}
                          </button>
                        </td>

                        <td className="py-3.5 px-4 text-slate-400 font-mono text-[11px]">
                          {d.created_at ? new Date(d.created_at).toLocaleDateString() : 'Active'}
                        </td>

                        <td className="py-3.5 px-4">
                          <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-medium bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 capitalize">
                            <span className="w-1.5 h-1.5 rounded-full bg-cyan-400" />
                            {d.status || 'Active'}
                          </span>
                        </td>

                        <td className="py-3.5 px-5 text-right">
                          <div className="flex items-center justify-end gap-1.5">
                            <button
                              onClick={() => openDnsModalForDomain(d.name)}
                              className="px-3 py-1.5 bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-300 font-medium rounded-lg border border-cyan-500/25 text-xs transition-colors inline-flex items-center gap-1.5 cursor-pointer"
                            >
                              <Shield className="w-3.5 h-3.5" />
                              <span>DNS &amp; DKIM</span>
                            </button>
                            <button
                              onClick={() => handleDeleteDomain(d)}
                              title="Delete Domain"
                              className="p-1.5 rounded-lg text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 transition-colors cursor-pointer"
                            >
                              <Trash2 className="w-4 h-4" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        )}

        {/* TAB 3: CLIENT CONFIG & SERVER DETAILS */}
        {activeSubTab === 'settings' && (
          <div className="p-6 space-y-6">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {/* Incoming IMAP Card */}
              <div className="bg-slate-950/60 border border-slate-800 rounded-xl p-5 space-y-3.5">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Lock className="w-4 h-4 text-cyan-400" />
                    <h4 className="text-sm font-semibold text-white">Incoming Mail (IMAP)</h4>
                  </div>
                  <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/20">
                    SSL / TLS
                  </span>
                </div>
                <div className="space-y-2.5 text-xs font-mono">
                  <div className="flex items-center justify-between py-1.5 border-b border-slate-800/70">
                    <span className="text-slate-400 font-sans">Server Hostname</span>
                    <div className="flex items-center gap-2">
                      <span className="text-white font-semibold">{activeMailHost}</span>
                      <button
                        type="button"
                        onClick={() => {
                          copyToClipboard(activeMailHost, 'imap-host');
                          showToast('Mail hostname copied');
                        }}
                        className="text-slate-500 hover:text-white cursor-pointer"
                      >
                        {copiedDnsKey === 'imap-host' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  </div>
                  <div className="flex items-center justify-between py-1.5 border-b border-slate-800/70">
                    <span className="text-slate-400 font-sans">Port</span>
                    <span className="text-cyan-300 font-semibold">993 (IMAPS)</span>
                  </div>
                  <div className="flex items-center justify-between py-1.5">
                    <span className="text-slate-400 font-sans">Username</span>
                    <span className="text-slate-200">Full email address</span>
                  </div>
                </div>
              </div>

              {/* Outgoing SMTP Card */}
              <div className="bg-slate-950/60 border border-slate-800 rounded-xl p-5 space-y-3.5">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Server className="w-4 h-4 text-emerald-400" />
                    <h4 className="text-sm font-semibold text-white">Outgoing Mail (SMTP)</h4>
                  </div>
                  <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/20">
                    STARTTLS / SSL
                  </span>
                </div>
                <div className="space-y-2.5 text-xs font-mono">
                  <div className="flex items-center justify-between py-1.5 border-b border-slate-800/70">
                    <span className="text-slate-400 font-sans">Server Hostname</span>
                    <div className="flex items-center gap-2">
                      <span className="text-white font-semibold">{activeMailHost}</span>
                      <button
                        type="button"
                        onClick={() => {
                          copyToClipboard(activeMailHost, 'smtp-host');
                          showToast('Mail hostname copied');
                        }}
                        className="text-slate-500 hover:text-white cursor-pointer"
                      >
                        {copiedDnsKey === 'smtp-host' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  </div>
                  <div className="flex items-center justify-between py-1.5 border-b border-slate-800/70">
                    <span className="text-slate-400 font-sans">Ports</span>
                    <span className="text-emerald-300 font-semibold">587 (STARTTLS) / 465 (SSL)</span>
                  </div>
                  <div className="flex items-center justify-between py-1.5">
                    <span className="text-slate-400 font-sans">Authentication</span>
                    <span className="text-slate-200">Required (Normal Password)</span>
                  </div>
                </div>
              </div>
            </div>

            {/* Mail Stack Technical Summary */}
            <div className="bg-slate-950/60 border border-slate-800 rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="space-y-1">
                <h4 className="text-sm font-semibold text-white">Server Maintenance &amp; Certificates</h4>
                <p className="text-xs text-slate-400">
                  vmail UID 5000: <span className="text-slate-200">{mailStack?.vmail_ready ? 'Ready' : 'Not provisioned'}</span>
                  {' • '}OpenDKIM Milter: <span className="text-slate-200">RSA-2048 (8891)</span>
                  {mailStack?.tls_expires_at ? ` • TLS Expires: ${mailStack.tls_expires_at}` : ''}
                </p>
              </div>
              <div className="flex items-center gap-2 flex-wrap">
                {mailStackReady && (
                  <>
                    <button
                      type="button"
                      onClick={handleIssueMailTLS}
                      disabled={tlsIssuing}
                      className="px-3.5 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white text-xs font-semibold cursor-pointer transition-colors"
                    >
                      {tlsIssuing ? 'Issuing TLS...' : 'Issue / Renew TLS'}
                    </button>
                    <button
                      type="button"
                      onClick={handleRestartMailServices}
                      disabled={restartingMail}
                      className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-slate-200 border border-slate-700 text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer transition-colors"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${restartingMail ? 'animate-spin' : ''}`} />
                      <span>Restart Mail Stack</span>
                    </button>
                  </>
                )}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* AUTOMATED MAIL SERVER SETUP MODAL */}
      {showSetupModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 animate-fade-in">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-xl w-full shadow-2xl overflow-hidden max-h-[90vh] flex flex-col">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-950/50">
              <div className="flex items-center gap-3">
                <div className="w-9 h-9 rounded-xl bg-emerald-500/10 border border-emerald-500/25 flex items-center justify-center text-emerald-400">
                  <Wrench className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-white">Automated Mail Server Setup</h3>
                  <p className="text-xs text-slate-400">Postfix, Dovecot, OpenDKIM, TLS, Fail2Ban &amp; UFW</p>
                </div>
              </div>
              <button onClick={() => setShowSetupModal(false)} className="text-slate-400 hover:text-white p-1 rounded-lg cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleAutoSetupMailStack} className="p-6 space-y-4 overflow-y-auto">
              <div>
                <label className="block text-xs font-semibold text-slate-300 mb-1.5">Mail Server Hostname (FQDN)</label>
                <input
                  type="text"
                  placeholder="e.g. mail.hoatzinlabs.com"
                  value={setupMailHostname}
                  onChange={(e) => setSetupMailHostname(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-emerald-500 font-mono"
                  required
                />
                <p className="text-[11px] text-slate-500 mt-1.5">
                  Point an <code className="text-slate-300">A</code> record for this hostname to{' '}
                  <code className="text-cyan-300">{mailServerIP || 'your VPS IP'}</code> for automatic Let&apos;s Encrypt mail TLS.
                </p>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-300 mb-1.5">Admin Email (Let&apos;s Encrypt Notices)</label>
                <input
                  type="email"
                  placeholder="admin@hoatzinlabs.com"
                  value={setupAdminEmail}
                  onChange={(e) => setSetupAdminEmail(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-emerald-500 font-mono"
                />
              </div>

              <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 text-xs text-slate-400 space-y-1.5">
                <p className="text-slate-200 font-semibold">Included in automated provisioning:</p>
                <p>• Postfix MTA with virtual domains, Submission (587), SMTPS (465) &amp; Dovecot SASL/LMTP</p>
                <p>• Dovecot IMAP/POP3/LMTP (993/995) with <code className="text-slate-300">vmail</code> (UID 5000), SHA512-CRYPT auth &amp; quotas</p>
                <p>• OpenDKIM 2048-bit RSA signing daemon + auto-generated keys per domain</p>
                <p>• Let&apos;s Encrypt TLS + renewal hook, Fail2Ban mail jails &amp; UFW ports</p>
              </div>

              {setupResult && (
                <div className="space-y-2 bg-emerald-500/10 border border-emerald-500/30 rounded-xl p-4 text-xs">
                  <div className="flex items-center gap-2 text-emerald-300 font-bold">
                    <CheckCircle2 className="w-4 h-4" />
                    <span>Setup Completed</span>
                  </div>
                  <ul className="space-y-1 text-emerald-100/90 list-disc pl-4">
                    {setupResult.steps.map((s, idx) => (
                      <li key={idx}>{s}</li>
                    ))}
                  </ul>
                  {setupResult.warnings && setupResult.warnings.length > 0 && (
                    <div className="mt-2 pt-2 border-t border-amber-500/30 text-amber-200 space-y-1">
                      {setupResult.warnings.map((w, idx) => (
                        <p key={idx}>⚠ {w}</p>
                      ))}
                    </div>
                  )}
                </div>
              )}

              <div className="flex items-center justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setShowSetupModal(false)}
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-300 cursor-pointer"
                >
                  Close
                </button>
                <button
                  type="submit"
                  disabled={setupRunning}
                  className="px-5 py-2 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white font-semibold text-xs rounded-xl cursor-pointer inline-flex items-center gap-2"
                >
                  {setupRunning && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
                  <span>{setupRunning ? 'Installing & Configuring...' : 'Run Automated Setup'}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ADD MAIL DOMAIN MODAL */}
      {showAddMailDomainModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 animate-fade-in">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-md w-full shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-950/50">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-xl bg-cyan-500/10 border border-cyan-500/25 flex items-center justify-center text-cyan-400">
                  <Globe className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-white">Add Mail Domain</h3>
                  <p className="text-xs text-slate-400">Registers Postfix vdomains &amp; generates DKIM key</p>
                </div>
              </div>
              <button onClick={() => setShowAddMailDomainModal(false)} className="text-slate-400 hover:text-white p-1 rounded-lg cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <form onSubmit={handleCreateDomain} className="p-6 space-y-4">
              <div>
                <label className="block text-xs font-semibold text-slate-300 mb-1.5">Domain Name</label>
                <input
                  type="text"
                  placeholder="e.g. hoatzinlabs.com"
                  value={newMailDomainInput}
                  onChange={(e) => setNewMailDomainInput(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-cyan-500 font-mono"
                  required
                />
                <p className="text-[11px] text-slate-500 mt-1.5">
                  Automatically creates virtual mail storage and 2048-bit OpenDKIM signing keys.
                </p>
              </div>
              <div className="flex items-center justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setShowAddMailDomainModal(false)}
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-300 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-5 py-2 bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs rounded-xl cursor-pointer"
                >
                  Add Domain
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* CREATE MAILBOX MODAL */}
      {showAddMailboxModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 animate-fade-in">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-lg w-full shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-950/50">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-xl bg-purple-500/10 border border-purple-500/25 flex items-center justify-center text-purple-400">
                  <Mail className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-white">Create Virtual Mailbox</h3>
                  <p className="text-xs text-slate-400">Provisions Postfix &amp; Dovecot account with quota</p>
                </div>
              </div>
              <button onClick={() => setShowAddMailboxModal(false)} className="text-slate-400 hover:text-white p-1 rounded-lg cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <form onSubmit={handleCreateMailbox} className="p-6 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-semibold text-slate-300 mb-1.5">Username</label>
                  <input
                    type="text"
                    placeholder="e.g. info, support"
                    value={newMailboxLocalPart}
                    onChange={(e) => setNewMailboxLocalPart(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-purple-500 font-mono"
                    required
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-300 mb-1.5">Domain</label>
                  <select
                    value={newMailboxDomain}
                    onChange={(e) => setNewMailboxDomain(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-purple-500 font-mono"
                  >
                    {mailDomains.map((d) => (
                      <option key={d.id} value={d.name}>{d.name}</option>
                    ))}
                  </select>
                </div>
              </div>

              {newMailboxLocalPart && (
                <div className="px-3.5 py-2.5 bg-purple-500/10 border border-purple-500/20 rounded-xl flex items-center justify-between text-xs">
                  <span className="text-slate-400">Email Address</span>
                  <span className="font-mono font-semibold text-purple-300">{newMailboxLocalPart}@{newMailboxDomain}</span>
                </div>
              )}

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="block text-xs font-semibold text-slate-300">Password</label>
                  <button
                    type="button"
                    onClick={() => setNewMailboxPassword(generateStrongPassword())}
                    className="text-[11px] text-cyan-400 hover:text-cyan-300 font-semibold cursor-pointer inline-flex items-center gap-1"
                  >
                    <Sparkles className="w-3 h-3" />
                    <span>Generate Strong</span>
                  </button>
                </div>
                <input
                  type="text"
                  placeholder="Strong mailbox password (min 6 chars)"
                  value={newMailboxPassword}
                  onChange={(e) => setNewMailboxPassword(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-purple-500 font-mono"
                  required
                  minLength={6}
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-300 mb-1.5">Storage Quota (MB)</label>
                <input
                  type="number"
                  min={1}
                  max={maxQuotaMB > 0 ? maxQuotaMB : undefined}
                  value={newMailboxQuota}
                  onChange={(e) => setNewMailboxQuota(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-purple-500 font-mono"
                />
                <p className="text-[11px] text-slate-500 mt-1">
                  {maxQuotaMB > 0 ? `Max ${maxQuotaMB} MB per mailbox` : 'Default 2048 MB (2 GB)'}
                  {maxTotalQuotaMB > 0 ? ` • ${allocatedQuotaMB}/${maxTotalQuotaMB} MB allocated` : ''}
                </p>
              </div>

              <div className="flex items-center justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setShowAddMailboxModal(false)}
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-300 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={createMailboxDisabled}
                  title={createMailboxDisabledReason || 'Create Mailbox'}
                  className="px-5 py-2 bg-gradient-to-r from-purple-600 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 disabled:opacity-50 disabled:cursor-not-allowed text-white font-semibold text-xs rounded-xl cursor-pointer"
                >
                  Create Mailbox
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* CHANGE MAILBOX PASSWORD MODAL */}
      {passwordModalMailbox && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 animate-fade-in">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-md w-full shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-950/50">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-xl bg-amber-500/10 border border-amber-500/25 flex items-center justify-center text-amber-400">
                  <KeyRound className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-white">Change Mailbox Password</h3>
                  <p className="text-xs text-slate-400 font-mono">{passwordModalMailbox.address}</p>
                </div>
              </div>
              <button onClick={() => setPasswordModalMailbox(null)} className="text-slate-400 hover:text-white p-1 rounded-lg cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>
            <form onSubmit={handleUpdateMailboxPassword} className="p-6 space-y-4">
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="block text-xs font-semibold text-slate-300">New Password</label>
                  <button
                    type="button"
                    onClick={() => setResetPasswordInput(generateStrongPassword())}
                    className="text-[11px] text-cyan-400 hover:text-cyan-300 font-semibold cursor-pointer inline-flex items-center gap-1"
                  >
                    <Sparkles className="w-3 h-3" />
                    <span>Generate Strong</span>
                  </button>
                </div>
                <input
                  type="text"
                  placeholder="Enter new mailbox password"
                  value={resetPasswordInput}
                  onChange={(e) => setResetPasswordInput(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-amber-500 font-mono"
                  required
                  minLength={6}
                />
              </div>
              <div className="flex items-center justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setPasswordModalMailbox(null)}
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-300 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-5 py-2 bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs rounded-xl cursor-pointer"
                >
                  Update Password
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* DNS RECORDS MODAL WITH LIVE VERIFICATION & REAL DKIM KEY */}
      {showDnsRecordsModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 animate-fade-in">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-2xl w-full shadow-2xl overflow-hidden max-h-[90vh] flex flex-col">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800 bg-slate-950/50">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-xl bg-cyan-500/10 border border-cyan-500/25 flex items-center justify-center text-cyan-400">
                  <Shield className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-white">DNS &amp; DKIM Records — {selectedDnsDomain}</h3>
                  <p className="text-xs text-slate-400">Add these records in your DNS provider (Cloudflare / Hetzner DNS)</p>
                </div>
              </div>
              <button onClick={() => setShowDnsRecordsModal(false)} className="text-slate-400 hover:text-white p-1 rounded-lg cursor-pointer">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-6 overflow-y-auto space-y-3">
              {dnsLoading ? (
                <div className="py-12 text-center text-slate-400 text-xs flex flex-col items-center gap-2.5">
                  <RefreshCw className="w-5 h-5 animate-spin text-cyan-400" />
                  <span>Checking live MX, SPF, DKIM &amp; DMARC records...</span>
                </div>
              ) : (
                <div className="space-y-3 text-xs font-mono">
                  {/* Mail Host A Record */}
                  <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-4">
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="px-2 py-0.5 rounded bg-blue-500/15 text-blue-300 font-bold text-[10px]">A</span>
                        <span className="text-slate-400 text-[11px]">
                          Host: <strong className="text-white">{dnsDetails?.mail_hostname || activeMailHost}</strong> (DNS Only)
                        </span>
                      </div>
                      <p className="text-white font-semibold truncate">{dnsDetails?.server_ip || mailServerIP || '<YOUR_VPS_IPV4>'}</p>
                    </div>
                    <button
                      onClick={() => copyToClipboard(dnsDetails?.server_ip || mailServerIP || '', 'a')}
                      className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-sans font-medium flex items-center gap-1.5 shrink-0 border border-slate-700 cursor-pointer"
                    >
                      {copiedDnsKey === 'a' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
                      <span>{copiedDnsKey === 'a' ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>

                  {/* MX Record */}
                  <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-4">
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-bold text-[10px]">MX</span>
                        <span className="text-slate-400 text-[11px]">Host: <strong className="text-white">@</strong> • Priority: <strong className="text-cyan-400">10</strong></span>
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${dnsDetails?.mx_verified ? 'bg-emerald-500/15 text-emerald-400' : 'bg-amber-500/15 text-amber-400'}`}>
                          {dnsDetails?.mx_verified ? 'VERIFIED' : 'PENDING'}
                        </span>
                      </div>
                      <p className="text-white font-semibold truncate">{dnsDetails?.mail_hostname || activeMailHost}</p>
                    </div>
                    <button
                      onClick={() => copyToClipboard(dnsDetails?.mail_hostname || activeMailHost, 'mx')}
                      className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-sans font-medium flex items-center gap-1.5 shrink-0 border border-slate-700 cursor-pointer"
                    >
                      {copiedDnsKey === 'mx' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
                      <span>{copiedDnsKey === 'mx' ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>

                  {/* SPF Record */}
                  <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-4">
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="px-2 py-0.5 rounded bg-purple-500/15 text-purple-300 font-bold text-[10px]">TXT</span>
                        <span className="text-slate-400 text-[11px]">Host: <strong className="text-white">@</strong> (SPF)</span>
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${dnsDetails?.spf_verified ? 'bg-emerald-500/15 text-emerald-400' : 'bg-amber-500/15 text-amber-400'}`}>
                          {dnsDetails?.spf_verified ? 'VERIFIED' : 'PENDING'}
                        </span>
                      </div>
                      <p className="text-purple-300 font-semibold break-all">{dnsDetails?.spf_expected || 'v=spf1 mx a ~all'}</p>
                    </div>
                    <button
                      onClick={() => copyToClipboard(dnsDetails?.spf_expected || 'v=spf1 mx a ~all', 'spf')}
                      className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-sans font-medium flex items-center gap-1.5 shrink-0 border border-slate-700 cursor-pointer"
                    >
                      {copiedDnsKey === 'spf' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
                      <span>{copiedDnsKey === 'spf' ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>

                  {/* DMARC Record */}
                  <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-4">
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 font-bold text-[10px]">TXT</span>
                        <span className="text-slate-400 text-[11px]">Host: <strong className="text-white">_dmarc.{selectedDnsDomain}</strong></span>
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${dnsDetails?.dmarc_verified ? 'bg-emerald-500/15 text-emerald-400' : 'bg-amber-500/15 text-amber-400'}`}>
                          {dnsDetails?.dmarc_verified ? 'VERIFIED' : 'PENDING'}
                        </span>
                      </div>
                      <p className="text-emerald-300 font-semibold break-all">
                        {dnsDetails?.dmarc_expected || `v=DMARC1; p=quarantine; rua=mailto:postmaster@${selectedDnsDomain}; adkim=r; aspf=r`}
                      </p>
                    </div>
                    <button
                      onClick={() => copyToClipboard(dnsDetails?.dmarc_expected || `v=DMARC1; p=quarantine; rua=mailto:postmaster@${selectedDnsDomain}; adkim=r; aspf=r`, 'dmarc')}
                      className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-sans font-medium flex items-center gap-1.5 shrink-0 border border-slate-700 cursor-pointer"
                    >
                      {copiedDnsKey === 'dmarc' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
                      <span>{copiedDnsKey === 'dmarc' ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>

                  {/* Real Auto-Generated DKIM Public Key */}
                  <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex items-start justify-between gap-4">
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="px-2 py-0.5 rounded bg-indigo-500/15 text-indigo-300 font-bold text-[10px]">TXT</span>
                        <span className="text-slate-400 text-[11px]">Host: <strong className="text-white">{dnsDetails?.dkim_host || `default._domainkey.${selectedDnsDomain}`}</strong></span>
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${dnsDetails?.dkim_verified ? 'bg-emerald-500/15 text-emerald-400' : 'bg-amber-500/15 text-amber-400'}`}>
                          {dnsDetails?.dkim_verified ? 'VERIFIED' : 'PENDING'}
                        </span>
                      </div>
                      <p className="text-indigo-200 text-[11px] break-all leading-relaxed">
                        {dnsDetails?.dkim_value || 'Run Automated Mail Setup to generate 2048-bit OpenDKIM key.'}
                      </p>
                    </div>
                    <button
                      onClick={() => copyToClipboard(dnsDetails?.dkim_value || '', 'dkim')}
                      disabled={!dnsDetails?.dkim_ready}
                      className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200 rounded-lg text-xs font-sans font-medium flex items-center gap-1.5 shrink-0 border border-slate-700 cursor-pointer"
                    >
                      {copiedDnsKey === 'dkim' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
                      <span>{copiedDnsKey === 'dkim' ? 'Copied' : 'Copy Key'}</span>
                    </button>
                  </div>
                </div>
              )}
            </div>

            <div className="px-6 py-4 border-t border-slate-800 bg-slate-950/40 flex items-center justify-between">
              <button
                onClick={() => openDnsModalForDomain(selectedDnsDomain)}
                className="px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-cyan-300 font-semibold text-xs rounded-xl cursor-pointer inline-flex items-center gap-1.5"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Re-Check Live DNS</span>
              </button>
              <button
                onClick={() => setShowDnsRecordsModal(false)}
                className="px-5 py-2 bg-slate-800 hover:bg-slate-700 text-white font-semibold text-xs rounded-xl cursor-pointer"
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
