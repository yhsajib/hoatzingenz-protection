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
  AlertTriangle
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
}) => {
  const [activeSubTab, setActiveSubTab] = useState<'email' | 'domains'>('email');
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
        showToast(data.message || 'Let\'s Encrypt mail TLS issued!');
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

  const postfixActive = (mailStack?.postfix || mailServices.postfix) === 'active';
  const dovecotActive = (mailStack?.dovecot || mailServices.dovecot) === 'active';
  const opendkimActive = (mailStack?.opendkim || mailServices.opendkim) === 'active';
  const mailStackReady = postfixActive && dovecotActive;
  const activeMailHost = mailStack?.mail_hostname || (mailDomains[0] ? `mail.${mailDomains[0].name}` : 'mail.hoatzinlabs.com');

  return (
    <div className="space-y-6 animate-fade-in">
      {/* Header Banner */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/90 p-6 rounded-2xl border border-slate-800/80 shadow-xl backdrop-blur-xl">
        <div className="flex items-start gap-4">
          <div className="w-12 h-12 rounded-2xl bg-gradient-to-br from-purple-500/20 to-indigo-500/20 border border-purple-500/30 flex items-center justify-center text-purple-400 font-bold shadow-lg shadow-purple-500/10 shrink-0 mt-0.5">
            <Mail className="w-6 h-6 text-purple-400" />
          </div>
          <div>
            <div className="flex items-center gap-3 flex-wrap">
              <h2 className="text-2xl font-extrabold text-white tracking-tight">
                Email & Mail Server Suite
              </h2>
              <span className={`text-xs font-mono font-bold px-3 py-1 rounded-full border flex items-center gap-1.5 shadow-sm ${
                mailStackReady
                  ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                  : 'bg-amber-500/10 text-amber-400 border-amber-500/30'
              }`}>
                <span className={`w-2 h-2 rounded-full ${mailStackReady ? 'bg-emerald-400 animate-ping' : 'bg-amber-400'}`}></span>
                {mailStackReady ? 'POSTFIX & DOVECOT ONLINE' : 'MAIL STACK NOT CONFIGURED'}
              </span>
            </div>
            <p className="text-sm text-slate-400 mt-1">
              Automated Postfix MTA, Dovecot IMAP/POP3/LMTP, OpenDKIM 2048-bit signing, TLS & virtual mailboxes
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5 flex-wrap shrink-0">
          <button
            onClick={() => {
              setSetupResult(null);
              if (mailStack?.mail_hostname) setSetupMailHostname(mailStack.mail_hostname);
              setShowSetupModal(true);
            }}
            className={`font-bold px-4 py-2.5 rounded-xl text-xs transition-all cursor-pointer flex items-center gap-2 shadow-sm ${
              mailStackReady
                ? 'bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700'
                : 'bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 text-white shadow-lg shadow-emerald-500/20'
            }`}
          >
            <Wrench className="w-4 h-4" />
            <span>{mailStackReady ? 'Mail Server Setup' : 'Auto-Setup Mail Server'}</span>
          </button>
          <button
            onClick={() => {
              setActiveSubTab('domains');
              setShowAddMailDomainModal(true);
            }}
            className="bg-slate-800 hover:bg-slate-700 text-slate-200 font-semibold px-4 py-2.5 rounded-xl text-xs border border-slate-700 transition-all cursor-pointer flex items-center gap-2 shadow-sm hover:border-slate-600"
          >
            <Globe className="w-4 h-4 text-cyan-400" />
            <span>Add Mail Domain</span>
          </button>
          <button
            onClick={() => {
              if (mailDomains.length > 0 && !newMailboxDomain) {
                setNewMailboxDomain(mailDomains[0].name);
              }
              setActiveSubTab('email');
              setShowAddMailboxModal(true);
            }}
            className="bg-gradient-to-r from-purple-500 to-indigo-600 hover:from-purple-400 hover:to-indigo-500 text-white font-bold px-4 py-2.5 rounded-xl text-xs transition-all shadow-lg shadow-purple-500/25 flex items-center gap-2 cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            <span>Create Mailbox</span>
          </button>
        </div>
      </div>

      {/* Auto-Setup Callout if Mail Stack is Not Running */}
      {!mailStackReady && (
        <div className="bg-amber-500/10 border border-amber-500/30 rounded-2xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <h3 className="text-sm font-bold text-amber-200">
                Postfix + Dovecot + OpenDKIM Not Provisioned Yet
              </h3>
              <p className="text-xs text-amber-200/80">
                Click <strong>Auto-Setup Mail Server</strong> to automatically install & configure Postfix (ports 25/465/587), Dovecot (IMAP/POP3/LMTP + SHA512-CRYPT auth), OpenDKIM 2048-bit keys, Let&apos;s Encrypt mail TLS, Fail2Ban jails, and UFW mail ports on this Ubuntu VPS.
              </p>
            </div>
          </div>
          <button
            onClick={() => setShowSetupModal(true)}
            className="px-4 py-2.5 bg-amber-600 hover:bg-amber-500 text-white font-bold text-xs rounded-xl shrink-0 cursor-pointer transition-all shadow-sm"
          >
            Launch Automated Mail Setup
          </button>
        </div>
      )}

      {/* KPI Metrics Cards Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        {/* Postfix Server */}
        <div className="bg-slate-900/80 border border-slate-800 p-5 rounded-2xl space-y-3 shadow-xl hover:border-slate-700/80 transition-all">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Postfix MTA (SMTP)</span>
            <div className={`w-9 h-9 rounded-xl border flex items-center justify-center font-bold ${
              postfixActive ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400' : 'bg-rose-500/10 border-rose-500/30 text-rose-400'
            }`}>
              <Server className="w-4 h-4" />
            </div>
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-extrabold text-white">
              {postfixActive ? 'Online' : 'Stopped'}
            </span>
            <span className={`text-xs font-semibold flex items-center gap-1 ${postfixActive ? 'text-emerald-400' : 'text-slate-500'}`}>
              Ports 25, 465, 587
            </span>
          </div>
          <p className="text-[11px] text-slate-400 font-mono">
            Queue: {mailStack?.queue_count ?? 0} msgs • {activeMailHost}
          </p>
        </div>

        {/* Dovecot Engine */}
        <div className="bg-slate-900/80 border border-slate-800 p-5 rounded-2xl space-y-3 shadow-xl hover:border-slate-700/80 transition-all">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Dovecot (IMAP/LMTP)</span>
            <div className={`w-9 h-9 rounded-xl border flex items-center justify-center font-bold ${
              dovecotActive ? 'bg-cyan-500/10 border-cyan-500/30 text-cyan-400' : 'bg-rose-500/10 border-rose-500/30 text-rose-400'
            }`}>
              <Lock className="w-4 h-4" />
            </div>
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-extrabold text-white">
              {dovecotActive ? 'Online' : 'Stopped'}
            </span>
            <span className={`text-xs font-semibold flex items-center gap-1 ${dovecotActive ? 'text-cyan-400' : 'text-slate-500'}`}>
              IMAPS 993 • SASL
            </span>
          </div>
          <p className="text-[11px] text-slate-400">
            vmail user: {mailStack?.vmail_ready ? 'Ready (UID 5000)' : 'Not provisioned'}
          </p>
        </div>

        {/* OpenDKIM & Mail TLS */}
        <div className="bg-slate-900/80 border border-purple-500/25 p-5 rounded-2xl space-y-3 shadow-xl hover:border-purple-500/40 transition-all">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-purple-300 uppercase tracking-wider">OpenDKIM & Mail TLS</span>
            <div className="w-9 h-9 rounded-xl bg-purple-500/15 border border-purple-500/30 flex items-center justify-center text-purple-400 font-bold">
              <Shield className="w-4 h-4" />
            </div>
          </div>
          <div className="flex items-center justify-between gap-2">
            <div className="space-y-0.5 min-w-0">
              <p className="text-xs font-mono text-white font-bold truncate">
                DKIM: {opendkimActive ? 'Signing' : 'Stopped'} • TLS: {mailStack?.tls_mode === 'letsencrypt' ? 'Let\'s Encrypt' : mailStack?.tls_mode === 'selfsigned' ? 'Self-Signed' : 'None'}
              </p>
              <span className="text-[10px] font-mono text-slate-400 block truncate">
                {mailStack?.tls_expires_at ? `Expires ${mailStack.tls_expires_at} (${mailStack.tls_days_left}d)` : 'Issue TLS once DNS points'}
              </span>
            </div>
            {mailStackReady && (
              <button
                onClick={handleIssueMailTLS}
                disabled={tlsIssuing}
                title="Issue or Renew Let's Encrypt TLS for Mail Server"
                className="px-2.5 py-1.5 bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white font-bold text-[11px] rounded-lg shrink-0 cursor-pointer transition-all"
              >
                {tlsIssuing ? 'Issuing...' : 'Issue TLS'}
              </button>
            )}
          </div>
          <div className="flex items-center justify-between">
            <p className="text-[11px] text-slate-400">RSA-2048 Milter (8891)</p>
            {mailStackReady && (
              <button
                onClick={handleRestartMailServices}
                disabled={restartingMail}
                className="text-[11px] text-cyan-400 hover:text-cyan-300 font-semibold flex items-center gap-1 cursor-pointer"
              >
                <RefreshCw className={`w-3 h-3 ${restartingMail ? 'animate-spin' : ''}`} />
                <span>Restart Stack</span>
              </button>
            )}
          </div>
        </div>

        {/* Storage Allocation */}
        <div
          onClick={() => setActiveSubTab('email')}
          className="bg-slate-900/80 border border-slate-800 p-5 rounded-2xl space-y-3 shadow-xl hover:border-purple-500/30 transition-all cursor-pointer group"
          title="Click to view Email Accounts"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Mailboxes & Storage</span>
            <div className="w-9 h-9 rounded-xl bg-indigo-500/10 border border-indigo-500/30 flex items-center justify-center text-indigo-400 font-bold">
              <HardDrive className="w-4 h-4" />
            </div>
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-extrabold text-white">
              {totalQuotaGB} GB
            </span>
            <span className="text-xs font-semibold text-indigo-400">
              {mailboxes.length} {mailboxes.length === 1 ? 'Mailbox' : 'Mailboxes'}
            </span>
          </div>
          <p className="text-[11px] text-slate-400">Across {mailDomains.length} mail domains</p>
        </div>
      </div>

      {/* Mail Client Connection Settings Quick Bar */}
      {mailStackReady && (
        <div className="bg-slate-900/70 border border-slate-800/80 rounded-2xl px-5 py-3.5 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
          <div className="flex items-center gap-2 text-slate-300">
            <Server className="w-4 h-4 text-cyan-400" />
            <span className="font-sans font-semibold text-slate-400">SMTP / IMAP Client Config:</span>
            <span className="text-white font-bold">{activeMailHost}</span>
          </div>
          <div className="flex items-center gap-3 flex-wrap text-[11px]">
            <span className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 text-cyan-300">
              IMAP: <strong>993</strong> (SSL/TLS)
            </span>
            <span className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 text-emerald-300">
              SMTP: <strong>587</strong> (STARTTLS) / <strong>465</strong> (SSL)
            </span>
            <span className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 text-purple-300">
              Username: <strong>full@email.com</strong>
            </span>
          </div>
        </div>
      )}

      {/* SUB-TABS NAVIGATION: EMAIL & DOMAIN */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-slate-900/70 p-2 rounded-2xl border border-slate-800/80 backdrop-blur-xl shadow-xl">
        <div className="flex items-center gap-2 p-1 bg-slate-950/70 border border-slate-800/60 rounded-xl">
          <button
            type="button"
            onClick={() => setActiveSubTab('email')}
            className={`flex items-center gap-2.5 px-4 sm:px-5 py-2.5 rounded-lg font-bold text-xs transition-all duration-200 cursor-pointer ${
              activeSubTab === 'email'
                ? 'bg-gradient-to-r from-purple-600 to-indigo-600 text-white shadow-lg shadow-purple-500/25 border border-purple-500/30'
                : 'text-slate-400 hover:text-white hover:bg-slate-800/60'
            }`}
          >
            <Mail className={`w-4 h-4 ${activeSubTab === 'email' ? 'text-white' : 'text-purple-400'}`} />
            <span>Email Accounts</span>
            <span
              className={`px-2 py-0.5 rounded-full text-[10px] font-mono font-bold transition-colors ${
                activeSubTab === 'email'
                  ? 'bg-white/20 text-white'
                  : 'bg-slate-800 text-slate-400'
              }`}
            >
              {mailboxes.length}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setActiveSubTab('domains')}
            className={`flex items-center gap-2.5 px-4 sm:px-5 py-2.5 rounded-lg font-bold text-xs transition-all duration-200 cursor-pointer ${
              activeSubTab === 'domains'
                ? 'bg-gradient-to-r from-cyan-600 to-blue-600 text-white shadow-lg shadow-cyan-500/25 border border-cyan-500/30'
                : 'text-slate-400 hover:text-white hover:bg-slate-800/60'
            }`}
          >
            <Globe className={`w-4 h-4 ${activeSubTab === 'domains' ? 'text-white' : 'text-cyan-400'}`} />
            <span>Mail Domains</span>
            <span
              className={`px-2 py-0.5 rounded-full text-[10px] font-mono font-bold transition-colors ${
                activeSubTab === 'domains'
                  ? 'bg-white/20 text-white'
                  : 'bg-slate-800 text-slate-400'
              }`}
            >
              {mailDomains.length}
            </span>
          </button>
        </div>

        <div className="flex items-center gap-3 px-2">
          <div className="flex items-center gap-2 text-xs text-slate-400 font-mono">
            <span className={`w-2 h-2 rounded-full ${activeSubTab === 'email' ? 'bg-purple-400 animate-pulse' : 'bg-cyan-400 animate-pulse'}`}></span>
            <span>
              {activeSubTab === 'email'
                ? `${mailboxes.length} active mailbox${mailboxes.length === 1 ? '' : 'es'} configured`
                : `${mailDomains.length} mail domain${mailDomains.length === 1 ? '' : 's'} configured`}
            </span>
          </div>
        </div>
      </div>

      {/* TAB 1: VIRTUAL MAIL ACCOUNTS */}
      {activeSubTab === 'email' && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl overflow-hidden shadow-2xl animate-fade-in">
          <div className="p-5 border-b border-slate-800/80 flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-slate-950/40">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-xl bg-purple-500/10 border border-purple-500/30 flex items-center justify-center text-purple-400">
                <Mail className="w-4 h-4" />
              </div>
              <div>
                <h3 className="font-bold text-base text-white">Virtual Mail Accounts</h3>
                <p className="text-xs text-slate-400">Synced with Postfix virtual_mailbox_maps &amp; Dovecot SHA512-CRYPT</p>
              </div>
              <span className="bg-slate-800 text-slate-300 text-xs px-2.5 py-0.5 rounded-full font-mono font-semibold ml-2">
                {mailboxes.length}
              </span>
            </div>

            <div className="flex items-center gap-3 flex-wrap">
              {mailDomains.length > 1 && (
                <select
                  value={selectedDomainFilter}
                  onChange={(e) => setSelectedDomainFilter(e.target.value)}
                  className="bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:border-purple-500 font-mono cursor-pointer"
                >
                  <option value="all">All Domains ({mailDomains.length})</option>
                  {mailDomains.map((d) => (
                    <option key={d.id} value={d.name}>@{d.name}</option>
                  ))}
                </select>
              )}
              <div className="relative">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  placeholder="Search mailboxes..."
                  value={mailboxSearch}
                  onChange={(e) => setMailboxSearch(e.target.value)}
                  className="bg-slate-950 border border-slate-800 rounded-xl pl-9 pr-4 py-2 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-purple-500 w-48 sm:w-64 transition-all font-mono"
                />
              </div>
              <button
                onClick={() => {
                  if (mailDomains.length > 0 && !newMailboxDomain) {
                    setNewMailboxDomain(mailDomains[0].name);
                  }
                  setShowAddMailboxModal(true);
                }}
                className="bg-purple-600 hover:bg-purple-500 text-white font-semibold px-3.5 py-2 rounded-xl text-xs transition-all flex items-center gap-1.5 shadow-md shadow-purple-600/20 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>New Mailbox</span>
              </button>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-slate-950/80 border-b border-slate-800 text-[11px] font-bold text-slate-400 uppercase tracking-wider">
                  <th className="py-3.5 px-5">Email Address &amp; Identity</th>
                  <th className="py-3.5 px-4">Domain</th>
                  <th className="py-3.5 px-4">Storage Quota</th>
                  <th className="py-3.5 px-4">Protocols</th>
                  <th className="py-3.5 px-4">Status</th>
                  <th className="py-3.5 px-5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-xs">
                {filteredMailboxes.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-12 text-center text-slate-400">
                      <div className="flex flex-col items-center justify-center gap-3">
                        <div className="w-12 h-12 rounded-2xl bg-slate-800/50 border border-slate-700/50 flex items-center justify-center text-slate-500">
                          <Mail className="w-6 h-6" />
                        </div>
                        <p className="text-sm font-medium text-slate-300">No mailboxes found</p>
                        <p className="text-xs text-slate-500">Click &quot;New Mailbox&quot; to configure your first account.</p>
                      </div>
                    </td>
                  </tr>
                ) : (
                  filteredMailboxes.map((mb) => {
                    const domain = mb.address.split('@')[1] || '';
                    const quotaMB = mb.quota_mb || 2048;
                    const usedMB = parseFloat(mb.used_mb || '0') || 0;
                    const usedPct = Math.min(100, Math.round((usedMB / quotaMB) * 100));
                    return (
                      <tr key={mb.id} className="hover:bg-slate-800/40 transition-colors group">
                        <td className="py-4 px-5">
                          <div className="flex items-center gap-3.5">
                            <div className="w-10 h-10 rounded-xl bg-purple-500/10 border border-purple-500/30 flex items-center justify-center text-purple-400 font-bold shadow-md shrink-0">
                              <Mail className="w-5 h-5" />
                            </div>
                            <div className="space-y-1">
                              <div className="flex items-center gap-2">
                                <h4 className="font-bold text-sm text-white tracking-tight group-hover:text-purple-400 transition-colors font-mono">
                                  {mb.address}
                                </h4>
                                <span className="flex h-2 w-2 relative" title="Active Account">
                                  <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
                                </span>
                              </div>
                              <div className="flex items-center gap-2 font-mono text-[11px] text-slate-400">
                                <span className="text-slate-300 font-semibold">{mb.local_part || mb.address.split('@')[0]}</span>
                                <span>•</span>
                                <span className="text-slate-500">/var/mail/vhosts/{domain}/{mb.local_part || mb.address.split('@')[0]}</span>
                              </div>
                            </div>
                          </div>
                        </td>

                        <td className="py-4 px-4">
                          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] font-mono font-semibold bg-slate-800/80 text-cyan-300 border border-slate-700">
                            <Globe className="w-3 h-3 text-cyan-400" />
                            {domain}
                          </span>
                        </td>

                        <td className="py-4 px-4">
                          <div className="space-y-1.5">
                            <div className="flex items-center justify-between text-[11px] font-mono">
                              <span className="text-slate-300 font-semibold">{usedMB.toFixed(1)} / {quotaMB} MB</span>
                              <span className="text-slate-400">{usedPct}%</span>
                            </div>
                            <div className="w-32 bg-slate-800 h-1.5 rounded-full overflow-hidden">
                              <div
                                className="bg-gradient-to-r from-purple-500 to-indigo-500 h-full rounded-full"
                                style={{ width: `${Math.max(usedPct, 2)}%` }}
                              ></div>
                            </div>
                          </div>
                        </td>

                        <td className="py-4 px-4">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <span className="px-2 py-0.5 rounded text-[10px] font-bold font-mono bg-purple-500/10 text-purple-300 border border-purple-500/20">
                              IMAP
                            </span>
                            <span className="px-2 py-0.5 rounded text-[10px] font-bold font-mono bg-cyan-500/10 text-cyan-300 border border-cyan-500/20">
                              SMTP
                            </span>
                            <span className="px-2 py-0.5 rounded text-[10px] font-bold font-mono bg-emerald-500/10 text-emerald-300 border border-emerald-500/20">
                              TLS
                            </span>
                          </div>
                        </td>

                        <td className="py-4 px-4">
                          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>
                            Active
                          </span>
                        </td>

                        <td className="py-4 px-5 text-right">
                          <div className="flex items-center justify-end gap-2">
                            <button
                              onClick={() => {
                                setPasswordModalMailbox(mb);
                                setResetPasswordInput('');
                              }}
                              title="Change Password"
                              className="px-2.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 font-semibold rounded-xl border border-slate-700 text-xs transition-all flex items-center gap-1.5 cursor-pointer"
                            >
                              <KeyRound className="w-3.5 h-3.5 text-amber-400" />
                              <span>Password</span>
                            </button>
                            {webmailUrl && (
                              <a
                                href={webmailUrl}
                                target="_blank"
                                rel="noreferrer"
                                className="px-2.5 py-1.5 bg-gradient-to-r from-purple-600/20 to-indigo-600/20 hover:from-purple-600/30 hover:to-indigo-600/30 text-purple-300 hover:text-white font-semibold rounded-xl border border-purple-500/30 text-xs transition-all flex items-center gap-1.5 cursor-pointer shadow-sm"
                              >
                                <span>Webmail</span>
                                <ExternalLink className="w-3.5 h-3.5" />
                              </a>
                            )}
                            <button
                              onClick={() => handleDeleteMailbox(mb)}
                              title="Delete Mailbox"
                              className="p-2 rounded-xl text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 transition-all cursor-pointer border border-transparent hover:border-rose-500/20"
                            >
                              <Trash2 className="w-4 h-4" />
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
      )}

      {/* TAB 2: MAIL DOMAINS & DELIVERABILITY */}
      {activeSubTab === 'domains' && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl overflow-hidden shadow-2xl animate-fade-in">
          <div className="p-5 border-b border-slate-800/80 flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-slate-950/40">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
                <Globe className="w-4 h-4" />
              </div>
              <div>
                <h3 className="font-bold text-base text-white">Mail Domains &amp; Deliverability Orchestration</h3>
                <p className="text-xs text-slate-400">Auto-generated 2048-bit OpenDKIM keys + live MX, SPF, DKIM &amp; DMARC DNS verification</p>
              </div>
              <span className="bg-slate-800 text-slate-300 text-xs px-2.5 py-0.5 rounded-full font-mono font-semibold ml-2">
                {mailDomains.length}
              </span>
            </div>

            <div className="flex items-center gap-3 flex-wrap">
              <div className="relative">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  placeholder="Search domains..."
                  value={domainSearch}
                  onChange={(e) => setDomainSearch(e.target.value)}
                  className="bg-slate-950 border border-slate-800 rounded-xl pl-9 pr-4 py-2 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-48 sm:w-64 transition-all font-mono"
                />
              </div>
              <button
                onClick={() => setShowAddMailDomainModal(true)}
                className="bg-cyan-600 hover:bg-cyan-500 text-white font-semibold px-3.5 py-2 rounded-xl text-xs border border-cyan-500/40 transition-all flex items-center gap-1.5 cursor-pointer shadow-md shadow-cyan-600/20"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Add Mail Domain</span>
              </button>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-slate-950/80 border-b border-slate-800 text-[11px] font-bold text-slate-400 uppercase tracking-wider">
                  <th className="py-3.5 px-5">Domain Name</th>
                  <th className="py-3.5 px-4">DNS &amp; DKIM</th>
                  <th className="py-3.5 px-4">Registered Date</th>
                  <th className="py-3.5 px-4">Accounts</th>
                  <th className="py-3.5 px-5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-xs">
                {filteredDomains.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-12 text-center text-slate-400">
                      <div className="flex flex-col items-center justify-center gap-3">
                        <div className="w-12 h-12 rounded-2xl bg-slate-800/50 border border-slate-700/50 flex items-center justify-center text-slate-500">
                          <Globe className="w-6 h-6" />
                        </div>
                        <p className="text-sm font-medium text-slate-300">No mail domains found</p>
                        <p className="text-xs text-slate-500">Click &quot;Add Mail Domain&quot; to configure Postfix + OpenDKIM for your domain.</p>
                      </div>
                    </td>
                  </tr>
                ) : (
                  filteredDomains.map((d) => {
                    const boxCount = mailboxes.filter((mb) => mb.address.endsWith('@' + d.name)).length;
                    return (
                      <tr key={d.id} className="hover:bg-slate-800/40 transition-colors group">
                        <td className="py-4 px-5">
                          <div className="flex items-center gap-3.5">
                            <div className="w-10 h-10 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400 font-bold shadow-md shrink-0">
                              <Globe className="w-5 h-5" />
                            </div>
                            <div>
                              <div className="flex items-center gap-2">
                                <h4 className="font-bold text-sm text-white tracking-tight group-hover:text-cyan-400 transition-colors font-mono">
                                  {d.name}
                                </h4>
                                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 uppercase">
                                  {d.status || 'configured'}
                                </span>
                              </div>
                              <p className="text-[11px] text-slate-400 font-mono mt-0.5">{activeMailHost} • Postfix vdomains + OpenDKIM</p>
                            </div>
                          </div>
                        </td>

                        <td className="py-4 px-4">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-slate-800 text-slate-300 border border-slate-700">
                              MX / SPF / DKIM / DMARC
                            </span>
                          </div>
                        </td>

                        <td className="py-4 px-4">
                          <span className="text-slate-400 font-mono text-[11px]">
                            {d.created_at ? new Date(d.created_at).toLocaleDateString() : 'Active'}
                          </span>
                        </td>

                        <td className="py-4 px-4">
                          <span className="text-slate-300 font-semibold font-mono">
                            {boxCount} {boxCount === 1 ? 'account' : 'accounts'}
                          </span>
                        </td>

                        <td className="py-4 px-5 text-right">
                          <div className="flex items-center justify-end gap-2">
                            <button
                              onClick={() => openDnsModalForDomain(d.name)}
                              className="px-3 py-1.5 bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-300 hover:text-white font-semibold rounded-xl border border-cyan-500/30 text-xs transition-all flex items-center gap-1.5 cursor-pointer shadow-sm"
                            >
                              <Shield className="w-3.5 h-3.5 text-cyan-400" />
                              <span>DNS &amp; DKIM</span>
                            </button>
                            <button
                              onClick={() => handleDeleteDomain(d)}
                              title="Delete Domain"
                              className="p-2 rounded-xl text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 transition-all cursor-pointer border border-transparent hover:border-rose-500/20"
                            >
                              <Trash2 className="w-4 h-4" />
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
      )}

      {/* AUTOMATED MAIL SERVER SETUP MODAL */}
      {showSetupModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-md z-50 flex items-center justify-center p-4 animate-fade-in">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-xl w-full p-6 shadow-2xl space-y-5 max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2.5">
                <div className="w-9 h-9 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
                  <Wrench className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-white">Automated Mail Server Setup (Ubuntu 24.04)</h3>
                  <p className="text-xs text-slate-400">Installs &amp; configures Postfix, Dovecot, OpenDKIM, TLS, Fail2Ban &amp; UFW</p>
                </div>
              </div>
              <button onClick={() => setShowSetupModal(false)} className="text-slate-400 hover:text-white p-1 rounded-lg cursor-pointer">✕</button>
            </div>

            <form onSubmit={handleAutoSetupMailStack} className="space-y-4">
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
                <p className="text-[11px] text-slate-500 mt-1">
                  Point an <code className="text-slate-300">A</code> record for this hostname to <code className="text-cyan-300">{mailServerIP || 'your VPS IP'}</code> for automatic Let&apos;s Encrypt mail TLS.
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

              <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-3.5 text-[11px] text-slate-400 space-y-1">
                <p className="text-slate-200 font-semibold">What this automated module configures:</p>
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

              <div className="flex items-center justify-end gap-3 pt-2">
                <button
                  type="button"
                  onClick={() => setShowSetupModal(false)}
                  className="px-4 py-2.5 text-xs font-semibold text-slate-400 hover:text-white cursor-pointer"
                >
                  Close
                </button>
                <button
                  type="submit"
                  disabled={setupRunning}
                  className="px-5 py-2.5 bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 disabled:opacity-60 text-white font-bold text-xs rounded-xl shadow-lg shadow-emerald-500/20 cursor-pointer flex items-center gap-2"
                >
                  {setupRunning && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
                  <span>{setupRunning ? 'Installing & Configuring...' : 'Run Automated Mail Setup'}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ADD MAIL DOMAIN MODAL */}
      {showAddMailDomainModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-md z-50 flex items-center justify-center p-4 animate-fade-in">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-md w-full p-6 shadow-2xl space-y-5">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
                  <Globe className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-white">Add Mail Domain</h3>
                  <p className="text-xs text-slate-400">Registers Postfix vdomains &amp; generates 2048-bit DKIM key</p>
                </div>
              </div>
              <button onClick={() => setShowAddMailDomainModal(false)} className="text-slate-400 hover:text-white p-1 rounded-lg cursor-pointer">✕</button>
            </div>
            <form onSubmit={handleCreateDomain} className="space-y-4">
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
                <p className="text-[11px] text-slate-500 mt-1.5">Automatically creates /var/mail/vhosts/&lt;domain&gt; and OpenDKIM signing keys.</p>
              </div>
              <div className="flex items-center justify-end gap-3 pt-2">
                <button type="button" onClick={() => setShowAddMailDomainModal(false)} className="px-4 py-2.5 text-xs font-semibold text-slate-400 hover:text-white cursor-pointer">Cancel</button>
                <button type="submit" className="px-5 py-2.5 bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-slate-950 font-bold text-xs rounded-xl shadow-lg shadow-cyan-500/20 cursor-pointer">Add Domain</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* CREATE MAILBOX MODAL */}
      {showAddMailboxModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-md z-50 flex items-center justify-center p-4 animate-fade-in">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-lg w-full p-6 shadow-2xl space-y-5">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-xl bg-purple-500/10 border border-purple-500/30 flex items-center justify-center text-purple-400">
                  <Mail className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-white">Create Virtual Mailbox</h3>
                  <p className="text-xs text-slate-400">Provisions Postfix vmailbox + Dovecot SHA512-CRYPT login &amp; quota</p>
                </div>
              </div>
              <button onClick={() => setShowAddMailboxModal(false)} className="text-slate-400 hover:text-white p-1 rounded-lg cursor-pointer">✕</button>
            </div>
            <form onSubmit={handleCreateMailbox} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-semibold text-slate-300 mb-1.5">Username / Local Part</label>
                  <input
                    type="text"
                    placeholder="e.g. info, support, admin"
                    value={newMailboxLocalPart}
                    onChange={(e) => setNewMailboxLocalPart(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-purple-500 font-mono"
                    required
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-300 mb-1.5">Mail Domain</label>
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
                <div className="p-3 bg-purple-500/10 border border-purple-500/20 rounded-xl flex items-center justify-between text-xs">
                  <span className="text-slate-400">Target Address:</span>
                  <span className="font-mono font-bold text-purple-300">{newMailboxLocalPart}@{newMailboxDomain}</span>
                </div>
              )}

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="block text-xs font-semibold text-slate-300">Mailbox Password</label>
                  <button
                    type="button"
                    onClick={() => setNewMailboxPassword(generateStrongPassword())}
                    className="text-[11px] text-cyan-400 hover:text-cyan-300 font-semibold cursor-pointer"
                  >
                    Generate Strong Password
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
                  value={newMailboxQuota}
                  onChange={(e) => setNewMailboxQuota(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-purple-500 font-mono"
                />
                <p className="text-[11px] text-slate-500 mt-1">Default 2048 MB (2 GB)</p>
              </div>

              <div className="flex items-center justify-end gap-3 pt-2">
                <button type="button" onClick={() => setShowAddMailboxModal(false)} className="px-4 py-2.5 text-xs font-semibold text-slate-400 hover:text-white cursor-pointer">Cancel</button>
                <button type="submit" className="px-5 py-2.5 bg-gradient-to-r from-purple-500 to-indigo-600 hover:from-purple-400 hover:to-indigo-500 text-white font-bold text-xs rounded-xl shadow-lg shadow-purple-500/20 cursor-pointer">Create Mailbox</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* CHANGE MAILBOX PASSWORD MODAL */}
      {passwordModalMailbox && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-md z-50 flex items-center justify-center p-4 animate-fade-in">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-md w-full p-6 shadow-2xl space-y-5">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-xl bg-amber-500/10 border border-amber-500/30 flex items-center justify-center text-amber-400">
                  <KeyRound className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-white">Change Mailbox Password</h3>
                  <p className="text-xs text-slate-400 font-mono">{passwordModalMailbox.address}</p>
                </div>
              </div>
              <button onClick={() => setPasswordModalMailbox(null)} className="text-slate-400 hover:text-white p-1 rounded-lg cursor-pointer">✕</button>
            </div>
            <form onSubmit={handleUpdateMailboxPassword} className="space-y-4">
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="block text-xs font-semibold text-slate-300">New Password</label>
                  <button
                    type="button"
                    onClick={() => setResetPasswordInput(generateStrongPassword())}
                    className="text-[11px] text-cyan-400 hover:text-cyan-300 font-semibold cursor-pointer"
                  >
                    Generate Strong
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
              <div className="flex items-center justify-end gap-3 pt-2">
                <button type="button" onClick={() => setPasswordModalMailbox(null)} className="px-4 py-2.5 text-xs font-semibold text-slate-400 hover:text-white cursor-pointer">Cancel</button>
                <button type="submit" className="px-5 py-2.5 bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs rounded-xl cursor-pointer">Update Password</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* DNS RECORDS MODAL WITH LIVE VERIFICATION & REAL DKIM KEY */}
      {showDnsRecordsModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-md z-50 flex items-center justify-center p-4 animate-fade-in">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-2xl w-full p-6 shadow-2xl space-y-5 max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
                  <Shield className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-white">DNS &amp; DKIM Records for {selectedDnsDomain}</h3>
                  <p className="text-xs text-slate-400">Copy these records into your DNS provider (Cloudflare / Hetzner DNS)</p>
                </div>
              </div>
              <button onClick={() => setShowDnsRecordsModal(false)} className="text-slate-400 hover:text-white p-1 rounded-lg cursor-pointer">✕</button>
            </div>

            {dnsLoading ? (
              <div className="py-10 text-center text-slate-400 text-xs flex flex-col items-center gap-2">
                <RefreshCw className="w-5 h-5 animate-spin text-cyan-400" />
                <span>Checking live MX, SPF, DKIM &amp; DMARC records...</span>
              </div>
            ) : (
              <div className="space-y-3.5 text-xs font-mono">
                {/* Mail Host A Record */}
                <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-4">
                  <div className="space-y-1 overflow-hidden">
                    <div className="flex items-center gap-2">
                      <span className="px-2 py-0.5 rounded bg-blue-500/15 text-blue-300 font-bold text-[10px]">A</span>
                      <span className="text-slate-400 text-[11px]">Host: <strong className="text-white">{dnsDetails?.mail_hostname || activeMailHost}</strong> (DNS Only / Grey Cloud)</span>
                    </div>
                    <p className="text-white font-bold truncate">{dnsDetails?.server_ip || mailServerIP || '<YOUR_VPS_IPV4>'}</p>
                  </div>
                  <button
                    onClick={() => copyToClipboard(dnsDetails?.server_ip || mailServerIP || '', 'a')}
                    className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-sans font-semibold flex items-center gap-1.5 shrink-0 transition-all border border-slate-700 cursor-pointer"
                  >
                    {copiedDnsKey === 'a' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
                    <span>{copiedDnsKey === 'a' ? 'Copied!' : 'Copy'}</span>
                  </button>
                </div>

                {/* MX Record */}
                <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-4">
                  <div className="space-y-1 overflow-hidden">
                    <div className="flex items-center gap-2">
                      <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-bold text-[10px]">MX</span>
                      <span className="text-slate-400 text-[11px]">Host: <strong className="text-white">@</strong> • Priority: <strong className="text-cyan-400">10</strong></span>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${dnsDetails?.mx_verified ? 'bg-emerald-500/15 text-emerald-400' : 'bg-amber-500/15 text-amber-400'}`}>
                        {dnsDetails?.mx_verified ? 'VERIFIED' : 'PENDING'}
                      </span>
                    </div>
                    <p className="text-white font-bold truncate">{dnsDetails?.mail_hostname || activeMailHost}</p>
                  </div>
                  <button
                    onClick={() => copyToClipboard(dnsDetails?.mail_hostname || activeMailHost, 'mx')}
                    className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-sans font-semibold flex items-center gap-1.5 shrink-0 transition-all border border-slate-700 cursor-pointer"
                  >
                    {copiedDnsKey === 'mx' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
                    <span>{copiedDnsKey === 'mx' ? 'Copied!' : 'Copy'}</span>
                  </button>
                </div>

                {/* SPF Record */}
                <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-4">
                  <div className="space-y-1 overflow-hidden">
                    <div className="flex items-center gap-2">
                      <span className="px-2 py-0.5 rounded bg-purple-500/15 text-purple-300 font-bold text-[10px]">TXT</span>
                      <span className="text-slate-400 text-[11px]">Host: <strong className="text-white">@</strong> (SPF)</span>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${dnsDetails?.spf_verified ? 'bg-emerald-500/15 text-emerald-400' : 'bg-amber-500/15 text-amber-400'}`}>
                        {dnsDetails?.spf_verified ? 'VERIFIED' : 'PENDING'}
                      </span>
                    </div>
                    <p className="text-purple-300 font-bold break-all">{dnsDetails?.spf_expected || 'v=spf1 mx a ~all'}</p>
                  </div>
                  <button
                    onClick={() => copyToClipboard(dnsDetails?.spf_expected || 'v=spf1 mx a ~all', 'spf')}
                    className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-sans font-semibold flex items-center gap-1.5 shrink-0 transition-all border border-slate-700 cursor-pointer"
                  >
                    {copiedDnsKey === 'spf' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
                    <span>{copiedDnsKey === 'spf' ? 'Copied!' : 'Copy'}</span>
                  </button>
                </div>

                {/* DMARC Record */}
                <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-4">
                  <div className="space-y-1 overflow-hidden">
                    <div className="flex items-center gap-2">
                      <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 font-bold text-[10px]">TXT</span>
                      <span className="text-slate-400 text-[11px]">Host: <strong className="text-white">_dmarc.{selectedDnsDomain}</strong></span>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${dnsDetails?.dmarc_verified ? 'bg-emerald-500/15 text-emerald-400' : 'bg-amber-500/15 text-amber-400'}`}>
                        {dnsDetails?.dmarc_verified ? 'VERIFIED' : 'PENDING'}
                      </span>
                    </div>
                    <p className="text-emerald-300 font-bold break-all">
                      {dnsDetails?.dmarc_expected || `v=DMARC1; p=quarantine; rua=mailto:postmaster@${selectedDnsDomain}; adkim=r; aspf=r`}
                    </p>
                  </div>
                  <button
                    onClick={() => copyToClipboard(dnsDetails?.dmarc_expected || `v=DMARC1; p=quarantine; rua=mailto:postmaster@${selectedDnsDomain}; adkim=r; aspf=r`, 'dmarc')}
                    className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-sans font-semibold flex items-center gap-1.5 shrink-0 transition-all border border-slate-700 cursor-pointer"
                  >
                    {copiedDnsKey === 'dmarc' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
                    <span>{copiedDnsKey === 'dmarc' ? 'Copied!' : 'Copy'}</span>
                  </button>
                </div>

                {/* Real Auto-Generated DKIM Public Key */}
                <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex items-start justify-between gap-4">
                  <div className="space-y-1 overflow-hidden">
                    <div className="flex items-center gap-2">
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
                    className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200 rounded-lg text-xs font-sans font-semibold flex items-center gap-1.5 shrink-0 transition-all border border-slate-700 cursor-pointer"
                  >
                    {copiedDnsKey === 'dkim' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
                    <span>{copiedDnsKey === 'dkim' ? 'Copied!' : 'Copy Key'}</span>
                  </button>
                </div>
              </div>
            )}

            <div className="flex items-center justify-between pt-2">
              <button
                onClick={() => openDnsModalForDomain(selectedDnsDomain)}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-cyan-300 font-semibold text-xs rounded-xl cursor-pointer flex items-center gap-1.5"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Re-Check Live DNS</span>
              </button>
              <button onClick={() => setShowDnsRecordsModal(false)} className="px-5 py-2.5 bg-slate-800 hover:bg-slate-700 text-white font-semibold text-xs rounded-xl cursor-pointer">
                Done
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
