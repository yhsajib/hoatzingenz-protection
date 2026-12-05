import React, { useEffect, useState } from 'react';
import {
  UserPlus,
  Mail,
  Key,
  Eye,
  EyeOff,
  Copy,
  Check,
  CheckCircle2,
  AlertTriangle,
  Link2,
  RefreshCw,
  Clock,
  Shield,
  X,
} from 'lucide-react';
import { validateEmail, validatePasswordStrength, validateUsername } from '../utils/sanitizer';

export type TeamCreateMode = 'password' | 'invite';

interface TeamInviteModalProps {
  open: boolean;
  initialMode: TeamCreateMode;
  apiBase: string;
  getHeaders: (json?: boolean) => Record<string, string>;
  onClose: () => void;
  onSuccess: () => void;
  showToast: (msg: string) => void;
}

interface CreatedAccountResult {
  kind: 'password';
  username: string;
  name: string;
  email: string;
  role: string;
  password: string;
  message: string;
}

interface CreatedInviteResult {
  kind: 'invite';
  email: string;
  name: string;
  role: string;
  inviteUrl: string;
  expiresAt: string;
  emailSent: boolean;
  emailStatus: string;
  message: string;
}

function generateStrongPassword(length = 16): string {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const digits = '23456789';
  const symbols = '!@#$%^&*-_=+';
  const all = upper + lower + digits + symbols;

  const randByte = () => {
    const arr = new Uint8Array(1);
    window.crypto.getRandomValues(arr);
    return arr[0];
  };

  const chars = [
    upper[randByte() % upper.length],
    lower[randByte() % lower.length],
    digits[randByte() % digits.length],
    symbols[randByte() % symbols.length],
  ];
  for (let i = chars.length; i < length; i++) {
    chars.push(all[randByte() % all.length]);
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randByte() % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

function deriveUsernameFromEmail(email: string): string {
  const local = email.split('@')[0] || '';
  return local.toLowerCase().replace(/[^a-z0-9._-]/g, '').slice(0, 30);
}

export const TeamInviteModal: React.FC<TeamInviteModalProps> = ({
  open,
  initialMode,
  apiBase,
  getHeaders,
  onClose,
  onSuccess,
  showToast,
}) => {
  const [mode, setMode] = useState<TeamCreateMode>(initialMode);
  const [name, setName] = useState('');
  const [username, setUsername] = useState('');
  const [usernameEdited, setUsernameEdited] = useState(false);
  const [email, setEmail] = useState('');
  const [role, setRole] = useState('developer');
  const [canCreateSites, setCanCreateSites] = useState(true);
  const [maxWebsites, setMaxWebsites] = useState(3);

  // Direct password fields
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  // Invite link fields
  const [expiresHours, setExpiresHours] = useState(72);
  const [sendEmail, setSendEmail] = useState(true);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<CreatedAccountResult | CreatedInviteResult | null>(null);
  const [copiedField, setCopiedField] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setMode(initialMode);
      setName('');
      setUsername('');
      setUsernameEdited(false);
      setEmail('');
      setRole('developer');
      setPassword('');
      setConfirmPassword('');
      setShowPassword(false);
      setExpiresHours(72);
      setSendEmail(true);
      setError(null);
      setResult(null);
      setCopiedField(null);
    }
  }, [open, initialMode]);

  if (!open) return null;

  const strength = validatePasswordStrength(password);

  const handleEmailChange = (val: string) => {
    setEmail(val);
    if (!usernameEdited) {
      setUsername(deriveUsernameFromEmail(val));
    }
  };

  const handleGeneratePassword = () => {
    const generated = generateStrongPassword(16);
    setPassword(generated);
    setConfirmPassword(generated);
    setShowPassword(true);
    setError(null);
  };

  const handleCopy = (label: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedField(label);
    showToast(`${label} copied to clipboard`);
    setTimeout(() => setCopiedField((prev) => (prev === label ? null : prev)), 2000);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (mode === 'password') {
      const effectiveUsername = (username.trim() || deriveUsernameFromEmail(email)).toLowerCase();
      const userCheck = validateUsername(effectiveUsername);
      if (!userCheck.valid) {
        setError(userCheck.message || 'Please enter a valid username (3-30 characters).');
        return;
      }
      if (email.trim() && !validateEmail(email.trim())) {
        setError('Please enter a valid email address.');
        return;
      }
      if (!password) {
        setError('Please enter a password or click Generate.');
        return;
      }
      if (password.length < 8 || !/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password)) {
        setError('Password must be at least 8 characters and include uppercase, lowercase, and a number.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }

      setSubmitting(true);
      try {
        const res = await fetch(`${apiBase}/api/v1/team/create`, {
          method: 'POST',
          headers: getHeaders(true),
          body: JSON.stringify({
            mode: 'password',
            name: name.trim(),
            username: effectiveUsername,
            email: email.trim(),
            role,
            password,
            can_create_sites: (role === 'developer' || role === 'operator') && canCreateSites,
            max_websites: (role === 'developer' || role === 'operator') && canCreateSites ? Math.max(0, Number(maxWebsites) || 0) : 0,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          setError(data.error || `Failed to create team account (${res.status})`);
          return;
        }
        setResult({
          kind: 'password',
          username: data.username || effectiveUsername,
          name: data.name || name.trim() || effectiveUsername,
          email: data.email || email.trim(),
          role: data.role || role,
          password: data.password || data.temporary_password || password,
          message: data.message || `Account '${effectiveUsername}' created.`,
        });
        showToast(data.message || `Created team account '${effectiveUsername}'`);
        onSuccess();
      } catch (err: any) {
        setError(err?.message || 'Network error while creating account.');
      } finally {
        setSubmitting(false);
      }
    } else {
      const cleanEmail = email.trim();
      if (!validateEmail(cleanEmail)) {
        setError('Please enter a valid email address to send an invitation.');
        return;
      }
      if (username.trim()) {
        const userCheck = validateUsername(username.trim());
        if (!userCheck.valid) {
          setError(userCheck.message || 'Suggested username is invalid.');
          return;
        }
      }

      setSubmitting(true);
      try {
        const res = await fetch(`${apiBase}/api/v1/team/invite`, {
          method: 'POST',
          headers: getHeaders(true),
          body: JSON.stringify({
            mode: 'invite',
            name: name.trim(),
            username: username.trim().toLowerCase(),
            email: cleanEmail,
            role,
            expires_hours: expiresHours,
            send_email: sendEmail,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          setError(data.error || `Failed to create invitation (${res.status})`);
          return;
        }
        setResult({
          kind: 'invite',
          email: cleanEmail,
          name: name.trim() || cleanEmail,
          role: data.invitation?.role || role,
          inviteUrl: data.invite_url || '',
          expiresAt: data.expires_at || data.invitation?.expires_at || '',
          emailSent: Boolean(data.email_sent),
          emailStatus: data.email_status || '',
          message: data.message || `Invitation created for ${cleanEmail}`,
        });
        showToast(data.message || `Invitation ready for ${cleanEmail}`);
        onSuccess();
      } catch (err: any) {
        setError(err?.message || 'Network error while creating invitation.');
      } finally {
        setSubmitting(false);
      }
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-md flex items-center justify-center p-4 overflow-y-auto">
      <div className="bg-slate-900 border border-slate-800 w-full max-w-lg rounded-2xl p-6 space-y-5 shadow-2xl animate-scale-up my-auto">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-slate-800 pb-3.5">
          <h3 className="text-lg font-bold text-white flex items-center gap-2.5">
            {mode === 'password' ? (
              <Key className="w-5 h-5 text-emerald-400" />
            ) : (
              <Mail className="w-5 h-5 text-cyan-400" />
            )}
            <span>{result ? (result.kind === 'password' ? 'Team Account Created' : 'Team Invitation Ready') : 'Add Team Member'}</span>
          </h3>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-800 transition-colors cursor-pointer"
            title="Close"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Mode Switcher (only shown before submission) */}
        {!result && (
          <div className="grid grid-cols-2 gap-2 p-1 bg-slate-950 border border-slate-800 rounded-xl">
            <button
              type="button"
              onClick={() => {
                setMode('password');
                setError(null);
              }}
              className={`py-2.5 px-3 rounded-lg text-xs font-bold flex items-center justify-center gap-2 transition-all cursor-pointer ${
                mode === 'password'
                  ? 'bg-gradient-to-r from-emerald-500 to-teal-600 text-slate-950 shadow-md shadow-emerald-500/20'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
              }`}
            >
              <Key className="w-3.5 h-3.5" />
              <span>Create with Password</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('invite');
                setError(null);
              }}
              className={`py-2.5 px-3 rounded-lg text-xs font-bold flex items-center justify-center gap-2 transition-all cursor-pointer ${
                mode === 'invite'
                  ? 'bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 shadow-md shadow-cyan-500/20'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
              }`}
            >
              <Mail className="w-3.5 h-3.5" />
              <span>Invite via Link / Email</span>
            </button>
          </div>
        )}

        {/* Result Screen */}
        {result ? (
          result.kind === 'password' ? (
            <div className="space-y-4">
              <div className="bg-emerald-500/10 border border-emerald-500/30 rounded-xl p-3.5 flex items-start gap-2.5 text-xs text-emerald-300">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                <div>
                  <p className="font-bold text-emerald-200">{result.message}</p>
                  <p className="text-[11px] text-emerald-300/80 mt-0.5">
                    Share these credentials securely. The user can sign in immediately at{' '}
                    <span className="font-mono underline">{window.location.origin}</span>.
                  </p>
                </div>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3 text-xs font-mono">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <span className="text-[10px] uppercase text-slate-500 block">Username</span>
                    <span className="text-white font-bold">{result.username}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleCopy('Username', result.username)}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800 flex items-center gap-1 cursor-pointer"
                  >
                    {copiedField === 'Username' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>Copy</span>
                  </button>
                </div>

                <div className="border-t border-slate-800/80 pt-3 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <span className="text-[10px] uppercase text-slate-500 block">Password</span>
                    <span className="text-emerald-400 font-bold break-all select-all">{result.password}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleCopy('Password', result.password)}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800 flex items-center gap-1 shrink-0 cursor-pointer"
                  >
                    {copiedField === 'Password' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>Copy</span>
                  </button>
                </div>

                <div className="border-t border-slate-800/80 pt-3 flex items-center justify-between text-[11px]">
                  <span className="text-slate-500">Assigned Role:</span>
                  <span className="text-cyan-300 font-bold">{result.role}</span>
                </div>
              </div>

              <div className="flex items-center justify-between gap-3 pt-1">
                <button
                  type="button"
                  onClick={() =>
                    handleCopy(
                      'All credentials',
                      `Panel URL: ${window.location.origin}\nUsername: ${result.username}\nPassword: ${result.password}\nRole: ${result.role}`
                    )
                  }
                  className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 text-xs font-bold rounded-xl flex items-center gap-1.5 cursor-pointer"
                >
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy All Details</span>
                </button>
                <button
                  type="button"
                  onClick={onClose}
                  className="px-5 py-2 bg-gradient-to-r from-emerald-500 to-teal-600 text-slate-950 text-xs font-bold rounded-xl cursor-pointer"
                >
                  Done
                </button>
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="bg-cyan-500/10 border border-cyan-500/30 rounded-xl p-3.5 flex items-start gap-2.5 text-xs text-cyan-200">
                <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                <div>
                  <p className="font-bold text-white">{result.message}</p>
                  <p className="text-[11px] text-slate-300 mt-0.5">
                    The invitee will choose their own password and activate their account via the one-time link below.
                  </p>
                </div>
              </div>

              <div
                className={`rounded-xl p-3 text-xs flex items-start gap-2 border ${
                  result.emailSent
                    ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                    : 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                }`}
              >
                {result.emailSent ? (
                  <Mail className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" />
                ) : (
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
                )}
                <span>{result.emailStatus}</span>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-2.5">
                <label className="text-[10px] font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                  <Link2 className="w-3.5 h-3.5 text-cyan-400" />
                  <span>One-Time Invite Link</span>
                </label>
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    readOnly
                    value={result.inviteUrl}
                    className="flex-1 bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-[11px] font-mono text-cyan-300 select-all outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => handleCopy('Invite link', result.inviteUrl)}
                    className="px-3 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-lg text-xs font-bold flex items-center gap-1.5 shrink-0 cursor-pointer"
                  >
                    {copiedField === 'Invite link' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedField === 'Invite link' ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <div className="flex items-center justify-between text-[11px] text-slate-400 pt-1">
                  <span>Role: <strong className="text-slate-200">{result.role}</strong></span>
                  {result.expiresAt && (
                    <span className="flex items-center gap-1">
                      <Clock className="w-3 h-3 text-amber-400" />
                      Expires {new Date(result.expiresAt).toLocaleString()}
                    </span>
                  )}
                </div>
              </div>

              <div className="flex justify-end pt-1">
                <button
                  type="button"
                  onClick={onClose}
                  className="px-5 py-2 bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 text-xs font-bold rounded-xl cursor-pointer"
                >
                  Done
                </button>
              </div>
            </div>
          )
        ) : (
          /* Creation / Invitation Form */
          <form onSubmit={handleSubmit} className="space-y-3.5">
            <p className="text-[11px] text-slate-400">
              {mode === 'password'
                ? 'Create an active panel user immediately with a username and password you set or auto-generate.'
                : 'Generate a secure one-time invitation link (and optionally email it) so the teammate can set their own password.'}
            </p>

            {error && (
              <div className="bg-rose-500/10 border border-rose-500/30 p-3 rounded-xl text-xs text-rose-300 flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="text-xs font-semibold text-slate-400">Full Name</label>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Jane Doe"
                  className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500/60 rounded-xl p-2.5 text-xs text-white outline-none mt-1"
                />
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-400">
                  Email Address {mode === 'invite' && <span className="text-rose-400">*</span>}
                </label>
                <input
                  type="email"
                  required={mode === 'invite'}
                  value={email}
                  onChange={(e) => handleEmailChange(e.target.value)}
                  placeholder="jane@hoatzinlabs.com"
                  className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500/60 rounded-xl p-2.5 text-xs text-white outline-none mt-1"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="text-xs font-semibold text-slate-400">
                  {mode === 'password' ? (
                    <>Username <span className="text-rose-400">*</span></>
                  ) : (
                    'Suggested Username (Optional)'
                  )}
                </label>
                <input
                  type="text"
                  required={mode === 'password'}
                  value={username}
                  onChange={(e) => {
                    setUsername(e.target.value);
                    setUsernameEdited(true);
                  }}
                  placeholder="jane.doe"
                  className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500/60 rounded-xl p-2.5 text-xs text-white font-mono outline-none mt-1"
                />
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-400 flex items-center gap-1">
                  <Shield className="w-3 h-3 text-cyan-400" />
                  <span>RBAC Role</span>
                </label>
                <select
                  value={role}
                  onChange={(e) => setRole(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500/60 rounded-xl p-2.5 text-xs text-cyan-300 outline-none mt-1 cursor-pointer"
                >
                  <option value="developer">Developer (Assigned Websites &amp; Limits)</option>
                  <option value="operator">Security Operator (Assigned Websites &amp; Limits)</option>
                  <option value="admin">Super Admin (Full System Access)</option>
                  <option value="viewer">Viewer (Read-Only Audit)</option>
                </select>
              </div>
            </div>

            {mode === 'password' && (role === 'developer' || role === 'operator') && (
              <div className="bg-slate-950/70 border border-cyan-500/25 rounded-xl p-3.5 space-y-2.5">
                <label className="flex items-center gap-2 text-xs font-semibold text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={canCreateSites}
                    onChange={(e) => setCanCreateSites(e.target.checked)}
                  />
                  <span>Allow website creation</span>
                </label>
                {canCreateSites && (
                  <div className="flex items-center justify-between gap-3">
                    <span className="text-[11px] text-slate-400">Max websites limit (0 = unlimited):</span>
                    <input
                      type="number"
                      min={0}
                      value={maxWebsites}
                      onChange={(e) => setMaxWebsites(Math.max(0, Number(e.target.value) || 0))}
                      className="w-24 bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-white font-mono focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                )}
              </div>
            )}

            {mode === 'password' ? (
              <div className="space-y-3 pt-1 border-t border-slate-800/80">
                <div>
                  <div className="flex items-center justify-between">
                    <label className="text-xs font-semibold text-slate-400">
                      Password <span className="text-rose-400">*</span>
                    </label>
                    <button
                      type="button"
                      onClick={handleGeneratePassword}
                      className="text-[11px] font-bold text-emerald-400 hover:text-emerald-300 flex items-center gap-1 cursor-pointer"
                    >
                      <RefreshCw className="w-3 h-3" />
                      <span>Generate Strong Password</span>
                    </button>
                  </div>
                  <div className="relative mt-1">
                    <input
                      type={showPassword ? 'text' : 'password'}
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Min 8 chars, uppercase, lowercase & number"
                      className="w-full bg-slate-950 border border-slate-800 focus:border-emerald-500/60 rounded-xl p-2.5 pr-10 text-xs text-white font-mono outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white cursor-pointer"
                      title={showPassword ? 'Hide password' : 'Show password'}
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                  {password && (
                    <div className="mt-1.5 flex items-center gap-2">
                      <div className="flex-1 h-1.5 rounded-full bg-slate-800 overflow-hidden">
                        <div
                          className={`h-full transition-all ${
                            strength.score >= 80
                              ? 'bg-emerald-400'
                              : strength.score >= 50
                              ? 'bg-amber-400'
                              : 'bg-rose-500'
                          }`}
                          style={{ width: `${Math.min(100, strength.score)}%` }}
                        />
                      </div>
                      <span
                        className={`text-[10px] font-bold font-mono ${
                          strength.score >= 80
                            ? 'text-emerald-400'
                            : strength.score >= 50
                            ? 'text-amber-400'
                            : 'text-rose-400'
                        }`}
                      >
                        {strength.label}
                      </span>
                    </div>
                  )}
                </div>

                <div>
                  <label className="text-xs font-semibold text-slate-400">
                    Confirm Password <span className="text-rose-400">*</span>
                  </label>
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Re-enter password"
                    className="w-full bg-slate-950 border border-slate-800 focus:border-emerald-500/60 rounded-xl p-2.5 text-xs text-white font-mono outline-none mt-1"
                  />
                </div>
              </div>
            ) : (
              <div className="space-y-3 pt-1 border-t border-slate-800/80">
                <div>
                  <label className="text-xs font-semibold text-slate-400 flex items-center gap-1.5">
                    <Clock className="w-3.5 h-3.5 text-amber-400" />
                    <span>Invitation Link Expiration</span>
                  </label>
                  <select
                    value={expiresHours}
                    onChange={(e) => setExpiresHours(Number(e.target.value))}
                    className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500/60 rounded-xl p-2.5 text-xs text-slate-200 outline-none mt-1 cursor-pointer"
                  >
                    <option value={24}>24 Hours</option>
                    <option value={72}>72 Hours (3 Days — Recommended)</option>
                    <option value={168}>7 Days</option>
                    <option value={720}>30 Days</option>
                  </select>
                </div>

                <label className="flex items-start gap-2.5 bg-slate-950/70 border border-slate-800 rounded-xl p-3 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={sendEmail}
                    onChange={(e) => setSendEmail(e.target.checked)}
                    className="mt-0.5 accent-cyan-500 cursor-pointer"
                  />
                  <div className="text-xs">
                    <span className="font-semibold text-slate-200 block">Send invitation email automatically</span>
                    <span className="text-[11px] text-slate-400">
                      Uses the local Postfix mail server when configured. A copyable one-time invite link is always generated either way.
                    </span>
                  </div>
                </label>
              </div>
            )}

            <div className="flex justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={onClose}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-bold rounded-xl cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className={`px-5 py-2 text-slate-950 text-xs font-bold rounded-xl cursor-pointer shadow-lg flex items-center gap-2 disabled:opacity-60 ${
                  mode === 'password'
                    ? 'bg-gradient-to-r from-emerald-500 to-teal-600 hover:from-emerald-400 hover:to-teal-500 shadow-emerald-500/25'
                    : 'bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 shadow-cyan-500/25'
                }`}
              >
                {mode === 'password' ? <UserPlus className="w-4 h-4" /> : <Mail className="w-4 h-4" />}
                <span>
                  {submitting
                    ? mode === 'password'
                      ? 'Creating Account...'
                      : 'Creating Invite...'
                    : mode === 'password'
                    ? 'Create Team Account'
                    : 'Generate & Send Invite'}
                </span>
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
