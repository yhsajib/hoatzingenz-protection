import React, { useEffect, useState } from 'react';
import {
  ShieldCheck,
  Lock,
  User,
  Mail,
  Shield,
  ShieldAlert,
  ArrowRight,
  CheckCircle2,
  Eye,
  EyeOff,
  Clock,
  Sun,
  Moon,
  ArrowLeft,
} from 'lucide-react';
import { validatePasswordStrength, validateUsername } from '../utils/sanitizer';
import { getStoredTheme, applyTheme, ThemeMode } from '../utils/theme';

interface AcceptInvitePageProps {
  token: string;
  onAccepted: (token: string, username: string, userInfo?: { role?: string; two_factor_enabled?: boolean }) => void;
  onGoToLogin: () => void;
}

interface VerifiedInviteInfo {
  id: number;
  name: string;
  username: string;
  email: string;
  role: string;
  raw_role: string;
  invited_by: string;
  expires_at: string;
}

export const AcceptInvitePage: React.FC<AcceptInvitePageProps> = ({
  token,
  onAccepted,
  onGoToLogin,
}) => {
  const [theme, setTheme] = useState<ThemeMode>(() => getStoredTheme());
  const [loadingInvite, setLoadingInvite] = useState(true);
  const [inviteInfo, setInviteInfo] = useState<VerifiedInviteInfo | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  const [name, setName] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  useEffect(() => {
    let active = true;
    setLoadingInvite(true);
    setVerifyError(null);

    fetch(`/api/v1/team/invite/verify?token=${encodeURIComponent(token)}`)
      .then(async (res) => {
        const data = await res.json().catch(() => ({}));
        if (!active) return;
        if (!res.ok || !data.valid || !data.invitation) {
          setVerifyError(data.error || 'This invitation link is invalid or has expired.');
          setInviteInfo(null);
          return;
        }
        setInviteInfo(data.invitation);
        setName(data.invitation.name || '');
        setUsername(data.invitation.username || '');
      })
      .catch(() => {
        if (active) setVerifyError('Unable to reach authentication server to verify invitation.');
      })
      .finally(() => {
        if (active) setLoadingInvite(false);
      });

    return () => {
      active = false;
    };
  }, [token]);

  const strength = validatePasswordStrength(password);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);

    const cleanUser = username.trim().toLowerCase();
    const userCheck = validateUsername(cleanUser);
    if (!userCheck.valid) {
      setFormError(userCheck.message || 'Invalid username format.');
      return;
    }

    if (password.length < 8 || !/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password)) {
      setFormError('Password must be at least 8 characters with uppercase, lowercase, and a number.');
      return;
    }

    if (password !== confirmPassword) {
      setFormError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await fetch('/api/v1/team/invite/accept', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          token,
          username: cleanUser,
          name: name.trim(),
          password,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.token) {
        setFormError(data.error || 'Could not accept invitation. Please check your inputs and try again.');
        return;
      }

      localStorage.setItem('hz_token', data.token);
      localStorage.removeItem('hz_logged_out');
      onAccepted(data.token, data.user?.username || cleanUser, data.user);
    } catch {
      setFormError('Authentication server unreachable. Please try again.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950 auth-gate-bg flex items-center justify-center p-4 overflow-y-auto selection:bg-cyan-500 selection:text-white">
      <button
        type="button"
        onClick={() => setTheme((t) => (t === 'light' ? 'dark' : 'light'))}
        title={theme === 'light' ? 'Switch to Dark Mode' : 'Switch to Light Mode'}
        className="fixed top-5 right-5 z-20 flex items-center gap-2 bg-slate-900/90 hover:bg-slate-800 border border-slate-800 text-slate-200 px-3.5 py-2 rounded-xl text-xs font-bold shadow-lg cursor-pointer transition-all"
      >
        {theme === 'light' ? <Moon className="w-4 h-4 text-indigo-400" /> : <Sun className="w-4 h-4 text-amber-400" />}
        <span>{theme === 'light' ? 'Dark Mode' : 'Light Mode'}</span>
      </button>

      <div className="absolute top-1/4 left-1/2 -translate-x-1/2 -translate-y-1/2 w-96 h-96 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />
      <div className="absolute bottom-1/4 left-1/2 -translate-x-1/2 translate-y-1/2 w-96 h-96 bg-emerald-500/10 rounded-full blur-3xl pointer-events-none" />

      <div className="w-full max-w-md bg-slate-900/90 border border-slate-800 rounded-3xl p-8 space-y-6 shadow-2xl backdrop-blur-2xl relative z-10 animate-fade-in my-auto">
        <div className="text-center space-y-2">
          <div className="w-14 h-14 rounded-2xl bg-gradient-to-tr from-cyan-500 to-emerald-500 mx-auto flex items-center justify-center shadow-xl shadow-cyan-500/20">
            <ShieldCheck className="w-8 h-8 text-slate-950 stroke-[2.5]" />
          </div>
          <h2 className="text-2xl font-extrabold text-white tracking-tight pt-1">Team Invitation</h2>
          <p className="text-xs text-slate-400">HoatzinGenz Protection Control Panel</p>
        </div>

        {loadingInvite ? (
          <div className="py-10 text-center space-y-3">
            <div className="w-8 h-8 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin mx-auto" />
            <p className="text-xs text-slate-400 font-mono">Verifying invitation token...</p>
          </div>
        ) : verifyError || !inviteInfo ? (
          <div className="space-y-4">
            <div className="bg-rose-500/10 border border-rose-500/30 p-4 rounded-2xl text-xs text-rose-300 flex items-start gap-2.5">
              <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
              <div>
                <p className="font-bold text-rose-200">Invitation Unavailable</p>
                <p className="mt-1">{verifyError || 'This invitation link is invalid or expired.'}</p>
              </div>
            </div>
            <button
              type="button"
              onClick={onGoToLogin}
              className="w-full py-3 bg-slate-800 hover:bg-slate-700 text-slate-100 font-bold text-xs rounded-xl flex items-center justify-center gap-2 cursor-pointer transition-all"
            >
              <ArrowLeft className="w-4 h-4" />
              <span>Go to Sign In</span>
            </button>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="bg-slate-950/80 border border-slate-800 rounded-2xl p-4 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-slate-400 flex items-center gap-1.5">
                  <Mail className="w-3.5 h-3.5 text-cyan-400" />
                  Invited Email
                </span>
                <span className="text-white font-mono font-bold truncate max-w-[200px]">{inviteInfo.email}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400 flex items-center gap-1.5">
                  <Shield className="w-3.5 h-3.5 text-emerald-400" />
                  Assigned Role
                </span>
                <span className="px-2 py-0.5 rounded-md bg-cyan-500/10 text-cyan-300 border border-cyan-500/30 font-bold text-[11px]">
                  {inviteInfo.role}
                </span>
              </div>
              <div className="flex items-center justify-between text-[11px] text-slate-400 pt-1 border-t border-slate-800/80">
                <span>Invited by <strong className="text-slate-200">{inviteInfo.invited_by}</strong></span>
                <span className="flex items-center gap-1">
                  <Clock className="w-3 h-3 text-amber-400" />
                  Expires {new Date(inviteInfo.expires_at).toLocaleDateString()}
                </span>
              </div>
            </div>

            {formError && (
              <div className="bg-rose-500/10 border border-rose-500/30 p-3 rounded-xl text-xs text-rose-300 flex items-start gap-2">
                <ShieldAlert className="w-4 h-4 shrink-0 text-rose-400 mt-0.5" />
                <span>{formError}</span>
              </div>
            )}

            <div className="space-y-1.5">
              <label className="text-xs font-bold text-slate-300">Full Name</label>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Your full name"
                className="w-full bg-slate-950 border border-slate-800 rounded-xl px-4 py-2.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500 transition-all"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-bold text-slate-300 flex items-center gap-2">
                <User className="w-3.5 h-3.5 text-cyan-400" />
                <span>Username</span>
              </label>
              <input
                type="text"
                required
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="Choose a username"
                className="w-full bg-slate-950 border border-slate-800 rounded-xl px-4 py-2.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500 transition-all font-mono"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-bold text-slate-300 flex items-center gap-2">
                <Lock className="w-3.5 h-3.5 text-emerald-400" />
                <span>Set Password</span>
              </label>
              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  required
                  autoComplete="new-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Min 8 chars, uppercase, lowercase & number"
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-4 py-2.5 pr-10 text-xs text-slate-100 focus:outline-none focus:border-emerald-500 transition-all font-mono"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white cursor-pointer"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              {password && (
                <div className="flex items-center gap-2 pt-0.5">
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
                  <span className="text-[10px] font-mono font-bold text-slate-300">{strength.label}</span>
                </div>
              )}
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-bold text-slate-300">Confirm Password</label>
              <input
                type={showPassword ? 'text' : 'password'}
                required
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter your password"
                className="w-full bg-slate-950 border border-slate-800 rounded-xl px-4 py-2.5 text-xs text-slate-100 focus:outline-none focus:border-emerald-500 transition-all font-mono"
              />
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full mt-2 py-3 bg-gradient-to-r from-cyan-500 via-blue-600 to-emerald-500 hover:from-cyan-400 hover:to-emerald-400 text-slate-950 font-extrabold text-xs rounded-xl shadow-lg shadow-cyan-500/20 flex items-center justify-center gap-2 transition-all cursor-pointer disabled:opacity-60"
            >
              {submitting ? (
                <span>Activating Account...</span>
              ) : (
                <>
                  <span>Activate Account & Sign In</span>
                  <ArrowRight className="w-4 h-4" />
                </>
              )}
            </button>

            <button
              type="button"
              onClick={onGoToLogin}
              className="w-full py-1.5 text-xs text-slate-400 hover:text-white flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Already have an account? Sign In</span>
            </button>
          </form>
        )}

        <div className="pt-2 border-t border-slate-800/80 text-center">
          <p className="text-[10px] text-emerald-400 font-mono flex items-center justify-center gap-1">
            <CheckCircle2 className="w-3 h-3 text-emerald-400" /> One-Time Encrypted Team Onboarding
          </p>
        </div>
      </div>
    </div>
  );
};
