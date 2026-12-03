import React, { useState, useEffect } from 'react';
import { ShieldCheck, Lock, User, Key, ShieldAlert, ArrowRight, CheckCircle2, ArrowLeft, Smartphone, Sun, Moon } from 'lucide-react';
import { validateUsername } from '../../utils/sanitizer';
import { getStoredTheme, applyTheme, ThemeMode } from '../../utils/theme';

interface AuthGateProps {
  onLoginSuccess: (token: string, username: string, userInfo?: { role?: string; two_factor_enabled?: boolean }) => void;
}

export const AuthGate: React.FC<AuthGateProps> = ({ onLoginSuccess }) => {
  const [step, setStep] = useState<'credentials' | '2fa'>('credentials');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [twoFactorCode, setTwoFactorCode] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [theme, setTheme] = useState<ThemeMode>(() => getStoredTheme());

  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  const handleCredentialsSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const userValidation = validateUsername(username);
    if (!userValidation.valid) {
      setError(userValidation.message || 'Invalid username format.');
      return;
    }

    if (!password || password.length < 5) {
      setError('Password must be at least 5 characters long.');
      return;
    }

    const cleanUser = username.trim();
    const cleanPass = password;

    setLoading(true);

    try {
      const res = await fetch('/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: cleanUser,
          password: cleanPass,
        }),
      });

      const data = await res.json().catch(() => ({}));

      if (res.ok) {
        if (data.requires_2fa) {
          setStep('2fa');
          setTwoFactorCode('');
          setError(null);
        } else if (data.token) {
          localStorage.setItem('hz_token', data.token);
          localStorage.removeItem('hz_logged_out');
          onLoginSuccess(data.token, data.user?.username || cleanUser, data.user);
        } else {
          setError('Unexpected response from authentication server.');
        }
      } else {
        setError(data.error || 'Invalid username or password. Please verify your credentials.');
      }
    } catch {
      setError('Authentication server unreachable. Ensure the HoatzinGenz backend service is running.');
    } finally {
      setLoading(false);
    }
  };

  const handle2FASubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const cleanCode = twoFactorCode.trim();
    if (!cleanCode || cleanCode.length !== 6 || !/^\d{6}$/.test(cleanCode)) {
      setError('Please enter the 6-digit numerical code from your authenticator app.');
      return;
    }

    setLoading(true);

    try {
      const res = await fetch('/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: username.trim(),
          password,
          two_factor_code: cleanCode,
        }),
      });

      const data = await res.json().catch(() => ({}));

      if (res.ok && data.token) {
        localStorage.setItem('hz_token', data.token);
        localStorage.removeItem('hz_logged_out');
        onLoginSuccess(data.token, data.user?.username || username.trim(), data.user);
      } else {
        setError(data.error || 'Invalid 6-digit authenticator code. Check your device clock and retry.');
      }
    } catch {
      setError('Verification service unavailable. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950 auth-gate-bg flex items-center justify-center p-4 selection:bg-cyan-500 selection:text-white">
      <button
        type="button"
        onClick={() => setTheme((t) => (t === 'light' ? 'dark' : 'light'))}
        title={theme === 'light' ? 'Switch to Dark Mode' : 'Switch to Light Mode'}
        className="fixed top-5 right-5 z-20 flex items-center gap-2 bg-slate-900/90 hover:bg-slate-800 border border-slate-800 text-slate-200 px-3.5 py-2 rounded-xl text-xs font-bold shadow-lg cursor-pointer transition-all"
      >
        {theme === 'light' ? <Moon className="w-4 h-4 text-indigo-400" /> : <Sun className="w-4 h-4 text-amber-400" />}
        <span>{theme === 'light' ? 'Dark Mode' : 'Light Mode'}</span>
      </button>
      <div className="absolute top-1/4 left-1/2 -translate-x-1/2 -translate-y-1/2 w-96 h-96 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none"></div>
      <div className="absolute bottom-1/4 left-1/2 -translate-x-1/2 translate-y-1/2 w-96 h-96 bg-purple-500/10 rounded-full blur-3xl pointer-events-none"></div>

      <div className="w-full max-w-md bg-slate-900/90 border border-slate-800 rounded-3xl p-8 space-y-6 shadow-2xl backdrop-blur-2xl relative z-10 animate-fade-in">
        <div className="text-center space-y-2">
          <div className="w-14 h-14 rounded-2xl bg-gradient-to-tr from-cyan-500 to-indigo-600 mx-auto flex items-center justify-center shadow-xl shadow-cyan-500/20">
            {step === '2fa' ? (
              <Smartphone className="w-8 h-8 text-slate-950 stroke-[2.5]" />
            ) : (
              <ShieldCheck className="w-8 h-8 text-slate-950 stroke-[2.5]" />
            )}
          </div>
          <h2 className="text-2xl font-extrabold text-white tracking-tight pt-1">HoatzinGenz Protection</h2>
          <p className="text-xs text-slate-400">Production Security Hardening & Control Suite</p>
          <div className="inline-flex items-center gap-1.5 bg-emerald-500/10 text-emerald-400 text-[10px] font-mono font-bold px-3 py-1 rounded-full border border-emerald-500/30">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span>
            {step === '2fa' ? 'TWO-FACTOR AUTHENTICATION REQUIRED' : 'WAF & TOTP HARDENED AUTHENTICATION'}
          </div>
        </div>

        {error && (
          <div className="bg-rose-500/10 border border-rose-500/30 p-3.5 rounded-2xl text-xs text-rose-300 flex items-center gap-2 animate-fade-in">
            <ShieldAlert className="w-4 h-4 shrink-0 text-rose-400" />
            <span>{error}</span>
          </div>
        )}

        {step === 'credentials' ? (
          <form onSubmit={handleCredentialsSubmit} className="space-y-4">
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
                placeholder="Enter username"
                className="w-full bg-slate-950 border border-slate-800 rounded-xl px-4 py-2.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500 transition-all font-mono"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-bold text-slate-300 flex items-center gap-2">
                <Lock className="w-3.5 h-3.5 text-purple-400" />
                <span>Password</span>
              </label>
              <input
                type="password"
                required
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
                className="w-full bg-slate-950 border border-slate-800 rounded-xl px-4 py-2.5 text-xs text-slate-100 focus:outline-none focus:border-purple-500 transition-all font-mono"
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full mt-2 py-3 bg-gradient-to-r from-cyan-500 via-blue-600 to-indigo-600 hover:from-cyan-400 hover:to-indigo-500 text-slate-950 font-extrabold text-xs rounded-xl shadow-lg shadow-cyan-500/20 flex items-center justify-center gap-2 transition-all cursor-pointer disabled:opacity-60"
            >
              {loading ? (
                <span>Authenticating...</span>
              ) : (
                <>
                  <span>Sign In</span>
                  <ArrowRight className="w-4 h-4" />
                </>
              )}
            </button>
          </form>
        ) : (
          <form onSubmit={handle2FASubmit} className="space-y-4 animate-fade-in">
            <div className="bg-slate-950/80 border border-slate-800 p-4 rounded-2xl text-center space-y-2">
              <div className="w-10 h-10 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center mx-auto text-emerald-400">
                <Key className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-sm font-bold text-white">Authenticator Verification (TOTP)</h3>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  Enter the 6-digit code from your authenticator app.
                </p>
              </div>
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-bold text-slate-300 flex items-center justify-center gap-2">
                <span>6-Digit Verification Code</span>
              </label>
              <input
                type="text"
                required
                autoFocus
                maxLength={6}
                inputMode="numeric"
                pattern="[0-9]*"
                value={twoFactorCode}
                onChange={(e) => setTwoFactorCode(e.target.value.replace(/\D/g, ''))}
                placeholder="000000"
                className="w-full bg-slate-950 border border-emerald-500/50 rounded-xl px-4 py-3 text-lg text-emerald-400 tracking-[0.4em] font-mono font-extrabold focus:outline-none focus:border-emerald-400 focus:ring-2 focus:ring-emerald-500/20 transition-all text-center"
              />
            </div>

            <button
              type="submit"
              disabled={loading || twoFactorCode.length !== 6}
              className="w-full py-3 bg-gradient-to-r from-emerald-500 to-teal-600 hover:from-emerald-400 hover:to-teal-500 text-slate-950 font-extrabold text-xs rounded-xl shadow-lg shadow-emerald-500/20 flex items-center justify-center gap-2 transition-all cursor-pointer disabled:opacity-50"
            >
              {loading ? (
                <span>Verifying TOTP Token...</span>
              ) : (
                <>
                  <span>Verify Code & Sign In</span>
                  <CheckCircle2 className="w-4 h-4" />
                </>
              )}
            </button>

            <button
              type="button"
              onClick={() => {
                setStep('credentials');
                setTwoFactorCode('');
                setError(null);
              }}
              className="w-full py-2 text-xs text-slate-400 hover:text-white flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Back to Sign In</span>
            </button>
          </form>
        )}

        <div className="pt-2 border-t border-slate-800/80 text-center">
          <p className="text-[10px] text-emerald-400 font-mono flex items-center justify-center gap-1">
            <CheckCircle2 className="w-3 h-3 text-emerald-400" /> RFC 6238 Time-based OTP & Brute-Force Protection Active
          </p>
        </div>
      </div>
    </div>
  );
};
