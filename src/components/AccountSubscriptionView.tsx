import { useState } from 'react';
import {
  createUserWithEmailAndPassword,
  sendEmailVerification,
  sendPasswordResetEmail,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
  updateProfile,
  type User,
} from 'firebase/auth';
import {
  ShieldCheck,
  Mail,
  Lock,
  Eye,
  EyeOff,
  Loader2,
  LogOut,
  CheckCircle2,
  AlertTriangle,
  Calendar,
  CreditCard,
} from 'lucide-react';
import { auth, googleProvider } from '../lib/firebase';
import {
  ANNUAL_PLAN_PRICE_USD,
  activateAnnualSubscription,
  cancelSubscriptionToFree,
  ensureUserProfile,
  getDaysRemaining,
  isAnnualProActive,
  type SubscriptionRecord,
  type UserProfileRecord,
} from '../lib/subscriptionService';

interface AccountSubscriptionViewProps {
  user: User | null;
  profile: UserProfileRecord | null;
  subscription: SubscriptionRecord | null;
  onSubscriptionChanged: (sub: SubscriptionRecord) => void;
  onProfileChanged: (profile: UserProfileRecord) => void;
}

function formatAuthError(error: unknown): string {
  const code =
    typeof error === 'object' && error !== null && 'code' in error
      ? String((error as { code?: unknown }).code || '')
      : '';

  switch (code) {
    case 'auth/invalid-credential':
    case 'auth/wrong-password':
    case 'auth/user-not-found':
      return 'Invalid email or password. Please check your credentials and try again.';
    case 'auth/email-already-in-use':
      return 'An account with this email already exists. Switch to Sign In instead.';
    case 'auth/weak-password':
      return 'Please use a password of at least 6 characters.';
    case 'auth/invalid-email':
      return 'Please enter a valid email address.';
    case 'auth/operation-not-allowed':
      return 'Email/Password sign-in is not yet enabled in Firebase Console (Authentication > Sign-in method > Email/Password). You can also use Continue with Google.';
    case 'auth/popup-closed-by-user':
      return 'Sign-in window was closed before completing.';
    case 'auth/too-many-requests':
      return 'Too many attempts. Please wait a moment before trying again.';
    default:
      return error instanceof Error ? error.message : 'Authentication failed. Please try again.';
  }
}

const FREE_FEATURES = [
  'Client-side PII redaction engine',
  'Message, URL & screenshot threat scanner',
  'Local IndexedDB threat vault',
  'Device security posture checklist',
];

const PRO_FEATURES = [
  'Ad-free experience on desktop & mobile',
  'Full Mobile (iOS/Android) & Desktop/Laptop audits',
  'Batch folder & file SHA-256 + entropy scans',
  'Live Google Search grounded threat advisories',
  'Priority Wi-Fi exposure remediation plans',
  'Cross-session account & subscription sync',
];

export function AccountSubscriptionView({
  user,
  profile,
  subscription,
  onSubscriptionChanged,
  onProfileChanged,
}: AccountSubscriptionViewProps) {
  const [authMode, setAuthMode] = useState<'signin' | 'signup'>('signin');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const [busy, setBusy] = useState(false);
  const [subBusy, setSubBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [noticeMsg, setNoticeMsg] = useState<string | null>(null);

  const proActive = isAnnualProActive(subscription);
  const daysLeft = getDaysRemaining(subscription);

  const handleEmailAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setNoticeMsg(null);

    if (!email.trim() || !password) {
      setErrorMsg('Please enter both your email address and password.');
      return;
    }

    setBusy(true);
    try {
      if (authMode === 'signup') {
        const cred = await createUserWithEmailAndPassword(auth, email.trim(), password);
        const safeName = (displayName.trim() || email.trim().split('@')[0] || 'User').slice(0, 80);
        await updateProfile(cred.user, { displayName: safeName });
        const createdProfile = await ensureUserProfile(cred.user, safeName);
        onProfileChanged(createdProfile);
        try {
          await sendEmailVerification(cred.user);
          setNoticeMsg('Account created. A verification link was sent to your email.');
        } catch {
          setNoticeMsg('Account created successfully.');
        }
      } else {
        const cred = await signInWithEmailAndPassword(auth, email.trim(), password);
        const loadedProfile = await ensureUserProfile(cred.user);
        onProfileChanged(loadedProfile);
        setNoticeMsg('Signed in successfully.');
      }
      setPassword('');
    } catch (err) {
      setErrorMsg(formatAuthError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleGoogleSignIn = async () => {
    setErrorMsg(null);
    setNoticeMsg(null);
    setBusy(true);
    try {
      const cred = await signInWithPopup(auth, googleProvider);
      const loadedProfile = await ensureUserProfile(cred.user);
      onProfileChanged(loadedProfile);
    } catch (err) {
      setErrorMsg(formatAuthError(err));
    } finally {
      setBusy(false);
    }
  };

  const handlePasswordReset = async () => {
    setErrorMsg(null);
    setNoticeMsg(null);
    if (!email.trim()) {
      setErrorMsg('Enter your email address above first, then click Forgot password.');
      return;
    }
    setBusy(true);
    try {
      await sendPasswordResetEmail(auth, email.trim());
      setNoticeMsg('Password reset link sent if an account exists for that email.');
    } catch (err) {
      setErrorMsg(formatAuthError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleResendVerification = async () => {
    if (!user) return;
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await sendEmailVerification(user);
      setNoticeMsg('Verification email sent. Check your inbox.');
    } catch (err) {
      setErrorMsg(formatAuthError(err));
    }
  };

  const handleActivateAnnual = async () => {
    if (!user) return;
    setErrorMsg(null);
    setNoticeMsg(null);
    setSubBusy(true);
    try {
      const updated = await activateAnnualSubscription(user.uid);
      onSubscriptionChanged(updated);
      setNoticeMsg('Airo Pro (1-Year Annual plan) activated in preview mode.');
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? 'Could not update subscription. Please check your connection and try again.'
          : 'Subscription update failed.'
      );
    } finally {
      setSubBusy(false);
    }
  };

  const handleCancelPlan = async () => {
    if (!user) return;
    setErrorMsg(null);
    setNoticeMsg(null);
    setSubBusy(true);
    try {
      const updated = await cancelSubscriptionToFree(user.uid);
      onSubscriptionChanged(updated);
      setNoticeMsg('Subscription changed back to the Free plan.');
    } catch {
      setErrorMsg('Could not cancel subscription. Please try again.');
    } finally {
      setSubBusy(false);
    }
  };

  const handleSignOut = async () => {
    setErrorMsg(null);
    setNoticeMsg(null);
    await signOut(auth);
  };

  return (
    <div className="space-y-8 max-w-5xl">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Account &amp; 1-Year Subscription
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Sign in with email and password (or Google) to manage your Airo Pro annual plan.
        </p>
      </div>

      {errorMsg && (
        <div className="p-3.5 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/60 flex items-start gap-2.5 text-xs text-red-700 dark:text-red-300">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{errorMsg}</span>
        </div>
      )}

      {noticeMsg && (
        <div className="p-3.5 rounded-lg bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-900/60 flex items-start gap-2.5 text-xs text-emerald-800 dark:text-emerald-300">
          <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{noticeMsg}</span>
        </div>
      )}

      {!user ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Email & Password Auth Card */}
          <section className="lg:col-span-6 bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
            <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80">
              <button
                type="button"
                onClick={() => {
                  setAuthMode('signin');
                  setErrorMsg(null);
                  setNoticeMsg(null);
                }}
                className={`flex-1 py-2 text-xs font-medium rounded-md transition-colors ${
                  authMode === 'signin'
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  setAuthMode('signup');
                  setErrorMsg(null);
                  setNoticeMsg(null);
                }}
                className={`flex-1 py-2 text-xs font-medium rounded-md transition-colors ${
                  authMode === 'signup'
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Create Account
              </button>
            </div>

            <form onSubmit={handleEmailAuth} className="space-y-4">
              {authMode === 'signup' && (
                <div className="space-y-1.5">
                  <label
                    htmlFor="auth-name"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Full Name
                  </label>
                  <input
                    id="auth-name"
                    type="text"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Alex Rivera"
                    autoComplete="name"
                    className="w-full px-3.5 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#0B0F14] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/40"
                  />
                </div>
              )}

              <div className="space-y-1.5">
                <label
                  htmlFor="auth-email"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Email Address
                </label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    id="auth-email"
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@example.com"
                    autoComplete="email"
                    className="w-full pl-10 pr-3.5 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#0B0F14] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/40"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label
                    htmlFor="auth-password"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Password
                  </label>
                  {authMode === 'signin' && (
                    <button
                      type="button"
                      onClick={handlePasswordReset}
                      className="text-xs text-blue-700 dark:text-blue-400 hover:underline"
                    >
                      Forgot password?
                    </button>
                  )}
                </div>
                <div className="relative">
                  <Lock className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    id="auth-password"
                    type={showPassword ? 'text' : 'password'}
                    required
                    minLength={6}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="At least 6 characters"
                    autoComplete={authMode === 'signup' ? 'new-password' : 'current-password'}
                    className="w-full pl-10 pr-10 py-2.5 text-sm rounded-lg bg-slate-50 dark:bg-[#0B0F14] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/40"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              <button
                type="submit"
                disabled={busy}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 min-h-[44px] rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 disabled:opacity-60 text-sm font-medium transition-colors"
              >
                {busy ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <ShieldCheck className="w-4 h-4" />
                )}
                <span>{authMode === 'signin' ? 'Sign In' : 'Create Account'}</span>
              </button>
            </form>

            <div className="relative flex items-center py-1">
              <div className="flex-grow border-t border-slate-200 dark:border-slate-800" />
              <span className="shrink-0 mx-3 text-xs text-slate-400">or</span>
              <div className="flex-grow border-t border-slate-200 dark:border-slate-800" />
            </div>

            <button
              type="button"
              onClick={handleGoogleSignIn}
              disabled={busy}
              className="w-full inline-flex items-center justify-center gap-2.5 px-4 py-2.5 min-h-[44px] rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-sm font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800/60 disabled:opacity-60 transition-colors"
            >
              <span>Continue with Google</span>
            </button>
          </section>

          {/* 1-Year Annual Plan Preview */}
          <aside className="lg:col-span-6 bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
            <div className="space-y-1">
              <p className="text-xs font-medium text-blue-700 dark:text-blue-400">
                Recommended Annual Plan
              </p>
              <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                Airo Pro — 1 Year
              </h2>
              <div className="pt-2 flex items-baseline gap-1.5 font-mono tabular-nums">
                <span className="text-3xl font-semibold text-slate-900 dark:text-slate-100">
                  ${ANNUAL_PLAN_PRICE_USD}
                </span>
                <span className="text-xs font-sans text-slate-500 dark:text-slate-400">
                  / 12 months (365 days)
                </span>
              </div>
            </div>

            <ul className="space-y-2.5 text-xs text-slate-700 dark:text-slate-300">
              {PRO_FEATURES.map((feat) => (
                <li key={feat} className="flex items-start gap-2.5">
                  <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                  <span>{feat}</span>
                </li>
              ))}
            </ul>

            <p className="pt-3 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
              Sign in or create an account to activate the 1-year subscription. In this preview build, no payment card is collected or charged.
            </p>
          </aside>
        </div>
      ) : (
        <div className="space-y-6">
          {/* Signed-in Profile Row */}
          <section className="bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1 min-w-0">
              <p className="text-base font-semibold text-slate-900 dark:text-slate-100 truncate">
                {profile?.displayName || user.displayName || 'Sentinel User'}
              </p>
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
                <span className="font-mono truncate">{user.email}</span>
                <span aria-hidden="true">·</span>
                <span
                  className={
                    user.emailVerified
                      ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                      : 'text-amber-700 dark:text-amber-400 font-medium'
                  }
                >
                  {user.emailVerified ? 'Email verified' : 'Email unverified'}
                </span>
                {!user.emailVerified && (
                  <button
                    type="button"
                    onClick={handleResendVerification}
                    className="text-blue-700 dark:text-blue-400 hover:underline ml-1"
                  >
                    Resend link
                  </button>
                )}
              </div>
            </div>

            <button
              type="button"
              onClick={handleSignOut}
              className="inline-flex items-center justify-center gap-2 px-4 py-2 min-h-[40px] rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              <LogOut className="w-4 h-4" />
              <span>Sign Out</span>
            </button>
          </section>

          {/* Active Subscription Status */}
          <section className="bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
              <div className="space-y-1">
                <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                  <CreditCard className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Current Subscription</span>
                </div>
                <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                  {proActive ? 'Airo Pro — 1-Year Annual' : 'Airo Free Plan'}
                </h2>
                {proActive && subscription?.expiresAt && (
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-600 dark:text-slate-400 pt-1">
                    <Calendar className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                    <span>
                      Valid until{' '}
                      <span className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                        {subscription.expiresAt.toDate().toLocaleDateString(undefined, {
                          year: 'numeric',
                          month: 'short',
                          day: 'numeric',
                        })}
                      </span>
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums font-medium text-emerald-700 dark:text-emerald-400">
                      {daysLeft} days remaining
                    </span>
                  </div>
                )}
              </div>

              <span
                className={`text-xs font-medium whitespace-nowrap ${
                  proActive
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                {proActive ? 'Active · Annual (365 days)' : 'Free Tier'}
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-5 pt-4 border-t border-slate-200 dark:border-slate-800">
              {/* Free Plan Column */}
              <div
                className={`p-5 rounded-xl border space-y-4 ${
                  !proActive
                    ? 'border-blue-500/60 bg-blue-50/40 dark:bg-blue-950/15'
                    : 'border-slate-200 dark:border-slate-800'
                }`}
              >
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Free Plan
                  </h3>
                  <div className="mt-1 flex items-baseline gap-1 font-mono tabular-nums">
                    <span className="text-2xl font-semibold text-slate-900 dark:text-slate-100">
                      $0
                    </span>
                    <span className="text-xs font-sans text-slate-500 dark:text-slate-400">
                      / year
                    </span>
                  </div>
                </div>
                <ul className="space-y-2 text-xs text-slate-700 dark:text-slate-300">
                  {FREE_FEATURES.map((f) => (
                    <li key={f} className="flex items-start gap-2">
                      <CheckCircle2 className="w-3.5 h-3.5 text-slate-400 shrink-0 mt-0.5" />
                      <span>{f}</span>
                    </li>
                  ))}
                </ul>
                {proActive && (
                  <button
                    type="button"
                    disabled={subBusy}
                    onClick={handleCancelPlan}
                    className="w-full py-2 min-h-[40px] rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-60 transition-colors"
                  >
                    {subBusy ? 'Updating...' : 'Switch to Free Plan'}
                  </button>
                )}
              </div>

              {/* 1-Year Annual Pro Column */}
              <div
                className={`p-5 rounded-xl border space-y-4 ${
                  proActive
                    ? 'border-emerald-500/60 bg-emerald-50/40 dark:bg-emerald-950/15'
                    : 'border-slate-200 dark:border-slate-800'
                }`}
              >
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Airo Pro — 1 Year
                  </h3>
                  <div className="mt-1 flex items-baseline gap-1 font-mono tabular-nums">
                    <span className="text-2xl font-semibold text-slate-900 dark:text-slate-100">
                      ${ANNUAL_PLAN_PRICE_USD}
                    </span>
                    <span className="text-xs font-sans text-slate-500 dark:text-slate-400">
                      / year · single 12-month term
                    </span>
                  </div>
                </div>
                <ul className="space-y-2 text-xs text-slate-700 dark:text-slate-300">
                  {PRO_FEATURES.map((f) => (
                    <li key={f} className="flex items-start gap-2">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                      <span>{f}</span>
                    </li>
                  ))}
                </ul>

                {!proActive ? (
                  <button
                    type="button"
                    disabled={subBusy}
                    onClick={handleActivateAnnual}
                    className="w-full inline-flex items-center justify-center gap-2 py-2.5 min-h-[44px] rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 disabled:opacity-60 text-xs font-medium transition-colors"
                  >
                    {subBusy && <Loader2 className="w-4 h-4 animate-spin" />}
                    <span>Activate 1-Year Pro (Preview)</span>
                  </button>
                ) : (
                  <p className="text-xs font-medium text-emerald-700 dark:text-emerald-400 py-2">
                    Your 1-year subscription is active (auto-renew off).
                  </p>
                )}
              </div>
            </div>

            <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
              Billing preview: No payment card is requested or charged in this environment. Plan status and expiration date are persisted securely to your Firestore account record. Connect Stripe Checkout, Apple In-App Purchase, or Google Play Billing server webhooks to process live payments.
            </p>
          </section>
        </div>
      )}
    </div>
  );
}
