import { useEffect, useMemo, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import {
  LayoutDashboard,
  ScanSearch,
  ShieldCheck,
  Database,
  Sun,
  Moon,
  WifiOff,
  MonitorSmartphone,
  UserCircle2,
} from 'lucide-react';
import type {
  PostureItem,
  RedactionRuleConfig,
  ThreatAlertRecord,
} from './types/security';
import {
  calculatePostureScore,
  clearAllAlerts,
  deleteAlert,
  loadAlerts,
  loadPostureChecklist,
  loadRedactionRules,
  saveAlert,
  saveSetting,
} from './lib/vaultDb';
import { DEFAULT_REDACTION_RULES } from './lib/piiRedactor';
import { auth, testFirestoreConnection } from './lib/firebase';
import {
  ensureUserProfile,
  isAnnualProActive,
  loadSubscription,
  type SubscriptionRecord,
  type UserProfileRecord,
} from './lib/subscriptionService';
import { DashboardView } from './components/DashboardView';
import { ThreatScanner } from './components/ThreatScanner';
import { DeviceScanView } from './components/DeviceScanView';
import { PostureView } from './components/PostureView';
import { VaultPrivacyView } from './components/VaultPrivacyView';
import { AccountSubscriptionView } from './components/AccountSubscriptionView';
import { GoogleAdBanner } from './components/GoogleAdBanner';
import { AiroLogo } from './components/AiroLogo';
import { AlertDetailDrawer } from './components/AlertDetailDrawer';

type NavView = 'dashboard' | 'device' | 'scanner' | 'posture' | 'vault' | 'account';

const NAV_ITEMS: Array<{
  id: NavView;
  label: string;
  shortLabel: string;
  Icon: typeof LayoutDashboard;
}> = [
  { id: 'dashboard', label: 'Dashboard', shortLabel: 'Home', Icon: LayoutDashboard },
  { id: 'device', label: 'Device Scan', shortLabel: 'Device', Icon: MonitorSmartphone },
  { id: 'scanner', label: 'Threat Scanner', shortLabel: 'Scan', Icon: ScanSearch },
  { id: 'posture', label: 'Posture & Wi-Fi', shortLabel: 'Posture', Icon: ShieldCheck },
  { id: 'vault', label: 'Privacy & Vault', shortLabel: 'Vault', Icon: Database },
];

export default function App() {
  const [view, setView] = useState<NavView>('dashboard');
  const [alerts, setAlerts] = useState<ThreatAlertRecord[]>([]);
  const [postureItems, setPostureItems] = useState<PostureItem[]>([]);
  const [rules, setRules] = useState<RedactionRuleConfig>(DEFAULT_REDACTION_RULES);
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [authUser, setAuthUser] = useState<User | null>(null);
  const [userProfile, setUserProfile] = useState<UserProfileRecord | null>(null);
  const [subscription, setSubscription] = useState<SubscriptionRecord | null>(null);
  const [isOnline, setIsOnline] = useState<boolean>(
    typeof navigator !== 'undefined' ? navigator.onLine : true
  );
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    if (typeof window === 'undefined') return true;
    const saved = localStorage.getItem('sentinelai_theme');
    if (saved) return saved === 'dark';
    return window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? true;
  });

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    localStorage.setItem('sentinelai_theme', darkMode ? 'dark' : 'light');
  }, [darkMode]);

  useEffect(() => {
    const onOnline = () => setIsOnline(true);
    const onOffline = () => setIsOnline(false);
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);
    return () => {
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
    };
  }, []);

  useEffect(() => {
    testFirestoreConnection();
    const unsub = onAuthStateChanged(auth, async (nextUser) => {
      setAuthUser(nextUser);
      if (!nextUser) {
        setUserProfile(null);
        setSubscription(null);
        return;
      }
      try {
        const [prof, sub] = await Promise.all([
          ensureUserProfile(nextUser),
          loadSubscription(nextUser.uid),
        ]);
        setUserProfile(prof);
        setSubscription(sub);
      } catch (err) {
        console.error('Failed to sync account record:', err);
      }
    });
    return unsub;
  }, []);

  useEffect(() => {
    let active = true;
    (async () => {
      const [loadedAlerts, loadedChecklist, loadedRules] = await Promise.all([
        loadAlerts(),
        loadPostureChecklist(),
        loadRedactionRules(),
      ]);
      if (!active) return;
      setAlerts(loadedAlerts);
      setPostureItems(loadedChecklist);
      setRules(loadedRules);
    })();
    return () => {
      active = false;
    };
  }, []);

  const postureScore = useMemo(
    () => calculatePostureScore(postureItems),
    [postureItems]
  );

  const selectedAlert = useMemo(
    () => alerts.find((a) => a.id === selectedAlertId) || null,
    [alerts, selectedAlertId]
  );

  const openHighRiskCount = useMemo(
    () => alerts.filter((a) => a.status === 'open' && a.analysis.riskScore >= 70).length,
    [alerts]
  );

  const proActive = useMemo(() => isAnnualProActive(subscription), [subscription]);

  const handleAlertSaved = async (record: ThreatAlertRecord) => {
    setAlerts((prev) => [record, ...prev]);
    await saveAlert(record);
  };

  const handleToggleResolved = async (id: string) => {
    const target = alerts.find((a) => a.id === id);
    if (!target) return;
    const updated: ThreatAlertRecord = {
      ...target,
      status: target.status === 'resolved' ? 'open' : 'resolved',
    };
    setAlerts((prev) => prev.map((a) => (a.id === id ? updated : a)));
    await saveAlert(updated);
  };

  const handleDeleteAlert = async (id: string) => {
    setAlerts((prev) => prev.filter((a) => a.id !== id));
    if (selectedAlertId === id) setSelectedAlertId(null);
    await deleteAlert(id);
  };

  const handleTogglePosture = async (id: string) => {
    const next = postureItems.map((item) =>
      item.id === id ? { ...item, checked: !item.checked } : item
    );
    setPostureItems(next);
    await saveSetting('posture_checklist', next);
  };

  const handleUpdateRules = async (next: RedactionRuleConfig) => {
    setRules(next);
    await saveSetting('redaction_rules', next);
  };

  const handleImportAlerts = async (incoming: ThreatAlertRecord[]) => {
    const map = new Map<string, ThreatAlertRecord>();
    for (const a of alerts) map.set(a.id, a);
    for (const a of incoming) {
      map.set(a.id, a);
      await saveAlert(a);
    }
    const merged = Array.from(map.values()).sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
    );
    setAlerts(merged);
  };

  const handleClearVault = async () => {
    setAlerts([]);
    setSelectedAlertId(null);
    await clearAllAlerts();
  };

  const currentTitle =
    view === 'account'
      ? 'Account & Plan'
      : NAV_ITEMS.find((item) => item.id === view)?.label || 'Dashboard';

  return (
    <div className="min-h-screen w-full bg-[#E5E9F0] dark:bg-[#06080C] flex items-stretch lg:items-center lg:justify-center lg:p-6 text-[#0F172A] dark:text-[#E8EEF5]">
      {/* Compact Desktop Software Window Frame (full-bleed on mobile) */}
      <div className="w-full lg:max-w-[1060px] lg:h-[min(760px,calc(100vh-3rem))] flex flex-col lg:flex-row bg-[#F4F6F8] dark:bg-[#0B0F14] lg:rounded-xl lg:border lg:border-slate-300/80 dark:lg:border-slate-800 lg:shadow-[0_24px_60px_-20px_rgba(15,23,42,0.28)] dark:lg:shadow-[0_28px_70px_-20px_rgba(0,0,0,0.75)] overflow-hidden">
        {/* Compact Desktop Tool Sidebar */}
        <aside className="hidden lg:flex lg:flex-col lg:w-52 lg:shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111821]">
          <div className="h-14 px-4 flex items-center border-b border-slate-200 dark:border-slate-800">
            <AiroLogo size="sm" />
          </div>

          <nav className="flex-1 px-2.5 py-3 space-y-0.5 overflow-y-auto" aria-label="Main navigation">
            {NAV_ITEMS.map(({ id, label, Icon }) => {
              const active = view === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => setView(id)}
                  className={`w-full flex items-center justify-between gap-2.5 px-2.5 py-2 min-h-[38px] rounded-md text-[13px] font-medium transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-slate-100'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800/50'
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                    <span>{label}</span>
                  </span>
                  {id === 'dashboard' && openHighRiskCount > 0 && (
                    <span className="font-mono tabular-nums text-[11px] text-red-600 dark:text-red-400">
                      {openHighRiskCount}
                    </span>
                  )}
                </button>
              );
            })}

            <div className="pt-2.5 mt-2.5 border-t border-slate-100 dark:border-slate-800/80">
              <button
                type="button"
                onClick={() => setView('account')}
                className={`w-full flex items-center justify-between gap-2.5 px-2.5 py-2 min-h-[38px] rounded-md text-[13px] font-medium transition-colors whitespace-nowrap ${
                  view === 'account'
                    ? 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-slate-100'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800/50'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <UserCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span className="truncate">
                    {authUser ? userProfile?.displayName || 'Account' : 'Sign In / Plan'}
                  </span>
                </span>
                {proActive && (
                  <span className="text-[11px] font-medium text-emerald-700 dark:text-emerald-400 shrink-0">
                    Pro
                  </span>
                )}
              </button>
            </div>
          </nav>

          <div className="px-3 py-2.5 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
            <span className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
              {authUser ? (proActive ? '1-Yr Pro active' : 'Free plan') : 'Desktop · Local vault'}
            </span>
            <button
              type="button"
              onClick={() => setDarkMode((d) => !d)}
              aria-label={darkMode ? 'Switch to light mode' : 'Switch to dark mode'}
              className="min-h-[32px] min-w-[32px] flex items-center justify-center rounded-md text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
            >
              {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            </button>
          </div>
        </aside>

        {/* Window Main Pane */}
        <div className="flex-1 flex flex-col min-w-0 min-h-0">
          {/* Compact App Header Bar */}
          <header className="sticky lg:static top-0 z-30 h-13 lg:h-14 px-4 sm:px-5 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-[#111821]/95 backdrop-blur-md flex items-center justify-between gap-3 shrink-0">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="lg:hidden">
                <AiroLogo size="sm" />
              </div>
              <span className="hidden lg:inline text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                Airo Desktop <span className="mx-1.5 text-slate-300 dark:text-slate-700">/</span>{' '}
                <span className="text-slate-900 dark:text-slate-100 font-medium">
                  {currentTitle}
                </span>
              </span>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => setDarkMode((d) => !d)}
                aria-label={darkMode ? 'Switch to light mode' : 'Switch to dark mode'}
                className="lg:hidden min-h-[38px] min-w-[38px] flex items-center justify-center rounded-md text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              >
                {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
              </button>

              <button
                type="button"
                onClick={() => setView('account')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 min-h-[34px] text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
              >
                <UserCircle2 className="w-3.5 h-3.5 shrink-0" />
                <span>{authUser ? (proActive ? 'Pro Plan' : 'Account') : 'Sign In'}</span>
              </button>
            </div>
          </header>

          {/* Offline notice */}
          {!isOnline && (
            <div className="bg-amber-50 dark:bg-amber-950/50 border-b border-amber-200 dark:border-amber-900/60 px-4 py-1.5 flex items-center justify-center gap-2 text-xs text-amber-800 dark:text-amber-200 shrink-0">
              <WifiOff className="w-3.5 h-3.5 shrink-0" />
              <span>Offline mode — Local vault and SHA-256 hashing remain available.</span>
            </div>
          )}

          {/* Scrollable App Viewport */}
          <main className="flex-1 overflow-y-auto w-full px-4 sm:px-5 lg:px-6 py-5 pb-24 lg:pb-6">
            {view === 'dashboard' && (
              <DashboardView
                alerts={alerts}
                postureScore={postureScore}
                onSelectAlert={(a) => setSelectedAlertId(a.id)}
                onNavigateScan={() => setView('scanner')}
                onNavigateDevice={() => setView('device')}
                onNavigatePosture={() => setView('posture')}
              />
            )}

            {view === 'device' && (
              <DeviceScanView onAlertSaved={handleAlertSaved} />
            )}

            {view === 'scanner' && (
              <ThreatScanner rules={rules} onAlertSaved={handleAlertSaved} />
            )}

            {view === 'posture' && (
              <PostureView
                items={postureItems}
                postureScore={postureScore}
                onToggleItem={handleTogglePosture}
              />
            )}

            {view === 'vault' && (
              <VaultPrivacyView
                alerts={alerts}
                rules={rules}
                proActive={proActive}
                onUpgradeClick={() => setView('account')}
                onUpdateRules={handleUpdateRules}
                onImportAlerts={handleImportAlerts}
                onClearVault={handleClearVault}
              />
            )}

            {view === 'account' && (
              <AccountSubscriptionView
                user={authUser}
                profile={userProfile}
                subscription={subscription}
                onSubscriptionChanged={setSubscription}
                onProfileChanged={setUserProfile}
              />
            )}

            {!proActive && view !== 'account' && (
              <GoogleAdBanner
                placement="footer"
                onUpgradeClick={() => setView('account')}
              />
            )}
          </main>
        </div>
      </div>

      {/* Mobile Bottom Tab Navigation (Thumb Zone, ≤ 64px height) */}
      <nav
        aria-label="Mobile navigation"
        className="lg:hidden fixed bottom-0 left-0 right-0 z-40 border-t border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-[#111821]/95 backdrop-blur-md grid grid-cols-5 pb-safe"
      >
        {NAV_ITEMS.map(({ id, shortLabel, Icon }) => {
          const active = view === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => setView(id)}
              className={`min-h-[56px] flex flex-col items-center justify-center gap-1 transition-colors ${
                active
                  ? 'text-blue-600 dark:text-blue-400 font-semibold'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              <Icon className="w-5 h-5" aria-hidden="true" />
              <span className="text-[11px] leading-none whitespace-nowrap">
                {shortLabel}
              </span>
            </button>
          );
        })}
      </nav>

      {/* Slide-over Alert Detail Drawer */}
      <AlertDetailDrawer
        alert={selectedAlert}
        onClose={() => setSelectedAlertId(null)}
        onToggleResolved={handleToggleResolved}
        onDelete={handleDeleteAlert}
      />
    </div>
  );
}
