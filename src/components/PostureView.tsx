import { useState } from 'react';
import { Wifi, Loader2, CheckSquare, Square, AlertTriangle, ShieldCheck } from 'lucide-react';
import type { PostureAdviceResult, PostureItem, WifiAuditInput } from '../types/security';
import { getRiskTone } from './RiskBadge';

interface PostureViewProps {
  items: PostureItem[];
  postureScore: number;
  onToggleItem: (id: string) => void;
}

export function PostureView({ items, postureScore, onToggleItem }: PostureViewProps) {
  const [wifi, setWifi] = useState<WifiAuditInput>({
    ssidLabel: 'Airport Lounge Wi-Fi',
    encryption: 'Open (None)',
    networkType: 'Public / Cafe / Airport',
    captivePortal: true,
    usingVpn: false,
    dnsMode: 'Default ISP',
  });

  const [loadingAdvice, setLoadingAdvice] = useState(false);
  const [adviceError, setAdviceError] = useState<string | null>(null);
  const [advice, setAdvice] = useState<PostureAdviceResult | null>(null);

  const handleRunAdvice = async () => {
    setAdviceError(null);
    setLoadingAdvice(true);
    try {
      const incompleteControls = items
        .filter((item) => !item.checked)
        .map((item) => item.title);

      const response = await fetch('/api/posture-advice', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          wifi,
          incompleteControls,
          devicePlatform: 'Desktop (macOS/Windows) & Mobile (iOS/Android)',
        }),
      });
      const data = (await response.json()) as {
        advice?: PostureAdviceResult;
        error?: string;
      };
      if (!response.ok || !data.advice) {
        throw new Error(data.error || 'Could not generate advice.');
      }
      setAdvice(data.advice);
    } catch (err) {
      setAdviceError(err instanceof Error ? err.message : 'Unable to run posture audit.');
    } finally {
      setLoadingAdvice(false);
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Posture & Wi-Fi Auditor
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Track endpoint hardening controls and evaluate Wi-Fi network exposure.
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Device Security Checklist */}
        <section className="xl:col-span-7 bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Device Security Checklist
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                {items.filter((i) => i.checked).length} of {items.length} controls enabled
              </p>
            </div>
            <div className="text-right font-mono tabular-nums">
              <span className="text-2xl font-semibold text-slate-900 dark:text-slate-100">
                {postureScore}
              </span>
              <span className="text-xs text-slate-500 dark:text-slate-400">/100</span>
            </div>
          </div>

          <div className="h-1.5 w-full bg-slate-100 dark:bg-slate-800">
            <div
              className="h-full bg-blue-600 dark:bg-blue-500 transition-all duration-300"
              style={{ width: `${postureScore}%` }}
            />
          </div>

          <ul className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {items.map((item) => (
              <li key={item.id}>
                <button
                  type="button"
                  onClick={() => onToggleItem(item.id)}
                  className="w-full px-5 py-4 text-left hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors flex items-start gap-3.5"
                >
                  {item.checked ? (
                    <CheckSquare className="w-5 h-5 text-blue-600 dark:text-blue-400 shrink-0 mt-0.5" />
                  ) : (
                    <Square className="w-5 h-5 text-slate-400 dark:text-slate-600 shrink-0 mt-0.5" />
                  )}
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <span
                        className={`text-sm font-medium ${
                          item.checked
                            ? 'text-slate-900 dark:text-slate-100'
                            : 'text-slate-700 dark:text-slate-300'
                        }`}
                      >
                        {item.title}
                      </span>
                      <span className="text-xs text-slate-400 dark:text-slate-500 whitespace-nowrap">
                        {item.category} · {item.platform}
                      </span>
                    </div>
                    <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                      {item.description}
                    </p>
                  </div>
                </button>
              </li>
            ))}
          </ul>
        </section>

        {/* Wi-Fi Security Auditor */}
        <section className="xl:col-span-5 bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-5">
          <div className="flex items-center gap-2.5">
            <Wifi className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Wi-Fi Exposure Audit
              </h2>
            </div>
          </div>

          <div className="space-y-4">
            <div className="space-y-1.5">
              <label
                htmlFor="wifi-label"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Network Label
              </label>
              <input
                id="wifi-label"
                type="text"
                value={wifi.ssidLabel}
                onChange={(e) => setWifi((w) => ({ ...w, ssidLabel: e.target.value }))}
                className="w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#0B0F14] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500/40"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <label
                  htmlFor="wifi-enc"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Encryption
                </label>
                <select
                  id="wifi-enc"
                  value={wifi.encryption}
                  onChange={(e) =>
                    setWifi((w) => ({
                      ...w,
                      encryption: e.target.value as WifiAuditInput['encryption'],
                    }))
                  }
                  className="w-full px-3 py-2 text-xs rounded-lg bg-slate-50 dark:bg-[#0B0F14] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500/40"
                >
                  <option>Open (None)</option>
                  <option>WEP (Legacy)</option>
                  <option>WPA2-Personal</option>
                  <option>WPA3-Personal</option>
                  <option>WPA3-Enterprise</option>
                </select>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="wifi-env"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Environment
                </label>
                <select
                  id="wifi-env"
                  value={wifi.networkType}
                  onChange={(e) =>
                    setWifi((w) => ({
                      ...w,
                      networkType: e.target.value as WifiAuditInput['networkType'],
                    }))
                  }
                  className="w-full px-3 py-2 text-xs rounded-lg bg-slate-50 dark:bg-[#0B0F14] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500/40"
                >
                  <option>Public / Cafe / Airport</option>
                  <option>Home / Private</option>
                  <option>Office</option>
                </select>
              </div>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="wifi-dns"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                DNS Mode
              </label>
              <select
                id="wifi-dns"
                value={wifi.dnsMode}
                onChange={(e) =>
                  setWifi((w) => ({
                    ...w,
                    dnsMode: e.target.value as WifiAuditInput['dnsMode'],
                  }))
                }
                className="w-full px-3 py-2 text-xs rounded-lg bg-slate-50 dark:bg-[#0B0F14] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500/40"
              >
                <option>Default ISP</option>
                <option>Encrypted DNS (DoH / DoT)</option>
                <option>Private Corporate DNS</option>
              </select>
            </div>

            <div className="flex items-center gap-6 pt-1 text-xs">
              <label className="inline-flex items-center gap-2 cursor-pointer text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={wifi.usingVpn}
                  onChange={(e) => setWifi((w) => ({ ...w, usingVpn: e.target.checked }))}
                  className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                />
                <span>VPN Active</span>
              </label>

              <label className="inline-flex items-center gap-2 cursor-pointer text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={wifi.captivePortal}
                  onChange={(e) =>
                    setWifi((w) => ({ ...w, captivePortal: e.target.checked }))
                  }
                  className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                />
                <span>Captive Portal</span>
              </label>
            </div>

            {adviceError && (
              <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/60 flex items-start gap-2 text-xs text-red-700 dark:text-red-300">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{adviceError}</span>
              </div>
            )}

            <button
              type="button"
              onClick={handleRunAdvice}
              disabled={loadingAdvice}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 min-h-[44px] rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 disabled:opacity-60 text-sm font-medium transition-colors"
            >
              {loadingAdvice ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Evaluating Network...</span>
                </>
              ) : (
                <>
                  <ShieldCheck className="w-4 h-4" />
                  <span>Run AI Posture Advice</span>
                </>
              )}
            </button>
          </div>

          {advice && (
            <div className="pt-5 border-t border-slate-200 dark:border-slate-800 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <span className={`text-sm font-semibold ${getRiskTone(advice.wifiRiskScore).text}`}>
                  {advice.wifiRating}
                </span>
                <span className="font-mono tabular-nums text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {advice.wifiRiskScore}/100 risk
                </span>
              </div>
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {advice.headline}
                </h3>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  {advice.explanation}
                </p>
              </div>
              <ul className="space-y-2.5">
                {advice.priorityFixes.map((fix, idx) => (
                  <li key={idx} className="text-xs leading-relaxed">
                    <div className="flex items-baseline justify-between gap-2">
                      <span className="font-medium text-slate-900 dark:text-slate-100">
                        {fix.title}
                      </span>
                      <span className="text-slate-400 dark:text-slate-500 shrink-0">
                        {fix.impact} impact
                      </span>
                    </div>
                    <p className="text-slate-600 dark:text-slate-400 mt-0.5">{fix.step}</p>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
