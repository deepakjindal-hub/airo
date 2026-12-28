import { useMemo, useState } from 'react';
import { Search, ScanSearch, ChevronRight, ShieldCheck } from 'lucide-react';
import type { ThreatAlertRecord, ThreatCategory } from '../types/security';
import { RiskIndicator } from './RiskBadge';

interface DashboardViewProps {
  alerts: ThreatAlertRecord[];
  postureScore: number;
  onSelectAlert: (alert: ThreatAlertRecord) => void;
  onNavigateScan: () => void;
  onNavigateDevice: () => void;
  onNavigatePosture: () => void;
}

type SeverityFilter = 'all' | 'high' | 'suspicious' | 'low';

const CATEGORIES: ThreatCategory[] = [
  'Phishing / SMS',
  'Link / URL',
  'File / Hash',
  'Log Behavior',
  'Social Engineering',
  'Wi-Fi / Network',
];

export function DashboardView({
  alerts,
  postureScore,
  onSelectAlert,
  onNavigateScan,
  onNavigateDevice,
  onNavigatePosture,
}: DashboardViewProps) {
  const [filter, setFilter] = useState<SeverityFilter>('all');
  const [query, setQuery] = useState('');

  const metrics = useMemo(() => {
    const openAlerts = alerts.filter((a) => a.status === 'open');
    const highRiskOpen = openAlerts.filter((a) => a.analysis.riskScore >= 70).length;
    const totalRedacted = alerts.reduce((sum, a) => sum + (a.redactedCount || 0), 0);
    const avgRisk =
      alerts.length > 0
        ? Math.round(
            alerts.reduce((sum, a) => sum + a.analysis.riskScore, 0) / alerts.length
          )
        : 0;
    return {
      totalScans: alerts.length,
      highRiskOpen,
      totalRedacted,
      avgRisk,
    };
  }, [alerts]);

  const categoryCounts = useMemo(() => {
    const map = new Map<ThreatCategory, number>();
    for (const c of CATEGORIES) map.set(c, 0);
    for (const a of alerts) {
      map.set(a.analysis.category, (map.get(a.analysis.category) || 0) + 1);
    }
    return CATEGORIES.map((name) => ({ name, count: map.get(name) || 0 })).filter(
      (item, idx) => item.count > 0 || idx < 4
    );
  }, [alerts]);

  const maxCategoryCount = Math.max(1, ...categoryCounts.map((c) => c.count));

  const filteredAlerts = useMemo(() => {
    const q = query.trim().toLowerCase();
    return alerts.filter((a) => {
      if (filter === 'high' && a.analysis.riskScore < 70) return false;
      if (filter === 'suspicious' && (a.analysis.riskScore < 35 || a.analysis.riskScore >= 70))
        return false;
      if (filter === 'low' && a.analysis.riskScore >= 35) return false;
      if (!q) return true;
      return (
        a.analysis.summaryTitle.toLowerCase().includes(q) ||
        a.analysis.category.toLowerCase().includes(q) ||
        a.redactedPreview.toLowerCase().includes(q)
      );
    });
  }, [alerts, filter, query]);

  return (
    <div className="space-y-8">
      {/* Top heading row */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Security Dashboard
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Local threat vault overview, risk scores, and on-device privacy protection.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={onNavigateDevice}
            className="inline-flex items-center justify-center gap-2 px-4 py-2.5 min-h-[42px] rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111821] text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 text-sm font-medium transition-colors whitespace-nowrap shrink-0"
          >
            <span>Full Device Scan</span>
          </button>
          <button
            type="button"
            onClick={onNavigateScan}
            className="inline-flex items-center justify-center gap-2 px-4 py-2.5 min-h-[42px] rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 text-sm font-medium transition-colors whitespace-nowrap shrink-0"
          >
            <ScanSearch className="w-4 h-4" />
            <span>New Threat Scan</span>
          </button>
        </div>
      </div>

      {/* 4-column flat posture KPI strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111821] divide-y lg:divide-y-0 divide-x-0 lg:divide-x divide-slate-200 dark:divide-slate-800 overflow-hidden">
        <button
          type="button"
          onClick={onNavigatePosture}
          className="p-5 text-left hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors border-r lg:border-r-0 border-slate-200 dark:border-slate-800"
        >
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Device Posture Score
          </p>
          <div className="mt-2 flex items-baseline gap-1 font-mono tabular-nums">
            <span className="text-3xl font-semibold text-slate-900 dark:text-slate-100">
              {postureScore}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400">/100</span>
          </div>
          <p className="mt-1.5 text-xs text-blue-700 dark:text-blue-400 font-medium">
            Review checklist →
          </p>
        </button>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Active High-Risk Alerts
          </p>
          <div className="mt-2 flex items-baseline gap-2 font-mono tabular-nums">
            <span
              className={`text-3xl font-semibold ${
                metrics.highRiskOpen > 0
                  ? 'text-red-600 dark:text-red-400'
                  : 'text-emerald-600 dark:text-emerald-400'
              }`}
            >
              {metrics.highRiskOpen}
            </span>
            <span className="text-xs font-sans text-slate-500 dark:text-slate-400">
              {metrics.highRiskOpen === 1 ? 'open item' : 'open items'}
            </span>
          </div>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            Score 70 or above
          </p>
        </div>

        <div className="p-5 border-r lg:border-r-0 border-slate-200 dark:border-slate-800">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Total Saved Scans
          </p>
          <div className="mt-2 flex items-baseline gap-2 font-mono tabular-nums">
            <span className="text-3xl font-semibold text-slate-900 dark:text-slate-100">
              {metrics.totalScans}
            </span>
            <span className="text-xs font-sans text-slate-500 dark:text-slate-400">
              avg {metrics.avgRisk}/100
            </span>
          </div>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            Stored in local vault
          </p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            PII Tokens Redacted
          </p>
          <div className="mt-2 flex items-baseline gap-2 font-mono tabular-nums">
            <span className="text-3xl font-semibold text-slate-900 dark:text-slate-100">
              {metrics.totalRedacted}
            </span>
            <span className="text-xs font-sans text-slate-500 dark:text-slate-400">
              on-device
            </span>
          </div>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            Stripped before AI call
          </p>
        </div>
      </div>

      {/* Breakdown chart + Threat table layout */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Alert History Table */}
        <section className="xl:col-span-8 bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="p-4 sm:p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/70 overflow-x-auto">
              {(
                [
                  { id: 'all', label: 'All' },
                  { id: 'high', label: 'High Risk' },
                  { id: 'suspicious', label: 'Suspicious' },
                  { id: 'low', label: 'Low Risk' },
                ] as Array<{ id: SeverityFilter; label: string }>
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setFilter(tab.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    filter === tab.id
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="relative w-full sm:w-56">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search alerts..."
                className="w-full pl-9 pr-3 py-2 text-xs rounded-lg bg-slate-50 dark:bg-[#0B0F14] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/40"
              />
            </div>
          </div>

          {filteredAlerts.length === 0 ? (
            <div className="px-6 py-14 text-center">
              <ShieldCheck className="w-8 h-8 text-slate-300 dark:text-slate-600 mx-auto" />
              <p className="mt-3 text-sm font-medium text-slate-800 dark:text-slate-200">
                No matching alerts
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                {alerts.length === 0
                  ? 'Run your first message, screenshot, or file hash scan to populate your local vault.'
                  : 'Try switching the severity filter or clearing the search query.'}
              </p>
              {alerts.length === 0 && (
                <button
                  type="button"
                  onClick={onNavigateScan}
                  className="mt-4 px-4 py-2 text-xs font-medium rounded-lg bg-slate-900 text-white dark:bg-blue-600"
                >
                  Open Threat Scanner
                </button>
              )}
            </div>
          ) : (
            <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {filteredAlerts.map((alert) => {
                const when = new Date(alert.createdAt).toLocaleDateString(undefined, {
                  month: 'short',
                  day: 'numeric',
                });
                return (
                  <button
                    key={alert.id}
                    type="button"
                    onClick={() => onSelectAlert(alert)}
                    className="w-full px-4 sm:px-5 py-4 text-left hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors flex items-center justify-between gap-4 min-h-[68px]"
                  >
                    <div className="min-w-0 space-y-1">
                      <p className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                        {alert.analysis.summaryTitle}
                      </p>
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400">
                        <span>{alert.analysis.category}</span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono tabular-nums">{when}</span>
                        <span aria-hidden="true">·</span>
                        <span>{alert.status === 'resolved' ? 'Resolved' : 'Open'}</span>
                        {alert.redactedCount > 0 && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono tabular-nums">
                              {alert.redactedCount} PII scrubbed
                            </span>
                          </>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center gap-3 shrink-0">
                      <RiskIndicator
                        score={alert.analysis.riskScore}
                        verdict={alert.analysis.verdict}
                        compact
                      />
                      <ChevronRight className="w-4 h-4 text-slate-400 hidden sm:block" aria-hidden="true" />
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </section>

        {/* Category breakdown panel */}
        <aside className="xl:col-span-4 bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-5">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Findings by Category
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Distribution of saved triage records.
            </p>
          </div>

          <div className="space-y-4">
            {categoryCounts.map((item) => {
              const pct = Math.round((item.count / maxCategoryCount) * 100);
              return (
                <div key={item.name} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-slate-700 dark:text-slate-300 font-medium">
                      {item.name}
                    </span>
                    <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {item.count}
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                    <div
                      className="h-full bg-blue-600 dark:bg-blue-500 transition-all duration-300"
                      style={{ width: `${item.count > 0 ? Math.max(8, pct) : 0}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            <p className="font-medium text-slate-900 dark:text-slate-200">
              Privacy Guarantee
            </p>
            <p>
              Emails, phone numbers, Luhn-valid payment cards, SSNs, IPv4 addresses, and API tokens are redacted locally before contacting the Gemini threat analyzer. File bytes are hashed in-browser and never uploaded.
            </p>
          </div>
        </aside>
      </div>
    </div>
  );
}
