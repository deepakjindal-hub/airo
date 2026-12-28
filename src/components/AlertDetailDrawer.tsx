import {
  X,
  CheckCircle2,
  Trash2,
  AlertTriangle,
  Info,
  ShieldAlert,
  Lock,
  FileCode2,
} from 'lucide-react';
import type { ThreatAlertRecord } from '../types/security';
import { formatBytes } from '../lib/cryptoHash';
import { RiskIndicator, getRiskTone } from './RiskBadge';

interface AlertDetailDrawerProps {
  alert: ThreatAlertRecord | null;
  onClose: () => void;
  onToggleResolved: (id: string) => void;
  onDelete: (id: string) => void;
}

export function AlertDetailDrawer({
  alert,
  onClose,
  onToggleResolved,
  onDelete,
}: AlertDetailDrawerProps) {
  if (!alert) return null;

  const tone = getRiskTone(alert.analysis.riskScore);
  const formattedDate = new Date(alert.createdAt).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/45 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="alert-drawer-title"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl h-full bg-white dark:bg-[#111821] border-l border-slate-200 dark:border-slate-800 flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 px-6 py-5 border-b border-slate-200 dark:border-slate-800">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span>{alert.analysis.category}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">{formattedDate}</span>
              <span aria-hidden="true">·</span>
              <span>{alert.status === 'resolved' ? 'Resolved' : 'Open'}</span>
              {alert.isSample && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>Sample record</span>
                </>
              )}
            </div>
            <h2
              id="alert-drawer-title"
              className="mt-1.5 text-lg font-semibold text-slate-900 dark:text-slate-100 leading-snug"
            >
              {alert.analysis.summaryTitle}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close alert details"
            className="min-h-[40px] min-w-[40px] flex items-center justify-center rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Scrollable body */}
        <div className="flex-1 overflow-y-auto px-6 py-6 space-y-7">
          {/* Score meter */}
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-4">
              <RiskIndicator score={alert.analysis.riskScore} verdict={alert.analysis.verdict} />
              <span className="text-xs text-slate-500 dark:text-slate-400">
                Confidence: <span className="font-medium text-slate-700 dark:text-slate-300">{alert.analysis.confidence}</span>
              </span>
            </div>
            <div className="h-2 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
              <div
                className={`h-full transition-all duration-300 ${tone.bar}`}
                style={{ width: `${alert.analysis.riskScore}%` }}
              />
            </div>
            <p className="text-sm leading-relaxed text-slate-700 dark:text-slate-300">
              {alert.analysis.explanation}
            </p>
          </div>

          {/* File metadata if hash scan */}
          {alert.fileMeta && (
            <section className="pt-5 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
                <FileCode2 className="w-4 h-4 text-slate-500" aria-hidden="true" />
                <span>Local File Fingerprint</span>
              </div>
              <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2 text-xs">
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">File Name</dt>
                  <dd className="font-mono text-slate-800 dark:text-slate-200 truncate">{alert.fileMeta.fileName}</dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Size / Entropy</dt>
                  <dd className="font-mono tabular-nums text-slate-800 dark:text-slate-200">
                    {formatBytes(alert.fileMeta.sizeBytes)} · {alert.fileMeta.entropy} bits/byte
                  </dd>
                </div>
                <div className="sm:col-span-2">
                  <dt className="text-slate-500 dark:text-slate-400">SHA-256 Digest</dt>
                  <dd className="font-mono text-slate-800 dark:text-slate-200 break-all mt-0.5">
                    {alert.fileMeta.sha256}
                  </dd>
                </div>
              </dl>
            </section>
          )}

          {/* Indicators */}
          <section className="pt-5 border-t border-slate-200 dark:border-slate-800 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Detected Indicators
            </h3>
            {alert.analysis.indicators.length === 0 ? (
              <p className="text-sm text-slate-500 dark:text-slate-400">No suspicious indicators flagged.</p>
            ) : (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {alert.analysis.indicators.map((ind, idx) => {
                  const Icon =
                    ind.severity === 'danger'
                      ? ShieldAlert
                      : ind.severity === 'warning'
                      ? AlertTriangle
                      : Info;
                  const iconColor =
                    ind.severity === 'danger'
                      ? 'text-red-600 dark:text-red-400'
                      : ind.severity === 'warning'
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-blue-600 dark:text-blue-400';
                  return (
                    <li key={idx} className="py-3 first:pt-0 last:pb-0 flex items-start gap-3">
                      <Icon className={`w-4 h-4 mt-0.5 shrink-0 ${iconColor}`} aria-hidden="true" />
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                          {ind.label}
                        </p>
                        <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5 leading-relaxed">
                          {ind.detail}
                        </p>
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>

          {/* Recommended actions */}
          <section className="pt-5 border-t border-slate-200 dark:border-slate-800 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Recommended Actions
            </h3>
            <ol className="space-y-2">
              {alert.analysis.recommendedActions.map((action, idx) => (
                <li
                  key={idx}
                  className="flex items-start gap-3 text-sm text-slate-700 dark:text-slate-300 leading-relaxed"
                >
                  <span className="font-mono tabular-nums text-xs text-slate-400 dark:text-slate-500 mt-1 shrink-0 w-4">
                    {idx + 1}.
                  </span>
                  <span>{action}</span>
                </li>
              ))}
            </ol>
          </section>

          {/* Redacted Payload */}
          <section className="pt-5 border-t border-slate-200 dark:border-slate-800 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-sm font-semibold text-slate-900 dark:text-slate-100">
                <Lock className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
                <span>Redacted Payload Analyzed</span>
              </div>
              <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                {alert.redactedCount} redacted
              </span>
            </div>
            <pre className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#0B0F14] border border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-700 dark:text-slate-300 whitespace-pre-wrap break-words leading-relaxed">
              {alert.redactedPreview || 'No text content stored.'}
            </pre>
          </section>
        </div>

        {/* Footer actions */}
        <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3 bg-slate-50/70 dark:bg-[#0D131B]">
          <button
            type="button"
            onClick={() => onDelete(alert.id)}
            className="inline-flex items-center gap-2 px-3 py-2 min-h-[40px] rounded-lg text-xs font-medium text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors whitespace-nowrap shrink-0"
          >
            <Trash2 className="w-4 h-4" />
            <span>Delete</span>
          </button>
          <button
            type="button"
            onClick={() => onToggleResolved(alert.id)}
            className="inline-flex items-center gap-2 px-4 py-2 min-h-[40px] rounded-lg text-xs font-medium bg-slate-900 text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0"
          >
            <CheckCircle2 className="w-4 h-4" />
            <span>{alert.status === 'resolved' ? 'Reopen Alert' : 'Mark Resolved'}</span>
          </button>
        </div>
      </div>
    </div>
  );
}
