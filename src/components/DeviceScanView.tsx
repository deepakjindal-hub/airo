import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Smartphone,
  Laptop,
  Play,
  Loader2,
  RefreshCw,
  FolderOpen,
  FileUp,
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
  Info,
  ExternalLink,
  CheckSquare,
  Square,
  X,
} from 'lucide-react';
import type {
  BrowserDiagnostic,
  DeviceScanPlatform,
  LatestThreatBriefing,
  LocalFileCheck,
  ThreatAlertRecord,
  ThreatAnalysis,
} from '../types/security';
import {
  DESKTOP_EXPOSURE_QUESTIONS,
  MOBILE_EXPOSURE_QUESTIONS,
  detectCurrentEnvironment,
  runRealBrowserDiagnostics,
  scanLocalFilesBatch,
} from '../lib/deviceDiagnostics';
import { formatBytes } from '../lib/cryptoHash';
import { RiskIndicator, getRiskTone } from './RiskBadge';

interface DeviceScanViewProps {
  onAlertSaved: (record: ThreatAlertRecord) => void;
}

function isSafeHttpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

/**
 * Renders plain text with lightweight **bold** emphasis safely as React nodes.
 * Zero dangerouslySetInnerHTML / raw HTML injection.
 */
function renderInlineBold(text: string) {
  const parts = text.split(/(\*\*[^*]+\*\*)/g);
  return parts.map((part, idx) => {
    if (part.startsWith('**') && part.endsWith('**') && part.length > 4) {
      return (
        <strong key={idx} className="font-semibold text-slate-900 dark:text-slate-100">
          {part.slice(2, -2)}
        </strong>
      );
    }
    return <span key={idx}>{part}</span>;
  });
}

function SafeBriefingBody({ markdown }: { markdown: string }) {
  const lines = markdown.split('\n').map((l) => l.trim()).filter(Boolean);
  return (
    <div className="space-y-2.5 text-xs leading-relaxed text-slate-700 dark:text-slate-300">
      {lines.map((line, idx) => {
        if (line.startsWith('### ') || line.startsWith('## ') || line.startsWith('# ')) {
          const clean = line.replace(/^#{1,3}\s+/, '');
          return (
            <h4
              key={idx}
              className="text-sm font-semibold text-slate-900 dark:text-slate-100 pt-1.5"
            >
              {renderInlineBold(clean)}
            </h4>
          );
        }
        if (/^[-*•]\s+/.test(line)) {
          const clean = line.replace(/^[-*•]\s+/, '');
          return (
            <div key={idx} className="flex items-start gap-2.5">
              <span
                aria-hidden="true"
                className="w-1.5 h-1.5 rounded-full bg-blue-600 dark:bg-blue-400 mt-1.5 shrink-0"
              />
              <span>{renderInlineBold(clean)}</span>
            </div>
          );
        }
        return <p key={idx}>{renderInlineBold(line)}</p>;
      })}
    </div>
  );
}

const OS_OPTIONS: Record<DeviceScanPlatform, string[]> = {
  mobile: ['iOS & Android', 'iOS / iPadOS', 'Android'],
  desktop: ['Windows, macOS & Linux', 'Windows 11 / 10', 'macOS', 'Linux'],
};

export function DeviceScanView({ onAlertSaved }: DeviceScanViewProps) {
  const detected = useMemo(() => detectCurrentEnvironment(), []);
  const [platform, setPlatform] = useState<DeviceScanPlatform>(detected.platform);
  const [osHint, setOsHint] = useState<string>(OS_OPTIONS[detected.platform][0]);

  const [diagnostics, setDiagnostics] = useState<BrowserDiagnostic[]>([]);
  const [fileChecks, setFileChecks] = useState<LocalFileCheck[]>([]);
  const [hashingBatch, setHashingBatch] = useState(false);

  const [confirmedControls, setConfirmedControls] = useState<Record<string, boolean>>({});
  const [briefing, setBriefing] = useState<LatestThreatBriefing | null>(null);
  const [loadingBriefing, setLoadingBriefing] = useState(false);
  const [briefingError, setBriefingError] = useState<string | null>(null);

  const [scanning, setScanning] = useState(false);
  const [scanStage, setScanStage] = useState<string>('');
  const [scanProgress, setScanProgress] = useState<number>(0);
  const [scanError, setScanError] = useState<string | null>(null);
  const [report, setReport] = useState<ThreatAlertRecord | null>(null);

  const filesInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);

  const questions =
    platform === 'mobile' ? MOBILE_EXPOSURE_QUESTIONS : DESKTOP_EXPOSURE_QUESTIONS;

  useEffect(() => {
    setOsHint(OS_OPTIONS[platform][0]);
  }, [platform]);

  useEffect(() => {
    let active = true;
    runRealBrowserDiagnostics().then((res) => {
      if (active) setDiagnostics(res);
    });
    return () => {
      active = false;
    };
  }, []);

  const flaggedFilesCount = useMemo(
    () => fileChecks.filter((f) => f.severity !== 'ok').length,
    [fileChecks]
  );

  const handleToggleControl = (id: string) => {
    setConfirmedControls((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleBatchFiles = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    setHashingBatch(true);
    setScanError(null);
    try {
      const checked = await scanLocalFilesBatch(files);
      setFileChecks((prev) => {
        const merged = new Map<string, LocalFileCheck>();
        for (const item of prev) merged.set(`${item.fileName}:${item.sha256}`, item);
        for (const item of checked) merged.set(`${item.fileName}:${item.sha256}`, item);
        return Array.from(merged.values()).slice(0, 40);
      });
    } catch {
      setScanError('Could not read selected files locally.');
    } finally {
      setHashingBatch(false);
    }
  };

  const fetchLatestThreats = async (
    targetPlatform = platform,
    targetOs = osHint
  ): Promise<LatestThreatBriefing | null> => {
    setLoadingBriefing(true);
    setBriefingError(null);
    try {
      const res = await fetch('/api/latest-threats', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          platform: targetPlatform,
          osHint: targetOs,
        }),
      });
      const data = (await res.json()) as {
        briefing?: LatestThreatBriefing;
        error?: string;
      };
      if (!res.ok || !data.briefing) {
        throw new Error(data.error || 'Could not fetch latest threat intelligence.');
      }
      setBriefing(data.briefing);
      return data.briefing;
    } catch (err) {
      setBriefingError(
        err instanceof Error ? err.message : 'Unable to reach threat intelligence service.'
      );
      return null;
    } finally {
      setLoadingBriefing(false);
    }
  };

  const runFullDeviceScan = async () => {
    setScanError(null);
    setScanning(true);
    setScanProgress(15);
    setScanStage('Running live browser & sandbox diagnostics...');

    try {
      const liveDiag = await runRealBrowserDiagnostics();
      setDiagnostics(liveDiag);

      setScanProgress(40);
      setScanStage(`Fetching latest ${platform === 'mobile' ? 'mobile' : 'desktop & laptop'} threats...`);
      let activeBriefing = briefing;
      if (!activeBriefing || activeBriefing.platform !== platform || activeBriefing.osHint !== osHint) {
        activeBriefing = await fetchLatestThreats(platform, osHint);
      }

      setScanProgress(72);
      setScanStage('Synthesizing full risk report with Gemini...');
      const unverifiedControls = questions
        .filter((q) => !confirmedControls[q.id])
        .map((q) => q.label);

      const response = await fetch('/api/device-scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          platform,
          osHint,
          diagnostics: liveDiag.map((d) => ({
            label: d.label,
            value: d.value,
            status: d.status,
            detail: d.detail,
          })),
          unverifiedControls,
          fileChecks: fileChecks.map((f) => ({
            fileName: f.fileName,
            sizeBytes: f.sizeBytes,
            entropy: f.entropy,
            severity: f.severity,
            riskFlags: f.riskFlags,
          })),
          latestThreatsContext: activeBriefing?.contentMarkdown || '',
        }),
      });

      const payload = (await response.json()) as {
        analysis?: ThreatAnalysis;
        error?: string;
      };

      if (!response.ok || !payload.analysis) {
        throw new Error(payload.error || 'Full device scan failed.');
      }

      const record: ThreatAlertRecord = {
        id: `device-${platform}-${Date.now()}`,
        createdAt: new Date().toISOString(),
        sourceMode: platform === 'mobile' ? 'device_mobile' : 'device_desktop',
        redactedPreview: `Full ${
          platform === 'mobile' ? 'Mobile' : 'Desktop / Laptop'
        } Scan (${osHint}) · ${liveDiag.length} browser checks · ${fileChecks.length} local files hashed · ${
          unverifiedControls.length
        } unverified OS controls`,
        redactedCount: 0,
        status: payload.analysis.riskScore >= 35 ? 'open' : 'resolved',
        analysis: payload.analysis,
      };

      setScanProgress(100);
      setScanStage('Scan complete — report saved to local vault.');
      setReport(record);
      onAlertSaved(record);
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Unable to complete device scan.');
      setScanProgress(0);
      setScanStage('');
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="space-y-8">
      {/* Header & Platform Selector */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Full Device Scan
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Live environment diagnostics, on-device batch file hashing, and real-time grounded threats for mobile or desktop.
          </p>
        </div>

        <div className="inline-flex items-center gap-1 p-1 rounded-lg bg-slate-200/70 dark:bg-slate-800/80 self-start md:self-auto">
          <button
            type="button"
            onClick={() => {
              setPlatform('mobile');
              setReport(null);
            }}
            className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              platform === 'mobile'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Smartphone className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Full Mobile Scan</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setPlatform('desktop');
              setReport(null);
            }}
            className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              platform === 'desktop'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Laptop className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Desktop / Laptop Scan</span>
          </button>
        </div>
      </div>

      {/* Scan Control Bar */}
      <div className="bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-3">
            <div className="space-y-1">
              <label
                htmlFor="os-target-select"
                className="block text-xs font-medium text-slate-500 dark:text-slate-400"
              >
                Target Operating System
              </label>
              <select
                id="os-target-select"
                value={osHint}
                onChange={(e) => setOsHint(e.target.value)}
                className="px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#0B0F14] border border-slate-200 dark:border-slate-800 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500/40"
              >
                {OS_OPTIONS[platform].map((opt) => (
                  <option key={opt} value={opt}>
                    {opt}
                  </option>
                ))}
              </select>
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400 sm:pt-5">
              Detected locally: <span className="text-slate-800 dark:text-slate-200 font-medium">{detected.osName}</span> · {detected.browserName}
            </div>
          </div>

          <button
            type="button"
            onClick={runFullDeviceScan}
            disabled={scanning}
            className="inline-flex items-center justify-center gap-2 px-5 py-2.5 min-h-[44px] rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 disabled:opacity-60 text-sm font-medium transition-colors whitespace-nowrap shrink-0"
          >
            {scanning ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>Scanning...</span>
              </>
            ) : (
              <>
                <Play className="w-4 h-4" />
                <span>
                  Start Full {platform === 'mobile' ? 'Mobile' : 'Desktop'} Scan
                </span>
              </>
            )}
          </button>
        </div>

        {(scanning || scanProgress > 0) && (
          <div className="space-y-1.5 pt-2">
            <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400">
              <span>{scanStage || 'Ready'}</span>
              <span className="font-mono tabular-nums">{scanProgress}%</span>
            </div>
            <div className="h-1.5 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
              <div
                className="h-full bg-blue-600 dark:bg-blue-500 transition-all duration-300"
                style={{ width: `${scanProgress}%` }}
              />
            </div>
          </div>
        )}

        {scanError && (
          <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/60 flex items-start gap-2.5 text-xs text-red-700 dark:text-red-300">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{scanError}</span>
          </div>
        )}

        <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
          Note: Web browsers isolate apps from hidden OS kernel processes. Airo inspects real browser security APIs, locally selected files/folders (SHA-256 &amp; entropy on-device), OS hygiene controls, and live web-grounded threat advisories.
        </p>
      </div>

      {/* Main Two-Column Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: Diagnostics, Local File Batch Scan, OS Exposure Checks */}
        <div className="xl:col-span-7 space-y-6">
          {/* 1. Completed Scan Report Card (shown prominently after running scan) */}
          {report && (
            <section className="bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    {report.sourceMode === 'device_mobile' ? 'Mobile Audit' : 'Desktop / Laptop Audit'} · Saved to Vault
                  </div>
                  <h2 className="mt-1 text-lg font-semibold text-slate-900 dark:text-slate-100">
                    {report.analysis.summaryTitle}
                  </h2>
                </div>
                <RiskIndicator
                  score={report.analysis.riskScore}
                  verdict={report.analysis.verdict}
                />
              </div>

              <div className="h-2 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                <div
                  className={`h-full transition-all duration-300 ${getRiskTone(report.analysis.riskScore).bar}`}
                  style={{ width: `${report.analysis.riskScore}%` }}
                />
              </div>

              <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                {report.analysis.explanation}
              </p>

              {report.analysis.indicators.length > 0 && (
                <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
                  <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    Audit Findings ({report.analysis.indicators.length})
                  </h3>
                  <ul className="space-y-2">
                    {report.analysis.indicators.map((ind, idx) => (
                      <li key={idx} className="text-xs leading-relaxed flex items-start gap-2.5">
                        {ind.severity === 'danger' ? (
                          <ShieldAlert className="w-3.5 h-3.5 text-red-600 dark:text-red-400 mt-0.5 shrink-0" />
                        ) : ind.severity === 'warning' ? (
                          <AlertTriangle className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 mt-0.5 shrink-0" />
                        ) : (
                          <Info className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400 mt-0.5 shrink-0" />
                        )}
                        <div>
                          <span className="font-medium text-slate-900 dark:text-slate-100">
                            {ind.label}
                          </span>{' '}
                          <span className="text-slate-600 dark:text-slate-400">
                            — {ind.detail}
                          </span>
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {report.analysis.recommendedActions.length > 0 && (
                <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2">
                  <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    Immediate Hardening Actions
                  </h3>
                  <ul className="space-y-2">
                    {report.analysis.recommendedActions.map((act, idx) => (
                      <li
                        key={idx}
                        className="flex items-start gap-2 text-xs text-slate-700 dark:text-slate-300 leading-relaxed"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 mt-0.5 shrink-0" />
                        <span>{act}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </section>
          )}

          {/* 2. Local File / Downloads Batch Scanner */}
          <section className="bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Local {platform === 'mobile' ? 'Downloads / Media' : 'Folder / Files'} Hash Scan
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  Checks SHA-256, entropy, double extensions, and MIME mismatches on-device (up to 40 files).
                </p>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <input
                  ref={filesInputRef}
                  type="file"
                  multiple
                  className="hidden"
                  onChange={(e) => handleBatchFiles(e.target.files)}
                />
                <button
                  type="button"
                  onClick={() => filesInputRef.current?.click()}
                  className="inline-flex items-center gap-1.5 px-3 py-2 min-h-[38px] rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                >
                  <FileUp className="w-3.5 h-3.5" />
                  <span>Select Files</span>
                </button>

                {platform === 'desktop' && (
                  <>
                    <input
                      ref={folderInputRef}
                      type="file"
                      multiple
                      webkitdirectory=""
                      className="hidden"
                      onChange={(e) => handleBatchFiles(e.target.files)}
                    />
                    <button
                      type="button"
                      onClick={() => folderInputRef.current?.click()}
                      className="inline-flex items-center gap-1.5 px-3 py-2 min-h-[38px] rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                    >
                      <FolderOpen className="w-3.5 h-3.5" />
                      <span>Scan Folder</span>
                    </button>
                  </>
                )}
              </div>
            </div>

            {hashingBatch && (
              <div className="flex items-center gap-2 text-xs text-blue-600 dark:text-blue-400">
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                <span>Fingerprinting files locally via Web Crypto...</span>
              </div>
            )}

            {fileChecks.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-slate-400 py-3">
                No files queued yet. Optional — select suspicious downloads, installers, PDFs, or APKs to include their local fingerprints in the scan.
              </p>
            ) : (
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                  <span className="font-mono tabular-nums">
                    {fileChecks.length} scanned · {flaggedFilesCount} flagged
                  </span>
                  <button
                    type="button"
                    onClick={() => setFileChecks([])}
                    className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100"
                  >
                    <X className="w-3.5 h-3.5" />
                    <span>Clear</span>
                  </button>
                </div>
                <ul className="divide-y divide-slate-100 dark:divide-slate-800/80 max-h-64 overflow-y-auto border border-slate-200 dark:border-slate-800 rounded-lg">
                  {fileChecks.map((f, idx) => (
                    <li key={`${f.sha256}-${idx}`} className="px-3.5 py-2.5 text-xs space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-medium text-slate-900 dark:text-slate-100 truncate">
                          {f.fileName}
                        </span>
                        <span
                          className={`shrink-0 font-medium ${
                            f.severity === 'danger'
                              ? 'text-red-600 dark:text-red-400'
                              : f.severity === 'warning'
                              ? 'text-amber-600 dark:text-amber-400'
                              : 'text-emerald-600 dark:text-emerald-400'
                          }`}
                        >
                          {f.severity === 'danger'
                            ? 'High risk'
                            : f.severity === 'warning'
                            ? 'Review'
                            : 'Clean heuristics'}
                        </span>
                      </div>
                      <p className="font-mono tabular-nums text-[11px] text-slate-500 dark:text-slate-400">
                        {formatBytes(f.sizeBytes)} · Entropy {f.entropy} · {f.sha256.slice(0, 14)}…
                      </p>
                      {f.riskFlags.length > 0 && (
                        <p className="text-[11px] text-amber-700 dark:text-amber-400">
                          {f.riskFlags.join(' · ')}
                        </p>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>

          {/* 3. Platform-Specific Exposure Controls */}
          <section className="bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="p-5 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {platform === 'mobile' ? 'Mobile OS' : 'Desktop / Laptop OS'} Security Confirmation
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Check the protections currently active on this device so the audit highlights real gaps.
              </p>
            </div>
            <ul className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {questions.map((q) => {
                const checked = Boolean(confirmedControls[q.id]);
                return (
                  <li key={q.id}>
                    <button
                      type="button"
                      onClick={() => handleToggleControl(q.id)}
                      className="w-full px-5 py-3.5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors flex items-start gap-3"
                    >
                      {checked ? (
                        <CheckSquare className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0 mt-0.5" />
                      ) : (
                        <Square className="w-4 h-4 text-slate-400 dark:text-slate-600 shrink-0 mt-0.5" />
                      )}
                      <div>
                        <p className="text-xs font-medium text-slate-900 dark:text-slate-100">
                          {q.label}
                        </p>
                        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 leading-relaxed">
                          {q.description}
                        </p>
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          </section>
        </div>

        {/* Right: Live Browser Diagnostics + Grounded Latest Threats Feed */}
        <div className="xl:col-span-5 space-y-6">
          {/* Real-time Grounded Latest Threats */}
          <section className="bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Latest Threats ({osHint})
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  Live threat intelligence grounded with Google Search.
                </p>
              </div>
              <button
                type="button"
                onClick={() => fetchLatestThreats(platform, osHint)}
                disabled={loadingBriefing}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 min-h-[36px] rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0"
              >
                {loadingBriefing ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <RefreshCw className="w-3.5 h-3.5" />
                )}
                <span>{briefing ? 'Refresh' : 'Fetch Threats'}</span>
              </button>
            </div>

            {briefingError && (
              <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/60 flex items-start gap-2 text-xs text-red-700 dark:text-red-300">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{briefingError}</span>
              </div>
            )}

            {!briefing && !loadingBriefing && !briefingError && (
              <p className="text-xs text-slate-500 dark:text-slate-400 py-4 leading-relaxed">
                Click <span className="font-medium text-slate-800 dark:text-slate-200">Fetch Threats</span> or run a full scan to retrieve current actively exploited vulnerabilities, malware campaigns, and recommended patches for {osHint}.
              </p>
            )}

            {loadingBriefing && !briefing && (
              <div className="py-8 flex items-center justify-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                <Loader2 className="w-4 h-4 animate-spin text-blue-600" />
                <span>Checking current threat advisories...</span>
              </div>
            )}

            {briefing && (
              <div className="space-y-4">
                <p className="text-[11px] font-mono tabular-nums text-slate-400 dark:text-slate-500">
                  Updated {new Date(briefing.fetchedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                </p>

                <SafeBriefingBody markdown={briefing.contentMarkdown} />

                {briefing.citations.length > 0 && (
                  <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-1.5">
                    <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                      Grounded Sources
                    </p>
                    <ul className="space-y-1">
                      {briefing.citations
                        .filter((c) => isSafeHttpUrl(c.url))
                        .map((cite, idx) => (
                          <li key={idx}>
                            <a
                              href={cite.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1.5 text-xs text-blue-700 dark:text-blue-400 hover:underline break-all"
                            >
                              <ExternalLink className="w-3 h-3 shrink-0" />
                              <span className="truncate max-w-[320px]">{cite.title}</span>
                            </a>
                          </li>
                        ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Live Browser Security Diagnostics */}
          <section className="bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="p-5 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Live Browser Diagnostics
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Read directly from this browser environment.
              </p>
            </div>
            <ul className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {diagnostics.map((d) => (
                <li key={d.id} className="px-5 py-3.5 space-y-0.5">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-medium text-slate-800 dark:text-slate-200">
                      {d.label}
                    </span>
                    <span
                      className={`font-mono text-[11px] shrink-0 ${
                        d.status === 'ok'
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : d.status === 'risk'
                          ? 'text-red-600 dark:text-red-400'
                          : d.status === 'warning'
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-slate-500 dark:text-slate-400'
                      }`}
                    >
                      {d.value}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                    {d.detail}
                  </p>
                </li>
              ))}
            </ul>
          </section>
        </div>
      </div>
    </div>
  );
}
