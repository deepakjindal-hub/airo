import { useMemo, useRef, useState } from 'react';
import {
  FileUp,
  Image as ImageIcon,
  ShieldAlert,
  Loader2,
  Eye,
  EyeOff,
  Lock,
  CheckCircle2,
  AlertTriangle,
  X,
} from 'lucide-react';
import type {
  FileMetadata,
  RedactionRuleConfig,
  ScanMode,
  ThreatAlertRecord,
  ThreatAnalysis,
} from '../types/security';
import { redactSensitiveData } from '../lib/piiRedactor';
import { analyzeFileLocally, formatBytes } from '../lib/cryptoHash';
import { SAMPLE_PAYLOADS } from '../lib/samplePayloads';
import { RiskIndicator, getRiskTone } from './RiskBadge';

interface ThreatScannerProps {
  rules: RedactionRuleConfig;
  onAlertSaved: (record: ThreatAlertRecord) => void;
}

export function ThreatScanner({ rules, onAlertSaved }: ThreatScannerProps) {
  const [tab, setTab] = useState<'message' | 'file_log'>('message');
  const [rawText, setRawText] = useState('');
  const [showRedactedPreview, setShowRedactedPreview] = useState(true);

  const [imageDataUrl, setImageDataUrl] = useState<string | null>(null);
  const [imageMime, setImageMime] = useState<string | null>(null);
  const [imageName, setImageName] = useState<string | null>(null);

  const [fileMeta, setFileMeta] = useState<FileMetadata | null>(null);
  const [hashingFile, setHashingFile] = useState(false);

  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [latestResult, setLatestResult] = useState<ThreatAlertRecord | null>(null);

  const imageInputRef = useRef<HTMLInputElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const redaction = useMemo(
    () => redactSensitiveData(rawText, rules),
    [rawText, rules]
  );

  const handleImagePick = (file: File | undefined) => {
    if (!file) return;
    if (!file.type.startsWith('image/')) {
      setErrorMsg('Please select a PNG, JPEG, WebP, or GIF screenshot.');
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      setErrorMsg('Screenshot must be 5 MB or smaller.');
      return;
    }
    setErrorMsg(null);
    const reader = new FileReader();
    reader.onload = () => {
      setImageDataUrl(String(reader.result));
      setImageMime(file.type);
      setImageName(file.name);
    };
    reader.readAsDataURL(file);
  };

  const handleLocalFilePick = async (file: File | undefined) => {
    if (!file) return;
    setErrorMsg(null);
    setHashingFile(true);
    try {
      const meta = await analyzeFileLocally(file);
      setFileMeta(meta);
    } catch {
      setErrorMsg('Could not read file locally for SHA-256 hashing.');
    } finally {
      setHashingFile(false);
    }
  };

  const handleLoadSample = (sampleId: string) => {
    const found = SAMPLE_PAYLOADS.find((s) => s.id === sampleId);
    if (!found) return;
    setErrorMsg(null);
    setLatestResult(null);
    setTab(found.mode === 'log' ? 'file_log' : 'message');
    setRawText(found.content);
  };

  const handleAnalyze = async () => {
    setErrorMsg(null);

    const hasText = redaction.redactedText.trim().length > 0;
    const hasImage = tab === 'message' && Boolean(imageDataUrl && imageMime);
    const hasHash = tab === 'file_log' && Boolean(fileMeta);

    if (!hasText && !hasImage && !hasHash) {
      setErrorMsg(
        tab === 'message'
          ? 'Paste a message/URL or attach a screenshot to analyze.'
          : 'Drop a local file to hash or paste a log snippet to analyze.'
      );
      return;
    }

    const mode: ScanMode =
      tab === 'message'
        ? hasImage
          ? 'screenshot'
          : 'message'
        : hasHash && !hasText
        ? 'file_hash'
        : 'log';

    setIsAnalyzing(true);
    try {
      const response = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode,
          redactedText: redaction.redactedText,
          imageBase64: hasImage ? imageDataUrl : undefined,
          imageMimeType: hasImage ? imageMime : undefined,
          fileMeta: hasHash ? fileMeta : undefined,
          redactionSummary: {
            totalRedacted: redaction.totalRedacted,
            counts: redaction.counts,
          },
        }),
      });

      const payload = (await response.json()) as {
        analysis?: ThreatAnalysis;
        error?: string;
      };

      if (!response.ok || !payload.analysis) {
        throw new Error(payload.error || 'Analysis failed. Please try again.');
      }

      const previewText =
        redaction.redactedText.trim() ||
        (hasHash && fileMeta
          ? `${fileMeta.fileName} · SHA-256 ${fileMeta.sha256.slice(0, 16)}… (${fileMeta.entropy} bits/byte)`
          : imageName
          ? `Screenshot uploaded: ${imageName}`
          : '');

      const record: ThreatAlertRecord = {
        id: `scan-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        createdAt: new Date().toISOString(),
        sourceMode: mode,
        redactedPreview: previewText.slice(0, 1500),
        redactedCount: redaction.totalRedacted,
        status: payload.analysis.riskScore >= 35 ? 'open' : 'resolved',
        fileMeta: hasHash && fileMeta ? fileMeta : undefined,
        analysis: payload.analysis,
      };

      onAlertSaved(record);
      setLatestResult(record);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Unable to reach threat analyzer.'
      );
    } finally {
      setIsAnalyzing(false);
    }
  };

  const clearInputs = () => {
    setRawText('');
    setImageDataUrl(null);
    setImageMime(null);
    setImageName(null);
    setFileMeta(null);
    setErrorMsg(null);
    setLatestResult(null);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Threat Scanner
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Sensitive data is redacted locally before calling the Gemini JSON analyzer.
          </p>
        </div>

        {/* Mode Switcher */}
        <div className="inline-flex items-center gap-1 p-1 rounded-lg bg-slate-200/70 dark:bg-slate-800/80 self-start sm:self-auto">
          <button
            type="button"
            onClick={() => {
              setTab('message');
              setErrorMsg(null);
            }}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              tab === 'message'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            Message & Screenshot
          </button>
          <button
            type="button"
            onClick={() => {
              setTab('file_log');
              setErrorMsg(null);
            }}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              tab === 'file_log'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            File Hash & Logs
          </button>
        </div>
      </div>

      {/* Quick samples */}
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="text-slate-500 dark:text-slate-400">Load test sample:</span>
        {SAMPLE_PAYLOADS.map((sample) => (
          <button
            key={sample.id}
            type="button"
            onClick={() => handleLoadSample(sample.id)}
            className="px-2.5 py-1 rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            {sample.label}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: Input + Redaction Preview */}
        <div className="xl:col-span-7 space-y-5">
          <div className="bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-5">
            {tab === 'message' ? (
              <div className="space-y-2">
                <label
                  htmlFor="scan-message-input"
                  className="block text-sm font-medium text-slate-900 dark:text-slate-100"
                >
                  Suspicious SMS, Email, or URL
                </label>
                <textarea
                  id="scan-message-input"
                  rows={6}
                  value={rawText}
                  onChange={(e) => setRawText(e.target.value)}
                  placeholder="Paste the message, email text, or link you received..."
                  className="w-full p-3.5 rounded-lg bg-slate-50 dark:bg-[#0B0F14] border border-slate-200 dark:border-slate-800 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/40 resize-y font-sans leading-relaxed"
                />
              </div>
            ) : (
              <div className="space-y-5">
                {/* Client-side SHA-256 dropzone */}
                <div>
                  <p className="text-sm font-medium text-slate-900 dark:text-slate-100 mb-2">
                    Local File Hash Analyzer (file stays on device)
                  </p>
                  <input
                    ref={fileInputRef}
                    type="file"
                    className="hidden"
                    onChange={(e) => handleLocalFilePick(e.target.files?.[0])}
                  />
                  {!fileMeta ? (
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="w-full py-6 px-4 rounded-lg border border-dashed border-slate-300 dark:border-slate-700 hover:border-blue-500 dark:hover:border-blue-500 bg-slate-50/70 dark:bg-[#0B0F14] transition-colors flex flex-col items-center justify-center gap-1.5 text-center"
                    >
                      {hashingFile ? (
                        <Loader2 className="w-5 h-5 animate-spin text-blue-600" />
                      ) : (
                        <FileUp className="w-5 h-5 text-slate-400" />
                      )}
                      <span className="text-sm font-medium text-slate-800 dark:text-slate-200">
                        {hashingFile
                          ? 'Computing SHA-256 locally...'
                          : 'Select any file to fingerprint locally'}
                      </span>
                      <span className="text-xs text-slate-500 dark:text-slate-400">
                        Only SHA-256 digest, filename, size, and entropy are analyzed
                      </span>
                    </button>
                  ) : (
                    <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F14] space-y-2">
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0">
                          <p className="text-sm font-mono font-medium text-slate-900 dark:text-slate-100 truncate">
                            {fileMeta.fileName}
                          </p>
                          <p className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400 mt-0.5">
                            {formatBytes(fileMeta.sizeBytes)} · {fileMeta.mimeType} · Entropy{' '}
                            {fileMeta.entropy} bits/byte
                          </p>
                        </div>
                        <button
                          type="button"
                          onClick={() => setFileMeta(null)}
                          aria-label="Remove selected file"
                          className="p-1.5 rounded-md text-slate-400 hover:text-slate-800 dark:hover:text-slate-200"
                        >
                          <X className="w-4 h-4" />
                        </button>
                      </div>
                      <p className="text-xs font-mono text-slate-700 dark:text-slate-300 break-all">
                        SHA-256: {fileMeta.sha256}
                      </p>
                    </div>
                  )}
                </div>

                {/* Log input */}
                <div className="space-y-2">
                  <label
                    htmlFor="scan-log-input"
                    className="block text-sm font-medium text-slate-900 dark:text-slate-100"
                  >
                    Security / System Log Snippet (optional)
                  </label>
                  <textarea
                    id="scan-log-input"
                    rows={5}
                    value={rawText}
                    onChange={(e) => setRawText(e.target.value)}
                    placeholder="Paste firewall, SSH, auth, or application logs..."
                    className="w-full p-3.5 rounded-lg bg-slate-50 dark:bg-[#0B0F14] border border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/40 resize-y leading-relaxed"
                  />
                </div>
              </div>
            )}

            {/* Optional Screenshot upload in Message tab */}
            {tab === 'message' && (
              <div>
                <input
                  ref={imageInputRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp,image/gif"
                  className="hidden"
                  onChange={(e) => handleImagePick(e.target.files?.[0])}
                />
                {!imageDataUrl ? (
                  <button
                    type="button"
                    onClick={() => imageInputRef.current?.click()}
                    className="inline-flex items-center gap-2 px-3.5 py-2 min-h-[40px] rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
                  >
                    <ImageIcon className="w-4 h-4 text-slate-500" />
                    <span>Attach Screenshot (PNG / JPG)</span>
                  </button>
                ) : (
                  <div className="flex items-center justify-between gap-3 p-2.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F14]">
                    <div className="flex items-center gap-3 min-w-0">
                      <img
                        src={imageDataUrl}
                        alt="Uploaded screenshot preview"
                        className="w-12 h-12 rounded object-cover border border-slate-200 dark:border-slate-700 shrink-0"
                      />
                      <span className="text-xs font-medium text-slate-700 dark:text-slate-300 truncate">
                        {imageName || 'Screenshot attached'}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setImageDataUrl(null);
                        setImageMime(null);
                        setImageName(null);
                      }}
                      aria-label="Remove screenshot"
                      className="p-2 text-slate-400 hover:text-slate-800 dark:hover:text-slate-200"
                    >
                      <X className="w-4 h-4" />
                    </button>
                  </div>
                )}
              </div>
            )}

            {/* Live PII Redaction Preview */}
            {rawText.trim().length > 0 && (
              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-medium text-slate-800 dark:text-slate-200">
                    <Lock className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                    <span>
                      Client-Side PII Redaction:{' '}
                      <span className="font-mono tabular-nums">
                        {redaction.totalRedacted}
                      </span>{' '}
                      {redaction.totalRedacted === 1 ? 'token scrubbed' : 'tokens scrubbed'}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setShowRedactedPreview((v) => !v)}
                    className="inline-flex items-center gap-1 text-xs text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
                  >
                    {showRedactedPreview ? (
                      <>
                        <EyeOff className="w-3.5 h-3.5" />
                        <span>Hide</span>
                      </>
                    ) : (
                      <>
                        <Eye className="w-3.5 h-3.5" />
                        <span>Inspect</span>
                      </>
                    )}
                  </button>
                </div>

                {showRedactedPreview && (
                  <pre className="p-3 rounded-lg bg-slate-50 dark:bg-[#0B0F14] border border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-700 dark:text-slate-300 whitespace-pre-wrap break-words leading-relaxed">
                    {redaction.redactedText}
                  </pre>
                )}

                {redaction.findings.length > 0 && (
                  <div className="flex flex-wrap gap-x-3 gap-y-1 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                    {redaction.findings.map((f, i) => (
                      <span key={i}>
                        {f.placeholder}: {f.type}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )}

            {errorMsg && (
              <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/60 flex items-start gap-2.5 text-xs text-red-700 dark:text-red-300">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{errorMsg}</span>
              </div>
            )}

            {/* Action bar */}
            <div className="flex items-center justify-between gap-3 pt-1">
              <button
                type="button"
                onClick={clearInputs}
                className="px-3 py-2 min-h-[42px] text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 whitespace-nowrap shrink-0"
              >
                Clear
              </button>
              <button
                type="button"
                onClick={handleAnalyze}
                disabled={isAnalyzing}
                className="inline-flex items-center justify-center gap-2 px-5 py-2.5 min-h-[44px] rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 disabled:opacity-60 text-sm font-medium transition-colors whitespace-nowrap shrink-0"
              >
                {isAnalyzing ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    <span>Analyzing...</span>
                  </>
                ) : (
                  <>
                    <ShieldAlert className="w-4 h-4" />
                    <span>Run Threat Analysis</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </div>

        {/* Right: Structured JSON Verdict Panel */}
        <div className="xl:col-span-5 bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl p-5 min-h-[300px]">
          {!latestResult ? (
            <div className="h-full flex flex-col items-center justify-center text-center py-12 px-4">
              <ShieldAlert className="w-9 h-9 text-slate-300 dark:text-slate-700" />
              <p className="mt-3 text-sm font-medium text-slate-800 dark:text-slate-200">
                Structured Verdict Ready
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 max-w-xs leading-relaxed">
                Run an analysis to receive a calibrated 0–100 risk score, plain-English explanation, indicators, and next steps saved to your local vault.
              </p>
            </div>
          ) : (
            <div className="space-y-5">
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
                  <span>{latestResult.analysis.category}</span>
                  <span>Saved to vault</span>
                </div>
                <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100 leading-snug">
                  {latestResult.analysis.summaryTitle}
                </h2>
                <RiskIndicator
                  score={latestResult.analysis.riskScore}
                  verdict={latestResult.analysis.verdict}
                />
                <div className="h-2 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                  <div
                    className={`h-full transition-all duration-300 ${getRiskTone(latestResult.analysis.riskScore).bar}`}
                    style={{ width: `${latestResult.analysis.riskScore}%` }}
                  />
                </div>
              </div>

              <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                {latestResult.analysis.explanation}
              </p>

              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Indicators ({latestResult.analysis.indicators.length})
                </h3>
                <ul className="space-y-2">
                  {latestResult.analysis.indicators.map((ind, i) => (
                    <li key={i} className="text-xs leading-relaxed">
                      <span className="font-medium text-slate-900 dark:text-slate-100">
                        {ind.label}
                      </span>{' '}
                      <span className="text-slate-500 dark:text-slate-400">
                        — {ind.detail}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
                <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Next Steps
                </h3>
                <ul className="space-y-2">
                  {latestResult.analysis.recommendedActions.map((act, i) => (
                    <li
                      key={i}
                      className="flex items-start gap-2 text-xs text-slate-700 dark:text-slate-300 leading-relaxed"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 mt-0.5 shrink-0" />
                      <span>{act}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
