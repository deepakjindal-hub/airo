import { useRef } from 'react';
import { Download, Upload, Trash2, Lock } from 'lucide-react';
import type { RedactionRuleConfig, ThreatAlertRecord } from '../types/security';

interface VaultPrivacyViewProps {
  alerts: ThreatAlertRecord[];
  rules: RedactionRuleConfig;
  proActive: boolean;
  onUpgradeClick: () => void;
  onUpdateRules: (next: RedactionRuleConfig) => void;
  onImportAlerts: (records: ThreatAlertRecord[]) => void;
  onClearVault: () => void;
}

const RULE_DESCRIPTIONS: Array<{
  key: keyof RedactionRuleConfig;
  label: string;
  example: string;
}> = [
  { key: 'email', label: 'Email Addresses', example: 'user@domain.com → [EMAIL_1]' },
  { key: 'phone', label: 'Phone Numbers', example: '(415) 555-0192 → [PHONE_1]' },
  { key: 'creditCard', label: 'Payment Cards (Luhn-checked)', example: '4111-xxxx-1111 → [CARD_1]' },
  { key: 'ssn', label: 'SSN / Tax Identifiers', example: '123-45-6789 → [SSN_1]' },
  { key: 'secrets', label: 'API Keys, JWTs & Bearer Tokens', example: 'sk-proj-xxxx → [SECRET_1]' },
  { key: 'ipv4', label: 'IPv4 Addresses', example: '198.51.100.23 → [IP_1]' },
  { key: 'cryptoWallet', label: 'Crypto Wallet Addresses', example: '0x... / bc1... → [WALLET_1]' },
];

export function VaultPrivacyView({
  alerts,
  rules,
  proActive,
  onUpgradeClick,
  onUpdateRules,
  onImportAlerts,
  onClearVault,
}: VaultPrivacyViewProps) {
  const importRef = useRef<HTMLInputElement>(null);

  const handleExport = () => {
    const payload = JSON.stringify(
      {
        exportedAt: new Date().toISOString(),
        schemaVersion: 1,
        alerts,
      },
      null,
      2
    );
    const blob = new Blob([payload], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `sentinelai-vault-${new Date().toISOString().slice(0, 10)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const handleImportFile = async (file: File | undefined) => {
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as { alerts?: ThreatAlertRecord[] };
      if (Array.isArray(parsed.alerts)) {
        const valid = parsed.alerts.filter(
          (item) => item && typeof item.id === 'string' && item.analysis && typeof item.analysis.riskScore === 'number'
        );
        onImportAlerts(valid);
      }
    } catch {
      // Ignore malformed import files quietly
    }
  };

  return (
    <div className="space-y-8 max-w-4xl">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Privacy & Local Vault
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Configure on-device PII redaction rules and manage your local threat history.
        </p>
      </div>

      {/* PII Rules */}
      <section className="bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2.5">
          <Lock className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Client-Side Redaction Rules
          </h2>
        </div>

        <ul className="divide-y divide-slate-100 dark:divide-slate-800/80">
          {RULE_DESCRIPTIONS.map((item) => (
            <li
              key={item.key}
              className="px-5 py-3.5 flex items-center justify-between gap-4"
            >
              <div>
                <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                  {item.label}
                </p>
                <p className="text-xs font-mono text-slate-500 dark:text-slate-400 mt-0.5">
                  {item.example}
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={rules[item.key]}
                aria-label={`Toggle ${item.label} redaction`}
                onClick={() =>
                  onUpdateRules({ ...rules, [item.key]: !rules[item.key] })
                }
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors ${
                  rules[item.key]
                    ? 'bg-blue-600'
                    : 'bg-slate-300 dark:bg-slate-700'
                }`}
              >
                <span
                  className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow-xs transition-transform ${
                    rules[item.key] ? 'translate-x-5' : 'translate-x-0'
                  }`}
                />
              </button>
            </li>
          ))}
        </ul>
      </section>

      {/* Google Ads Status (tied strictly to Free vs Pro plan) */}
      <section className="bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Google Ads
          </h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            {proActive
              ? 'Ad-free experience is active on your 1-Year Pro subscription.'
              : 'Included in the Free version across desktop (728×90) and mobile (320×100). Upgrade to remove ads.'}
          </p>
        </div>
        {proActive ? (
          <span className="text-xs font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap shrink-0">
            Ads Disabled · Pro
          </span>
        ) : (
          <button
            type="button"
            onClick={onUpgradeClick}
            className="px-4 py-2 min-h-[40px] rounded-lg bg-slate-900 text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 text-xs font-medium transition-colors whitespace-nowrap shrink-0"
          >
            Remove Ads with 1-Year Pro
          </button>
        )}
      </section>

      {/* Local Storage Management */}
      <section className="bg-white dark:bg-[#111821] border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-5">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Local Threat Database
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Currently storing{' '}
            <span className="font-mono tabular-nums font-medium text-slate-800 dark:text-slate-200">
              {alerts.length}
            </span>{' '}
            alert records inside browser IndexedDB (<span className="font-mono">sentinelai_vault_v1</span>).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={handleExport}
            className="inline-flex items-center gap-2 px-4 py-2 min-h-[42px] rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-4 h-4" />
            <span>Export Vault JSON</span>
          </button>

          <input
            ref={importRef}
            type="file"
            accept="application/json"
            className="hidden"
            onChange={(e) => handleImportFile(e.target.files?.[0])}
          />
          <button
            type="button"
            onClick={() => importRef.current?.click()}
            className="inline-flex items-center gap-2 px-4 py-2 min-h-[42px] rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            <Upload className="w-4 h-4" />
            <span>Import JSON</span>
          </button>

          <button
            type="button"
            onClick={onClearVault}
            className="inline-flex items-center gap-2 px-4 py-2 min-h-[42px] rounded-lg text-xs font-medium text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors whitespace-nowrap shrink-0"
          >
            <Trash2 className="w-4 h-4" />
            <span>Clear Local History</span>
          </button>
        </div>
      </section>
    </div>
  );
}
