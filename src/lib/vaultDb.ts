import type { PostureItem, RedactionRuleConfig, ThreatAlertRecord } from '../types/security';
import { DEFAULT_REDACTION_RULES } from './piiRedactor';

const DB_NAME = 'sentinelai_vault_v1';
const DB_VERSION = 1;
const ALERTS_STORE = 'alerts';
const SETTINGS_STORE = 'settings';

export const DEFAULT_POSTURE_CHECKLIST: PostureItem[] = [
  {
    id: 'os-auto-update',
    title: 'Automatic OS & Security Updates',
    description: 'Ensure Desktop (Windows/macOS) and Mobile (iOS/Android) install zero-day patches automatically.',
    category: 'Device',
    platform: 'All',
    weight: 15,
    checked: true,
  },
  {
    id: 'disk-encryption',
    title: 'Full-Disk Encryption Enabled',
    description: 'Verify FileVault, BitLocker, or device storage encryption is active on every endpoint.',
    category: 'Data',
    platform: 'All',
    weight: 15,
    checked: true,
  },
  {
    id: 'hardware-mfa',
    title: 'Passkeys or Authenticator MFA',
    description: 'Replace SMS 2FA codes with FIDO2 passkeys or app-based TOTP on email and banking accounts.',
    category: 'Identity',
    platform: 'All',
    weight: 18,
    checked: false,
  },
  {
    id: 'encrypted-dns',
    title: 'Encrypted DNS (DoH / DoT)',
    description: 'Prevent local network snooping and DNS spoofing on public hotspots.',
    category: 'Network',
    platform: 'All',
    weight: 12,
    checked: false,
  },
  {
    id: 'firewall-active',
    title: 'Host Firewall & Stealth Mode',
    description: 'Block unsolicited inbound connections when connected to untrusted Wi-Fi.',
    category: 'Network',
    platform: 'Desktop',
    weight: 12,
    checked: true,
  },
  {
    id: 'app-permissions',
    title: 'Quarterly Mobile Permission Audit',
    description: 'Revoke unnecessary background location, microphone, SMS, and accessibility permissions.',
    category: 'Device',
    platform: 'Mobile',
    weight: 10,
    checked: false,
  },
  {
    id: 'encrypted-backups',
    title: 'Offline Encrypted Backups (3-2-1)',
    description: 'Maintain an immutable, encrypted backup copy to recover cleanly from ransomware.',
    category: 'Data',
    platform: 'All',
    weight: 10,
    checked: false,
  },
  {
    id: 'browser-isolation',
    title: 'Up-to-Date Browser & Phishing Guard',
    description: 'Enable Enhanced Safe Browsing and disable outdated third-party extensions.',
    category: 'Device',
    platform: 'Desktop',
    weight: 8,
    checked: true,
  },
];

export const INITIAL_SAMPLE_ALERTS: ThreatAlertRecord[] = [
  {
    id: 'sample-sms-01',
    createdAt: new Date(Date.now() - 1000 * 60 * 42).toISOString(),
    sourceMode: 'message',
    redactedPreview:
      'USPS Alert: Package held due to incomplete address. Confirm delivery at https://usps-redelivery-verify.info/track within 12 hours or parcel returns. Reply to [PHONE_1].',
    redactedCount: 1,
    status: 'open',
    isSample: true,
    analysis: {
      riskScore: 91,
      verdict: 'Critical',
      category: 'Phishing / SMS',
      summaryTitle: 'Smishing courier delivery credential trap',
      explanation:
        'This text uses classic postal impersonation combined with an artificial 12-hour deadline to push the recipient toward a lookalike domain (usps-redelivery-verify.info) instead of the official usps.com website. Do not tap the link or share card details.',
      indicators: [
        {
          label: 'Lookalike Domain',
          severity: 'danger',
          detail: 'Uses usps-redelivery-verify.info rather than official usps.com.',
        },
        {
          label: 'Manufactured Urgency',
          severity: 'warning',
          detail: '12-hour expiration window pressures rushed decisions.',
        },
        {
          label: 'Unsolicited Redirect',
          severity: 'warning',
          detail: 'Requests external confirmation without a verifiable tracking code.',
        },
      ],
      recommendedActions: [
        'Delete the SMS without tapping any embedded link.',
        'Check tracking status manually by typing usps.com in your browser.',
        'Forward the message to 7726 (SPAM) to report the sender.',
      ],
      confidence: 'High',
    },
  },
  {
    id: 'sample-log-02',
    createdAt: new Date(Date.now() - 1000 * 60 * 60 * 5).toISOString(),
    sourceMode: 'log',
    redactedPreview:
      'sshd[4421]: Failed password for invalid user admin from [IP_1] port 58214 ssh2 (repeated 48 times in 60s)',
    redactedCount: 1,
    status: 'open',
    isSample: true,
    analysis: {
      riskScore: 64,
      verdict: 'Suspicious',
      category: 'Log Behavior',
      summaryTitle: 'Repeated SSH brute-force attempts detected',
      explanation:
        'A single external source generated 48 failed login attempts against a non-existent admin account in one minute. Automated scanners regularly probe exposed SSH ports, indicating the host should tighten access controls immediately.',
      indicators: [
        {
          label: 'High Failure Velocity',
          severity: 'warning',
          detail: '48 authentication failures within 60 seconds exceeds normal human behavior.',
        },
        {
          label: 'Default Account Probing',
          severity: 'info',
          detail: 'Targets the common "admin" username used in dictionary wordlists.',
        },
      ],
      recommendedActions: [
        'Disable password authentication for SSH and enforce key-based logins.',
        'Install fail2ban or restrict port 22 to a VPN / IP allowlist.',
        'Confirm no subsequent "Accepted" log entries occurred from the same source.',
      ],
      confidence: 'High',
    },
  },
  {
    id: 'sample-file-03',
    createdAt: new Date(Date.now() - 1000 * 60 * 60 * 22).toISOString(),
    sourceMode: 'file_hash',
    redactedPreview: 'Q4-Budget-Summary.pdf · SHA-256 computed locally (6.84 bits/byte)',
    redactedCount: 0,
    status: 'resolved',
    isSample: true,
    fileMeta: {
      fileName: 'Q4-Budget-Summary.pdf',
      sizeBytes: 412890,
      mimeType: 'application/pdf',
      sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      entropy: 6.84,
    },
    analysis: {
      riskScore: 18,
      verdict: 'Low Risk',
      category: 'File / Hash',
      summaryTitle: 'Normal PDF metadata and expected entropy',
      explanation:
        'The file extension matches its reported MIME type (application/pdf) and its Shannon entropy (6.84 bits/byte) falls inside the typical range for compressed PDFs containing embedded fonts and images. Note: local hash triage alone does not replace a live threat-intelligence feed.',
      indicators: [
        {
          label: 'Extension Matches MIME',
          severity: 'info',
          detail: 'No double-extension or executable masquerading observed.',
        },
        {
          label: 'No External Feed Queried',
          severity: 'info',
          detail: 'Hash reputation lookup requires connecting a threat-intel API.',
        },
      ],
      recommendedActions: [
        'Open PDFs from unknown senders inside a sandboxed browser viewer.',
        'Keep PDF reader software patched against script-execution flaws.',
      ],
      confidence: 'Medium',
    },
  },
];

function openVaultDb(): Promise<IDBDatabase | null> {
  return new Promise((resolve) => {
    if (typeof indexedDB === 'undefined') {
      resolve(null);
      return;
    }
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(ALERTS_STORE)) {
        db.createObjectStore(ALERTS_STORE, { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains(SETTINGS_STORE)) {
        db.createObjectStore(SETTINGS_STORE, { keyPath: 'key' });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => resolve(null);
  });
}

export async function loadAlerts(): Promise<ThreatAlertRecord[]> {
  const db = await openVaultDb();
  if (!db) {
    try {
      const raw = localStorage.getItem('sentinelai_alerts');
      return raw ? (JSON.parse(raw) as ThreatAlertRecord[]) : INITIAL_SAMPLE_ALERTS;
    } catch {
      return INITIAL_SAMPLE_ALERTS;
    }
  }

  return new Promise((resolve) => {
    const tx = db.transaction(ALERTS_STORE, 'readonly');
    const req = tx.objectStore(ALERTS_STORE).getAll();
    req.onsuccess = async () => {
      const items = (req.result || []) as ThreatAlertRecord[];
      if (items.length === 0) {
        const seededFlag = await getSetting<boolean>('seeded');
        if (!seededFlag) {
          for (const sample of INITIAL_SAMPLE_ALERTS) {
            await saveAlert(sample);
          }
          await saveSetting('seeded', true);
          resolve(INITIAL_SAMPLE_ALERTS);
          return;
        }
      }
      items.sort(
        (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
      );
      resolve(items);
    };
    req.onerror = () => resolve(INITIAL_SAMPLE_ALERTS);
  });
}

export async function saveAlert(record: ThreatAlertRecord): Promise<void> {
  const db = await openVaultDb();
  if (!db) return;
  return new Promise((resolve, reject) => {
    const tx = db.transaction(ALERTS_STORE, 'readwrite');
    tx.objectStore(ALERTS_STORE).put(record);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function deleteAlert(id: string): Promise<void> {
  const db = await openVaultDb();
  if (!db) return;
  return new Promise((resolve, reject) => {
    const tx = db.transaction(ALERTS_STORE, 'readwrite');
    tx.objectStore(ALERTS_STORE).delete(id);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function clearAllAlerts(): Promise<void> {
  const db = await openVaultDb();
  if (!db) return;
  await saveSetting('seeded', true);
  return new Promise((resolve, reject) => {
    const tx = db.transaction(ALERTS_STORE, 'readwrite');
    tx.objectStore(ALERTS_STORE).clear();
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function getSetting<T>(key: string): Promise<T | null> {
  const db = await openVaultDb();
  if (!db) {
    try {
      const raw = localStorage.getItem(`sentinelai_${key}`);
      return raw ? (JSON.parse(raw) as T) : null;
    } catch {
      return null;
    }
  }
  return new Promise((resolve) => {
    const tx = db.transaction(SETTINGS_STORE, 'readonly');
    const req = tx.objectStore(SETTINGS_STORE).get(key);
    req.onsuccess = () => resolve(req.result ? (req.result.value as T) : null);
    req.onerror = () => resolve(null);
  });
}

export async function saveSetting<T>(key: string, value: T): Promise<void> {
  const db = await openVaultDb();
  if (!db) {
    localStorage.setItem(`sentinelai_${key}`, JSON.stringify(value));
    return;
  }
  return new Promise((resolve, reject) => {
    const tx = db.transaction(SETTINGS_STORE, 'readwrite');
    tx.objectStore(SETTINGS_STORE).put({ key, value });
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function loadPostureChecklist(): Promise<PostureItem[]> {
  const stored = await getSetting<PostureItem[]>('posture_checklist');
  if (stored && Array.isArray(stored) && stored.length > 0) return stored;
  return DEFAULT_POSTURE_CHECKLIST;
}

export async function loadRedactionRules(): Promise<RedactionRuleConfig> {
  const stored = await getSetting<RedactionRuleConfig>('redaction_rules');
  if (stored) return { ...DEFAULT_REDACTION_RULES, ...stored };
  return DEFAULT_REDACTION_RULES;
}

export function calculatePostureScore(items: PostureItem[]): number {
  const total = items.reduce((sum, item) => sum + item.weight, 0);
  if (total === 0) return 0;
  const done = items.filter((i) => i.checked).reduce((sum, item) => sum + item.weight, 0);
  return Math.round((done / total) * 100);
}
