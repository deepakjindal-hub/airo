import type {
  BrowserDiagnostic,
  DeviceExposureQuestion,
  DeviceScanPlatform,
  LocalFileCheck,
} from '../types/security';
import { analyzeFileLocally } from './cryptoHash';

const RISKY_EXTENSIONS = new Set([
  'exe', 'scr', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'hta',
  'msi', 'msp', 'com', 'pif', 'reg', 'dll', 'sys', 'sh', 'command', 'app',
  'dmg', 'pkg', 'apk', 'aab', 'dex', 'jar', 'iso', 'img', 'lnk', 'docm', 'xlsm',
]);

const DOCUMENT_EXTENSIONS = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'csv', 'jpg', 'jpeg', 'png', 'webp', 'zip',
]);

export const MOBILE_EXPOSURE_QUESTIONS: DeviceExposureQuestion[] = [
  {
    id: 'mobile-os-patched',
    label: 'OS updated within the last 30 days',
    description: 'Latest iOS / Android security patch level is installed to block active zero-day exploits.',
    riskWhenFalse: true,
  },
  {
    id: 'mobile-no-sideload',
    label: 'No sideloaded apps or unknown profiles',
    description: 'Only installs apps from official stores; no unknown APKs or untrusted MDM/configuration profiles.',
    riskWhenFalse: true,
  },
  {
    id: 'mobile-biometric-lock',
    label: 'Strong passcode (6+ digits) & biometrics active',
    description: 'Prevents shoulder-surfing theft and protects keychain/banking apps if lost.',
    riskWhenFalse: true,
  },
  {
    id: 'mobile-permissions-checked',
    label: 'SMS, accessibility & location permissions audited',
    description: 'Banking trojans frequently abuse accessibility or overlay permissions on mobile.',
    riskWhenFalse: true,
  },
  {
    id: 'mobile-play-protect',
    label: 'Built-in malware & phishing protection enabled',
    description: 'Google Play Protect (Android) or Lockdown/Stolen Device Protection (iOS) turned on.',
    riskWhenFalse: true,
  },
  {
    id: 'mobile-auto-join-off',
    label: 'Public Wi-Fi & Bluetooth auto-join disabled',
    description: 'Reduces exposure to rogue hotspots and nearby Bluetooth spoofing.',
    riskWhenFalse: true,
  },
];

export const DESKTOP_EXPOSURE_QUESTIONS: DeviceExposureQuestion[] = [
  {
    id: 'desktop-os-patched',
    label: 'OS & browser updated within the last 30 days',
    description: 'Patches known kernel, PDF, and Chromium/WebKit/Firefox remote execution vulnerabilities.',
    riskWhenFalse: true,
  },
  {
    id: 'desktop-disk-encryption',
    label: 'Full-disk encryption enabled (BitLocker / FileVault / LUKS)',
    description: 'Protects local files, credentials, and SSH keys if the laptop is lost or stolen.',
    riskWhenFalse: true,
  },
  {
    id: 'desktop-edr-defender',
    label: 'Real-time endpoint protection & firewall active',
    description: 'Windows Defender / XProtect / Gatekeeper and inbound host firewall are turned on.',
    riskWhenFalse: true,
  },
  {
    id: 'desktop-standard-user',
    label: 'Standard (non-admin) account used for daily browsing',
    description: 'Limits damage if an infostealer, macro, or malicious installer runs.',
    riskWhenFalse: true,
  },
  {
    id: 'desktop-extensions-clean',
    label: 'Browser extensions audited & minimal',
    description: 'Removes unused extensions that request read/write access on all websites.',
    riskWhenFalse: true,
  },
  {
    id: 'desktop-macro-script-block',
    label: 'Unknown scripts, cracked software & macros avoided',
    description: 'Common desktop infostealers spread via fake CAPTCHAs, PowerShell commands, and pirated tools.',
    riskWhenFalse: true,
  },
];

export function detectCurrentEnvironment(): {
  platform: DeviceScanPlatform;
  osName: string;
  browserName: string;
} {
  if (typeof navigator === 'undefined') {
    return { platform: 'desktop', osName: 'Unknown', browserName: 'Browser' };
  }
  const ua = navigator.userAgent;
  const lower = ua.toLowerCase();

  let osName = 'Desktop OS';
  let platform: DeviceScanPlatform = 'desktop';

  if (/iphone|ipad|ipod/.test(lower)) {
    osName = 'iOS / iPadOS';
    platform = 'mobile';
  } else if (/android/.test(lower)) {
    osName = 'Android';
    platform = 'mobile';
  } else if (/mac os x|macintosh/.test(lower)) {
    osName = 'macOS';
    platform = 'desktop';
  } else if (/windows/.test(lower)) {
    osName = 'Windows';
    platform = 'desktop';
  } else if (/cros/.test(lower)) {
    osName = 'ChromeOS';
    platform = 'desktop';
  } else if (/linux/.test(lower)) {
    osName = 'Linux';
    platform = 'desktop';
  }

  let browserName = 'Unknown Browser';
  if (/edg\//i.test(ua)) browserName = 'Microsoft Edge';
  else if (/chrome\//i.test(ua) && !/chromium/i.test(ua)) browserName = 'Google Chrome';
  else if (/safari\//i.test(ua) && !/chrome\//i.test(ua)) browserName = 'Safari';
  else if (/firefox\//i.test(ua)) browserName = 'Firefox';

  return { platform, osName, browserName };
}

/**
 * Runs genuine, non-invasive browser security diagnostics using real Web APIs.
 * Never claims access to native OS kernels or files outside browser permissions.
 */
export async function runRealBrowserDiagnostics(): Promise<BrowserDiagnostic[]> {
  const results: BrowserDiagnostic[] = [];
  const env = detectCurrentEnvironment();

  results.push({
    id: 'platform',
    label: 'Detected Environment',
    value: `${env.osName} · ${env.browserName}`,
    status: 'info',
    detail: `Form factor detected as ${env.platform}.`,
  });

  // 1. HTTPS / Secure Context
  const secure = typeof window !== 'undefined' && window.isSecureContext;
  results.push({
    id: 'secure-context',
    label: 'Transport Security (HTTPS)',
    value: secure ? 'Secure context active' : 'Insecure HTTP context',
    status: secure ? 'ok' : 'risk',
    detail: secure
      ? 'Traffic is encrypted with TLS and modern Web Crypto APIs are unlocked.'
      : 'Non-HTTPS contexts expose sessions and credentials to interception.',
  });

  // 2. Web Crypto Hardware/API readiness
  const hasCrypto = typeof crypto !== 'undefined' && Boolean(crypto.subtle);
  results.push({
    id: 'web-crypto',
    label: 'On-Device Cryptography',
    value: hasCrypto ? 'Web Crypto available' : 'Unavailable',
    status: hasCrypto ? 'ok' : 'warning',
    detail: hasCrypto
      ? 'SHA-256 hashing executes locally inside the browser sandbox.'
      : 'Upgrade browser to enable client-side cryptographic hashing.',
  });

  // 3. Storage isolation / quota
  if (typeof navigator !== 'undefined' && navigator.storage?.estimate) {
    try {
      const est = await navigator.storage.estimate();
      const usedMb = ((est.usage || 0) / (1024 * 1024)).toFixed(1);
      const quotaGb = ((est.quota || 0) / (1024 * 1024 * 1024)).toFixed(1);
      results.push({
        id: 'storage-vault',
        label: 'Local Storage Sandbox',
        value: `${usedMb} MB / ${quotaGb} GB`,
        status: 'ok',
        detail: 'IndexedDB vault is isolated per origin inside browser storage.',
      });
    } catch {
      results.push({
        id: 'storage-vault',
        label: 'Local Storage Sandbox',
        value: 'Available',
        status: 'info',
        detail: 'Origin storage quota API restricted by privacy mode.',
      });
    }
  }

  // 4. Permissions API audit
  if (typeof navigator !== 'undefined' && navigator.permissions?.query) {
    const permsToCheck: Array<{ name: PermissionName; label: string }> = [
      { name: 'camera', label: 'Camera' },
      { name: 'microphone', label: 'Microphone' },
      { name: 'geolocation', label: 'Location' },
      { name: 'notifications', label: 'Notifications' },
    ];
    const grantedList: string[] = [];
    for (const p of permsToCheck) {
      try {
        const res = await navigator.permissions.query({ name: p.name });
        if (res.state === 'granted') grantedList.push(p.label);
      } catch {
        // Browser may not expose query for certain permission names
      }
    }
    results.push({
      id: 'permissions',
      label: 'Site Permissions Granted',
      value: grantedList.length === 0 ? 'None active' : grantedList.join(', '),
      status: grantedList.length >= 2 ? 'warning' : 'ok',
      detail:
        grantedList.length === 0
          ? 'Minimal site permission exposure on this origin.'
          : 'Verify only trusted sites hold camera, mic, or notification access.',
    });
  }

  // 5. Cookies & Privacy Header
  const cookiesEnabled = typeof navigator !== 'undefined' ? navigator.cookieEnabled : false;
  results.push({
    id: 'cookies',
    label: 'Cookies & Session State',
    value: cookiesEnabled ? 'Enabled' : 'Blocked',
    status: 'info',
    detail: cookiesEnabled
      ? 'Review third-party cookie blocking in browser privacy settings.'
      : 'Strict cookie blocking is active (some apps may require exceptions).',
  });

  // 6. Device capabilities
  const navWithExt = navigator as Navigator & {
    deviceMemory?: number;
    connection?: { effectiveType?: string };
  };
  const cores = navigator.hardwareConcurrency || 0;
  const conn = navWithExt.connection?.effectiveType;
  results.push({
    id: 'hardware',
    label: 'Endpoint Sandbox Profile',
    value: `${cores ? `${cores} CPU threads` : 'Standard'}${conn ? ` · ${conn.toUpperCase()}` : ''}`,
    status: 'info',
    detail: 'Browser limits direct OS process and filesystem visibility for user security.',
  });

  return results;
}

/**
 * Inspects a batch of locally selected files/folder entries entirely on-device
 * using Web Crypto SHA-256, Shannon entropy, double-extension, and MIME checks.
 */
export async function scanLocalFilesBatch(files: FileList | File[]): Promise<LocalFileCheck[]> {
  const list = Array.from(files).slice(0, 40);
  const checked: LocalFileCheck[] = [];

  for (const file of list) {
    const meta = await analyzeFileLocally(file);
    const parts = meta.fileName.toLowerCase().split('.');
    const ext = parts.length > 1 ? parts[parts.length - 1] : '';
    const prevExt = parts.length > 2 ? parts[parts.length - 2] : '';

    const riskFlags: string[] = [];
    let severity: LocalFileCheck['severity'] = 'ok';

    // Double extension masquerading (e.g., invoice.pdf.exe)
    if (DOCUMENT_EXTENSIONS.has(prevExt) && RISKY_EXTENSIONS.has(ext)) {
      riskFlags.push(`Double extension masquerade (.${prevExt}.${ext})`);
      severity = 'danger';
    } else if (RISKY_EXTENSIONS.has(ext)) {
      riskFlags.push(`Executable or script extension (.${ext})`);
      severity = 'warning';
    }

    // MIME vs extension mismatch for PDFs / images
    if (ext === 'pdf' && meta.mimeType && !meta.mimeType.includes('pdf') && meta.mimeType !== 'application/octet-stream') {
      riskFlags.push(`Extension/MIME mismatch (${meta.mimeType})`);
      severity = 'danger';
    }
    if ((ext === 'jpg' || ext === 'jpeg' || ext === 'png') && meta.mimeType && !meta.mimeType.startsWith('image/') && meta.mimeType !== 'application/octet-stream') {
      riskFlags.push(`Image extension with non-image MIME (${meta.mimeType})`);
      severity = 'danger';
    }

    // High Shannon entropy check (encrypted/packed executables or obfuscated blobs)
    if (meta.entropy >= 7.35 && !['jpg', 'jpeg', 'png', 'webp', 'zip', 'pdf', 'gz', 'mp4', 'mov'].includes(ext)) {
      riskFlags.push(`High entropy (${meta.entropy} bits/byte) — possibly packed or encrypted`);
      severity = severity === 'danger' ? 'danger' : 'warning';
    }

    checked.push({
      fileName: meta.fileName,
      sizeBytes: meta.sizeBytes,
      mimeType: meta.mimeType,
      sha256: meta.sha256,
      entropy: meta.entropy,
      riskFlags,
      severity,
    });
  }

  return checked;
}
