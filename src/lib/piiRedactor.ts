import type { RedactionResult, RedactionRuleConfig } from '../types/security';

export const DEFAULT_REDACTION_RULES: RedactionRuleConfig = {
  email: true,
  phone: true,
  creditCard: true,
  ssn: true,
  secrets: true,
  ipv4: true,
  cryptoWallet: true,
};

/**
 * Validates candidate payment card numbers using the Luhn checksum algorithm
 * to avoid redacting arbitrary numeric IDs or timestamps.
 */
function passesLuhnCheck(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let doubleDigit = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let val = digits.charCodeAt(i) - 48;
    if (val < 0 || val > 9) return false;
    if (doubleDigit) {
      val *= 2;
      if (val > 9) val -= 9;
    }
    sum += val;
    doubleDigit = !doubleDigit;
  }
  return sum % 10 === 0;
}

function maskPreview(raw: string): string {
  const clean = raw.trim();
  if (clean.length <= 6) return '***';
  return `${clean.slice(0, 2)}••••${clean.slice(-2)}`;
}

interface PatternSpec {
  key: keyof RedactionRuleConfig;
  label: string;
  prefix: string;
  regex: RegExp;
  validator?: (match: string) => boolean;
}

const PATTERN_SPECS: PatternSpec[] = [
  {
    // High-entropy tokens and common provider credentials first so sub-strings are not split
    key: 'secrets',
    label: 'API Key / Secret',
    prefix: 'SECRET',
    regex:
      /\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{25,}|xox[baprs]-[0-9A-Za-z-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g,
  },
  {
    key: 'secrets',
    label: 'Bearer Token',
    prefix: 'TOKEN',
    regex: /(?:Bearer\s+)([A-Za-z0-9\-._~+/]{16,}=*)/gi,
  },
  {
    key: 'email',
    label: 'Email Address',
    prefix: 'EMAIL',
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    key: 'creditCard',
    label: 'Payment Card',
    prefix: 'CARD',
    regex: /\b(?:\d[ -]*?){13,19}\b/g,
    validator: (match) => passesLuhnCheck(match.replace(/[ -]/g, '')),
  },
  {
    key: 'ssn',
    label: 'SSN / Tax ID',
    prefix: 'SSN',
    regex: /\b(?!000|666|9\d{2})\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}\b/g,
  },
  {
    key: 'cryptoWallet',
    label: 'Crypto Wallet',
    prefix: 'WALLET',
    regex: /\b(?:0x[a-fA-F0-9]{40}|bc1[a-zA-HJ-NP-Z0-9]{25,39})\b/g,
  },
  {
    key: 'ipv4',
    label: 'IPv4 Address',
    prefix: 'IP',
    regex:
      /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g,
  },
  {
    key: 'phone',
    label: 'Phone Number',
    prefix: 'PHONE',
    regex:
      /(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}(?!\w)/g,
  },
];

/**
 * Redacts sensitive personal and credential data entirely on the client device
 * before any text leaves the browser for AI cloud analysis.
 */
export function redactSensitiveData(
  input: string,
  rules: RedactionRuleConfig = DEFAULT_REDACTION_RULES
): RedactionResult {
  if (!input) {
    return {
      redactedText: '',
      totalRedacted: 0,
      counts: {},
      findings: [],
    };
  }

  let output = input;
  const counts: Record<string, number> = {};
  const findings: RedactionResult['findings'] = [];
  const tokenMap = new Map<string, string>();
  const prefixCounters: Record<string, number> = {};

  const getOrCreatePlaceholder = (rawValue: string, prefix: string, label: string) => {
    const existing = tokenMap.get(rawValue);
    if (existing) return existing;

    const nextIdx = (prefixCounters[prefix] || 0) + 1;
    prefixCounters[prefix] = nextIdx;
    const placeholder = `[${prefix}_${nextIdx}]`;
    tokenMap.set(rawValue, placeholder);
    counts[label] = (counts[label] || 0) + 1;
    findings.push({
      type: label,
      placeholder,
      preview: maskPreview(rawValue),
    });
    return placeholder;
  };

  for (const spec of PATTERN_SPECS) {
    if (!rules[spec.key]) continue;

    // Preserve already-inserted placeholders like [EMAIL_1]
    output = output.replace(spec.regex, (fullMatch, group1?: string) => {
      if (/^\[[A-Z]+_\d+\]$/.test(fullMatch)) return fullMatch;

      if (spec.prefix === 'TOKEN' && typeof group1 === 'string') {
        const placeholder = getOrCreatePlaceholder(group1, spec.prefix, spec.label);
        return `Bearer ${placeholder}`;
      }

      if (spec.validator && !spec.validator(fullMatch)) {
        return fullMatch;
      }

      return getOrCreatePlaceholder(fullMatch, spec.prefix, spec.label);
    });
  }

  const totalRedacted = Object.values(counts).reduce((acc, n) => acc + n, 0);

  return {
    redactedText: output,
    totalRedacted,
    counts,
    findings,
  };
}
