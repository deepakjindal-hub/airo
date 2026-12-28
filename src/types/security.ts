export type ThreatVerdict =
  | 'Safe'
  | 'Low Risk'
  | 'Suspicious'
  | 'High Risk'
  | 'Critical';

export type ThreatCategory =
  | 'Phishing / SMS'
  | 'Link / URL'
  | 'File / Hash'
  | 'Log Behavior'
  | 'Social Engineering'
  | 'Wi-Fi / Network';

export interface ThreatIndicator {
  label: string;
  severity: 'info' | 'warning' | 'danger';
  detail: string;
}

export interface ThreatAnalysis {
  riskScore: number; // 0-100
  verdict: ThreatVerdict;
  category: ThreatCategory;
  summaryTitle: string;
  explanation: string;
  indicators: ThreatIndicator[];
  recommendedActions: string[];
  confidence: 'Low' | 'Medium' | 'High';
}

export interface FileMetadata {
  fileName: string;
  sizeBytes: number;
  mimeType: string;
  sha256: string;
  entropy: number;
}

export type ScanMode = 'message' | 'screenshot' | 'log' | 'file_hash' | 'device_mobile' | 'device_desktop';

export interface ThreatAlertRecord {
  id: string;
  createdAt: string;
  sourceMode: ScanMode;
  redactedPreview: string;
  redactedCount: number;
  status: 'open' | 'resolved';
  isSample?: boolean;
  fileMeta?: FileMetadata;
  analysis: ThreatAnalysis;
}

export interface RedactionRuleConfig {
  email: boolean;
  phone: boolean;
  creditCard: boolean;
  ssn: boolean;
  secrets: boolean;
  ipv4: boolean;
  cryptoWallet: boolean;
}

export interface RedactionResult {
  redactedText: string;
  totalRedacted: number;
  counts: Record<string, number>;
  findings: Array<{ type: string; placeholder: string; preview: string }>;
}

export interface PostureItem {
  id: string;
  title: string;
  description: string;
  category: 'Device' | 'Network' | 'Identity' | 'Data';
  platform: 'All' | 'Desktop' | 'Mobile';
  weight: number;
  checked: boolean;
}

export interface WifiAuditInput {
  ssidLabel: string;
  encryption: 'Open (None)' | 'WEP (Legacy)' | 'WPA2-Personal' | 'WPA3-Personal' | 'WPA3-Enterprise';
  networkType: 'Home / Private' | 'Office' | 'Public / Cafe / Airport';
  captivePortal: boolean;
  usingVpn: boolean;
  dnsMode: 'Default ISP' | 'Encrypted DNS (DoH / DoT)' | 'Private Corporate DNS';
}

export interface PostureAdviceResult {
  wifiRiskScore: number;
  wifiRating: 'Secure' | 'Caution' | 'At Risk' | 'Critical';
  headline: string;
  explanation: string;
  priorityFixes: Array<{
    title: string;
    impact: 'High' | 'Medium' | 'Low';
    step: string;
  }>;
}

export type DeviceScanPlatform = 'mobile' | 'desktop';

export interface BrowserDiagnostic {
  id: string;
  label: string;
  value: string;
  status: 'ok' | 'warning' | 'risk' | 'info';
  detail: string;
}

export interface LocalFileCheck {
  fileName: string;
  sizeBytes: number;
  mimeType: string;
  sha256: string;
  entropy: number;
  riskFlags: string[];
  severity: 'ok' | 'warning' | 'danger';
}

export interface DeviceExposureQuestion {
  id: string;
  label: string;
  description: string;
  riskWhenFalse: boolean;
}

export interface ThreatCitation {
  url: string;
  title: string;
}

export interface LatestThreatBriefing {
  platform: DeviceScanPlatform;
  osHint: string;
  fetchedAt: string;
  contentMarkdown: string;
  citations: ThreatCitation[];
}
