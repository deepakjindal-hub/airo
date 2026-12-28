export interface SamplePayload {
  id: string;
  label: string;
  mode: 'message' | 'log';
  content: string;
}

export const SAMPLE_PAYLOADS: SamplePayload[] = [
  {
    id: 'phish-bank',
    label: 'Phishing SMS',
    mode: 'message',
    content:
      'CHASE-ALERT: Unusual login from 185.220.101.42 detected on account linked to alex.rivera@example.com. Confirm card 4111-1111-1111-1111 immediately at https://chase-security-check.top/verify or call (415) 555-0192 within 30 mins to avoid freeze.',
  },
  {
    id: 'secret-leak',
    label: 'Leaked Secret Log',
    mode: 'log',
    content:
      '2026-12-27T08:12:41Z WARN auth-proxy: Upstream request rejected (401) client_ip=198.51.100.23 user=devops@acme-corp.org header="Authorization: Bearer sk-proj-99AbCdEfGhIjKlMnOpQrStUvWxYz123456" action=retry_exhausted',
  },
  {
    id: 'benign-note',
    label: 'Safe Appointment SMS',
    mode: 'message',
    content:
      'Reminder: Your dental cleaning with Oak Street Clinic is confirmed for Thursday at 10:30 AM. Reply C to confirm or call our front desk at (206) 555-0148 if you need to reschedule.',
  },
];
