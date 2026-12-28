import { ShieldAlert, ShieldCheck, AlertTriangle } from 'lucide-react';
import type { ThreatVerdict } from '../types/security';

interface RiskIndicatorProps {
  score: number;
  verdict: ThreatVerdict;
  compact?: boolean;
}

export function getRiskTone(score: number) {
  if (score >= 70) {
    return {
      text: 'text-red-700 dark:text-red-400',
      bar: 'bg-red-600 dark:bg-red-500',
      subtle: 'bg-red-50 dark:bg-red-950/40',
      Icon: ShieldAlert,
    };
  }
  if (score >= 35) {
    return {
      text: 'text-amber-700 dark:text-amber-400',
      bar: 'bg-amber-500 dark:bg-amber-400',
      subtle: 'bg-amber-50 dark:bg-amber-950/40',
      Icon: AlertTriangle,
    };
  }
  return {
    text: 'text-emerald-700 dark:text-emerald-400',
    bar: 'bg-emerald-600 dark:bg-emerald-500',
    subtle: 'bg-emerald-50 dark:bg-emerald-950/40',
    Icon: ShieldCheck,
  };
}

export function RiskIndicator({ score, verdict, compact = false }: RiskIndicatorProps) {
  const { text, Icon } = getRiskTone(score);

  if (compact) {
    return (
      <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${text}`}>
        <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span className="font-mono tabular-nums font-semibold">{score}</span>
        <span className="text-slate-400 dark:text-slate-600" aria-hidden="true">/100</span>
        <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">·</span>
        <span>{verdict}</span>
      </span>
    );
  }

  return (
    <div className="flex items-center gap-3">
      <div className={`flex items-center gap-1.5 font-medium text-sm ${text}`}>
        <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
        <span>{verdict}</span>
      </div>
      <div className="flex items-baseline gap-1 font-mono tabular-nums">
        <span className={`text-2xl font-semibold leading-none ${text}`}>{score}</span>
        <span className="text-xs text-slate-500 dark:text-slate-400">/100</span>
      </div>
    </div>
  );
}
