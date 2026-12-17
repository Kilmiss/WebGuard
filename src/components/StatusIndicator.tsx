import { AlertTriangle, CheckCircle2, HelpCircle, ShieldAlert, XCircle } from 'lucide-react';
import type { Classification } from '../types/webguard';

export function ClassificationText({ classification }: { classification: Classification | string }) {
  if (classification === 'Safe' || classification === 'Low Risk') {
    return (
      <span className="inline-flex items-center gap-1.5 text-sm font-medium text-emerald-400 whitespace-nowrap">
        <CheckCircle2 className="w-4 h-4 shrink-0" />
        <span>{classification}</span>
      </span>
    );
  }
  if (classification === 'Suspicious') {
    return (
      <span className="inline-flex items-center gap-1.5 text-sm font-medium text-amber-400 whitespace-nowrap">
        <AlertTriangle className="w-4 h-4 shrink-0" />
        <span>{classification}</span>
      </span>
    );
  }
  if (classification === 'High Risk' || classification === 'Malicious') {
    return (
      <span className="inline-flex items-center gap-1.5 text-sm font-medium text-rose-400 whitespace-nowrap">
        <ShieldAlert className="w-4 h-4 shrink-0" />
        <span>{classification}</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-400 whitespace-nowrap">
      <HelpCircle className="w-4 h-4 shrink-0" />
      <span>{classification}</span>
    </span>
  );
}

export function CheckStatusText({ status }: { status: 'pass' | 'warn' | 'fail' | 'unavailable' }) {
  if (status === 'pass') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
        <span>Pass</span>
      </span>
    );
  }
  if (status === 'warn') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400 whitespace-nowrap">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
        <span>Warning</span>
      </span>
    );
  }
  if (status === 'fail') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-400 whitespace-nowrap">
        <XCircle className="w-3.5 h-3.5 shrink-0" />
        <span>Failed</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 whitespace-nowrap">
      <HelpCircle className="w-3.5 h-3.5 shrink-0" />
      <span>Unavailable</span>
    </span>
  );
}
