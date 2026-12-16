import React, { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { truncateHash } from '../utils/cryptoFormat';

interface HashBadgeProps {
  label?: string;
  value?: string | null;
  full?: boolean;
  accent?: 'cyan' | 'emerald' | 'amber' | 'rose' | 'slate';
  copyLabel?: string;
  copiedLabel?: string;
}

const ACCENT_CLASSES: Record<NonNullable<HashBadgeProps['accent']>, string> = {
  cyan: 'border-cyan-500/30 bg-cyan-950/30 text-cyan-300',
  emerald: 'border-emerald-500/30 bg-emerald-950/30 text-emerald-300',
  amber: 'border-amber-500/30 bg-amber-950/30 text-amber-300',
  rose: 'border-rose-500/30 bg-rose-950/30 text-rose-300',
  slate: 'border-slate-700/80 bg-slate-950/80 text-slate-300',
};

export const HashBadge: React.FC<HashBadgeProps> = ({
  label,
  value,
  full = false,
  accent = 'cyan',
  copyLabel = 'Copy',
  copiedLabel = 'Copied',
}) => {
  const [copied, setCopied] = useState(false);
  const display = value ? (full ? value : truncateHash(value)) : '—';

  const handleCopy = async () => {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard API unavailable in restricted context
    }
  };

  return (
    <div
      className={`inline-flex max-w-full items-center gap-2 rounded-lg border px-2.5 py-1 font-mono text-xs ${ACCENT_CLASSES[accent]}`}
      title={value ?? undefined}
    >
      {label && <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">{label}:</span>}
      <span className={full ? 'break-all' : 'truncate'}>{display}</span>
      {value && (
        <button
          type="button"
          onClick={handleCopy}
          className="ml-0.5 inline-flex items-center rounded p-0.5 text-slate-400 transition hover:bg-slate-800 hover:text-white"
          title={copied ? copiedLabel : copyLabel}
          aria-label={copied ? copiedLabel : copyLabel}
        >
          {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
        </button>
      )}
    </div>
  );
};
