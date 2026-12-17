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
  cyan: 'border-white/[0.08] bg-[#18181B] text-zinc-200',
  emerald: 'border-emerald-500/20 bg-emerald-500/[0.07] text-emerald-400',
  amber: 'border-amber-500/20 bg-amber-500/[0.07] text-amber-400',
  rose: 'border-rose-500/25 bg-rose-500/[0.08] text-rose-400',
  slate: 'border-white/[0.06] bg-[#18181B] text-zinc-300',
};

export const HashBadge: React.FC<HashBadgeProps> = ({
  label,
  value,
  full = false,
  accent = 'slate',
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
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      // Clipboard API unavailable
    }
  };

  return (
    <span
      className={`inline-flex max-w-full items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs ${ACCENT_CLASSES[accent]}`}
      title={value ?? undefined}
    >
      {label && (
        <span className="shrink-0 font-sans text-xs font-medium text-zinc-500">
          {label}
        </span>
      )}
      <span className={`font-mono text-xs tabular-nums ${full ? 'break-all' : 'truncate'}`}>
        {display}
      </span>
      {value && (
        <button
          type="button"
          onClick={handleCopy}
          className="ml-0.5 inline-flex shrink-0 items-center rounded p-0.5 text-zinc-500 transition hover:bg-white/[0.08] hover:text-zinc-100"
          title={copied ? copiedLabel : copyLabel}
          aria-label={copied ? copiedLabel : copyLabel}
        >
          {copied ? (
            <Check className="h-3.5 w-3.5 text-emerald-400" />
          ) : (
            <Copy className="h-3.5 w-3.5" />
          )}
        </button>
      )}
    </span>
  );
};
