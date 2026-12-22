import React, { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { truncateHash } from '../utils/cryptoFormat';

export interface HashBadgeProps {
  label?: string;
  value: string;
  accent?: 'neutral' | 'ok' | 'warn' | 'err';
  copyLabel?: string;
  copiedLabel?: string;
}

const ACCENT_CLASSES: Record<NonNullable<HashBadgeProps['accent']>, string> = {
  neutral: 'bg-subtle border-line text-ink/85',
  ok: 'bg-ok/10 border-ok/25 text-ok',
  warn: 'bg-warn/10 border-warn/25 text-warn',
  err: 'bg-err/10 border-err/25 text-err',
};

export const HashBadge: React.FC<HashBadgeProps> = ({
  label,
  value,
  accent = 'neutral',
  copyLabel = 'Copy',
  copiedLabel = 'Copied',
}) => {
  const [copied, setCopied] = useState(false);
  const display = value ? truncateHash(value) : '—';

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
      className={`inline-flex max-w-full items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs transition-colors ${ACCENT_CLASSES[accent]}`}
      title={value || undefined}
    >
      {label && (
        <span className="shrink-0 font-sans text-[11px] font-medium text-muted">
          {label}
        </span>
      )}
      <span className="truncate font-mono text-xs tabular-nums">{display}</span>
      {value && (
        <button
          type="button"
          onClick={handleCopy}
          className="ml-0.5 inline-flex shrink-0 items-center rounded p-0.5 text-muted transition hover:bg-ink/10 hover:text-ink"
          title={copied ? copiedLabel : copyLabel}
          aria-label={copied ? copiedLabel : copyLabel}
        >
          {copied ? (
            <Check className="h-3.5 w-3.5 text-ok" />
          ) : (
            <Copy className="h-3.5 w-3.5" />
          )}
        </button>
      )}
    </span>
  );
};
