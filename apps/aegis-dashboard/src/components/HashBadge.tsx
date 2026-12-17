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
  cyan: 'border-[#34343C] bg-[#0B0B0C] text-[#F4F3EE]',
  emerald: 'border-[#4ADE80]/35 bg-[#0D1410] text-[#4ADE80]',
  amber: 'border-[#F59E0B]/35 bg-[#16120B] text-[#F59E0B]',
  rose: 'border-[#EF4444]/40 bg-[#180C0D] text-[#EF4444]',
  slate: 'border-[#26262B] bg-[#0B0B0C] text-[#9E9C95]',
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
    <div
      className={`inline-flex max-w-full items-center gap-2 rounded-[2px] border px-2 py-1 font-mono text-[11px] ${ACCENT_CLASSES[accent]}`}
      title={value ?? undefined}
    >
      {label && (
        <span className="text-[10px] font-semibold uppercase tracking-[0.1em] text-[#62615B]">
          {label}:
        </span>
      )}
      <span className={full ? 'break-all' : 'truncate'}>{display}</span>
      {value && (
        <button
          type="button"
          onClick={handleCopy}
          className="ml-0.5 inline-flex items-center rounded-[2px] p-0.5 text-[#62615B] transition hover:bg-[#1E1E22] hover:text-[#F4F3EE]"
          title={copied ? copiedLabel : copyLabel}
          aria-label={copied ? copiedLabel : copyLabel}
        >
          {copied ? <Check className="h-3 w-3 text-[#4ADE80]" /> : <Copy className="h-3 w-3" />}
        </button>
      )}
    </div>
  );
};
