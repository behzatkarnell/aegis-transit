import React from 'react';
import { HelpCircle } from 'lucide-react';

interface TooltipInfoProps {
  text: string;
}

export const TooltipInfo: React.FC<TooltipInfoProps> = ({ text }) => {
  return (
    <span className="group relative inline-flex items-center align-middle">
      <HelpCircle className="h-3.5 w-3.5 cursor-help text-zinc-500 transition hover:text-zinc-300" />
      <span className="pointer-events-none absolute bottom-full left-1/2 z-50 mb-2 w-64 -translate-x-1/2 rounded-lg border border-white/10 bg-[#18181B] px-3 py-2 text-xs font-normal leading-relaxed text-zinc-200 opacity-0 shadow-xl transition-opacity duration-150 group-hover:opacity-100">
        {text}
      </span>
    </span>
  );
};
