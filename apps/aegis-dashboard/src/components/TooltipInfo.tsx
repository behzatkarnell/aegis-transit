import React from 'react';
import { HelpCircle } from 'lucide-react';

interface TooltipInfoProps {
  text: string;
}

export const TooltipInfo: React.FC<TooltipInfoProps> = ({ text }) => {
  return (
    <span className="group relative inline-flex items-center align-middle">
      <HelpCircle className="h-3.5 w-3.5 cursor-help text-slate-500 transition group-hover:text-cyan-400" />
      <span className="pointer-events-none absolute bottom-full left-1/2 z-50 mb-2 w-64 -translate-x-1/2 rounded-lg border border-slate-700 bg-slate-900/95 px-3 py-2 text-xs font-normal leading-relaxed text-slate-200 opacity-0 shadow-2xl transition-opacity duration-150 group-hover:opacity-100">
        {text}
      </span>
    </span>
  );
};
