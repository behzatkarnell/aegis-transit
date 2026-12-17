import React from 'react';
import { HelpCircle } from 'lucide-react';

interface TooltipInfoProps {
  text: string;
}

export const TooltipInfo: React.FC<TooltipInfoProps> = ({ text }) => {
  return (
    <span className="group relative inline-flex items-center align-middle">
      <HelpCircle className="h-3.5 w-3.5 cursor-help text-[#62615B] transition group-hover:text-[#FF4F17]" />
      <span className="pointer-events-none absolute bottom-full left-1/2 z-50 mb-2 w-64 -translate-x-1/2 rounded-[2px] border border-[#34343C] bg-[#111113] px-3 py-2 text-[11px] font-normal leading-relaxed text-[#F4F3EE] opacity-0 shadow-2xl transition-opacity duration-150 group-hover:opacity-100">
        {text}
      </span>
    </span>
  );
};
