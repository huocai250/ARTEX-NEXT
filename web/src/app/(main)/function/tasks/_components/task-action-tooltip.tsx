"use client";

import type * as React from "react";

import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";

export function TaskActionTooltip({
  label,
  description,
  children,
  disabled = false,
}: {
  label: string;
  description: string;
  children: React.ReactElement;
  disabled?: boolean;
}) {
  return (
    <Tooltip delayDuration={200}>
      <TooltipTrigger asChild>{disabled ? <span className="inline-flex">{children}</span> : children}</TooltipTrigger>
      <TooltipContent side="top" sideOffset={6} className="block max-w-64 space-y-1 text-left leading-relaxed">
        <p className="font-medium">{label}</p>
        <p>{description}</p>
      </TooltipContent>
    </Tooltip>
  );
}
