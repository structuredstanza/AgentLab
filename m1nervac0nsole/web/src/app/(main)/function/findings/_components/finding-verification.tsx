"use client";

import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import type { FindingVerificationStatus } from "@/lib/types";

const VARIANT: Record<FindingVerificationStatus, "default" | "destructive" | "outline"> = {
  verified: "default",
  failed: "destructive",
  unverified: "outline",
};

// VerificationBadge is the machine-checked S1 state, kept visually separate
// from the human triage status badge. A non-verified state carries the reason
// as the badge's tooltip so the row explains itself without leaving the table.
export function VerificationBadge({ status, note }: { status: FindingVerificationStatus; note?: string }) {
  const t = useTranslations("findings");
  return (
    <Badge variant={VARIANT[status]} className="px-1 py-0 text-[10px]" title={note}>
      {t(`verification.${status}`)}
    </Badge>
  );
}
