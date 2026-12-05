"use client";

import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import type { RiskReport } from "@/lib/types";

const VARIANT: Record<RiskReport["level"], "default" | "secondary" | "destructive"> = {
  low: "default",
  medium: "secondary",
  high: "destructive",
};

// RiskBadge is a pending request's deterministic danger estimate. The reasons
// are the score's own explanation (shown as the badge tooltip), so the operator
// never has to trust a bare number.
export function RiskBadge({ report }: { report?: RiskReport }) {
  const t = useTranslations("approval");
  if (!report) return null;
  const reasons = report.reasons.length > 0 ? report.reasons.join("\n") : t("risk.noReasons");
  return (
    <Badge variant={VARIANT[report.level]} className="px-1.5 py-0 text-[10px]" title={reasons}>
      {t("risk.level", { level: t(`risk.${report.level}`), score: report.score })}
    </Badge>
  );
}
