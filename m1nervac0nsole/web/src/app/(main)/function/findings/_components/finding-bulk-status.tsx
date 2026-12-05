"use client";

import * as React from "react";

import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { FindingStatus } from "@/lib/types";

import { FINDING_STATUSES } from "./findings-table";

// FindingBulkStatus applies one triage state to the selected findings. The
// backend caps a batch at 200; the page only offers ids it has selected.
export function FindingBulkStatus({
  ids,
  onDone,
}: {
  ids: string[];
  onDone: (updated: number, status: FindingStatus) => void;
}) {
  const t = useTranslations("findings");
  const tStatus = useTranslations("status");
  const [status, setStatus] = React.useState<FindingStatus>("confirmed");
  const [busy, setBusy] = React.useState(false);

  async function apply() {
    if (ids.length === 0) return;
    setBusy(true);
    try {
      const r = await api.bulkFindingStatus(ids, status);
      toast.success(t("toast.bulkUpdated", { count: r.updated }));
      onDone(r.updated, status);
    } catch (e) {
      toast.error(t("toast.bulkFailed", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex items-center gap-1.5">
      <Select value={status} onValueChange={(v) => setStatus(v as FindingStatus)}>
        <SelectTrigger size="sm" className="h-8 w-32 text-xs" aria-label={t("bulk.statusLabel")}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {FINDING_STATUSES.map((st) => (
            <SelectItem key={st} value={st}>
              {tStatus(`finding.${st}`)}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Button size="sm" variant="outline" className="h-8 text-xs" disabled={busy || ids.length === 0} onClick={apply}>
        {t("bulk.apply", { count: ids.length })}
      </Button>
    </div>
  );
}
