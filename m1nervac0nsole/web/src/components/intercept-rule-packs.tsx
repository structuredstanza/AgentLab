"use client";

import * as React from "react";

import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { InterceptRulePack } from "@/lib/types";

// Rule pack cards: code-defined allow-rule sets, shipped disabled. Each card
// lists the exact tool/manifest ids the pack allows, and its switch toggles
// only that pack's rows.
export function InterceptRulePacks() {
  const t = useTranslations("interceptPage.packs");
  const [packs, setPacks] = React.useState<InterceptRulePack[]>([]);
  const [saving, setSaving] = React.useState<string | null>(null);

  const load = React.useCallback(async () => {
    try {
      setPacks(await api.interceptRulePacks());
    } catch {
      toast.error(t("loadFailed"));
    }
  }, [t]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function toggle(pack: InterceptRulePack, enabled: boolean) {
    setSaving(pack.name);
    try {
      await api.setInterceptRulePack(pack.name, enabled);
      setPacks((prev) =>
        prev.map((p) => (p.name === pack.name ? { ...p, enabled, rules: p.rules.map((r) => ({ ...r, enabled })) } : p)),
      );
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(null);
    }
  }

  if (packs.length === 0) return null;

  return (
    <div className="space-y-2">
      <div>
        <p className="font-medium text-sm">{t("title")}</p>
        <p className="text-muted-foreground text-xs">{t("hint")}</p>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        {packs.map((pack) => (
          <div key={pack.name} className="border border-border p-4">
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <p className="font-mono font-medium text-sm">{pack.name}</p>
                <p className="mt-0.5 text-muted-foreground text-xs">{pack.description}</p>
              </div>
              <Switch
                checked={pack.enabled}
                disabled={saving === pack.name}
                onCheckedChange={(v) => void toggle(pack, v)}
                aria-label={t("toggle", { name: pack.name })}
              />
            </div>
            <div className="mt-3 flex flex-wrap gap-1">
              {pack.tools.map((tool) => (
                <Badge key={tool} variant="secondary" className="px-1.5 py-0 font-mono text-[10px]">
                  {tool}
                </Badge>
              ))}
            </div>
            <p className="mt-2 text-muted-foreground text-[11px]">{t("ruleCount", { count: pack.rules.length })}</p>
          </div>
        ))}
      </div>
    </div>
  );
}
