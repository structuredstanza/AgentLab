"use client";

import * as React from "react";

import { useTranslations } from "next-intl";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { TrafficRewriteRule, TrafficRewriteRuleInput } from "@/lib/types";

type RuleForm = {
  name: string;
  match_host: string;
  match_path: string;
  match_header: string;
  set_headers: string;
  remove_headers: string;
  body_find: string;
  body_replace: string;
};

const emptyForm = (): RuleForm => ({
  name: "",
  match_host: "",
  match_path: "",
  match_header: "",
  set_headers: "",
  remove_headers: "",
  body_find: "",
  body_replace: "",
});

function formFrom(rule: TrafficRewriteRule): RuleForm {
  return {
    name: rule.name,
    match_host: rule.match_host ?? "",
    match_path: rule.match_path ?? "",
    match_header: rule.match_header ?? "",
    set_headers: rule.set_headers ? JSON.stringify(rule.set_headers, null, 2) : "",
    remove_headers: (rule.remove_headers ?? []).join(", "),
    body_find: rule.body_find ?? "",
    body_replace: rule.body_replace ?? "",
  };
}

// The server refuses a rule that could never match or could not be applied, so
// the form only checks what it can: a name and a JSON header map.
function parseSetHeaders(raw: string): Record<string, string> | null {
  if (!raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const out: Record<string, string> = {};
    for (const [name, value] of Object.entries(parsed)) {
      if (typeof value !== "string") return null;
      out[name] = value;
    }
    return out;
  } catch {
    return null;
  }
}

function splitList(raw: string): string[] {
  return raw
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean);
}

export function RewriteRulesSheet({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const t = useTranslations("traffic.rewrite");
  const [rules, setRules] = React.useState<TrafficRewriteRule[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [editing, setEditing] = React.useState<TrafficRewriteRule | null>(null);
  const [creating, setCreating] = React.useState(false);
  const [form, setForm] = React.useState<RuleForm>(emptyForm);
  const [saving, setSaving] = React.useState(false);
  const [deleting, setDeleting] = React.useState<TrafficRewriteRule | null>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const r = await api.trafficRewriteRules();
      setRules(r.rules ?? []);
    } catch (e) {
      toast.error(t("loadFailed", { error: (e as Error).message }));
    } finally {
      setLoading(false);
    }
  }, [t]);

  React.useEffect(() => {
    if (!open) return;
    setEditing(null);
    setCreating(false);
    void load();
  }, [open, load]);

  function startCreate() {
    setForm(emptyForm());
    setCreating(true);
    setEditing(null);
  }

  function startEdit(rule: TrafficRewriteRule) {
    setForm(formFrom(rule));
    setEditing(rule);
    setCreating(false);
  }

  function cancelEdit() {
    setEditing(null);
    setCreating(false);
  }

  async function save() {
    const headers = parseSetHeaders(form.set_headers);
    if (!form.name.trim()) {
      toast.error(t("nameRequired"));
      return;
    }
    if (!headers) {
      toast.error(t("headersInvalid"));
      return;
    }
    const payload: TrafficRewriteRuleInput = {
      name: form.name.trim(),
      // Creation is always disabled; the server enforces it, and the list shows
      // why the rule does nothing until the toggle is flipped.
      enabled: editing?.enabled ?? false,
      match_host: form.match_host.trim(),
      match_path: form.match_path.trim(),
      match_header: form.match_header.trim(),
      set_headers: headers,
      remove_headers: splitList(form.remove_headers),
      body_find: form.body_find,
      body_replace: form.body_replace,
    };
    setSaving(true);
    try {
      if (editing) {
        await api.trafficUpdateRewriteRule(editing.id, payload);
        toast.success(t("updated"));
      } else {
        await api.trafficCreateRewriteRule(payload);
        toast.success(t("createdDisabled"));
      }
      cancelEdit();
      await load();
    } catch (e) {
      toast.error(t("saveFailed", { error: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  }

  async function toggle(rule: TrafficRewriteRule, enabled: boolean) {
    try {
      await api.trafficToggleRewriteRule(rule.id, enabled);
      await load();
    } catch (e) {
      toast.error(t("toggleFailed", { error: (e as Error).message }));
    }
  }

  async function remove() {
    if (!deleting) return;
    try {
      await api.trafficDeleteRewriteRule(deleting.id);
      toast.success(t("deleted"));
      setDeleting(null);
      await load();
    } catch (e) {
      toast.error(t("deleteFailed", { error: (e as Error).message }));
    }
  }

  const set = (patch: Partial<RuleForm>) => setForm((current) => ({ ...current, ...patch }));

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full! gap-0 overflow-y-auto p-0 sm:max-w-[42rem]!">
        <SheetHeader className="border-b px-5 py-4">
          <SheetTitle>{t("title")}</SheetTitle>
          <SheetDescription>{t("desc")}</SheetDescription>
        </SheetHeader>

        <div className="space-y-4 p-5">
          <div className="flex gap-2 text-muted-foreground text-xs">
            <span className="border border-warning/40 bg-warning/10 px-2 py-1">{t("disabledNote")}</span>
            <span className="border border-border px-2 py-1">{t("markerNote")}</span>
          </div>

          {editing || creating ? (
            <div className="space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="rule-name">{t("name")}</Label>
                <Input id="rule-name" value={form.name} onChange={(e) => set({ name: e.target.value })} />
              </div>
              <div className="grid gap-3 sm:grid-cols-3">
                <div className="space-y-1.5">
                  <Label htmlFor="rule-host">{t("matchHost")}</Label>
                  <Input
                    id="rule-host"
                    value={form.match_host}
                    placeholder={t("matchHostPlaceholder")}
                    onChange={(e) => set({ match_host: e.target.value })}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="rule-path">{t("matchPath")}</Label>
                  <Input
                    id="rule-path"
                    value={form.match_path}
                    placeholder={t("matchPathPlaceholder")}
                    onChange={(e) => set({ match_path: e.target.value })}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="rule-header">{t("matchHeader")}</Label>
                  <Input
                    id="rule-header"
                    value={form.match_header}
                    placeholder={t("matchHeaderPlaceholder")}
                    onChange={(e) => set({ match_header: e.target.value })}
                  />
                </div>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="rule-set">{t("setHeaders")}</Label>
                <Textarea
                  id="rule-set"
                  className="font-mono text-xs"
                  rows={3}
                  placeholder={t("setHeadersPlaceholder")}
                  value={form.set_headers}
                  onChange={(e) => set({ set_headers: e.target.value })}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="rule-remove">{t("removeHeaders")}</Label>
                <Input
                  id="rule-remove"
                  placeholder={t("removeHeadersPlaceholder")}
                  value={form.remove_headers}
                  onChange={(e) => set({ remove_headers: e.target.value })}
                />
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label htmlFor="rule-find">{t("bodyFind")}</Label>
                  <Textarea
                    id="rule-find"
                    className="font-mono text-xs"
                    rows={2}
                    value={form.body_find}
                    onChange={(e) => set({ body_find: e.target.value })}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="rule-replace">{t("bodyReplace")}</Label>
                  <Textarea
                    id="rule-replace"
                    className="font-mono text-xs"
                    rows={2}
                    value={form.body_replace}
                    onChange={(e) => set({ body_replace: e.target.value })}
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2">
                <Button variant="outline" size="sm" onClick={cancelEdit} disabled={saving}>
                  {t("cancel")}
                </Button>
                <Button size="sm" onClick={save} disabled={saving}>
                  {saving ? t("saving") : t("save")}
                </Button>
              </div>
            </div>
          ) : (
            <>
              <div className="flex justify-end">
                <Button size="sm" onClick={startCreate}>
                  {t("add")}
                </Button>
              </div>
              {loading ? <p className="text-muted-foreground text-xs">{t("loading")}</p> : null}
              {!loading && rules.length === 0 ? <p className="text-muted-foreground text-xs">{t("empty")}</p> : null}
              {!loading && rules.length > 0 ? (
                <ul className="space-y-2">
                  {rules.map((rule) => (
                    <li key={rule.id} className="border border-border p-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium text-sm">{rule.name}</span>
                        <Badge variant={rule.enabled ? "secondary" : "outline"}>
                          {rule.enabled ? t("enabled") : t("disabled")}
                        </Badge>
                        <div className="ml-auto flex items-center gap-2">
                          <Switch
                            aria-label={t("toggleAria", { name: rule.name })}
                            checked={rule.enabled}
                            onCheckedChange={(enabled) => void toggle(rule, enabled)}
                          />
                          <Button variant="ghost" size="sm" className="h-7 text-xs" onClick={() => startEdit(rule)}>
                            {t("edit")}
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            className="h-7 text-destructive text-xs"
                            onClick={() => setDeleting(rule)}
                          >
                            {t("delete")}
                          </Button>
                        </div>
                      </div>
                      <p className="mt-1 break-all font-mono text-muted-foreground text-xs">
                        {[rule.match_host, rule.match_path, rule.match_header].filter(Boolean).join(" · ") ||
                          t("matchAll")}
                      </p>
                    </li>
                  ))}
                </ul>
              ) : null}
            </>
          )}
        </div>
      </SheetContent>

      <AlertDialog open={deleting !== null} onOpenChange={(o) => !o && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("deleteTitle", { name: deleting?.name ?? "" })}</AlertDialogTitle>
            <AlertDialogDescription>{t("deleteDesc")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                void remove();
              }}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {t("delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Sheet>
  );
}
