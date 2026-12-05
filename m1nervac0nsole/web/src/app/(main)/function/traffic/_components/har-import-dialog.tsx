"use client";

import * as React from "react";

import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { api } from "@/lib/api";
import type { Task, TrafficHARImportResult } from "@/lib/types";

// Import is scope-checked entry by entry, so the result names what was stored
// and what was refused instead of a single success flag.
export function HarImportResultView({ result }: { result: TrafficHARImportResult }) {
  const t = useTranslations("traffic.har");
  return (
    <div className="space-y-3 border border-border p-3">
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs">
        <span className="font-medium text-success">{t("imported", { count: result.imported })}</span>
        <span className="text-muted-foreground">{t("skipped", { count: result.skipped })}</span>
        <span className={result.failed > 0 ? "text-destructive" : "text-muted-foreground"}>
          {t("failed", { count: result.failed })}
        </span>
      </div>
      {result.truncated ? <p className="text-warning text-xs">{t("truncated")}</p> : null}
      {result.errors?.length ? (
        <ul className="max-h-48 space-y-1 overflow-auto">
          {result.errors.map((e) => (
            <li key={`${e.index}-${e.url ?? ""}-${e.reason}`} className="text-xs">
              <span className="font-mono text-muted-foreground">#{e.index}</span>{" "}
              {e.url ? <span className="break-all font-mono">{e.url}</span> : null}{" "}
              <span className="text-destructive">{e.reason}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

export function HarImportDialog({
  open,
  onOpenChange,
  onImported,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onImported: () => void;
}) {
  const t = useTranslations("traffic.har");
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskId, setTaskId] = React.useState("");
  const [raw, setRaw] = React.useState("");
  const [fileName, setFileName] = React.useState("");
  const [importing, setImporting] = React.useState(false);
  const [result, setResult] = React.useState<TrafficHARImportResult | null>(null);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    if (!open) return;
    let alive = true;
    setResult(null);
    setError("");
    setRaw("");
    setFileName("");
    api
      .tasks()
      .then((r) => {
        if (alive) setTasks(r.tasks);
      })
      .catch(() => {
        if (alive) toast.error(t("tasksFailed"));
      });
    return () => {
      alive = false;
    };
  }, [open, t]);

  function chooseFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) {
      setRaw("");
      setFileName("");
      return;
    }
    setFileName(file.name);
    file
      .text()
      .then(setRaw)
      .catch(() => {
        setRaw("");
        toast.error(t("readFailed"));
      });
  }

  async function submit() {
    if (!taskId || !raw) return;
    setImporting(true);
    setError("");
    try {
      const res = await api.trafficImportHAR(Number(taskId), raw);
      setResult(res);
      onImported();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setImporting(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{t("title")}</DialogTitle>
          <DialogDescription>{t("desc")}</DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="har-task">{t("taskLabel")}</Label>
            <NativeSelect id="har-task" value={taskId} onChange={(e) => setTaskId(e.target.value)}>
              <NativeSelectOption value="">{t("taskPlaceholder")}</NativeSelectOption>
              {tasks.map((task) => (
                <NativeSelectOption key={task.id} value={task.id}>
                  #{task.id} {task.name || task.description}
                </NativeSelectOption>
              ))}
            </NativeSelect>
            <p className="text-muted-foreground text-xs">{t("taskHint")}</p>
            {tasks.length === 0 ? <p className="text-muted-foreground text-xs">{t("noTasks")}</p> : null}
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="har-file">{t("fileLabel")}</Label>
            <Input
              key={fileName || "empty"}
              id="har-file"
              type="file"
              accept=".har,.json,application/json"
              onChange={chooseFile}
            />
            {fileName ? <p className="text-muted-foreground text-xs">{t("fileSelected", { name: fileName })}</p> : null}
          </div>

          {result ? <HarImportResultView result={result} /> : null}
          {error ? <p className="text-destructive text-xs">{error}</p> : null}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("close")}
          </Button>
          <Button onClick={submit} disabled={!taskId || !raw || importing}>
            {importing ? t("importing") : t("import")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
