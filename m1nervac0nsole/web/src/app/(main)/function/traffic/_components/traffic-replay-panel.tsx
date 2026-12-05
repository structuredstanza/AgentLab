"use client";

import * as React from "react";

import { Loader2Icon, PlayIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { HttpCodeBlock } from "@/components/http-code-block";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { api } from "@/lib/api";
import type { Task, TrafficExchange, TrafficReplayResult } from "@/lib/types";

// Replay never dials directly: the request is sent through the recorder under
// the chosen task's netpolicy session, so a task is required and a destination
// outside its scope is refused with 403.
export function TrafficReplayPanel({ exchange }: { exchange: TrafficExchange }) {
  const t = useTranslations("traffic.replay");
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskId, setTaskId] = React.useState(exchange.task_id ? String(exchange.task_id) : "");
  const [running, setRunning] = React.useState(false);
  const [result, setResult] = React.useState<TrafficReplayResult | null>(null);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    let alive = true;
    api
      .tasks()
      .then((r) => {
        if (alive) setTasks(r.tasks);
      })
      .catch(() => {
        // The task picker stays empty; replay remains disabled rather than guessing a task.
      });
    return () => {
      alive = false;
    };
  }, []);

  async function replay() {
    if (!taskId) return;
    setRunning(true);
    setError("");
    setResult(null);
    try {
      setResult(await api.trafficReplay(exchange.id, Number(taskId)));
    } catch (e) {
      const err = e as { status?: number; message?: string };
      setError(err.status === 403 ? t("scopeRefused", { error: err.message ?? "" }) : (err.message ?? t("failed")));
    } finally {
      setRunning(false);
    }
  }

  const headers = result?.headers.map((h) => `${h.name}: ${h.value}`).join("\n") ?? "";

  return (
    <div className="space-y-4 p-5">
      <div className="space-y-1.5">
        <Label htmlFor="replay-task">{t("taskLabel")}</Label>
        <NativeSelect id="replay-task" value={taskId} onChange={(e) => setTaskId(e.target.value)}>
          <NativeSelectOption value="">{t("taskPlaceholder")}</NativeSelectOption>
          {tasks.map((task) => (
            <NativeSelectOption key={task.id} value={task.id}>
              #{task.id} {task.name || task.description}
            </NativeSelectOption>
          ))}
        </NativeSelect>
        <p className="text-muted-foreground text-xs">{t("taskHint")}</p>
      </div>

      <Button size="sm" onClick={replay} disabled={!taskId || running}>
        {running ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
        {running ? t("running") : t("run")}
      </Button>

      {error ? (
        <div className="border border-destructive/40 bg-destructive/10 px-3 py-2 text-destructive text-xs">{error}</div>
      ) : null}

      {result ? (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span className="font-semibold">
              {t("statusLabel")}: {result.status}
            </span>
            <span className="text-muted-foreground">
              {t("durationLabel")}: {result.duration_ms} ms
            </span>
            {result.truncated ? <span className="text-warning">{t("truncated")}</span> : null}
          </div>
          {headers ? (
            <div>
              <p className="mb-1 font-medium text-xs">{t("headersLabel")}</p>
              <pre className="max-h-40 overflow-auto whitespace-pre-wrap border border-border bg-muted/30 p-2 font-mono text-[11px]">
                {headers}
              </pre>
            </div>
          ) : null}
          <div>
            <p className="mb-1 font-medium text-xs">{t("rawLabel")}</p>
            <div className="max-h-80 overflow-auto border border-border">
              <HttpCodeBlock raw={result.raw} />
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
