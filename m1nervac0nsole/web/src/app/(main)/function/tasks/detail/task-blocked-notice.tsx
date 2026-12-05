"use client";

import { useTranslations } from "next-intl";

import type { Task } from "@/lib/types";

// TaskBlockedNotice explains a task the planner handed back. It is read-only:
// the header keeps the status badge and the controls, so this cannot change
// state. Counts come from the task/stats payloads the page already loaded; a
// field that is absent is omitted instead of being rendered as a zero.
export function TaskBlockedNotice({ task }: { task: Task }) {
  const t = useTranslations("taskDetail");
  if (task.status !== "needs_operator") return null;

  const goals =
    typeof task.goals_total === "number" && typeof task.goals_met === "number" && task.goals_total > 0
      ? t("blocked.goals", { met: task.goals_met, total: task.goals_total })
      : null;
  const running = typeof task.in_flight === "number" ? t("blocked.intents", { count: task.in_flight }) : null;

  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      {task.blocked_reason ? (
        <p className="truncate text-warning text-xs" title={task.blocked_reason}>
          {t("blocked.reason", { reason: task.blocked_reason })}
        </p>
      ) : null}
      <p className="truncate text-muted-foreground text-xs">
        {t("blocked.parked")}
        {goals ? ` · ${goals}` : ""}
        {running ? ` · ${running}` : ""}
      </p>
    </div>
  );
}
