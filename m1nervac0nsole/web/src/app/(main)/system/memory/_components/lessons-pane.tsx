"use client";

import * as React from "react";

import { GraduationCapIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { Lesson, LessonStatus, Task } from "@/lib/types";

const LESSON_STATUSES: LessonStatus[] = ["candidate", "adopted", "retired"];

// LessonsPane is the operator gate over derived lessons: extraction only ever
// writes candidates, and only an adopted lesson reaches an agent prompt, so
// this control is what actually changes agent behavior.
export function LessonsPane({ tasks }: { tasks: Task[] }) {
  const t = useTranslations("memoryPage");
  const [taskId, setTaskId] = React.useState("");
  const [lessons, setLessons] = React.useState<Lesson[]>([]);
  const [mode, setMode] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    if (!taskId) {
      setLessons([]);
      setError("");
      return;
    }
    let active = true;
    setLoading(true);
    setError("");
    api
      .taskLessons(taskId)
      .then((r) => {
        if (!active) return;
        setLessons(r.lessons ?? []);
        setMode(r.mode ?? "");
      })
      .catch((e) => {
        if (active) setError((e as Error).message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [taskId]);

  async function changeStatus(lesson: Lesson, status: LessonStatus) {
    if (status === lesson.status) return;
    try {
      const updated = await api.setLessonStatus(lesson.id, status);
      setLessons((cur) => cur.map((item) => (item.id === updated.id ? updated : item)));
    } catch (e) {
      toast.error(t("lessons.statusFailed", { msg: (e as Error).message }));
    }
  }

  let body: React.ReactNode;
  if (!taskId) {
    body = <p className="p-8 text-center text-muted-foreground text-sm">{t("lessons.pickFirst")}</p>;
  } else if (loading) {
    body = (
      <div className="flex h-40 items-center justify-center">
        <Spinner />
      </div>
    );
  } else if (error) {
    body = <p className="p-8 text-center text-destructive text-sm">{t("lessons.failed", { msg: error })}</p>;
  } else if (lessons.length === 0) {
    body = <p className="p-8 text-center text-muted-foreground text-sm">{t("lessons.empty")}</p>;
  } else {
    body = (
      <Table className="min-w-[48rem] table-fixed" data-testid="lessons-table">
        <TableHeader>
          <TableRow>
            <TableHead className="w-16">{t("lessons.column.id")}</TableHead>
            <TableHead className="w-24">{t("lessons.column.kind")}</TableHead>
            <TableHead>{t("lessons.column.lesson")}</TableHead>
            <TableHead className="w-20">{t("lessons.column.support")}</TableHead>
            <TableHead className="w-32">{t("lessons.column.status")}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {lessons.map((lesson) => (
            <TableRow key={lesson.id}>
              <TableCell className="font-mono text-[11px] text-muted-foreground tabular-nums">#{lesson.id}</TableCell>
              <TableCell>
                <Badge variant="outline" className="px-1 py-0 text-[10px]">
                  {t(`lessons.kind.${lesson.kind}`)}
                </Badge>
              </TableCell>
              <TableCell className="whitespace-normal">
                <div className="flex flex-col gap-1">
                  <span className="font-medium text-xs">{lesson.cue}</span>
                  <span className="text-muted-foreground text-xs">{lesson.action}</span>
                </div>
              </TableCell>
              <TableCell className="text-muted-foreground text-xs tabular-nums">{lesson.support}</TableCell>
              <TableCell>
                <Select value={lesson.status} onValueChange={(v) => void changeStatus(lesson, v as LessonStatus)}>
                  <SelectTrigger size="sm" className="h-7 w-full text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {LESSON_STATUSES.map((status) => (
                      <SelectItem key={status} value={status}>
                        {t(`lessons.status.${status}`)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    );
  }

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-y-auto">
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b px-4 py-3 lg:px-6">
        <GraduationCapIcon className="size-4 text-muted-foreground" />
        <span className="text-muted-foreground text-xs">{t("lessons.hint")}</span>
        <Select value={taskId || "off"} onValueChange={(v) => setTaskId(v === "off" ? "" : v)}>
          <SelectTrigger size="sm" className="ml-auto h-8 w-64 text-xs" aria-label={t("lessons.taskAria")}>
            <SelectValue placeholder={t("lessons.pickTask")} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="off">{t("lessons.off")}</SelectItem>
            {tasks.map((task) => (
              <SelectItem key={task.id} value={task.id}>
                {task.name || task.description || `#${task.id}`}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      <div className="min-h-[16rem] min-w-0 flex-1 overflow-auto">{body}</div>

      {taskId && !loading && !error && lessons.length > 0 ? (
        <p className="shrink-0 border-t px-4 py-2 text-[11px] text-muted-foreground lg:px-6">
          {t("lessons.footer", { mode: mode || "off", count: lessons.length })}
        </p>
      ) : null}
    </div>
  );
}
