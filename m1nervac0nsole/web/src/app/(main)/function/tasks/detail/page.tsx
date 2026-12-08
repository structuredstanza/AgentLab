"use client";

import * as React from "react";

import dynamic from "next/dynamic";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import { ArchiveIcon, ArrowLeftIcon, BrainIcon, CheckIcon, CircleAlertIcon, PauseIcon, PlayIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { ArchiveConfirmDialog, ArchiveEvidenceGateError } from "@/components/archive-confirm-dialog";
import { MemoryReviewNotice, useTaskReviewCounts } from "@/components/memory-review-badge";
import { StatusBadge } from "@/components/status-badge";
import { TaskLLMProfileChain } from "@/components/task-llm-profile-chain";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { usePoll } from "@/hooks/use-poll";
import { ApiError, api } from "@/lib/api";
import { isTerminalTaskStatus } from "@/lib/status";
import type { InterceptApprovalRow, LLMProfile, Stats, Task } from "@/lib/types";

import { SessionsTab } from "./_tabs/sessions-tab";
import { TaskBlockedNotice } from "./task-blocked-notice";

const AssetsTab = dynamic(() => import("./_tabs/assets-tab").then((m) => m.AssetsTab), { ssr: false });
const BroadcastTab = dynamic(() => import("./_tabs/broadcast-tab").then((m) => m.BroadcastTab), { ssr: false });
const BrowserTab = dynamic(() => import("./_tabs/browser-tab").then((m) => m.BrowserTab), { ssr: false });
const CoverageGraphTab = dynamic(() => import("./_tabs/coverage-graph-tab").then((m) => m.CoverageGraphTab), {
  ssr: false,
});
const CredentialsTab = dynamic(() => import("./_tabs/credentials-tab").then((m) => m.CredentialsTab), { ssr: false });
const FindingsTab = dynamic(() => import("./_tabs/findings-tab").then((m) => m.FindingsTab), { ssr: false });
const GraphTab = dynamic(() => import("./_tabs/graph-tab").then((m) => m.GraphTab), { ssr: false });
const InterceptTab = dynamic(() => import("./_tabs/intercept-tab").then((m) => m.InterceptTab), { ssr: false });
const OverviewTab = dynamic(() => import("./_tabs/overview-tab").then((m) => m.OverviewTab), { ssr: false });
const PlanTab = dynamic(() => import("./_tabs/plan-tab").then((m) => m.PlanTab), { ssr: false });
const ReportTab = dynamic(() => import("./_tabs/report-tab").then((m) => m.ReportTab), { ssr: false });
const RetestsTab = dynamic(() => import("./_tabs/retests-tab").then((m) => m.RetestsTab), { ssr: false });

const TAB_VALUES = [
  "sessions",
  "browser",
  "overview",
  "plan",
  "graph",
  "broadcast",
  "findings",
  "retests",
  "credentials",
  "assets",
  "coverage",
  "intercept",
  "report",
] as const;

function taskProfileIDs(task: Task): string[] {
  if (task.llm_profile_ids && task.llm_profile_ids.length > 0) {
    return task.llm_profile_ids.map(String);
  }
  return task.llm_profile_id ? [String(task.llm_profile_id)] : [];
}

function TaskLLMControl({ task, profiles, onUpdated }: { task: Task; profiles: LLMProfile[]; onUpdated: () => void }) {
  const t = useTranslations("taskDetail.llm");
  const [open, setOpen] = React.useState(false);
  const [profileIDs, setProfileIDs] = React.useState<string[]>(() => taskProfileIDs(task));
  const [activeProfileID, setActiveProfileID] = React.useState(
    task.active_llm_profile_id ? String(task.active_llm_profile_id) : (taskProfileIDs(task)[0] ?? ""),
  );
  const [saving, setSaving] = React.useState(false);
  const popoverContentRef = React.useRef<HTMLDivElement>(null);

  const chain = taskProfileIDs(task);
  const exhausted = task.llm_failover_state === "chain_exhausted";
  // The chain can be changed in any state, including terminal states: after a task ends, the main Agent conversation still goes through this chain,
  // so a faulty model on the chain must be replaceable; otherwise a completed task could no longer be interacted with.
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  // A null active profile on an exhausted, non-empty chain is a persisted end
  // cursor. Keep the status display honest; choosing the first profile is only
  // the editor's reset draft and does not mean it is currently active.
  let activeID = chain[0] ?? "";
  if (exhausted) activeID = "";
  if (task.active_llm_profile_id) activeID = String(task.active_llm_profile_id);
  const activeProfile = profiles.find((profile) => profile.id === activeID);
  const currentLabel = exhausted
    ? t("exhausted")
    : (activeProfile?.name ?? (activeID ? t("profileRef", { id: activeID }) : t("followDefault")));
  const activeIndex = chain.indexOf(activeID);
  const backupCount = activeIndex >= 0 ? Math.max(0, chain.length - activeIndex - 1) : 0;
  const currentTitle = [
    currentLabel,
    activeProfile?.model,
    backupCount > 0 ? t("backupCount", { count: backupCount }) : "",
  ]
    .filter(Boolean)
    .join(" · ");
  let editorDescription = t("editorDescription");
  if (terminal) editorDescription = t("editorDescriptionTerminal");
  let saveLabel = t("save");
  if (exhausted) saveLabel = t("saveReset");
  if (saving) saveLabel = t("saving");

  const syncDraft = React.useCallback(() => {
    const next = taskProfileIDs(task);
    setProfileIDs(next);
    setActiveProfileID(task.active_llm_profile_id ? String(task.active_llm_profile_id) : (next[0] ?? ""));
  }, [task]);

  const handleOpenChange = (next: boolean) => {
    setOpen(next);
    if (next) syncDraft();
  };

  const handleProfileIDsChange = (next: string[]) => {
    setProfileIDs(next);
    setActiveProfileID((current) => (next.includes(current) ? current : (next[0] ?? "")));
  };

  const save = async () => {
    setSaving(true);
    try {
      const result = await api.updateTaskLLMProfiles(
        task.id,
        profileIDs.map(Number),
        activeProfileID ? Number(activeProfileID) : undefined,
      );
      if (result.switch_event) {
        toast.info(result.switch_event.summary, { id: `task-${task.id}-llm-${result.switch_event.seq}` });
      } else {
        toast.success(
          result.reopened_intents > 0 ? t("updatedWithReopened", { count: result.reopened_intents }) : t("updated"),
        );
      }
      setOpen(false);
      onUpdated();
    } catch (error) {
      toast.error(t("updateFailed", { message: (error as Error).message }));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger asChild>
        <Button
          size="sm"
          variant={exhausted ? "destructive" : "outline"}
          aria-label={t("controlAria")}
          title={currentTitle}
        >
          <BrainIcon data-icon="inline-start" />
          <span className="hidden max-w-36 truncate lg:inline">{currentLabel}</span>
          {backupCount > 0 && <span className="hidden text-muted-foreground xl:inline">+{backupCount}</span>}
        </Button>
      </PopoverTrigger>
      <PopoverContent ref={popoverContentRef} align="start" className="w-[min(28rem,calc(100vw-2rem))] gap-4 p-4">
        <PopoverHeader>
          <PopoverTitle>{t("chainTitle")}</PopoverTitle>
          <PopoverDescription>{editorDescription}</PopoverDescription>
        </PopoverHeader>

        {exhausted && (
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertTitle>{t("exhaustedTitle")}</AlertTitle>
            <AlertDescription>{task.llm_failover_reason ?? t("exhaustedDesc")}</AlertDescription>
          </Alert>
        )}

        <TaskLLMProfileChain
          profiles={profiles}
          value={profileIDs}
          onValueChange={handleProfileIDsChange}
          activeProfileId={activeProfileID}
          onActiveProfileChange={setActiveProfileID}
          inputId="task-llm-profiles"
          disabled={saving}
          portalContainer={popoverContentRef}
        />

        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" size="sm" onClick={() => setOpen(false)}>
            {t("close")}
          </Button>
          <Button type="button" size="sm" onClick={save} disabled={saving}>
            {saving && <Spinner data-icon="inline-start" />}
            {saveLabel}
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

function TaskDetailInner() {
  const t = useTranslations("taskDetail");
  const router = useRouter();
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const [task, setTask] = React.useState<Task | null>(null);
  const [taskStats, setTaskStats] = React.useState<Stats | null>(null);
  const [paused, setPaused] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = React.useState("sessions");
  // The task's pending approvals, polled once here and shared with the Sessions tab:
  // the header needs the count and the tab needs the rows, and two pollers of the
  // same endpoint downloaded the whole approval history twice every 5 s.
  const [pendingIntercepts, setPendingIntercepts] = React.useState<InterceptApprovalRow[]>([]);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [archiving, setArchiving] = React.useState(false);

  React.useEffect(() => {
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => setProfiles([]));
  }, []);

  const taskStatus = task?.status;
  const terminalTask = isTerminalTaskStatus(taskStatus);

  const interceptSeqRef = React.useRef(0);
  const loadPendingIntercepts = React.useCallback(() => {
    const seq = ++interceptSeqRef.current;
    return api
      .interceptTask(id)
      .then((rows) => {
        if (seq === interceptSeqRef.current) setPendingIntercepts(rows.filter((r) => r.status === "pending"));
      })
      .catch(() => {
        // Polling is best-effort; the next interval retries automatically.
      });
  }, [id]);
  React.useEffect(() => {
    setPendingIntercepts([]);
    void loadPendingIntercepts();
    return () => {
      interceptSeqRef.current++;
    };
  }, [loadPendingIntercepts]);
  usePoll(loadPendingIntercepts, 5000, { enabled: !terminalTask, immediate: false });
  const interceptPendingCount = pendingIntercepts.length;

  const taskLoadInFlight = React.useRef<string | null>(null);
  const load = React.useCallback(() => {
    if (taskLoadInFlight.current === id) return Promise.resolve();
    taskLoadInFlight.current = id;
    return Promise.all([api.task(id), api.stats(id).catch(() => null)])
      .then(([nextTask, s]) => {
        if (taskLoadInFlight.current !== id) return;
        const base = { ...nextTask };
        const at = s?.active_task;
        if (at) {
          base.in_flight = at.in_flight;
          base.goals_total = at.goals_total;
          base.goals_met = at.goals_met;
          base.engine_mode = s?.engine_mode ?? at.engine_mode;
          base.paused = at.paused;
        }
        setTask(base);
        setTaskStats(s);
        setPaused(at?.paused ?? base.paused ?? false);
      })
      .catch(() => {
        // Keep the last rendered task state during a transient poll failure.
      })
      .finally(() => {
        if (taskLoadInFlight.current === id) {
          taskLoadInFlight.current = null;
          setLoaded(true);
        }
      });
  }, [id]);
  React.useEffect(() => {
    void load();
  }, [load]);
  usePoll(load, 5000, { enabled: !terminalTask, immediate: false });

  // Only a finished task's candidate count is final, so the counts call runs
  // when the task becomes terminal instead of on every poll.
  const reviewCount = useTaskReviewCounts(id, terminalTask);

  async function togglePause() {
    if (task && ["done", "failed", "timeout"].includes(task.status)) return;
    const next = !paused;
    try {
      await api.controlTask(id, next ? "pause" : "resume");
      setPaused(next);
      toast.success(next ? t("control.paused") : t("control.resumed"));
    } catch (e) {
      toast.error(t("control.failed", { message: (e as Error).message }));
    }
  }

  async function archiveTask(force = false) {
    if (!task || archiving) return;
    setArchiving(true);
    try {
      await api.archiveTask(task.id, force);
      toast.success(t("archive.queued"));
      router.push("/function/tasks");
    } catch (error) {
      setArchiving(false);
      // The dialog shows the gate refusal and offers the forced retry itself.
      if (error instanceof ApiError && error.status === 409) throw new ArchiveEvidenceGateError(error.message);
      toast.error(t("archive.failed", { message: (error as Error).message }));
      throw error;
    }
  }

  if (!task) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">{loaded ? t("header.notFound", { id }) : t("header.loading")}</p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/tasks">
              <ArrowLeftIcon /> {t("header.backToList")}
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const completed = task.status === "done";
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  // The planner handed this task back: show its own status instead of an engine
  // mode, because "idle" would hide the fact that a human has to act.
  const needsOperator = task.status === "needs_operator";
  const archiveLifecycleEligible = terminal || paused || task.status === "paused" || needsOperator;
  const canArchive = archiveLifecycleEligible && !task.archive_blocked_by_task_id;
  let archiveDisabledReason = task.queued ? t("archive.disabledQueued") : t("archive.disabledRunning");
  if (archiveLifecycleEligible && task.archive_blocked_by_task_id) {
    archiveDisabledReason = t("archive.disabledInherited", { id: task.archive_blocked_by_task_id });
  }
  const engineMode = paused ? "paused" : (task.engine_mode ?? "idle");
  let controlVariant: "default" | "secondary" | "outline" = "outline";
  let controlIcon = <PauseIcon data-icon="inline-start" />;
  let controlLabel = t("control.pause");
  if (terminal) {
    controlVariant = "secondary";
    controlIcon = <CheckIcon data-icon="inline-start" />;
    controlLabel = completed ? t("control.completed") : t("control.ended");
  } else if (paused) {
    controlVariant = "default";
    controlIcon = <PlayIcon data-icon="inline-start" />;
    controlLabel = t("control.resume");
  }
  const archiveTrigger = (
    <Button
      size="icon-sm"
      variant="ghost"
      disabled={!canArchive || archiving}
      aria-label={canArchive ? t("archive.triggerAria") : archiveDisabledReason}
    >
      {archiving ? <Spinner /> : <ArchiveIcon />}
    </Button>
  );

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Top fixed area */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="flex items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/tasks">
              <ArrowLeftIcon />
            </Link>
          </Button>
          <h1 className="min-w-0 flex-1 truncate font-semibold text-sm" title={task.name || task.description}>
            {task.name || task.description}
          </h1>
          <code className="hidden rounded bg-muted px-1.5 py-0.5 font-mono text-muted-foreground text-xs sm:inline">
            {task.id}
          </code>
          <Separator orientation="vertical" className="mx-1 hidden h-4 sm:block" />
          <TaskLLMControl task={task} profiles={profiles} onUpdated={load} />
          <StatusBadge
            domain={terminal || needsOperator ? "task" : "engine"}
            value={terminal || needsOperator ? task.status : engineMode}
            dot
          />
          {canArchive ? (
            <ArchiveConfirmDialog
              taskIds={[task.id]}
              trigger={archiveTrigger}
              onConfirm={(force) => archiveTask(force)}
            />
          ) : (
            <Tooltip>
              <TooltipTrigger asChild>
                <span className="inline-flex">{archiveTrigger}</span>
              </TooltipTrigger>
              <TooltipContent>{archiveDisabledReason}</TooltipContent>
            </Tooltip>
          )}
          <Button size="sm" variant={controlVariant} onClick={togglePause} disabled={terminal}>
            {controlIcon}
            {controlLabel}
          </Button>
        </div>
        <p className="truncate text-muted-foreground text-xs">{task.goal}</p>
        <MemoryReviewNotice task={task} count={reviewCount} />
        <TaskBlockedNotice task={task} />
        {/* Tabs */}
        <div className="no-scrollbar min-w-0 overflow-x-auto">
          <TabsList variant="default" className="min-w-max">
            {TAB_VALUES.map((value) => (
              <TabsTrigger key={value} value={value}>
                {t(`tabs.${value}`)}
                {value === "intercept" && interceptPendingCount > 0 && (
                  <span className="ml-1.5 inline-flex h-4 min-w-[16px] items-center justify-center bg-warning px-1 font-semibold text-[10px] text-background leading-none">
                    {interceptPendingCount > 99 ? "99+" : interceptPendingCount}
                  </span>
                )}
              </TabsTrigger>
            ))}
          </TabsList>
        </div>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        <TabsContent value="sessions" className="mt-0">
          <SessionsTab
            taskId={id}
            taskPaused={task?.status === "paused" || Boolean(task?.paused)}
            taskStatus={task.status}
            pendingIntercepts={pendingIntercepts}
          />
        </TabsContent>
        <TabsContent value="browser" className="mt-0">
          <BrowserTab taskId={id} />
        </TabsContent>
        <TabsContent value="overview" className="mt-0">
          <OverviewTab taskId={id} parentTask={task} parentStats={taskStats} onTaskChanged={load} />
        </TabsContent>
        <TabsContent value="plan" className="mt-0">
          <PlanTab taskId={id} />
        </TabsContent>
        <TabsContent value="graph" className="mt-0">
          <GraphTab taskId={id} />
        </TabsContent>
        <TabsContent value="broadcast" className="mt-0">
          <BroadcastTab taskId={id} />
        </TabsContent>
        <TabsContent value="findings" className="mt-0">
          <FindingsTab taskId={id} taskStatus={task.status} />
        </TabsContent>
        <TabsContent value="retests" className="mt-0">
          <RetestsTab key={id} taskId={id} taskStatus={task.status} />
        </TabsContent>
        <TabsContent value="assets" className="mt-0">
          <AssetsTab taskId={id} />
        </TabsContent>
        <TabsContent value="credentials" className="mt-0">
          <CredentialsTab taskId={id} />
        </TabsContent>
        <TabsContent value="coverage" className="mt-0">
          <CoverageGraphTab taskId={id} coverageEnabled={task?.coverage_enabled !== false} />
        </TabsContent>
        <TabsContent value="intercept" className="mt-0">
          <InterceptTab taskId={id} />
        </TabsContent>
        <TabsContent value="report" className="mt-0">
          <ReportTab taskId={id} />
        </TabsContent>
      </div>
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function TaskDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <TaskDetailInner />
    </React.Suspense>
  );
}
