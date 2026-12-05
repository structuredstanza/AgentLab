// Real backend client. /api/* is proxied to the Go backend (next.config rewrites).
// Returns the domain types in lib/types.ts. Shapes match the backend handlers;
// a few fields the backend serializes differently (e.g. created_at as a unix int)
// are passed through and formatted at the call site.

import type { ChatMention } from "@/lib/chat-mentions";
import { clampLimit, knowledgeQuery, reflectionQuery } from "@/lib/memory-query";
import { MOCK } from "@/lib/mock/enabled";
import type {
  ActiveFindingRetest,
  Activity,
  Agent,
  AgentDetail,
  AgentTrigger,
  APIToken,
  APITokenCreated,
  ArchiveBatchItem,
  Asset,
  AssetInterceptRule,
  AssetInterceptRuleInput,
  BatchCategoryItem,
  BatchControlItem,
  BrowserDialogAnswer,
  BrowserInput,
  BulkKnowledgeAction,
  BulkKnowledgeResult,
  ChatAttachment,
  CommandRecord,
  Company,
  CompanyScopeMutation,
  CompanyScopeRule,
  Conversation,
  ConvTokenSummary,
  CoverageAssetRefs,
  CoverageEntry,
  CoverageGraphData,
  DeleteTaskOptions,
  DeleteTaskResult,
  Edge,
  EvidenceBodyPreview,
  ExplorationNodePage,
  ExplorationNodeQuery,
  Finding,
  FindingAssetTree,
  FindingDeepenResponse,
  FindingGroupsPage,
  FindingQuery,
  FindingRetest,
  FindingStats,
  FindingStatus,
  FindingsPage,
  FindingTraffic,
  FindingTrafficDetail,
  IntentAsset,
  InterceptApprovalFilter,
  InterceptApprovalRow,
  InterceptDetail,
  InterceptPending,
  InterceptRule,
  InterceptRulePack,
  JudgeConfig,
  JudgeUsage,
  KnowledgeEntry,
  KnowledgeInput,
  KnowledgeKind,
  KnowledgePage,
  KnowledgePatch,
  KnowledgeQuery,
  KnowledgeReview,
  KnowledgeReviewCounts,
  KnowledgeStats,
  KnowledgeUsage,
  Lesson,
  LessonStatus,
  LLMAuthMethod,
  LLMModelInfo,
  LLMPoolStatus,
  LLMProfile,
  LLMProfileUsage,
  LLMRecordDetail,
  LLMRecordItem,
  LLMRefusalFallbackStep,
  LLMRetryOverride,
  LLMRetryPolicy,
  LLMTask,
  LLMUsageResponse,
  MCPAuditRow,
  MCPServer,
  MCPTool,
  MemoryPreview,
  MissingSkill,
  ModelTokenStat,
  NoiseStatus,
  NotificationChannel,
  NotificationDelivery,
  NotificationFilter,
  NotificationMeta,
  PlanDraft,
  PlanDraftList,
  Reflection,
  ReflectionPage,
  ReflectionQuery,
  ReflectionStats,
  SessionTokenUsage,
  Settings,
  Severity,
  SkillCall,
  SkillItem,
  SpeedProfile,
  Stats,
  Task,
  TaskArchive,
  TaskArchivePage,
  TaskAssetScopeMutation,
  TaskCategory,
  TaskConstraint,
  TaskCredential,
  TaskCredentialInput,
  TaskGoal,
  TaskLessons,
  TaskLLMResolutions,
  TaskNode,
  TaskScopeRow,
  TaskScopeRule,
  TaskTemplate,
  TokenTotal,
  TokenUsage,
  Tool,
  ToolArtifact,
  ToolManifest,
  ToolPreview,
  ToolStat,
  TrafficDetail,
  TrafficEvidenceRef,
  TrafficEvidenceRole,
  TrafficHARImportResult,
  TrafficHost,
  TrafficReplayResult,
  TrafficResp,
  TrafficRewriteRule,
  TrafficRewriteRuleInput,
  TrafficStreamPage,
  UsageStats,
  WorkspaceFile,
  WorkspaceListing,
} from "@/lib/types";

// ApiError is an API error that carries the HTTP status code. Server error messages are translated depending on the display language,
// so screen logic should branch on status rather than on the message text.
export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("m1nervac0nsole_token");
}

// The bearer header every API call carries, plus whatever the caller adds.
function authHeaders(init?: RequestInit): Record<string, string> {
  const token = getToken();
  return {
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(init?.headers as Record<string, string> | undefined),
  };
}

// A 401 means the stored credential is gone: drop it and send the operator to
// the login page instead of leaving a screen that silently shows nothing.
function clearSession(): never {
  if (typeof window !== "undefined") {
    localStorage.removeItem("m1nervac0nsole_token");
    document.cookie = "m1nervac0nsole_token=; path=/; max-age=0";
    window.location.href = "/login";
  }
  throw new Error("Unauthorized");
}

export async function http<T>(path: string, init?: RequestInit): Promise<T> {
  if (process.env.NEXT_PUBLIC_MOCK === "1") {
    const { mockHandle } = await import("@/lib/mock/handler");
    return mockHandle<T>(init?.method ?? "GET", path, init?.body ?? null);
  }
  const r = await fetch(`/api${path}`, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...authHeaders(init),
    },
  });
  if (r.status === 401) clearSession();
  if (!r.ok) {
    const fallback = `${init?.method ?? "GET"} ${path}: ${r.status}`;
    let message = fallback;
    try {
      const payload = (await r.json()) as { error?: unknown };
      if (typeof payload.error === "string" && payload.error.trim()) {
        message = payload.error.trim();
      }
    } catch {
      // Keep the status-based fallback for empty or non-JSON error responses.
    }
    throw new ApiError(message, r.status);
  }
  if (r.status === 204) return undefined as T;
  return r.json();
}

// httpRaw is the authenticated fetch for the responses http() cannot decode:
// blobs, plain text and multipart uploads. It owns only the prefix, the bearer
// header and the expired-session handling; the caller owns the body and its own
// error message.
export async function httpRaw(path: string, init?: RequestInit): Promise<Response> {
  const r = await fetch(`/api${path}`, { ...init, headers: authHeaders(init) });
  if (r.status === 401) clearSession();
  return r;
}

// sseUrl builds a URL for Server-Sent Events streams.
//
// Production (static export / Docker): the Go backend serves the web UI *and* the
// SSE streams on the same port, so we default to a same-origin (relative) URL.
// This is what makes reverse-proxy deploys work: a page loaded from
// https://<domain>/ connects to https://<domain>/api/..., which the proxy forwards
// to the backend — no need to expose :8787 publicly. Hardcoding :8787 here used to
// break exactly that (https://<domain>:8787/... is unreachable when only 443 is open).
//
// Dev (next dev): SSE must NOT go through the Next.js `/api` rewrite — that proxy
// buffers the streamed response, so event frames never reach the browser (the
// EventSource opens but receives 0 messages). So in dev only we connect straight
// to the Go backend on :8787, whose CORS is open.
//
// Override either default with NEXT_PUBLIC_SSE_BASE (set it to "" to force same-origin).
//
// Credential: a same-origin stream authenticates with the HttpOnly
// m1nervac0nsole_stream cookie the backend sets at login, so the JWT stays out of
// the URL. Only a cross-origin base (dev :8787, or an explicit override) appends
// ?token=: the browser does not attach that cookie across origins and EventSource
// cannot set headers, so there is no other way to authenticate there.
// mockReport returns a canned Markdown report for the demo.
function mockReport(_task?: string): string {
  return `# Penetration Test Report: Acme Corp

## Overview
- Scope: acme.com (including www / admin / api / shop / vpn subdomains)
- Confirmed findings: 6 (high 3 · medium 3 · low 2)
- Engine mode: exploring

## Key Findings
1. **[High] Default admin password** admin.acme.com admin/admin123 → full control of the back office is possible.
2. **[High] SQL injection** www.acme.com/search?q= → the acme_prod database can be read.
3. **[High] IDOR** api.acme.com/v1/orders?id= → bypasses authorization and reads other users' orders (including phone numbers and addresses).
4. **[Medium] Reflected XSS**, **exposed .git source code**, **no login rate limiting**.

## Recommendations
- Force a back-office password change, enable MFA, and block default passwords.
- Use parameterized queries on the search endpoint and encode its output.
- Add object-level authorization checks (IDOR) to the API and rotate to a strong JWT key.

> (demo) This report was generated from mock data and is for screen demonstration only.`;
}

export function sseUrl(path: string): string {
  const base =
    process.env.NEXT_PUBLIC_SSE_BASE ??
    (process.env.NODE_ENV !== "production" && typeof window !== "undefined"
      ? `${window.location.protocol}//${window.location.hostname}:8787`
      : "");
  const crossOrigin = !!base && (typeof window === "undefined" || base !== window.location.origin);
  const token = crossOrigin ? getToken() : null;
  if (!token) return `${base}${path}`;
  const sep = path.includes("?") ? "&" : "?";
  return `${base}${path}${sep}token=${encodeURIComponent(token)}`;
}

const get = <T>(p: string) => http<T>(p);
const post = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "POST", body: body ? JSON.stringify(body) : undefined });
const put = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PUT", body: body ? JSON.stringify(body) : undefined });
const patch = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PATCH", body: body ? JSON.stringify(body) : undefined });
const del = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "DELETE", body: body ? JSON.stringify(body) : undefined });

// Go serializes nil slices as JSON null — coerce to [].
const arr = <T>(x: T[] | null | undefined): T[] => x ?? [];
const tq = (task?: string, sep: "?" | "&" = "?") => (task ? `${sep}task=${encodeURIComponent(task)}` : "");

// findingFilterParams serializes the discovery page's filter conditions into a query string. List / grouping /
// asset tree / export views share this one implementation. To add a new filter item, only change it here (the backend also parses only this one).
function findingFilterParams(q: Omit<FindingQuery, "page" | "pageSize">): URLSearchParams {
  const p = new URLSearchParams();
  if (q.severity && q.severity !== "all") p.set("severity", q.severity);
  if (q.status && q.status !== "all") p.set("status", q.status);
  // The backend must accept verification_status on the shared findings filter;
  // until it does, the param is ignored and the filter has no effect.
  if (q.verification_status && q.verification_status !== "all") p.set("verification_status", q.verification_status);
  if (q.vulnclass && q.vulnclass !== "all") p.set("vulnclass", q.vulnclass);
  if (q.task && q.task !== "all") p.set("task_id", q.task);
  if (q.query?.trim()) p.set("q", q.query.trim());
  if (q.sort) p.set("sort", q.sort);
  if (q.assetScope) p.set("asset_scope", q.assetScope);
  return p;
}

function interceptPageQuery(page: number, size: number, filter: InterceptApprovalFilter) {
  const query = new URLSearchParams({ page: String(page), size: String(size) });
  if (filter.status) query.set("status", filter.status);
  if (filter.decision_source) query.set("decision_source", filter.decision_source);
  if (filter.decided_by) query.set("decided_by", filter.decided_by);
  return query.toString();
}

// Subscription login (Claude Code, Codex, Antigravity) runs through one SDK flow. The provider sign-in page is opened by the user, never by the console.
interface LLMOAuthPrompt {
  message: string;
  placeholder?: string;
  secret?: boolean;
  allow_empty?: boolean;
}
interface LLMOAuthStart {
  session_id: string;
  status: "pending";
}
export interface LLMOAuthPoll {
  status: "pending" | "complete" | "error" | "cancelled";
  authorization_url?: string;
  instructions?: string;
  progress?: string;
  prompt?: LLMOAuthPrompt;
  email?: string;
  expires_at?: string;
  error?: string;
}
// ToolInstallResult is what POST /api/tool-manifests/{id}/install answers. The
// artifact is the file the toolbox bin directory holds after the run, absent
// when the install published nothing.
export interface ToolInstallResult {
  output: string;
  is_error: boolean;
  available: boolean;
  artifact?: ToolArtifact | null;
}

export const api = {
  // Backend application version number (injected via ldflags at release time; defaults to "dev").
  health: () => get<{ ok: boolean; service: string; version: string }>("/health"),

  // ---- auth ----
  authStatus: () => get<{ initialized: boolean; setup_token_required?: boolean }>("/auth/status"),
  login: (username: string, password: string) => post<{ token: string }>("/auth/login", { username, password }),
  // First-run initialization must also send the setup token that is printed only to the server console, otherwise it is rejected (to prevent remote preemption).
  initPassword: (password: string, setupToken: string) =>
    post<{ token: string }>("/auth/init", { password, setup_token: setupToken }),
  // Changing the password invalidates all previous tokens, so the session continues with the new token from the response.
  changePassword: (oldPassword: string, newPassword: string) =>
    post<{ ok: boolean; token?: string }>("/auth/change-password", {
      old_password: oldPassword,
      new_password: newPassword,
    }),

  // ---- tasks ----
  tasks: () =>
    get<{ tasks: Task[]; active: string }>("/tasks").then((r) => ({ tasks: arr(r.tasks), active: r.active ?? "" })),
  task: (id: string) => get<Task>(`/tasks/${encodeURIComponent(id)}`),
  createTask: (input: {
    name?: string;
    categoryId?: number;
    description: string;
    goal: string;
    speedProfile?: SpeedProfile;
    llmProfileIds?: number[];
    sourceTaskIds?: string[];
    companyIds?: number[];
    timeoutSeconds?: number;
    seedFirstIntent?: boolean;
    planHeartbeatSeconds?: number;
    planQuietMode?: boolean;
    llmRotate?: boolean;
    coverageEnabled?: boolean;
    interceptRules?: AssetInterceptRuleInput[];
    credentials?: TaskCredentialInput[];
  }) =>
    post<Task>("/tasks", {
      name: input.name ?? "",
      category_id: input.categoryId ?? null,
      description: input.description,
      goal: input.goal,
      llm_profile_ids: input.llmProfileIds ?? [],
      speed_profile: input.speedProfile,
      source_task_ids: input.sourceTaskIds ?? [],
      company_ids: input.companyIds ?? [],
      timeout_seconds: input.timeoutSeconds ?? 0,
      seed_first_intent: input.seedFirstIntent ?? false,
      plan_heartbeat_seconds: input.planHeartbeatSeconds ?? 0, // 0 = the backend normalizes it to the default 600 (10min)
      plan_quiet_mode: input.planQuietMode ?? true,
      llm_rotate: input.llmRotate ?? false,
      coverage_enabled: input.coverageEnabled ?? true, // Enabled by default; false = disable the asset coverage feature
      intercept_rules: input.interceptRules ?? [], // Task-level asset interception rules
      credentials: input.credentials ?? [],
    }),
  taskCredentials: (id: string) => get<TaskCredential[]>(`/tasks/${id}/credentials`).then((r) => arr(r)),
  addTaskCredential: (id: string, input: TaskCredentialInput) =>
    post<TaskCredential>(`/tasks/${id}/credentials`, input),
  deleteTaskCredential: (id: string, cid: number) => del(`/tasks/${id}/credentials/${cid}`),
  // Live browser view. The stream is opened with EventSource (sseUrl), so the
  // operator token travels in that query string; these calls carry it in a
  // header. The token arbitrates between two operators, it is not auth.
  browserInput: (id: string, token: string, input: BrowserInput) =>
    http<{ ok: boolean }>(`/tasks/${id}/browser/input`, {
      method: "POST",
      body: JSON.stringify(input),
      headers: { "X-Operator-Token": token },
    }),
  browserDialog: (id: string, token: string, answer: BrowserDialogAnswer) =>
    http<{ ok: boolean }>(`/tasks/${id}/browser/dialog`, {
      method: "POST",
      body: JSON.stringify(answer),
      headers: { "X-Operator-Token": token },
    }),
  browserRelease: (id: string, token: string) =>
    http<void>(`/tasks/${id}/browser/stream`, {
      method: "DELETE",
      headers: { "X-Operator-Token": token },
    }),
  taskCategories: () => get<{ categories: TaskCategory[] }>("/task-categories").then((r) => arr(r.categories)),
  renameTask: (id: string, name: string) => patch<Task>(`/tasks/${id}`, { name }),
  pinTask: (id: string, pinned: boolean) => patch<Task>(`/tasks/${id}`, { pinned }),
  setTaskSpeedProfile: (id: string, speedProfile: SpeedProfile) =>
    patch<Task>(`/tasks/${id}`, { speed_profile: speedProfile }),
  createTaskCategory: (name: string) => post<TaskCategory>("/task-categories", { name }),
  renameTaskCategory: (id: number, name: string) => patch<TaskCategory>(`/task-categories/${id}`, { name }),
  deleteTaskCategory: (id: number) => del<{ deleted: number }>(`/task-categories/${id}`),
  updateTaskCategory: (taskId: string, categoryId?: number) =>
    patch<Task>(`/tasks/${taskId}/category`, { category_id: categoryId ?? null }),
  // categoryId omitted/undefined = remove from category (backend receives null)
  updateTasksCategory: (taskIds: string[], categoryId?: number) =>
    post<{ items: BatchCategoryItem[]; category: TaskCategory | null }>("/tasks/category/batch", {
      task_ids: taskIds,
      category_id: categoryId ?? null,
    }),
  taskTemplates: () => get<{ templates: TaskTemplate[] }>("/task-templates").then((r) => arr(r.templates)),
  createTaskTemplate: (
    input: Pick<TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules">,
  ) => post<TaskTemplate>("/task-templates", input),
  updateTaskTemplate: (
    id: number,
    input: Partial<Pick<TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules">>,
  ) => patch<TaskTemplate>(`/task-templates/${id}`, input),
  deleteTaskTemplate: (id: number) => del<{ deleted: number }>(`/task-templates/${id}`),
  updateTaskLLMProfiles: (id: string, llmProfileIds: number[], activeLLMProfileId?: number) =>
    put<{
      id: string;
      llm_profile_ids: number[];
      active_llm_profile_id?: number;
      llm_failover_state: string;
      reopened_intents: number;
      switch_event?: Activity;
    }>(`/tasks/${id}/llm`, {
      llm_profile_ids: llmProfileIds,
      active_llm_profile_id: activeLLMProfileId ?? null,
    }),
  deleteTask: (id: string, options: DeleteTaskOptions) => del<DeleteTaskResult>(`/tasks/${id}`, options),
  controlTask: (id: string, action: "pause" | "resume") =>
    post<{ id: string; paused: boolean; queued: boolean; status: string }>(`/tasks/${id}/control`, { action }),
  controlTasksBatch: (taskIds: string[], action: "pause" | "resume") =>
    post<{ items: BatchControlItem[] }>("/tasks/control/batch", { task_ids: taskIds, action }),
  taskArchives: (input?: { page?: number; size?: number; q?: string; state?: string }) => {
    const query = new URLSearchParams();
    query.set("page", String(input?.page ?? 1));
    query.set("size", String(input?.size ?? 20));
    if (input?.q) query.set("q", input.q);
    if (input?.state) query.set("state", input.state);
    return get<TaskArchivePage>(`/task-archives?${query.toString()}`).then((response) => ({
      ...response,
      items: arr(response.items),
    }));
  },
  taskArchive: (id: number) => get<TaskArchive>(`/task-archives/${id}`),
  // force overrides the evidence gate: a finding that is not HTTP traffic has
  // nothing to bind, so it must not block the archive forever.
  archiveTask: (id: string, force = false) => post<TaskArchive>(`/tasks/${id}/archive`, force ? { force } : undefined),
  archiveTasks: (taskIds: string[], force = false) =>
    post<{ items: ArchiveBatchItem[] }>("/tasks/archive/batch", { task_ids: taskIds, force }),
  restoreTaskArchive: (id: number) => post<TaskArchive>(`/task-archives/${id}/restore`),
  restoreTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/restore/batch", { archive_ids: archiveIds }),
  deleteTaskArchive: (id: number) => del<TaskArchive>(`/task-archives/${id}`),
  deleteTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/delete/batch", { archive_ids: archiveIds }),
  controlIntent: (
    taskId: string,
    intentId: string,
    action: "pause" | "resume" | "cancel",
    reason?: string,
    // For cancel only: soft (default, soft delete, intent is set to deleted and the deletion reason is recorded) | hard (hard delete, cascades to remove exclusively owned descendants).
    mode?: "soft" | "hard",
  ) =>
    post<{
      id: number;
      state: "paused" | "open" | "deleted" | "";
      deleted?: { intents: number; facts: number; findings: number; activities: number };
    }>(`/tasks/${taskId}/intents/${intentId}/control`, { action, reason: reason ?? "", mode: mode ?? "soft" }),
  sendWorkerMessage: (taskId: string, intentId: string, message: string, requestId: string) =>
    post<{
      id: number;
      state: "running";
      accepted: true;
      request_id: string;
    }>(`/tasks/${taskId}/intents/${intentId}/messages`, { message, request_id: requestId }),
  taskLLMResolution: (id: string) => get<TaskLLMResolutions>(`/tasks/${id}/llm/resolution`),
  // Re-run an intent that did not complete successfully (blocked/exhausted/stopped): reset it to open; the worker will claim it again and run it from the beginning.
  rerunIntent: (taskId: string, intentId: string) =>
    post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/${intentId}/rerun`),
  // Batch re-run all blocked intents for this task (when a single network/LLM disconnect leaves multiple blocked entries, retry them all with one click).
  rerunBlocked: (taskId: string) => post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/rerun-blocked`),
  // ---- stats ----
  stats: (task?: string) => get<Stats>(`/stats${tq(task)}`),
  // Asset test coverage (rough estimate, for reference): proportion of in-scope assets touched by a fact, plus total/tested counts by type.
  taskCoverage: (id: string) =>
    get<{
      enabled: boolean; // Whether the asset coverage feature is enabled; when false, the remaining fields are zero values
      scope_rows: number;
      denominator: number;
      tested: number;
      pct: number | null;
      by_type: { type: string; total: number; tested: number }[];
    }>(`/tasks/${id}/coverage`),
  // Asset coverage graph: all in-scope assets plus root domain/company nodes used for connections, including tested/in_scope.
  taskCoverageGraph: (id: string) => get<CoverageGraphData>(`/tasks/${id}/coverage-graph`),
  // Coverage ledger: one row per (target, technique, outcome) the task actually tried.
  taskCoverageLedger: (id: string) =>
    get<{ items: CoverageEntry[] | null }>(`/tasks/${id}/coverage-ledger`).then((r) => arr(r.items)),
  // Auto-generated report artifact stored at task close; null when the task never produced one (404).
  reportArtifact: async (id: string): Promise<string | null> => {
    const r = await httpRaw(`/tasks/${id}/report/artifact`);
    if (r.status === 404) return null;
    if (!r.ok) throw new ApiError(`GET /tasks/${id}/report/artifact: ${r.status}`, r.status);
    return r.text();
  },
  // Lessons visible to one task; PATCH moves one through candidate -> adopted/retired.
  taskLessons: (id: string) => get<TaskLessons>(`/tasks/${id}/lessons`),
  setLessonStatus: (id: number, status: LessonStatus) =>
    patch<{ lesson: Lesson }>(`/lessons/${id}`, { status }).then((r) => r.lesson),
  // Global llm_usage aggregation (new token view for the dashboard): totals by profile plus buckets by day.
  usageStats: (days = 365) => get<UsageStats>(`/tokens/usage?days=${days}`),
  // ---- Target management (overview) ----
  // All goals for this task (text/vulnclass/state).
  taskGoals: (id: string) =>
    get<{ goals: TaskGoal[] | null }>(`/tasks/${id}/goals`).then((response) => ({ goals: arr(response.goals) })),
  // Manually added goal: write it to the graph and notify the planner, and revive the task.
  addGoal: (id: string, text: string, vulnclass?: string) =>
    post<TaskGoal>(`/tasks/${id}/goals`, { text, vulnclass: vulnclass ?? "" }),
  // Manually modified goal text (and vulnclass): notify the planner that it changed from old to new, and revive the task.
  updateGoal: (id: string, goalId: string, text: string, vulnclass?: string) =>
    patch<TaskGoal>(`/tasks/${id}/goals/${goalId}`, { text, vulnclass: vulnclass ?? "" }),
  // Manually deleted goal (hard delete): notify the planner; deletion does not revive the task.
  deleteGoal: (id: string, goalId: string) => del<{ ok: boolean }>(`/tasks/${id}/goals/${goalId}`),

  // ---- Operation constraint management (overview) ----
  // All operation constraints for this task (allow/deny).
  taskConstraints: (id: string) =>
    get<{ constraints: TaskConstraint[] | null }>(`/tasks/${id}/constraints`).then((response) => ({
      constraints: arr(response.constraints),
    })),
  // Newly added constraint (planner is not notified; the next planning round will read it naturally).
  addConstraint: (id: string, text: string, kind: TaskConstraint["kind"]) =>
    post<TaskConstraint>(`/tasks/${id}/constraints`, { text, kind }),
  // Modified constraint (text + allow/deny).
  updateConstraint: (id: string, constraintId: string, text: string, kind: TaskConstraint["kind"]) =>
    patch<TaskConstraint>(`/tasks/${id}/constraints/${constraintId}`, { text, kind }),
  // Delete the constraint.
  deleteConstraint: (id: string, constraintId: string) =>
    del<{ ok: boolean }>(`/tasks/${id}/constraints/${constraintId}`),

  // ---- Task-level asset intercept/allow rules (overview) ----
  taskInterceptRules: (id: string) =>
    get<{ rules: AssetInterceptRule[] | null }>(`/tasks/${id}/intercept-rules`).then((r) => arr(r.rules)),
  createTaskInterceptRule: (id: string, rule: AssetInterceptRuleInput) =>
    post<AssetInterceptRule>(`/tasks/${id}/intercept-rules`, rule),
  updateTaskInterceptRule: (id: string, ruleId: number, rule: AssetInterceptRuleInput) =>
    put<AssetInterceptRule>(`/tasks/${id}/intercept-rules/${ruleId}`, rule),
  deleteTaskInterceptRule: (id: string, ruleId: number) =>
    del<{ deleted: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}`),
  toggleTaskInterceptRule: (id: string, ruleId: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}/toggle`, { enabled }),

  // List of test scopes for this task (including scopes inherited from the source task).
  taskScope: (id: string) => get<{ scope: TaskScopeRow[] }>(`/tasks/${id}/scope`),
  // Manually add one test scope (kind=company/root_domain/subdomain/ip/cidr).
  addTaskScope: (id: string, kind: string, value: string, reason?: string) =>
    post<TaskScopeRow>(`/tasks/${id}/scope`, { kind, value, reason }),
  // Delete one test scope from this task.
  deleteTaskScope: (id: string, scopeId: number) => del<{ ok: boolean }>(`/tasks/${id}/scope/${scopeId}`),
  // Scope rules: the operator's explicit layer over the accumulated rows.
  taskScopeRules: (id: string) => get<{ rules: TaskScopeRule[] }>(`/tasks/${id}/scope/rules`).then((r) => arr(r.rules)),
  addTaskScopeRule: (id: string, effect: "include" | "exclude", pattern: string, note: string) =>
    post<{ id: number }>(`/tasks/${id}/scope/rules`, { effect, pattern, note }),
  deleteTaskScopeRule: (id: string, ruleId: number) => del<{ ok: boolean }>(`/tasks/${id}/scope/rules/${ruleId}`),
  updateTaskScopeRule: (id: string, ruleId: number, effect: "include" | "exclude", pattern: string, note: string) =>
    put<{ ok: boolean }>(`/tasks/${id}/scope/rules/${ruleId}`, { effect, pattern, note }),
  // A rule grants only once approved; an exclude binds without approval.
  setTaskRuleAuthorized: (taskId: string, ruleId: number, authorized: boolean) =>
    post<{ ok: boolean; authorized: boolean }>(
      `/tasks/${taskId}/policy/rules/${ruleId}/${authorized ? "authorize" : "revoke"}`,
    ),
  // Intents / facts / findings associated with an asset in this task (used by the graph node drawer).
  taskAssetRefs: (id: string, assetId: number) => get<CoverageAssetRefs>(`/tasks/${id}/asset-refs?asset_id=${assetId}`),

  // ---- drafted engagement plans ----
  // The task's drafts, newest first. At most one is pending (status "draft").
  planDrafts: (taskId: string) => get<PlanDraftList>(`/tasks/${taskId}/plans`).then((r) => arr(r.items)),
  // Applying writes the proposal into the graph. allowInclude acknowledges that
  // the proposal widens the task scope; the backend rejects it otherwise.
  applyPlanDraft: (taskId: string, draftId: number, allowInclude: boolean) =>
    post<{ draft: PlanDraft }>(`/tasks/${taskId}/plans/${draftId}/apply`, { allow_include: allowInclude }).then(
      (r) => r.draft,
    ),
  discardPlanDraft: (taskId: string, draftId: number) => del<{ ok: boolean }>(`/tasks/${taskId}/plans/${draftId}`),

  // ---- workspace file manager (workDir) ----
  workspaceList: (path = "") => get<WorkspaceListing>(`/workspace/list?path=${encodeURIComponent(path)}`),
  workspaceRead: (path: string) => get<WorkspaceFile>(`/workspace/read?path=${encodeURIComponent(path)}`),
  workspaceWrite: (path: string, content: string) =>
    post<{ ok: boolean; path: string }>(`/workspace/write`, { path, content }),
  workspaceMkdir: (path: string) => post<{ ok: boolean; path: string }>(`/workspace/mkdir`, { path }),
  workspaceDelete: (path: string) => del<{ ok: boolean }>(`/workspace/delete?path=${encodeURIComponent(path)}`),
  workspaceUpload: async (dir: string, files: File[]) => {
    if (MOCK) return { uploaded: files.length };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const r = await httpRaw(`/workspace/upload?path=${encodeURIComponent(dir)}`, { method: "POST", body: fd });
    if (!r.ok) throw new Error(`Upload failed: ${r.status}`);
    return r.json() as Promise<{ uploaded: number }>;
  },
  workspaceDownload: async (path: string) => {
    let blob: Blob;
    if (MOCK) {
      blob = new Blob([`(demo) Example download content for ${path}.`], { type: "text/plain" });
    } else {
      const r = await httpRaw(`/workspace/download?path=${encodeURIComponent(path)}`);
      if (!r.ok) throw new Error(`Download failed: ${r.status}`);
      blob = await r.blob();
    }
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = path.split("/").pop() || "download";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
  },

  // ---- assets ----
  // Server-side paginated: pass limit/offset, get back the page + full match total.
  assets: (type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(`/assets?type=${type}&limit=${limit}&offset=${offset}`).then(
      (r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 }),
    ),
  searchAssets: (dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?dsl=${encodeURIComponent(dsl)}${type ? `&type=${encodeURIComponent(type)}` : ""}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  assetCounts: (taskId = "") =>
    get<Record<string, number>>(`/assets/counts${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`),
  deleteAssets: (ids: number[]) =>
    http<{ deleted: number }>("/assets", { method: "DELETE", body: JSON.stringify({ ids }) }),
  // task-scoped view of the same endpoint — server-side paginated like `assets`
  taskAssets: (taskId: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  // DSL search scoped to a task — the backend forces the task_id filter, so it
  // always stays within that task's assets (same DSL grammar as `searchAssets`).
  searchTaskAssets: (taskId: string, dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&dsl=${encodeURIComponent(dsl)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  registerTaskAssetScopes: (taskId: string, scope: CompanyScopeRule[]) =>
    post<TaskAssetScopeMutation>(`/tasks/${taskId}/assets`, { scope }),
  detachTaskAsset: (taskId: string, assetId: number) => del<{ detached: number }>(`/tasks/${taskId}/assets/${assetId}`),
  taskIntentAssets: (taskId: string) =>
    get<{ assets: IntentAsset[] }>(`/tasks/${taskId}/intent-assets`).then((r) => arr(r.assets)),

  // ---- companies (enterprise + asset scope; sole source of ownership) ----
  companies: () => get<Company[]>("/companies").then(arr),
  createCompany: (name: string, scope: CompanyScopeRule[]) =>
    post<{ id: number; created: boolean; scope_added?: number; scope_invalid?: number; scope_errors?: string[] }>(
      "/companies",
      {
        name,
        scope,
      },
    ),
  addCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
    }),
  updateCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
      reset: true,
    }),
  deleteCompany: (id: number, deleteAssets = false) =>
    http<{ deleted: number; assets_deleted: number }>(`/companies/${id}`, {
      method: "DELETE",
      body: JSON.stringify({ delete_assets: deleteAssets }),
    }),

  // ---- exploration (per task) ----
  findings: (task?: string) => get<Finding[]>(`/exploration/findings${tq(task)}`).then(arr),
  findingsPage: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingsPage>(`/exploration/findings?${p.toString()}`);
  },
  findingGroups: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingGroupsPage>(`/exploration/findings/groups?${p.toString()}`);
  },
  // findingAssetTree gets the left-side tree for the "by asset" view: it only includes assets with findings and their ancestors,
  // Node with subtree aggregate counts. Not paginated: the tree is a navigation structure, so it is fetched in one go.
  findingAssetTree: (q: Omit<FindingQuery, "page" | "pageSize">) =>
    get<FindingAssetTree>(`/exploration/findings/asset-tree?${findingFilterParams(q).toString()}`),
  findingStats: () => get<FindingStats>("/exploration/findings/stats"),
  // exportFindings triggers an export from the findings page and downloads the file. When scope=selected, pass ids (a list of finding_id values);
  // when scope=filtered, pass the current filters (reusing the filter fields of FindingQuery); scope=all ignores filters.
  exportFindings: async (opts: {
    format: "md-single" | "md-zip" | "csv" | "json";
    scope: "filtered" | "all" | "selected";
    filters?: Omit<FindingQuery, "page" | "pageSize">;
    ids?: string[];
  }) => {
    const p = new URLSearchParams({ format: opts.format, scope: opts.scope });
    if (opts.scope === "selected") {
      p.set("ids", (opts.ids ?? []).join(","));
    } else if (opts.scope === "filtered" && opts.filters) {
      for (const [k, v] of findingFilterParams(opts.filters)) p.set(k, v);
    }
    const r = await httpRaw(`/exploration/findings/export?${p.toString()}`);
    if (!r.ok) throw new Error(`export: ${r.status}`);
    const blob = await r.blob();
    // The file name prefers the Content-Disposition header from the backend; if that is unavailable, fall back to the default name.
    const disp = r.headers.get("Content-Disposition") ?? "";
    const m = disp.match(/filename="?([^"]+)"?/);
    const filename = m?.[1] ?? `findings-export`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
  getFinding: (id: string, contextTaskId?: string) =>
    get<Finding>(
      `/exploration/findings/${id}${contextTaskId ? `?context_task=${encodeURIComponent(contextTaskId)}` : ""}`,
    ),
  findingTraffic: (id: string, contextTask?: string) =>
    get<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  bindFindingTraffic: (id: string, traffic_refs: TrafficEvidenceRef[], contextTask?: string) =>
    post<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { traffic_refs },
    ),
  editFindingTraffic: (
    id: string,
    bindingId: string,
    version: number,
    fields: { role: TrafficEvidenceRole; note: string },
    contextTask?: string,
  ) =>
    patch<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version, ...fields },
    ),
  removeFindingTraffic: (id: string, bindingId: string, version: number, contextTask?: string) =>
    del<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version },
    ),
  orderFindingTraffic: (id: string, binding_ids: string[], version: number, contextTask?: string) =>
    http<FindingTraffic>(
      `/exploration/findings/${id}/traffic/order${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { method: "PUT", body: JSON.stringify({ binding_ids, version }) },
    ),
  findingTrafficDetail: (id: string, bindingId: string, contextTask?: string) =>
    get<FindingTrafficDetail>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  findingTrafficBody: (
    id: string,
    bindingId: string,
    side: "request" | "response",
    offset: number,
    contextTask?: string,
  ) =>
    get<EvidenceBodyPreview>(
      `/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&offset=${offset}${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  downloadFindingTrafficBody: async (
    id: string,
    bindingId: string,
    side: "request" | "response",
    contextTask?: string,
  ) => {
    const response = await httpRaw(
      `/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&download=1${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    );
    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: "Download failed" }));
      throw new Error(error.error ?? "Download failed");
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `evidence-${bindingId}-${side}.bin`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  // Vulnerability chain: the subgraph (nodes + relationships) from this vulnerability's node back to the task's initial node.
  findingLineage: (id: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/findings/${id}/lineage`),
  setFindingStatus: (id: string, status: FindingStatus) => patch<Finding>(`/exploration/findings/${id}`, { status }),
  // One triage state for many findings; the backend caps one batch at 200 ids
  // and reports how many rows actually changed.
  bulkFindingStatus: (ids: string[], status: FindingStatus) =>
    post<{ updated: number }>("/findings/bulk-status", { ids: ids.map(Number), status }),
  setFindingSeverity: (id: string, severity: Severity) => patch<Finding>(`/exploration/findings/${id}`, { severity }),
  // Saves a vulnerability's name/category/severity level in one request (used for inline editing in the findings list); only the fields that are present are sent.
  updateFinding: (
    id: string,
    fields: { name?: string; vulnclass?: string; severity?: Severity; status?: FindingStatus },
  ) => patch<Finding>(`/exploration/findings/${id}`, fields),
  // Delete vulnerability: remove the findings record + the source exploration node (it disappears from the findings list, the task findings Tab/, and the exploration graph alike).
  deleteFinding: (id: string) => del<{ deleted: boolean; id: number }>(`/exploration/findings/${id}`),
  findingRetests: (id: string) =>
    get<{ retests: FindingRetest[] }>(`/exploration/findings/${encodeURIComponent(id)}/retests`).then((r) =>
      arr(r.retests),
    ),
  activeFindingRetests: () =>
    get<{ retests: ActiveFindingRetest[] }>("/exploration/findings/retests/active").then((r) => arr(r.retests)),
  startFindingRetest: (id: string, notes: string) =>
    post<{ retest: FindingRetest; created: boolean }>(`/exploration/findings/${encodeURIComponent(id)}/retests`, {
      notes,
    }),
  deepenFinding: (id: string, description: string) =>
    post<FindingDeepenResponse>(`/exploration/findings/${id}/deepen`, { description }),
  intents: (task?: string) => get<TaskNode[]>(`/exploration/intents${tq(task)}`).then(arr),
  tokenStats: (task?: string) =>
    get<{ workers: TokenUsage[]; sessions: SessionTokenUsage[]; total: TokenTotal }>(
      `/exploration/tokens${tq(task)}`,
    ).then((r) => ({
      workers: arr(r.workers),
      sessions: arr(r.sessions),
      total: r.total,
    })),
  conversationTokens: () =>
    get<ConvTokenSummary[]>("/tokens/conversations")
      .then(arr)
      .catch(() => [] as ConvTokenSummary[]),
  explorationGraph: (task?: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/graph${tq(task)}`),
  // Broadcast board: exploration nodes paginated by server creation order (newest first by default).
  explorationNodes: (task: string, query: ExplorationNodeQuery = {}) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    q.set("page", String(query.page ?? 1));
    q.set("size", String(query.size ?? 20));
    if (query.kinds?.length) q.set("kind", query.kinds.join(","));
    if (query.states?.length) q.set("state", query.states.join(","));
    if (query.q?.trim()) q.set("q", query.q.trim());
    if (query.order === "asc") q.set("order", "asc");
    return get<ExplorationNodePage>(`/exploration/nodes?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      total: r.total ?? 0,
      page: r.page ?? 1,
      size: r.size ?? query.size ?? 20,
      edges: arr(r.edges),
      refs: r.refs ?? {},
      assets: r.assets ?? {},
    }));
  },
  activity: (task?: string, opts?: { intent?: string; since?: number; limit?: number }) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    if (opts?.intent) q.set("intent", opts.intent);
    if (opts?.since) q.set("since", String(opts.since));
    if (opts?.limit) q.set("limit", String(opts.limit));
    return get<{ items: Activity[]; cursor: number }>(`/exploration/activity?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      cursor: r.cursor ?? 0,
    }));
  },
  activityDetail: (id: number, task?: string) => get<{ detail: string }>(`/exploration/activity/${id}${tq(task)}`),
  // Reverse-paginated session history. session = "main" | "plan" | "intent:<id>".
  // before=0 → latest page; before=<id> → the older page ending before that id.
  // snapshotCursor is the TASK-level max id at query time — open the task SSE at
  // since=snapshotCursor so history (id≤cursor) and the live tail (id>cursor) meet
  // gap-free. hasMore = still-older steps exist (drives scroll-up loading).
  activityHistory: (task: string, session: string, before = 0, limit = 200) => {
    const q = new URLSearchParams({ session, limit: String(limit) });
    if (task) q.set("task", task);
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; snapshot_cursor: number; earliest_cursor: number; has_more: boolean }>(
      `/exploration/activity/history?${q.toString()}`,
    ).then((r) => ({
      items: arr(r.items),
      snapshotCursor: r.snapshot_cursor ?? 0,
      earliestCursor: r.earliest_cursor ?? 0,
      hasMore: !!r.has_more,
    }));
  },
  // Paged worker (intent) session list — reaches past the legacy fixed 300 cap.
  // before=0 → newest page; before=<id> → older page. has_more = older intents exist.
  intentsPage: (task: string, before = 0, limit = 300) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (task) q.set("task", task);
    q.set("before", String(before > 0 ? before : 0));
    q.set("page", "1"); // marker so the backend returns the paged {items,has_more} shape
    return get<{ items: TaskNode[]; has_more: boolean }>(`/exploration/intents?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      hasMore: !!r.has_more,
    }));
  },

  // Main-agent conversation segments of a task. Each segment is a resettable session
  // (clean transcript/context) over the same task; `current` is the writable one.
  mainSessions: (task: string) =>
    get<{ sessions: { seq: number; created_at: string }[]; current: number }>(
      `/exploration/main-sessions${tq(task)}`,
    ).then((r) => ({ sessions: arr(r.sessions), current: r.current ?? 0 })),
  // Start a fresh main-agent session segment (does not touch the task's graph/assets/goal).
  newMainSession: (task: string) =>
    post<{ seq: number; created_at: string; current: number }>(`/exploration/main-session/new${tq(task)}`),

  // ---- traffic / audit / report / chat ----
  traffic: (
    page = 0,
    size = 100,
    host = "",
    method = "",
    q = "",
    opts: {
      body?: string;
      path?: string;
      status?: string;
      respMin?: string;
      respMax?: string;
      sort?: string;
      order?: string;
    } = {},
  ) =>
    get<TrafficResp>(
      `/traffic?page=${page}&size=${size}` +
        (host ? `&host=${encodeURIComponent(host)}` : "") +
        (method && method !== "all" ? `&method=${encodeURIComponent(method)}` : "") +
        (q ? `&q=${encodeURIComponent(q)}` : "") +
        (opts.body ? `&body=${encodeURIComponent(opts.body)}` : "") +
        (opts.path ? `&path=${encodeURIComponent(opts.path)}` : "") +
        (opts.status && opts.status !== "all" ? `&status=${encodeURIComponent(opts.status)}` : "") +
        (opts.respMin ? `&resp_min=${encodeURIComponent(opts.respMin)}` : "") +
        (opts.respMax ? `&resp_max=${encodeURIComponent(opts.respMax)}` : "") +
        (opts.sort ? `&sort=${encodeURIComponent(opts.sort)}` : "") +
        (opts.order ? `&order=${encodeURIComponent(opts.order)}` : ""),
    ),
  trafficExchange: (id: string) => get<TrafficDetail>(`/traffic/exchange?id=${encodeURIComponent(id)}`),
  trafficHosts: () => get<{ hosts: TrafficHost[] }>(`/traffic/hosts`),
  trafficDeleteHost: (host: string) => del<{ deleted: number }>(`/traffic?host=${encodeURIComponent(host)}`),
  trafficDeleteHosts: (hosts: string[]) => del<{ deleted: number }>(`/traffic/hosts`, { hosts }),
  // Purges every exchange and compacts the index; `reclaimed` is the bytes of
  // index handed back to the filesystem. Evidence bound to findings is kept.
  trafficDeleteAll: () => del<{ deleted: number; reclaimed: number }>(`/traffic/all`),

  // HAR 1.2 import: raw document text, scope-checked entry by entry against the
  // task's policy. The task is required, so imported hosts are authorized.
  trafficImportHAR: (taskId: number, raw: string) =>
    http<TrafficHARImportResult>(`/traffic/har/import?task_id=${taskId}`, { method: "POST", body: raw }),
  // HAR 1.2 export: explicit ids, or every exchange matching the page filters.
  trafficExportHAR: async (
    filters: {
      host?: string;
      method?: string;
      q?: string;
      body?: string;
      path?: string;
      status?: string;
      respMin?: string;
      respMax?: string;
      sort?: string;
      order?: string;
    },
    ids: string[],
  ): Promise<Response> => {
    const p = new URLSearchParams();
    if (filters.host) p.set("host", filters.host);
    if (filters.method && filters.method !== "all") p.set("method", filters.method);
    if (filters.q) p.set("q", filters.q);
    if (filters.body) p.set("body", filters.body);
    if (filters.path) p.set("path", filters.path);
    if (filters.status && filters.status !== "all") p.set("status", filters.status);
    if (filters.respMin) p.set("resp_min", filters.respMin);
    if (filters.respMax) p.set("resp_max", filters.respMax);
    if (filters.sort) p.set("sort", filters.sort);
    if (filters.order) p.set("order", filters.order);
    if (ids.length > 0) p.set("ids", ids.join(","));
    const r = await httpRaw(`/traffic/har/export?${p.toString()}`);
    if (!r.ok) {
      let message = `GET /traffic/har/export: ${r.status}`;
      try {
        const payload = (await r.json()) as { error?: unknown };
        if (typeof payload.error === "string" && payload.error.trim()) message = payload.error.trim();
      } catch {
        // Keep the status-based fallback for an empty or non-JSON error body.
      }
      throw new ApiError(message, r.status);
    }
    return r;
  },
  // Replays one exchange through the recorder under the task's netpolicy
  // session. A rejected destination comes back as a 403 scope refusal.
  trafficReplay: (id: string, taskId: number) => post<TrafficReplayResult>(`/traffic/replay`, { id, task_id: taskId }),
  // WebSocket transcript page; direction "" lists both sides.
  trafficMessages: (id: string, direction = "", offset = 0, limit = 200) =>
    get<TrafficStreamPage>(
      `/traffic/messages?id=${encodeURIComponent(id)}&direction=${encodeURIComponent(direction)}&offset=${offset}&limit=${limit}`,
    ),
  trafficRewriteRules: () => get<{ rules: TrafficRewriteRule[] }>(`/traffic/rewrite-rules`),
  trafficCreateRewriteRule: (rule: TrafficRewriteRuleInput) => post<TrafficRewriteRule>(`/traffic/rewrite-rules`, rule),
  trafficUpdateRewriteRule: (id: number, rule: TrafficRewriteRuleInput) =>
    patch<TrafficRewriteRule>(`/traffic/rewrite-rules/${id}`, rule),
  trafficDeleteRewriteRule: (id: number) => del<{ deleted: number }>(`/traffic/rewrite-rules/${id}`),
  trafficToggleRewriteRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/traffic/rewrite-rules/${id}/toggle`, { enabled }),

  // ---- noise governor ----
  noise: () => get<NoiseStatus>(`/noise`),

  // ---- app settings (runtime toggles) ----
  settings: () => get<Settings>(`/settings`),
  setSettings: (patch: Partial<Settings>) => put<Settings>(`/settings`, patch),
  // Run a real "test" search with the given (or saved) config to verify it works.
  testWebSearch: (patch: {
    web_search_backend?: string;
    web_search_proxy?: string;
    brave_search_api_key?: string;
    tavily_search_api_key?: string;
  }) => post<{ ok: boolean; error?: string; count?: number; backend?: string }>(`/settings/web-search/test`, patch),

  // ---- Vulnerability IM push ----
  // Channels are multi-instance resources (multiple bots of the same type can be configured, each with its own filter rules), so they are grouped separately,
  // rather than being stuffed into the flat settings key-value store.
  notifyMeta: () => get<NotificationMeta>(`/notify/meta`),
  // Per-message render caps; omitted fields keep their stored value, 0 = no truncation.
  notifyPutLimits: (limits: { summary_max_runes?: number; assets_max_shown?: number }) =>
    put<{ summary_max_runes: number; assets_max_shown: number }>("/notify/limits", limits),
  notifyChannels: () => get<{ channels: NotificationChannel[] }>(`/notify/channels`).then((r) => arr(r.channels)),
  notifyCreateChannel: (payload: {
    name: string;
    kind: string;
    enabled?: boolean;
    mode?: string;
    config: Record<string, unknown>;
    filter?: NotificationFilter;
    rate_per_min?: number;
  }) => post<{ id: number }>(`/notify/channels`, payload),
  // PATCH semantics: submit only the fields to be changed. Masked values in config that are echoed back unchanged mean "keep the original value."
  notifyUpdateChannel: (
    id: number,
    payload: {
      name?: string;
      kind?: string;
      enabled?: boolean;
      mode?: string;
      config?: Record<string, unknown>;
      filter?: NotificationFilter;
      rate_per_min?: number;
    },
  ) => patch<{ id: number }>(`/notify/channels/${id}`, payload),
  notifyDeleteChannel: (id: number) => del<{ ok: boolean }>(`/notify/channels/${id}`),
  // Sends a test message synchronously; on failure the backend returns the channel's raw error so the configuration can be troubleshot.
  notifyTestChannel: (id: number) => post<{ ok: boolean; latency_ms: number }>(`/notify/channels/${id}/test`),
  notifyDeliveries: (q: { channelId?: number; state?: string; page?: number; pageSize?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.channelId) p.set("channel_id", String(q.channelId));
    if (q.state) p.set("state", q.state);
    p.set("page", String(q.page ?? 1));
    p.set("page_size", String(q.pageSize ?? 50));
    return get<{ deliveries: NotificationDelivery[]; total: number; page: number; page_size: number }>(
      `/notify/deliveries?${p.toString()}`,
    ).then((r) => ({ ...r, deliveries: arr(r.deliveries) }));
  },
  notifyRetryDelivery: (id: number) => post<{ ok: boolean }>(`/notify/deliveries/${id}/retry`),
  report: async (task?: string) => {
    if (MOCK) return mockReport(task);
    const r = await httpRaw(`/report${tq(task)}`);
    if (!r.ok) throw new Error(`report: ${r.status}`);
    return r.text();
  },
  chatMentions: (kind: string, query: string, signal?: AbortSignal, cursor = "") =>
    http<{ items: ChatMention[]; next_cursor?: string }>(
      `/chat/mentions?${new URLSearchParams({ kind, q: query, cursor })}`,
      { signal },
    ),
  chat: (message: string, task?: string, attachments?: ChatAttachment[], seg?: number) =>
    post<{ reply: string; mode: string }>(`/chat${tq(task)}`, { message, attachments, seg }),
  chatStatus: (taskId: string) => get<{ running: boolean }>(`/tasks/${taskId}/chat/status`),
  // Method 1 file upload: saved to the session/task working directory uploads/, returns a relative path that the agent can Read.
  chatUpload: async (scope: "task" | "session" | "staging", id: string, files: File[]) => {
    if (MOCK)
      return {
        attachments: files.map((f) => ({
          name: f.name,
          path: `uploads/${f.name}`,
          size: f.size,
          abs: `/mock/${f.name}`,
        })),
      };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const r = await httpRaw(`/chat/upload?scope=${scope}&id=${encodeURIComponent(id)}`, { method: "POST", body: fd });
    if (!r.ok) throw new Error(`Upload failed: ${r.status} ${await r.text()}`);
    return r.json() as Promise<{ attachments: ChatAttachment[] }>;
  },
  stopChat: (taskId: string) => post<{ status: string }>(`/tasks/${taskId}/chat/stop`, {}),

  // ---- LLM ----
  testLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    proxy = "",
    thinking_type = "",
    reasoning_effort = "",
    profile_id?: number,
    streaming = true, // Test using the channel's real send/receive mode, so that "streaming works but non-streaming fails" does not slip through into the session.
    session_header_key = "", // Non-empty = the test request also carries this custom session header (the value is a one-time session id).
    auth_method: LLMAuthMethod = "api_key",
    user_agent = "", // Non-empty = the test request carries this User-Agent, so the endpoint sees what the real run will send.
  ) =>
    // reply = actual model reply (truncated); a config backend that returns no characters at all is judged as failed directly
    post<{ ok: boolean; error?: string; latency_ms?: number; model?: string; reply?: string }>("/llm/test", {
      provider,
      model,
      base_url,
      proxy,
      api_key,
      auth_method,
      thinking_type,
      reasoning_effort,
      profile_id,
      streaming,
      session_header_key,
      user_agent,
    }),
  llmProfiles: () => get<{ profiles: LLMProfile[] }>("/llm/profiles").then((r) => arr(r.profiles)),
  saveLLMProfile: (p: {
    id?: number; // omit/0 = create; set = update that profile
    name: string;
    format: string;
    model: string;
    base_url?: string;
    proxy?: string;
    api_key?: string; // blank on update keeps the existing key
    auth_method?: LLMAuthMethod;
    rate_per_second?: number;
    rate_per_minute?: number;
    context_window_k?: number;
    thinking_type?: string; // "" (do not send) | "disabled" | "enabled" | "adaptive"
    reasoning_effort?: string; // "" (do not send) | "low" | "medium" | "high" | "xhigh" | "max"
    priority?: number; // Round-robin priority; the larger the value, the earlier it is used
    pool_exclude?: boolean; // true = do not use as a failover target
    streaming?: boolean; // true (default) = streaming | false = non-streaming
    max_tokens?: number; // Upper limit on output for a single reply; 0 = do not send, the server default applies
    max_tokens_field?: string; // "" = max_tokens (default) | "max_completion_tokens" (openai format only)
    session_header_key?: string; // Non-empty = send this HTTP header with every request, with the header value set to the current session id; "" = do not send
    user_agent?: string; // HTTP User-Agent on model requests; "" = the shared client identity
    retry?: LLMRetryOverride; // This configuration's retry overrides; leave each field at 0 = follow the global retry policy
    refusal_fallback?: LLMRefusalFallbackStep[];
  }) => post<{ id: number }>("/llm/profiles", p),
  startLLMOAuth: (id: number) => post<LLMOAuthStart>(`/llm/profiles/${id}/oauth/start`, {}),
  pollLLMOAuth: (id: number, session_id: string) =>
    post<LLMOAuthPoll>(`/llm/profiles/${id}/oauth/poll`, { session_id }),
  inputLLMOAuth: (id: number, session_id: string, value: string) =>
    post<{ status?: string }>(`/llm/profiles/${id}/oauth/input`, { session_id, value }),
  cancelLLMOAuthSession: (id: number, session_id: string) =>
    del<{ status: string }>(`/llm/profiles/${id}/oauth/sessions/${session_id}`),
  deleteLLMProfile: (id: string) => del<{ deleted: number }>(`/llm/profiles/${id}`),
  activateLLMProfile: (id: string) => post<{ ok: boolean }>("/llm/profiles/active", { id: Number(id) }),
  // The actual order of the round-robin chain, plus the circuit-breaker state of each configuration.
  llmPool: () => get<LLMPoolStatus>("/llm/pool"),
  // Clear the circuit breaker so the next call retries this configuration immediately; no id = clear all.
  resetLLMPool: (id?: string) => post<LLMPoolStatus>("/llm/pool/reset", { id: id ? Number(id) : 0 }),
  // Global retry policy (the number of attempts and the interval for each of the five layers). All 0 = use the built-in defaults.
  llmRetryPolicy: () => get<LLMRetryPolicy>("/llm/retry-policy"),
  saveLLMRetryPolicy: (p: LLMRetryPolicy) => post<LLMRetryPolicy>("/llm/retry-policy", p),
  fetchLLMModels: (provider: string, base_url: string, api_key: string, proxy = "", profile_id?: number) =>
    post<{ ok: boolean; error?: string; models?: (string | LLMModelInfo)[] }>("/llm/models", {
      provider,
      base_url,
      api_key,
      proxy,
      profile_id,
    }).then((r) => ({
      ...r,
      // API-key models are plain IDs; SDK catalog entries are objects that may carry supported_efforts.
      models: r.models?.map((m): LLMModelInfo => (typeof m === "string" ? { id: m } : m)),
    })),
  profileUsage: (id: string | number) => get<LLMProfileUsage>(`/llm/profiles/${id}/usage`),
  llmUsage: () => get<LLMUsageResponse>("/llm/usage"),

  // ---- agents ----
  agents: () => get<{ agents: Agent[] }>("/agents").then((r) => arr(r.agents)),
  getAgent: (key: string) => get<AgentDetail>(`/agents/${key}`),
  createAgent: (key: string, name: string, description = "") => post<Agent>("/agents", { key, name, description }),
  deleteAgent: (key: string) => del<{ deleted: string }>(`/agents/${key}`),

  // ---- conversations (chat page) ----
  conversations: () => get<{ conversations: Conversation[] }>("/conversations").then((r) => arr(r.conversations)),
  // task_id binds the thread to one task; the drafter takes its task from the
  // binding, so a proposal cannot be stored against another engagement.
  createConversation: (agent_key: string, title = "", llm_profile_id?: number | null, task_id?: number) =>
    post<Conversation>("/conversations", {
      agent_key,
      title,
      llm_profile_id: llm_profile_id ?? null,
      task_id: task_id ?? 0,
    }),
  renameConversation: (id: number, title: string) => patch<Conversation>(`/conversations/${id}`, { title }),
  pinConversation: (id: number, pinned: boolean) => patch<Conversation>(`/conversations/${id}`, { pinned }),
  updateConversationProfile: (id: number, llm_profile_id: number | null) =>
    patch<{ ok: boolean }>(`/conversations/${id}/profile`, { llm_profile_id }),
  deleteConversation: (id: number) => del<{ deleted: number }>(`/conversations/${id}`),
  deleteConversations: (ids: number[]) =>
    post<{ items: { id: number; ok: boolean; error?: string }[] }>("/conversations/delete/batch", { ids }),
  // Incremental tail: steps after `since` (id ASC) — live poll + post-send fetch.
  conversationMessages: (id: number, since = 0) =>
    get<{ items: Activity[]; cursor: number; running: boolean }>(`/conversations/${id}/messages?since=${since}`).then(
      (r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running }),
    ),
  // Reverse pagination: the latest `limit` steps (before=0) or the page of older
  // steps ending before id `before`. hasMore = still-older steps exist.
  conversationHistory: (id: number, before = 0, limit = 200) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; cursor: number; running: boolean; hasMore: boolean }>(
      `/conversations/${id}/messages?${q.toString()}`,
    ).then((r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running, hasMore: !!r.hasMore }));
  },
  conversationMsgDetail: (id: number, seq: number) =>
    get<{ detail: string }>(`/conversations/${id}/messages/${seq}`).then((r) => r.detail ?? ""),
  sendConversationMessage: (id: number, message: string, attachments?: ChatAttachment[]) =>
    post<{ status: string }>(`/conversations/${id}/messages`, { message, attachments }),
  stopConversation: (id: number) => post<{ status: string }>(`/conversations/${id}/stop`, {}),
  saveAgentPrompt: (key: string, template: string, note = "") =>
    put<{ version: number }>(`/agents/${key}/prompt`, { template, note }),
  resetAgentPrompt: (key: string) => post<{ version: number }>(`/agents/${key}/prompt/reset`, {}),
  // Settlement prompt for wrap-up (the settlement prompt used on timeout or when steps are exhausted); empty prompt = clear the override and use the built-in default;
  // If max_turns is omitted, leave it unchanged; passing 0 = use the built-in default number of turns
  saveAgentWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup`, { prompt, max_turns: maxTurns }),
  resetAgentWrapup: (key: string) =>
    post<{ ok: boolean; wrapup_default: string; wrapup_max_turns_default: number }>(`/agents/${key}/wrapup/reset`, {}),
  // Task-level timeout wrap-up prompt (worker/planner only); empty prompt = clear and use the built-in default
  saveAgentTaskTimeoutWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup/task-timeout`, { prompt, max_turns: maxTurns }),
  resetAgentTaskTimeoutWrapup: (key: string) =>
    post<{ ok: boolean; task_timeout_wrapup_default: string; task_timeout_wrapup_max_turns_default: number }>(
      `/agents/${key}/wrapup/task-timeout/reset`,
      {},
    ),
  // P3 triggers (custom agent only)
  agentTriggers: (key: string) =>
    get<{ triggers: AgentTrigger[] }>(`/agents/${key}/triggers`).then((r) => arr(r.triggers)),
  createTrigger: (key: string, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    post<AgentTrigger>(`/agents/${key}/triggers`, t),
  updateTrigger: (id: number, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    patch<{ ok: boolean }>(`/triggers/${id}`, t),
  deleteTrigger: (id: number) => del<{ deleted: number }>(`/triggers/${id}`),
  saveAgentConfig: (
    key: string,
    patch: {
      llm_profile_id?: number | null; // number=bind; null=unbind (follow task/global); omitted=leave unchanged
      max_turns?: number;
      run_seconds?: number;
      web_search?: boolean;
      interactive_shell?: boolean;
      trigger_run_mode?: "serial" | "parallel";
      trigger_merge_mode?: "by_task" | "all" | "none";
      trigger_max_parallel?: number;
    },
  ) => put<{ ok: boolean }>(`/agents/${key}/config`, patch),
  previewAgentPrompt: (key: string, template: string, sample?: Record<string, string>) =>
    post<{ rendered: string; error?: string }>(`/agents/${key}/prompt/preview`, { template, sample }),
  setAgentVisibility: (key: string, mcp: number[], skill: string[]) =>
    put<{ ok: boolean }>(`/agents/${key}/visibility`, { mcp, skill }),

  // ---- tools (built-in tool catalog) ----
  tools: () => get<{ tools: Tool[] }>("/tools").then((r) => arr(r.tools)),
  saveTool: (key: string, patch: Pick<Tool, "description" | "schema" | "agents" | "enabled">) =>
    put<{ ok: boolean }>(`/tools/${key}`, patch),
  resetTool: (key: string) => post<{ ok: boolean }>(`/tools/${key}/reset`, {}),
  // custom tools (user-defined tools)
  createCustomTool: (
    t: Pick<Tool, "key" | "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => post<{ key: string }>("/tools/custom", t),
  updateCustomTool: (
    key: string,
    t: Pick<Tool, "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => put<{ ok: boolean }>(`/tools/custom/${key}`, t),
  deleteCustomTool: (key: string) => del<{ deleted: string }>(`/tools/custom/${key}`),
  testCustomTool: (body: { kind: string; exec: Record<string, unknown>; params: Record<string, unknown> }) =>
    post<{ output: string; is_error: boolean }>("/tools/custom/test", body),
  detectPython: () => post<{ python_interpreter: string }>("/settings/python/detect", {}),
  // ---- tool manifests (the shipped CLI toolbox) ----
  toolManifests: () => get<{ tools: ToolManifest[] }>("/tool-manifests").then((r) => arr(r.tools)),
  // previewTool renders the argv the executor would run; it never runs anything.
  previewTool: (key: string, target: string, params: Record<string, string>) =>
    post<ToolPreview>(`/tools/${key}/preview`, { target, params }),
  saveToolManifest: (toml: string) => post<{ id: string }>("/tool-manifests", { toml }),
  deleteToolManifest: (id: string) => del<{ deleted: string }>(`/tool-manifests/${id}`),
  installToolManifest: (id: string) => post<ToolInstallResult>(`/tool-manifests/${id}/install`, {}),

  // ---- api tokens (scoped read-only credentials) ----
  apiTokens: () => get<{ items: APIToken[] }>("/tokens").then((r) => arr(r.items)),
  createAPIToken: (name: string, task_id: string, ttl_hours: number) =>
    post<APITokenCreated>("/tokens", { name, task_id: Number(task_id), ttl_hours }),
  revokeAPIToken: (id: number) => del<{ ok: boolean }>(`/tokens/${id}`),
  mcpAudit: (limit = 100) => get<{ items: MCPAuditRow[] }>(`/tokens/audit?limit=${limit}`).then((r) => arr(r.items)),

  // ---- mcp ----
  mcpServers: () => get<{ servers: MCPServer[] }>("/mcp").then((r) => arr(r.servers)),
  saveMcpServer: (m: Partial<MCPServer>) => post<{ id: number }>("/mcp", m),
  deleteMcpServer: (id: number) => del<{ deleted: number }>(`/mcp/${id}`),
  mcpTools: (id: number) => get<{ tools: MCPTool[] }>(`/mcp/${id}/tools`).then((r) => arr(r.tools)),
  refreshMcpServer: (id: number) => post<{ tools: MCPTool[] }>(`/mcp/${id}/refresh`, {}).then((r) => arr(r.tools)),

  // ---- skills (filesystem) ----
  skills: () => get<{ skills: SkillItem[] }>("/skills").then((r) => arr(r.skills)),
  createSkill: (s: {
    name: string;
    description: string;
    license?: string;
    compatibility?: string;
    mcps?: string[];
    instructions?: string;
  }) => post<{ name: string }>("/skills", s),
  // uploadSkill installs a skill from a .zip (multipart). Surfaces the backend
  // error text (e.g. "This skill already exists" / "SKILL.md not found") so the UI can show a precise message.
  uploadSkill: async (file: File, overwrite = false): Promise<{ name: string; files: number }> => {
    if (MOCK) return { name: file.name.replace(/\.zip$/i, ""), files: 1 };
    const fd = new FormData();
    fd.append("file", file);
    const r = await httpRaw(`/skills/upload${overwrite ? "?overwrite=true" : ""}`, { method: "POST", body: fd });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new ApiError(body?.error || `Upload failed (${r.status})`, r.status);
    return body;
  },
  deleteSkill: (name: string) => del<{ deleted: string }>(`/skills/${name}`),
  updateSkillMeta: (
    name: string,
    meta: { mcps?: string[]; description?: string; license?: string; compatibility?: string },
  ) => put<{ ok: boolean }>(`/skills/${name}/meta`, meta),
  createSkillDir: (skill: string, path: string) => post<{ dir: string }>(`/skills/${skill}/dirs`, { path }),
  readSkillFile: (name: string, file: string) =>
    get<{ content: string; file: string }>(`/skills/${name}/files/${file}`).then((r) => r.content),
  writeSkillFile: (name: string, file: string, content: string) =>
    put<{ ok: boolean }>(`/skills/${name}/files/${file}`, { content }),
  deleteSkillPath: (skill: string, path: string) => del<{ deleted: string }>(`/skills/${skill}/files/${path}`),
  skillUsage: (name: string, limit = 50) =>
    get<{ calls: SkillCall[] }>(`/skills/${name}/usage?limit=${limit}`).then((r) => arr(r.calls)),
  missingSkills: (limit = 20) =>
    get<{ missing: MissingSkill[] }>(`/skills/missing?limit=${limit}`).then((r) => arr(r.missing)),

  // ---- visibility (MCP resource side) ---- (agent ids are strings per spec)
  resourceVisibility: (kind: string, id: number) =>
    get<{ agents: string[] }>(`/visibility/${kind}/${id}`).then((r) => arr(r.agents)),
  toggleVisibility: (agentId: string, kind: string, resourceId: number, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/toggle", { agent_id: agentId, kind, resource_id: resourceId, visible }),

  // ---- visibility (Skill, by name) ----
  skillVisibility: (name: string) => get<{ agents: string[] }>(`/visibility/skill/${name}`).then((r) => arr(r.agents)),
  toggleSkillVisibility: (agentId: string, skillName: string, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/skill/toggle", { agent_id: agentId, skill_name: skillName, visible }),

  // ---- intercept rules ----
  interceptRules: () => get<{ rules: InterceptRule[] }>("/intercept/rules").then((r) => arr(r.rules)),
  createInterceptRule: (rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    post<InterceptRule>("/intercept/rules", rule),
  updateInterceptRule: (id: number, rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    put<InterceptRule>(`/intercept/rules/${id}`, rule),
  deleteInterceptRule: (id: number) => del<{ deleted: number }>(`/intercept/rules/${id}`),
  toggleInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/intercept/rules/${id}/toggle`, { enabled }),
  interceptRulePacks: () => get<{ packs: InterceptRulePack[] }>("/intercept/rule-packs").then((r) => arr(r.packs)),
  setInterceptRulePack: (name: string, enabled: boolean) =>
    put<{ name: string; enabled: boolean; rules: number }>(`/intercept/rule-packs/${encodeURIComponent(name)}`, {
      enabled,
    }),

  // ---- asset intercept rules (global blocklist) ----
  assetInterceptRules: () => get<{ rules: AssetInterceptRule[] }>("/asset-intercept/rules").then((r) => arr(r.rules)),
  createAssetInterceptRule: (rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    post<AssetInterceptRule>("/asset-intercept/rules", rule),
  updateAssetInterceptRule: (id: number, rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    put<AssetInterceptRule>(`/asset-intercept/rules/${id}`, rule),
  deleteAssetInterceptRule: (id: number) => del<{ deleted: number }>(`/asset-intercept/rules/${id}`),
  toggleAssetInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/asset-intercept/rules/${id}/toggle`, { enabled }),

  // ---- intercept pending (ask) ----
  interceptPending: () => get<{ pending: InterceptPending[] }>("/intercept/pending").then((r) => arr(r.pending)),
  interceptGetOne: (id: number) => get<InterceptPending>(`/intercept/pending/${id}`),
  interceptDecide: (id: number, decision: "allowed" | "denied") =>
    post<{ ok: boolean }>(`/intercept/pending/${id}/decide`, { decision }),
  // One decision for up to 100 pending requests; per-id failures are reported
  // in results and do not stop the others.
  interceptBatchDecide: (ids: number[], decision: "allowed" | "denied") =>
    post<{ decided: number; failed: number; results: { id: number; ok: boolean; error?: string }[] }>(
      "/intercept/pending/batch-decide",
      { ids, decision },
    ),
  interceptExecution: (id: number, conversationId?: number) =>
    get<import("@/lib/types").InterceptExecution>(
      `/intercept/history/${id}/execution${conversationId ? `?conversation=${conversationId}` : ""}`,
    ),
  interceptDetail: (id: number) => get<InterceptDetail>(`/intercept/history/${id}`),
  interceptHistoryPage: (page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/history?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),
  interceptTask: (taskId: string) =>
    get<{ items: InterceptApprovalRow[] }>(`/intercept/task/${taskId}`).then((r) => arr(r.items)),
  interceptTaskPage: (taskId: string, page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/task/${encodeURIComponent(taskId)}?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),

  // ---- intercept tool-config (global tool interception scope) ----
  interceptGetToolConfig: async (): Promise<{ enabled_tools: string[] }> => {
    if (MOCK) return { enabled_tools: ["bash"] };
    const r = await httpRaw("/intercept/tool-config");
    if (!r.ok) throw new Error(await r.text());
    return r.json();
  },
  interceptSetToolConfig: async (enabledTools: string[]): Promise<void> => {
    if (MOCK) return;
    const r = await httpRaw("/intercept/tool-config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled_tools: enabledTools }),
    });
    if (!r.ok) throw new Error(await r.text());
  },

  // ---- intercept LLM judge (fallback model approval, global config) ----
  interceptGetJudgeConfig: () => get<JudgeConfig>("/intercept/judge"),
  interceptSetJudgeConfig: (cfg: JudgeConfig) => put<{ ok: boolean }>("/intercept/judge", cfg),
  interceptJudgeUsage: (days = 30) => get<JudgeUsage>(`/intercept/judge/usage?days=${days}`),

  // ---- commands (tool execution history, any tool) ----
  commands: (params?: { task?: string; q?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    sp.set("page", String(params?.page ?? 0));
    sp.set("size", String(params?.size ?? 50));
    return get<{ commands: CommandRecord[]; total: number }>(`/commands?${sp}`);
  },
  // Per-tool call counts; these follow the task/q filters of the list, and the counts cover the entire result set, not just the current page.
  commandStats: (params?: { task?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    return get<{ stats: ToolStat[] }>(`/commands/stats?${sp}`);
  },

  // ---- LLM records ----
  llmRecords: (params?: { model?: string; session?: string; task?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.model) sp.set("model", params.model);
    if (params?.session) sp.set("session", params.session);
    if (params?.task) sp.set("task", params.task);
    if (params?.page !== undefined) sp.set("page", String(params.page));
    sp.set("size", String(params?.size ?? 50));
    return get<{ records: LLMRecordItem[]; total: number }>(`/llm/records?${sp}`);
  },
  llmRecordDetail: (id: number) => get<LLMRecordDetail>(`/llm/records/${id}`),
  llmTasks: () => get<{ tasks: LLMTask[] }>(`/llm/records/tasks`),
  llmRecordsDeleteTask: (task: string) => del<{ deleted: number }>(`/llm/records?task=${encodeURIComponent(task)}`),
  // Aggregates token usage per model for this task (from the always-on llm_usage metering ledger, accurate for each call,
  // per-agent binding / polling / interrupted consumption are all covered.
  tokensByModel: (task: string) =>
    get<{ models: ModelTokenStat[] }>(`/llm/records/by-model?task=${encodeURIComponent(task)}`),

  // ---- knowledge base + reflection pool (operator management) ----
  knowledgeList: (query: KnowledgeQuery = {}) =>
    get<KnowledgePage>(`/knowledge${knowledgeQuery(query)}`).then((r) => ({
      entries: arr(r.entries),
      total: r.total ?? r.count ?? 0,
      count: r.count ?? 0,
      relaxed: !!r.relaxed,
      limit: r.limit ?? clampLimit(query.limit),
      offset: r.offset ?? 0,
    })),
  knowledge: (id: number) => get<{ entry: KnowledgeEntry }>(`/knowledge/${id}`),
  knowledgeStats: () => get<KnowledgeStats>("/knowledge/stats"),
  // dry_run renders the scrubber's work without writing: the caller shows the
  // redaction count before committing.
  createKnowledge: (input: KnowledgeInput, dryRun = false) =>
    post<{ entry: KnowledgeEntry; redactions: number; dry_run?: boolean }>(
      `/knowledge${dryRun ? "?dry_run=true" : ""}`,
      input,
    ),
  patchKnowledge: (id: number, body: KnowledgePatch) =>
    patch<{ entry: KnowledgeEntry; redactions: number }>(`/knowledge/${id}`, body),
  promoteKnowledge: (id: number, scope: "company" | "environment" | "global", companyId = 0) =>
    post<{ entry: KnowledgeEntry; redactions: number }>(`/knowledge/${id}/promote`, {
      scope,
      company_id: scope === "company" ? companyId : 0,
    }),
  // demote moves an adopted entry back to a task-scoped candidate.
  demoteKnowledge: (id: number, taskId: number) =>
    post<{ entry: KnowledgeEntry }>(`/knowledge/${id}/demote`, { task_id: taskId }),
  deleteKnowledge: (id: number) => del<{ ok: boolean }>(`/knowledge/${id}`),
  bulkKnowledge: (ids: number[], action: BulkKnowledgeAction, opts?: { scope?: string; companyId?: number }) =>
    post<{ results: BulkKnowledgeResult[] }>("/knowledge/bulk", {
      ids,
      action,
      scope: opts?.scope ?? "",
      company_id: opts?.companyId ?? 0,
    }),
  // Usage is per entry: there is no batch form, so the UI loads it when a row
  // is opened instead of firing one request per row of the page.
  knowledgeUsage: (id: number, limit = 20) => get<KnowledgeUsage>(`/knowledge/${id}/usage?limit=${clampLimit(limit)}`),
  // The promotion queue for one task: its candidates with the origin intent's
  // outcome, so an operator can promote without opening each entry.
  knowledgeReview: (taskId: string) =>
    get<KnowledgeReview>(`/knowledge/review?task_id=${encodeURIComponent(taskId)}`).then((r) => ({
      items: arr(r.items),
      total: r.total ?? 0,
    })),
  // One request for the whole task list: the review notice is per task but the
  // counts are cheap enough to fetch together.
  knowledgeReviewCounts: () =>
    get<{ counts: KnowledgeReviewCounts }>("/knowledge/review/counts").then((r) => r.counts ?? {}),

  reflections: (query: ReflectionQuery = {}) =>
    get<ReflectionPage>(`/reflections${reflectionQuery(query)}`).then((r) => ({
      reflections: arr(r.reflections),
      total: r.total ?? r.count ?? 0,
      count: r.count ?? 0,
      limit: r.limit ?? clampLimit(query.limit),
      offset: r.offset ?? 0,
    })),
  reflectionStats: () => get<ReflectionStats>("/reflections/stats"),
  patchReflection: (id: number, body: { summary?: string; detail?: string }) =>
    patch<{ reflection: Reflection }>(`/reflections/${id}`, body),
  deleteReflection: (id: number) => del<{ ok: boolean }>(`/reflections/${id}`),
  // graduate writes a task-scoped candidate owned by the reflection's task; the
  // operator still promotes it, so nothing crosses a task boundary here.
  graduateReflection: (id: number, body: { kind: KnowledgeKind; title?: string; tags?: string[] }) =>
    post<{ entry: KnowledgeEntry; redactions: number }>(`/reflections/${id}/graduate`, body),

  // intentId renders the launch block one worker would receive instead of the
  // task-wide round block.
  memoryPreview: (taskId: number, intentId = 0) =>
    get<MemoryPreview>(`/memory/preview?task_id=${taskId}${intentId > 0 ? `&intent_id=${intentId}` : ""}`),
};
