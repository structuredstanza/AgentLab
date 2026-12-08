import type { Task } from "@/lib/types";

/**
 * Shallow-compares task arrays on the live fields that change across polls,
 * avoiding full JSON serialization of large task descriptions and goals.
 */
export function sameTaskList(a: Task[], b: Task[]): boolean {
  if (a === b) return true;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    const x = a[i];
    const y = b[i];
    if (
      x.id !== y.id ||
      x.name !== y.name ||
      x.status !== y.status ||
      x.paused !== y.paused ||
      x.queued !== y.queued ||
      x.active !== y.active ||
      x.pinned !== y.pinned ||
      x.category_id !== y.category_id ||
      x.category_name !== y.category_name ||
      x.in_flight !== y.in_flight ||
      x.goals_total !== y.goals_total ||
      x.goals_met !== y.goals_met ||
      x.engine_mode !== y.engine_mode ||
      x.last_activity_unix !== y.last_activity_unix ||
      x.completed_unix !== y.completed_unix ||
      x.stalled !== y.stalled ||
      x.blocked_reason !== y.blocked_reason ||
      x.speed_profile !== y.speed_profile ||
      x.llm_failover_state !== y.llm_failover_state ||
      x.archive_blocked_by_task_id !== y.archive_blocked_by_task_id
    ) {
      return false;
    }
    if (
      x.findings?.critical !== y.findings?.critical ||
      x.findings?.high !== y.findings?.high ||
      x.findings?.medium !== y.findings?.medium ||
      x.findings?.low !== y.findings?.low
    ) {
      return false;
    }
    if (
      x.tokens?.input_tokens !== y.tokens?.input_tokens ||
      x.tokens?.output_tokens !== y.tokens?.output_tokens ||
      x.tokens?.cache_read_tokens !== y.tokens?.cache_read_tokens ||
      x.tokens?.cache_write_tokens !== y.tokens?.cache_write_tokens
    ) {
      return false;
    }
  }
  return true;
}

export function sameNumberRecord(a: Record<string, number>, b: Record<string, number>): boolean {
  if (a === b) return true;
  const keysA = Object.keys(a);
  const keysB = Object.keys(b);
  if (keysA.length !== keysB.length) return false;
  for (const k of keysA) {
    if (a[k] !== b[k]) return false;
  }
  return true;
}
