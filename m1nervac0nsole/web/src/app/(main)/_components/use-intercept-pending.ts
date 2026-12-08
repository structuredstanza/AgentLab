"use client";

import * as React from "react";

import { api } from "@/lib/api";
import type { InterceptPending } from "@/lib/types";

// One shell-level poller for pending intercept approvals, shared by the sidebar
// badge, the header indicator, and the dashboard summary. A failed poll keeps the
// last known snapshot rather than flashing "nothing pending"; the interval pauses
// while hidden and stops when the last subscriber unmounts.
let pendingRows: InterceptPending[] = [];
const listeners = new Set<(rows: InterceptPending[]) => void>();
let timer: number | null = null;
let inFlight = false;

async function poll() {
  if (inFlight || (typeof document !== "undefined" && document.hidden)) return;
  inFlight = true;
  try {
    pendingRows = await api.interceptPending();
  } catch {
    /* keep the previous snapshot */
  } finally {
    inFlight = false;
  }
  for (const listener of listeners) listener(pendingRows);
}

function onVisibilityChange() {
  if (!document.hidden && listeners.size > 0) void poll();
}

export function useInterceptPending(): InterceptPending[] {
  const [rows, setRows] = React.useState(pendingRows);

  React.useEffect(() => {
    listeners.add(setRows);
    if (timer === null) {
      void poll();
      timer = window.setInterval(poll, 5000);
      document.addEventListener("visibilitychange", onVisibilityChange);
    }
    setRows(pendingRows);
    return () => {
      listeners.delete(setRows);
      if (listeners.size === 0 && timer !== null) {
        window.clearInterval(timer);
        timer = null;
        document.removeEventListener("visibilitychange", onVisibilityChange);
      }
    };
  }, []);

  return rows;
}

export function useInterceptPendingCount(): number {
  return useInterceptPending().length;
}
