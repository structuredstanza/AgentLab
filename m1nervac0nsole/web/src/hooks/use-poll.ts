"use client";

import * as React from "react";

/**
 * Runs `callback` on `intervalMs` while `enabled` is true and the tab is visible.
 * Skips overlapping invocations when `callback` returns a Promise and runs a
 * catch-up tick when the document becomes visible again.
 */
export function usePoll(
  callback: () => void | Promise<unknown>,
  intervalMs: number,
  options: { enabled?: boolean; immediate?: boolean } = {},
) {
  const { enabled = true, immediate = true } = options;
  const cbRef = React.useRef(callback);
  cbRef.current = callback;

  React.useEffect(() => {
    if (!enabled) return;
    let alive = true;
    let inFlight = false;

    const run = async () => {
      if (!alive || inFlight || (typeof document !== "undefined" && document.hidden)) return;
      inFlight = true;
      try {
        await cbRef.current();
      } finally {
        inFlight = false;
      }
    };

    if (immediate) void run();
    const timer = window.setInterval(() => {
      void run();
    }, intervalMs);

    const onVisibility = () => {
      if (!document.hidden) void run();
    };
    document.addEventListener("visibilitychange", onVisibility);

    return () => {
      alive = false;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [intervalMs, enabled, immediate]);
}
