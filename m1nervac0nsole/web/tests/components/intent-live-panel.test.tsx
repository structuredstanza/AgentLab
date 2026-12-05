import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { TaskNode } from "@/lib/types";

const messages: Record<string, string> = {
  "live.title": "Live",
  "live.empty": "No live output yet",
  "live.pause": "Pause",
  "live.resume": "Resume",
  "live.cancel": "Cancel intent",
  "live.cancelReason": "Cancelled from the graph by the operator",
  "live.messagePlaceholder": "Message the worker (the intent must be paused)",
  "live.send": "Send",
  "live.paused": "Intent #{id} paused",
  "live.resumed": "Intent #{id} resumed",
  "live.cancelled": "Intent #{id} cancelled",
  "live.messageSent": "Message sent to intent #{id}",
  "live.actionFailed": "Action failed: {msg}",
  "live.ask": "Ask about this intent",
  "live.askTitle": "Read-only Q&A",
  "live.askHint": "From this intent's captured context. It never messages the worker or runs tools.",
  "live.askUnavailable": "Available after this intent's first model turn",
  "live.askLabel": "Intent #{id} context",
};

function translate(key: string, values?: Record<string, unknown>): string {
  return (messages[key] ?? key).replace(/\{(\w+)\}/g, (_, name: string) => String(values?.[name] ?? `{${name}}`));
}

const h = vi.hoisted(() => ({
  controlIntent: vi.fn(),
  sendWorkerMessage: vi.fn(),
  success: vi.fn(),
  error: vi.fn(),
  useSideQuestions: vi.fn(),
}));

vi.mock("next-intl", () => ({ useTranslations: () => translate }));
vi.mock("sonner", () => ({ toast: { success: h.success, error: h.error } }));
vi.mock("@/lib/api", () => ({
  api: { controlIntent: h.controlIntent, sendWorkerMessage: h.sendWorkerMessage },
}));
vi.mock("@/hooks/use-side-questions", () => ({ useSideQuestions: h.useSideQuestions }));

import { IntentLivePanel } from "@/components/intent-live-panel";

function intent(state: string): TaskNode {
  return { id: "9", type: "intent", state, priority: 5, origin: "planner", ts: "" };
}

function sideState(available: boolean) {
  return {
    open: false,
    setOpen: vi.fn(),
    items: [],
    snapshot: available
      ? {
          captured_at: "2026-01-01T00:00:00Z",
          model: { model: "fixture", name: "", format: "", profile_id: 0 },
          available: true,
          reason: "",
        }
      : null,
    draft: "",
    setDraft: vi.fn(),
    busy: false,
    loading: false,
    error: "",
    running: undefined,
    nextCursor: 0,
    load: vi.fn(),
    ask: vi.fn(),
    handleCommand: vi.fn(),
    clear: vi.fn(),
    stop: vi.fn(),
    enabled: true,
  };
}

beforeEach(() => {
  h.useSideQuestions.mockReturnValue(sideState(false));
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("IntentLivePanel", () => {
  it("offers pause and cancel while the intent runs", () => {
    render(<IntentLivePanel taskId="t1" node={intent("running")} lines={[]} />);
    expect(screen.getByRole("button", { name: "Pause" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Cancel intent" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resume" })).toBeNull();
    expect(screen.queryByRole("textbox")).toBeNull();
  });

  it("offers resume, cancel and a message box while paused", () => {
    render(<IntentLivePanel taskId="t1" node={intent("paused")} lines={[]} />);
    expect(screen.getByRole("button", { name: "Resume" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Cancel intent" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Pause" })).toBeNull();
    expect(screen.getByRole("textbox")).toBeInTheDocument();
  });

  it("offers only the read-only ask for a finished intent", () => {
    render(<IntentLivePanel taskId="t1" node={intent("done")} lines={[]} />);
    expect(screen.queryByRole("button", { name: "Pause" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Resume" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Cancel intent" })).toBeNull();
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(screen.getByRole("button", { name: "Ask about this intent" })).toBeInTheDocument();
  });

  it("scopes the ask to the intent snapshot, never the task chat", () => {
    const side = sideState(true);
    h.useSideQuestions.mockReturnValue(side);
    render(<IntentLivePanel taskId="t1" node={intent("done")} lines={[]} />);
    expect(h.useSideQuestions).toHaveBeenCalledWith("/api/tasks/t1/intents/9");
    expect(h.useSideQuestions).not.toHaveBeenCalledWith("/api/tasks/t1/chat");
    fireEvent.click(screen.getByRole("button", { name: "Ask about this intent" }));
    expect(side.setOpen).toHaveBeenCalledWith(true);
  });

  it("fails closed when the intent has no captured snapshot", () => {
    const side = sideState(false);
    h.useSideQuestions.mockReturnValue(side);
    render(<IntentLivePanel taskId="t1" node={intent("done")} lines={[]} />);
    const ask = screen.getByRole("button", { name: "Ask about this intent" });
    expect(ask).toBeDisabled();
    expect(screen.getByText("Available after this intent's first model turn")).toBeInTheDocument();
    fireEvent.click(ask);
    expect(side.setOpen).not.toHaveBeenCalled();
  });

  it("offers no ask for a stopped intent, which the server refuses", () => {
    h.useSideQuestions.mockReturnValue(sideState(true));
    render(<IntentLivePanel taskId="t1" node={intent("stopped")} lines={[]} />);
    expect(h.useSideQuestions).toHaveBeenCalledWith(null);
    expect(screen.queryByRole("button", { name: "Ask about this intent" })).toBeNull();
  });

  it("renders the reused side panel labelled for the intent", () => {
    const side = sideState(true);
    side.open = true;
    h.useSideQuestions.mockReturnValue(side);
    render(<IntentLivePanel taskId="t1" node={intent("done")} lines={[]} />);
    expect(screen.getByText("Intent #9 context")).toBeInTheDocument();
  });

  it("cancels the intent with the intent id", async () => {
    h.controlIntent.mockResolvedValue({});
    render(<IntentLivePanel taskId="t1" node={intent("running")} lines={[]} />);
    fireEvent.click(screen.getByRole("button", { name: "Cancel intent" }));
    await waitFor(() =>
      expect(h.controlIntent).toHaveBeenCalledWith("t1", "9", "cancel", "Cancelled from the graph by the operator"),
    );
  });

  it("pauses and resumes through the existing control endpoint", async () => {
    h.controlIntent.mockResolvedValue({});
    const { rerender } = render(<IntentLivePanel taskId="t1" node={intent("running")} lines={[]} />);
    fireEvent.click(screen.getByRole("button", { name: "Pause" }));
    await waitFor(() => expect(h.controlIntent).toHaveBeenCalledWith("t1", "9", "pause", ""));

    rerender(<IntentLivePanel taskId="t1" node={intent("paused")} lines={[]} />);
    fireEvent.click(screen.getByRole("button", { name: "Resume" }));
    await waitFor(() => expect(h.controlIntent).toHaveBeenCalledWith("t1", "9", "resume", ""));
  });

  it("sends a worker message and renders the tail newest last", async () => {
    h.sendWorkerMessage.mockResolvedValue({});
    render(<IntentLivePanel taskId="t1" node={intent("paused")} lines={["first step", "second step"]} />);
    expect(screen.getByText(/first step/).textContent).toBe("first step\nsecond step");

    fireEvent.change(screen.getByRole("textbox"), { target: { value: "try the admin path" } });
    fireEvent.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() =>
      expect(h.sendWorkerMessage).toHaveBeenCalledWith("t1", "9", "try the admin path", expect.any(String)),
    );
  });

  it("surfaces a failed action as a toast", async () => {
    h.controlIntent.mockRejectedValue(new Error("only running intents can be paused"));
    render(<IntentLivePanel taskId="t1" node={intent("running")} lines={[]} />);
    fireEvent.click(screen.getByRole("button", { name: "Pause" }));
    await waitFor(() => expect(h.error).toHaveBeenCalledWith("Action failed: only running intents can be paused"));
  });
});
