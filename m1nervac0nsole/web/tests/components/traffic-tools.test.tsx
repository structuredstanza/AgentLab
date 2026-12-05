import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

const h = vi.hoisted(() => ({
  tasks: vi.fn(async () => ({ tasks: [], active: "" })),
  messages: vi.fn(async () => ({ messages: [], total: 0 })),
  rules: vi.fn(async () => ({
    rules: [{ id: 1, name: "add debug header", enabled: false }],
  })),
  toggleRule: vi.fn(async () => ({ ok: true, enabled: true })),
  replay: vi.fn(),
}));

const stableT = (key: string) => key;

vi.mock("next-intl", () => ({ useTranslations: () => stableT }));
vi.mock("sonner", () => ({ toast: { error: vi.fn(), success: vi.fn(), warning: vi.fn() } }));
vi.mock("@/lib/api", () => ({
  api: {
    tasks: h.tasks,
    trafficMessages: h.messages,
    trafficRewriteRules: h.rules,
    trafficToggleRewriteRule: h.toggleRule,
    trafficCreateRewriteRule: vi.fn(),
    trafficUpdateRewriteRule: vi.fn(),
    trafficDeleteRewriteRule: vi.fn(),
    trafficReplay: h.replay,
  },
}));

import { HarImportResultView } from "@/app/(main)/function/traffic/_components/har-import-dialog";
import { RewriteRulesSheet } from "@/app/(main)/function/traffic/_components/rewrite-rules-sheet";
import { StreamMessages } from "@/app/(main)/function/traffic/_components/stream-messages";
import { TrafficReplayPanel } from "@/app/(main)/function/traffic/_components/traffic-replay-panel";

describe("traffic HAR import result", () => {
  it("renders the imported, skipped and failed counts plus each entry error", () => {
    render(
      <HarImportResultView
        result={{
          imported: 2,
          skipped: 1,
          failed: 1,
          truncated: true,
          errors: [{ index: 3, url: "https://outside.test/a", reason: "destination is outside the task scope" }],
        }}
      />,
    );

    expect(screen.getByText("imported")).toBeTruthy();
    expect(screen.getByText("skipped")).toBeTruthy();
    expect(screen.getByText("failed")).toBeTruthy();
    expect(screen.getByText("truncated")).toBeTruthy();
    expect(screen.getByText(/outside\.test/)).toBeTruthy();
    expect(screen.getByText("destination is outside the task scope")).toBeTruthy();
  });
});

describe("traffic replay", () => {
  it("surfaces a 403 scope refusal as a scope message, not a generic failure", async () => {
    h.replay.mockRejectedValueOnce(
      Object.assign(new Error("destination is outside the task scope: host not authorized"), { status: 403 }),
    );

    render(
      <TrafficReplayPanel
        exchange={{
          id: "ex-1",
          ts: "2026-01-01T00:00:00Z",
          host: "app.test",
          method: "GET",
          url: "https://app.test/a",
          status: 200,
          content_type: "text/html",
          resp_len: 1,
          task_id: 7,
        }}
      />,
    );

    fireEvent.click(screen.getByText("run"));

    await waitFor(() => expect(screen.getByText("scopeRefused")).toBeTruthy());
    expect(h.replay).toHaveBeenCalledWith("ex-1", 7);
  });
});

describe("traffic stream messages", () => {
  it("re-fetches the transcript with the chosen direction", async () => {
    render(<StreamMessages exchangeId="ws-1" />);
    await waitFor(() => expect(h.messages).toHaveBeenCalledWith("ws-1", ""));

    fireEvent.change(screen.getByLabelText("directionLabel"), { target: { value: "c2s" } });

    await waitFor(() => expect(h.messages).toHaveBeenCalledWith("ws-1", "c2s"));
  });
});

describe("traffic rewrite rules", () => {
  it("toggles a disabled rule through the dedicated toggle endpoint", async () => {
    render(<RewriteRulesSheet open onOpenChange={() => undefined} />);

    await waitFor(() => expect(screen.getByText("add debug header")).toBeTruthy());
    fireEvent.click(screen.getByRole("switch", { name: "toggleAria" }));

    await waitFor(() => expect(h.toggleRule).toHaveBeenCalledWith(1, true));
  });
});
