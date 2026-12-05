import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  interceptPending: vi.fn(async () => [
    {
      id: 5,
      agent_name: "worker",
      tool_name: "Bash",
      tool_input: { command: "rm -rf /" },
      status: "pending",
      reason: "dangerous",
      created_at: "2026-12-05T00:00:00Z",
      decided_by: "",
      risk_score: { score: 90, level: "high", reasons: ["recursive delete"] },
    },
  ]),
  interceptHistoryPage: vi.fn(async () => ({ items: [], total: 0 })),
  interceptTaskPage: vi.fn(async () => ({ items: [], total: 0 })),
  interceptBatchDecide: vi.fn(async () => ({ decided: 1, failed: 0, results: [] })),
  interceptDecide: vi.fn(async () => ({ ok: true })),
  agents: vi.fn(async () => []),
}));

vi.mock("next-intl", () => {
  const t = (key: string) => key;
  // StatusBadge/RiskBadge use t.has to fall back to a raw value.
  return { useTranslations: () => Object.assign(t, { has: () => true }) };
});
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("@/lib/api", () => ({ api: mocks }));

import { ApprovalRecords } from "@/components/approval-records";

// The table's column count subscribes to viewport breakpoints.
Object.defineProperty(window, "matchMedia", {
  writable: true,
  value: vi.fn().mockImplementation((query: string) => ({
    matches: false,
    media: query,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
  })),
});

afterEach(cleanup);

describe("ApprovalRecords", () => {
  it("shows the risk score with its reasons and batch-decides the selected pending request", async () => {
    render(<ApprovalRecords />);
    expect(await screen.findByText("risk.level")).toBeTruthy();
    fireEvent.click(screen.getByLabelText("batch.selectRow"));
    fireEvent.click(screen.getByText("batch.allow"));
    await waitFor(() => expect(mocks.interceptBatchDecide).toHaveBeenCalledWith([5], "allowed"));
  });
});
