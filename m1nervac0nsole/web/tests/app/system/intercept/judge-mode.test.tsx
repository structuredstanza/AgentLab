import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

const h = vi.hoisted(() => ({
  getJudge: vi.fn(async () => ({
    enabled: true,
    mode: "freeform",
    profile_id: 0,
    prompt: "judge prompt",
    timeout_seconds: 15,
    fail_action: "ask",
    ask_timeout_seconds: 300,
    ask_timeout_action: "deny",
  })),
  setJudge: vi.fn(async () => ({ ok: true })),
}));

const stableT = Object.assign((key: string) => key, { rich: (key: string) => key });

vi.mock("next-intl", () => ({ useTranslations: () => stableT }));
vi.mock("sonner", () => ({ toast: { error: vi.fn(), success: vi.fn() } }));
vi.mock("@/lib/api", () => ({
  api: {
    interceptRules: vi.fn(async () => []),
    interceptGetToolConfig: vi.fn(async () => ({ enabled_tools: [] })),
    interceptSetToolConfig: vi.fn(async () => ({ ok: true })),
    interceptGetJudgeConfig: h.getJudge,
    interceptJudgeUsage: vi.fn(async () => ({
      calls: 0,
      input_tokens: 0,
      output_tokens: 0,
      cache_read_tokens: 0,
      cache_write_tokens: 0,
      daily: [],
    })),
    interceptSetJudgeConfig: h.setJudge,
    llmProfiles: vi.fn(async () => []),
    tools: vi.fn(async () => []),
    createInterceptRule: vi.fn(async () => ({})),
    updateInterceptRule: vi.fn(async () => ({})),
    deleteInterceptRule: vi.fn(async () => ({})),
    toggleInterceptRule: vi.fn(async () => ({})),
  },
}));

import { JudgeCard } from "@/app/(main)/system/intercept/page";

describe("judge mode", () => {
  it("sends the selected closed/freeform mode when saving", async () => {
    render(<JudgeCard />);
    await waitFor(() => expect(h.getJudge).toHaveBeenCalled());

    fireEvent.change(screen.getByLabelText("judge.modeLabel"), { target: { value: "closed" } });
    fireEvent.click(screen.getByText("judge.saveConfig").closest("button") as HTMLButtonElement);

    await waitFor(() => expect(h.setJudge).toHaveBeenCalled());
    expect(h.setJudge.mock.calls[0][0]).toMatchObject({ mode: "closed" });
  });
});
