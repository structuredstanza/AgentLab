import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const baseSettings = {
  traffic_capture: false,
  agent_traffic_binding: false,
  llm_record: false,
  web_search_enabled: false,
  web_search_backend: "ddgs",
  brave_key_set: false,
  tavily_key_set: false,
  noise_profile: "off",
  budget_enforce: false,
  budget_task_tokens: 0,
  budget_task_turns: 0,
  budget_intent_tokens: 0,
  budget_intent_turns: 0,
  tool_rag: false,
  tool_rag_top_k: 12,
  untrusted_boundary: true,
} as const;

const h = vi.hoisted(() => ({
  settings: vi.fn(),
  setSettings: vi.fn(),
  noise: vi.fn(),
}));

const stableT = Object.assign((key: string) => key, { rich: (key: string) => key });

vi.mock("next-intl", () => ({ useTranslations: () => stableT }));
vi.mock("sonner", () => ({ toast: { error: vi.fn(), success: vi.fn() } }));
vi.mock("@/lib/api", () => ({
  api: {
    settings: h.settings,
    setSettings: h.setSettings,
    noise: h.noise,
    testWebSearch: vi.fn(),
    detectPython: vi.fn(),
  },
}));

import SystemSettingsPage from "@/app/(main)/system/settings/page";

beforeEach(() => {
  h.settings.mockResolvedValue({ ...baseSettings });
  h.setSettings.mockImplementation(async (patch: Record<string, unknown>) => ({ ...baseSettings, ...patch }));
  h.noise.mockResolvedValue({
    profile: "off",
    hosts: [{ host: "app.test", inflight: 1, sent: 4, deferred: 2, backoffs: 0 }],
  });
});

describe("noise governor settings", () => {
  it("saves the selected profile and shows the per-host pacing counters", async () => {
    render(<SystemSettingsPage />);

    const select = (await screen.findByLabelText("noise.profileLabel")) as HTMLSelectElement;
    expect(select.value).toBe("off");
    await waitFor(() => expect(screen.getByText("app.test")).toBeTruthy());

    fireEvent.change(select, { target: { value: "polite" } });
    await waitFor(() => expect(h.setSettings).toHaveBeenCalledWith({ noise_profile: "polite" }));
    await waitFor(() => expect(select.value).toBe("polite"));
  });
});

describe("budget and tool RAG settings", () => {
  it("gates budget limits on enforcement and saves each field with its range", async () => {
    render(<SystemSettingsPage />);

    const taskTokens = (await screen.findByLabelText("automation.budgetTaskTokens")) as HTMLInputElement;
    expect(taskTokens.disabled).toBe(true);

    fireEvent.click(document.querySelector("#auto-budget_enforce") as HTMLElement);
    await waitFor(() => expect(h.setSettings).toHaveBeenCalledWith({ budget_enforce: true }));
    await waitFor(() => expect(taskTokens.disabled).toBe(false));

    fireEvent.change(taskTokens, { target: { value: "1000" } });
    fireEvent.blur(taskTokens);
    await waitFor(() => expect(h.setSettings).toHaveBeenCalledWith({ budget_task_tokens: 1000 }));

    const topK = screen.getByLabelText("automation.toolRagTopK") as HTMLInputElement;
    expect(topK.value).toBe("12");
    expect(topK.disabled).toBe(true);

    fireEvent.click(document.querySelector("#auto-tool_rag") as HTMLElement);
    await waitFor(() => expect(h.setSettings).toHaveBeenCalledWith({ tool_rag: true }));
    await waitFor(() => expect(topK.disabled).toBe(false));

    fireEvent.change(topK, { target: { value: "20" } });
    fireEvent.blur(topK);
    await waitFor(() => expect(h.setSettings).toHaveBeenCalledWith({ tool_rag_top_k: 20 }));
  });
});

describe("untrusted boundary", () => {
  it("is on by default and saves opting out", async () => {
    render(<SystemSettingsPage />);

    const toggle = document.querySelector("#auto-untrusted_boundary") as HTMLElement;
    await waitFor(() => expect(toggle.getAttribute("aria-checked")).toBe("true"));

    fireEvent.click(toggle);
    await waitFor(() => expect(h.setSettings).toHaveBeenCalledWith({ untrusted_boundary: false }));
    await waitFor(() => expect(toggle.getAttribute("aria-checked")).toBe("false"));
  });
});
