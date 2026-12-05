import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

const stableT = Object.assign((key: string) => key, { rich: (key: string) => key });
vi.mock("next-intl", () => ({ useTranslations: () => stableT }));
vi.mock("sonner", () => ({ toast: { error: vi.fn(), success: vi.fn() } }));

const h = vi.hoisted(() => ({
  settings: vi.fn(async () => ({ llm_refusal_fallback_enabled: false })),
  saveLLMProfile: vi.fn<(p: Record<string, unknown>) => Promise<{ id: number }>>(async () => ({ id: 7 })),
}));
vi.mock("@/lib/api", () => ({ api: { settings: h.settings, saveLLMProfile: h.saveLLMProfile } }));

import { ProfileSheet } from "@/app/(main)/system/llm/page";
import type { LLMProfile } from "@/lib/types";

const profile: LLMProfile = {
  id: "7",
  name: "probe",
  format: "openai",
  auth_method: "api_key",
  model: "gpt-x",
  is_default: false,
  rate_per_second: 0,
  rate_per_minute: 0,
  user_agent: "stored-agent/1.0",
};

afterEach(() => {
  cleanup();
  h.saveLLMProfile.mockClear();
});

describe("LLM profile User-Agent field", () => {
  it("shows the saved value and saves the trimmed edit", async () => {
    render(<ProfileSheet profile={profile} open onOpenChange={() => undefined} onSaved={() => undefined} />);

    const field = await screen.findByLabelText("profile.userAgent.label");
    expect(field).toHaveValue("stored-agent/1.0");

    fireEvent.change(field, { target: { value: "  edited-agent/2.0  " } });
    fireEvent.click(screen.getByRole("button", { name: "profile.save" }));

    await waitFor(() => expect(h.saveLLMProfile).toHaveBeenCalledTimes(1));
    expect(h.saveLLMProfile.mock.calls[0][0]).toMatchObject({ id: 7, user_agent: "edited-agent/2.0" });
  });
});
