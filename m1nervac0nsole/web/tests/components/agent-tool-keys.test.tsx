import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

const stableT = Object.assign((key: string) => key, { rich: (key: string) => key });

vi.mock("next-intl", () => ({ useTranslations: () => stableT }));
vi.mock("sonner", () => ({ toast: { error: vi.fn(), success: vi.fn() } }));
vi.mock("@/lib/api", () => ({ api: { saveTool: vi.fn(), resetTool: vi.fn() } }));

import { AgentTools } from "@/app/(main)/system/toolbox/_components/agent-tools";
import type { Tool } from "@/lib/types";

function tool(key: string): Tool {
  return {
    key,
    system: true,
    description: "",
    schema: {},
    agents: [],
    enabled: true,
    kind: "builtin",
  };
}

describe("agent tool key lists", () => {
  afterEach(() => {
    document.body.innerHTML = "";
  });

  it("labels knowledge_lookup without gating it on traffic capture", async () => {
    render(
      <AgentTools
        tools={[tool("knowledge_lookup")]}
        agents={[]}
        captureOn={false}
        query=""
        onChanged={() => undefined}
      />,
    );

    fireEvent.click(screen.getByText("knowledge_lookup"));

    await waitFor(() => expect(screen.getByText("knowledgeNote")).toBeTruthy());
    expect(screen.queryByText("trafficGatedNote")).toBeNull();
  });

  it("gates traffic_messages on traffic capture", async () => {
    render(
      <AgentTools
        tools={[tool("traffic_messages")]}
        agents={[]}
        captureOn={false}
        query=""
        onChanged={() => undefined}
      />,
    );

    fireEvent.click(screen.getByText("traffic_messages"));

    await waitFor(() => expect(screen.getByText("trafficGatedNote")).toBeTruthy());
  });
});
