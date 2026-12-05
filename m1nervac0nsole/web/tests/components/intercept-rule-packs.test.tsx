import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

const messages: Record<string, string> = {
  "interceptPage.packs.title": "Rule packs",
  "interceptPage.packs.hint": "Curated allow rules",
  "interceptPage.packs.toggle": "Enable {name} rule pack",
  "interceptPage.packs.ruleCount": "{count} rules",
  "interceptPage.packs.loadFailed": "Failed to load rule packs",
};

function translate(key: string, values?: Record<string, unknown>): string {
  const template = messages[key] ?? key;
  return template.replace(/\{(\w+)\}/g, (_, name: string) => String(values?.[name] ?? `{${name}}`));
}

const translators = new Map<string, (key: string, values?: Record<string, unknown>) => string>();
function useTranslations(ns: string) {
  let t = translators.get(ns);
  if (!t) {
    t = (key: string, values?: Record<string, unknown>) => translate(ns ? `${ns}.${key}` : key, values);
    translators.set(ns, t);
  }
  return t;
}

vi.mock("next-intl", () => ({ useTranslations }));

const mocks = vi.hoisted(() => ({
  interceptRulePacks: vi.fn(),
  setInterceptRulePack: vi.fn(async () => ({ name: "passive-recon", enabled: true, rules: 1 })),
}));
vi.mock("@/lib/api", () => ({ api: mocks }));

import { InterceptRulePacks } from "@/components/intercept-rule-packs";
import type { InterceptRulePack } from "@/lib/types";

const packs: InterceptRulePack[] = [
  {
    name: "passive-recon",
    description: "Allow passive recon manifests",
    tools: ["dig", "whois", "dnsx", "subfinder", "httpx"],
    enabled: false,
    rules: [
      {
        id: 91,
        name: "[Pack] Passive recon manifests",
        enabled: false,
        priority: 50,
        match_target: "tool_input",
        match_type: "regex",
        pattern: `"tool"\\s*:\\s*"(?:dig|whois|dnsx|subfinder|httpx)"`,
        action: "allow",
        message: "",
        pack: "passive-recon",
        timeout_enabled: false,
        timeout_seconds: 60,
        timeout_action: "deny",
        created_at: "",
        updated_at: "",
      },
    ],
  },
  {
    name: "readonly-platform",
    description: "Allow read-only platform tools",
    tools: ["list_tools", "recall"],
    enabled: false,
    rules: [],
  },
];

afterEach(() => {
  cleanup();
  mocks.interceptRulePacks.mockReset();
  mocks.setInterceptRulePack.mockClear();
});

describe("InterceptRulePacks", () => {
  it("shows each pack with the exact tools it allows", async () => {
    mocks.interceptRulePacks.mockResolvedValue(packs);
    render(<InterceptRulePacks />);

    expect(await screen.findByText("passive-recon")).toBeInTheDocument();
    expect(screen.getByText("dig")).toBeInTheDocument();
    expect(screen.getByText("httpx")).toBeInTheDocument();
    expect(screen.queryByText("nuclei")).toBeNull();
    expect(screen.getByText("list_tools")).toBeInTheDocument();
    expect(screen.getByText("1 rules")).toBeInTheDocument();
  });

  it("enables only the pack whose switch was toggled", async () => {
    mocks.interceptRulePacks.mockResolvedValue(packs);
    render(<InterceptRulePacks />);

    const toggle = await screen.findByRole("switch", { name: "Enable passive-recon rule pack" });
    expect(toggle).toHaveAttribute("aria-checked", "false");
    fireEvent.click(toggle);

    await waitFor(() => expect(mocks.setInterceptRulePack).toHaveBeenCalledWith("passive-recon", true));
    await waitFor(() => {
      expect(screen.getByRole("switch", { name: "Enable passive-recon rule pack" })).toHaveAttribute(
        "aria-checked",
        "true",
      );
    });
  });
});
