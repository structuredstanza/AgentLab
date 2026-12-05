import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  report: vi.fn(async () => ""),
  reportArtifact: vi.fn(async () => "# Artifact\n\nGenerated at close."),
  taskCoverageLedger: vi.fn(async () => [
    {
      id: 1,
      task_id: 7,
      target: "www.acme.com",
      technique: "nuclei",
      outcome: "tested",
      note: "no match",
      created_at: "2026-12-05T00:00:00Z",
    },
    {
      id: 2,
      task_id: 7,
      target: "api.acme.com",
      technique: "ffuf",
      outcome: "blocked",
      note: "WAF",
      created_at: "2026-12-05T00:01:00Z",
    },
  ]),
}));

vi.mock("next-intl", () => ({ useTranslations: () => (key: string) => key }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("@/lib/api", () => ({ api: mocks }));

import { ReportTab } from "@/app/(main)/function/tasks/detail/_tabs/report-tab";

afterEach(cleanup);

describe("ReportTab", () => {
  it("renders the generated artifact and the coverage ledger rows", async () => {
    render(<ReportTab taskId="7" />);
    expect(await screen.findByText("Generated at close.")).toBeTruthy();
    expect(await screen.findByText("www.acme.com")).toBeTruthy();
    expect(screen.getByText("api.acme.com")).toBeTruthy();
    expect(screen.getByText("coverageOutcomeKind.blocked")).toBeTruthy();
    expect(mocks.reportArtifact).toHaveBeenCalledWith("7");
    expect(mocks.taskCoverageLedger).toHaveBeenCalledWith("7");
  });

  it("treats a missing artifact (404 -> null) as an empty state, not an error", async () => {
    mocks.reportArtifact.mockResolvedValueOnce(null);
    render(<ReportTab taskId="7" />);
    await waitFor(() => expect(screen.getByText("artifactEmpty")).toBeTruthy());
  });
});
