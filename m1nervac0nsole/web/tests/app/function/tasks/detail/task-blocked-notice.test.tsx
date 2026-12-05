import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Task } from "@/lib/types";

const mocks = vi.hoisted(() => ({
  t: Object.assign((key: string) => key, { has: () => false }),
}));
vi.mock("next-intl", () => ({ useTranslations: () => mocks.t }));

import { TaskBlockedNotice } from "@/app/(main)/function/tasks/detail/task-blocked-notice";

const parked: Task = {
  id: "t1",
  description: "d",
  goal: "g",
  status: "needs_operator",
  created_at: "",
  blocked_reason: "target host is down | Operator action: bring it back",
};

afterEach(cleanup);

describe("TaskBlockedNotice", () => {
  it("renders nothing for a task that is not waiting on the operator", () => {
    const { container } = render(<TaskBlockedNotice task={{ ...parked, status: "running" }} />);
    expect(container).toBeEmptyDOMElement();
  });

  it("states that a parked task is stopped, not completed, and shows the reason", () => {
    render(<TaskBlockedNotice task={parked} />);
    expect(screen.getByTitle(parked.blocked_reason ?? "")).toBeInTheDocument();
    expect(screen.getByText(/blocked\.parked/)).toBeInTheDocument();
  });

  it("shows goal progress only when both counts are loaded", () => {
    const { rerender } = render(<TaskBlockedNotice task={{ ...parked, goals_total: 2, goals_met: 0 }} />);
    expect(screen.getByText(/blocked\.goals/)).toBeInTheDocument();
    rerender(<TaskBlockedNotice task={{ ...parked, goals_met: 0 }} />);
    expect(screen.queryByText(/blocked\.goals/)).not.toBeInTheDocument();
  });

  it("shows the running intent count only when it is loaded, never a fabricated zero", () => {
    const { rerender } = render(<TaskBlockedNotice task={{ ...parked, in_flight: 0 }} />);
    expect(screen.getByText(/blocked\.intents/)).toBeInTheDocument();
    rerender(<TaskBlockedNotice task={parked} />);
    expect(screen.queryByText(/blocked\.intents/)).not.toBeInTheDocument();
  });

  it("stays read-only", () => {
    const { container } = render(<TaskBlockedNotice task={parked} />);
    expect(container.querySelector("button, a, input, textarea, select")).toBeNull();
  });
});
