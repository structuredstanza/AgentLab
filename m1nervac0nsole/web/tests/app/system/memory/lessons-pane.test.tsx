import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  taskLessons: vi.fn(async () => ({
    mode: "shadow",
    lessons: [
      {
        id: 7,
        kind: "positive",
        cue: "A login form with no CSRF token",
        action: "Try a cross-site POST before fuzzing",
        category_id: 0,
        company_id: 0,
        status: "candidate",
        support: 3,
        evidence: [],
      },
    ],
    block: "",
    count: 1,
  })),
  setLessonStatus: vi.fn(async (id: number, status: string) => ({
    id,
    kind: "positive",
    cue: "A login form with no CSRF token",
    action: "Try a cross-site POST before fuzzing",
    category_id: 0,
    company_id: 0,
    status,
    support: 3,
    evidence: [],
  })),
}));

vi.mock("next-intl", () => ({ useTranslations: () => (key: string) => key }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("@/lib/api", () => ({ api: mocks }));

import { LessonsPane } from "@/app/(main)/system/memory/_components/lessons-pane";
import type { Task } from "@/lib/types";

// Radix Select scrolls the active option into view; jsdom has no layout.
Element.prototype.scrollIntoView = vi.fn();

afterEach(cleanup);

describe("LessonsPane", () => {
  it("moves a lesson through the adoption gate", async () => {
    render(<LessonsPane tasks={[{ id: "11", description: "Acme web" } as Task]} />);
    // The task picker drives the only list request.
    fireEvent.click(screen.getByText("lessons.off"));
    fireEvent.click(await screen.findByText("Acme web"));
    await waitFor(() => expect(mocks.taskLessons).toHaveBeenCalledWith("11"));
    expect(await screen.findByText("A login form with no CSRF token")).toBeTruthy();
    expect(screen.getByText("lessons.footer")).toBeTruthy();

    // Adoption is the gate that lets a lesson reach a prompt.
    fireEvent.click(screen.getByText("lessons.status.candidate"));
    fireEvent.click(await screen.findByText("lessons.status.adopted"));
    await waitFor(() => expect(mocks.setLessonStatus).toHaveBeenCalledWith(7, "adopted"));
  });
});
