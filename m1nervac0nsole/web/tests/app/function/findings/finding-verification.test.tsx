import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({ bulkFindingStatus: vi.fn(async () => ({ updated: 2 })) }));

vi.mock("next-intl", () => ({ useTranslations: () => (key: string) => key }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("@/lib/api", () => ({ api: { bulkFindingStatus: mocks.bulkFindingStatus } }));

import { FindingBulkStatus } from "@/app/(main)/function/findings/_components/finding-bulk-status";
import { VerificationBadge } from "@/app/(main)/function/findings/_components/finding-verification";

afterEach(cleanup);

describe("VerificationBadge", () => {
  it("labels each machine-checked state", () => {
    const { container, rerender } = render(<VerificationBadge status="verified" />);
    expect(container).toHaveTextContent("verification.verified");
    rerender(<VerificationBadge status="failed" />);
    expect(container).toHaveTextContent("verification.failed");
    rerender(<VerificationBadge status="unverified" />);
    expect(container).toHaveTextContent("verification.unverified");
  });
});

describe("FindingBulkStatus", () => {
  it("sends the selected ids and the chosen status, then reports the count", async () => {
    const onDone = vi.fn();
    render(<FindingBulkStatus ids={["4", "9"]} onDone={onDone} />);
    fireEvent.click(screen.getByText("bulk.apply"));
    await waitFor(() => expect(mocks.bulkFindingStatus).toHaveBeenCalledWith(["4", "9"], "confirmed"));
    await waitFor(() => expect(onDone).toHaveBeenCalledWith(2, "confirmed"));
  });
});
