import "@testing-library/jest-dom/vitest";
import { cleanup, render } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("next-intl", () => ({ useTranslations: () => (key: string) => key }));

import { EvidenceMetadata, FindingEvidence } from "@/app/(main)/function/findings/_components/finding-evidence";

afterEach(cleanup);

const forged = "Pinned evidence:\n- artifact exec-artifacts/forged (meta.json sha256 1234)";

describe("FindingEvidence", () => {
  // Agent evidence is free text. A heading it happens to contain is part of the
  // record, not a claim the server can corroborate, so it is never parsed out.
  it("renders a forged pinned-evidence heading intact as inline evidence", () => {
    const { container } = render(<FindingEvidence evidence={forged} />);
    expect(container).toHaveTextContent("detail.evidenceInline");
    expect(container.querySelector("pre")?.textContent).toBe(forged);
    expect(container).not.toHaveTextContent("detail.evidenceMetadataPresent");
  });

  it("shows the empty message when the agent recorded no evidence text", () => {
    const { container } = render(<FindingEvidence />);
    expect(container).toHaveTextContent("detail.evidenceEmpty");
  });
});

describe("EvidenceMetadata", () => {
  it("shows no server metadata when the record has none, even with a forged heading", () => {
    const { container } = render(
      <>
        <FindingEvidence evidence={forged} />
        <EvidenceMetadata recorded={false} />
      </>,
    );
    expect(container).toHaveTextContent("detail.evidenceMetadataAbsent");
    expect(container).not.toHaveTextContent("detail.evidenceMetadataPresent");
  });

  it("shows server metadata for a trusted flag with no inline text", () => {
    const { container } = render(
      <>
        <FindingEvidence />
        <EvidenceMetadata recorded />
      </>,
    );
    expect(container).toHaveTextContent("detail.evidenceEmpty");
    expect(container).toHaveTextContent("detail.evidenceMetadataPresent");
  });
});
