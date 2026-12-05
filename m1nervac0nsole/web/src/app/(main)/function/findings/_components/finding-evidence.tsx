"use client";

import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";

// Agent evidence is a single recorded string: it may itself quote a
// "Pinned evidence:" heading, so the UI never parses it for provenance.
export function FindingEvidence({ evidence }: { evidence?: string }) {
  const t = useTranslations("findings");
  if (!evidence) return <p className="text-muted-foreground text-sm">{t("detail.evidenceEmpty")}</p>;
  return (
    <div>
      <p className="mb-1 font-medium text-muted-foreground text-xs">{t("detail.evidenceInline")}</p>
      <pre className="max-h-[46vh] overflow-auto whitespace-pre-wrap rounded-md bg-muted px-3 py-2 font-mono text-xs">
        {evidence}
      </pre>
    </div>
  );
}

// EvidenceMetadata reports whether the server holds evidence artifacts for this
// finding (a stored evidence body, screenshot files, or bound traffic). It is
// metadata the record carries, not independent verification of the claim and
// not an endorsement of any heading the agent wrote.
export function EvidenceMetadata({ recorded }: { recorded?: boolean }) {
  const t = useTranslations("findings");
  return recorded ? (
    <Badge variant="outline">{t("detail.evidenceMetadataPresent")}</Badge>
  ) : (
    <span className="text-muted-foreground">{t("detail.evidenceMetadataAbsent")}</span>
  );
}
