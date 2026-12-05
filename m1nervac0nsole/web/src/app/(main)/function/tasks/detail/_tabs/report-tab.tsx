"use client";

import * as React from "react";

import { CheckIcon, CopyIcon, DownloadIcon, FileTextIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { getDateLocale } from "@/i18n/datetime";
import { api } from "@/lib/api";
import type { CoverageEntry } from "@/lib/types";
import { copyText } from "@/lib/utils";

export function ReportTab({ taskId }: { taskId: string }) {
  // A different task must never render or copy the previous task's report.
  return (
    <div className="flex min-w-0 flex-col gap-6">
      <TaskReport key={taskId} taskId={taskId} />
      <TaskReportArtifact key={`artifact-${taskId}`} taskId={taskId} />
      <CoverageLedger key={`coverage-${taskId}`} taskId={taskId} />
    </div>
  );
}

type ReportState = { status: "loading" | "error" } | { status: "ready"; text: string };

function TaskReport({ taskId }: { taskId: string }) {
  const t = useTranslations("taskDetail.report");
  const [state, setState] = React.useState<ReportState>({ status: "loading" });
  const [attempt, setAttempt] = React.useState(0);
  const [copied, setCopied] = React.useState(false);
  const report = state.status === "ready" ? state.text : "";

  // biome-ignore lint/correctness/useExhaustiveDependencies: attempt intentionally restarts the request after an explicit retry.
  React.useEffect(() => {
    let active = true;
    setState({ status: "loading" });
    api
      .report(taskId)
      .then((text) => {
        if (active) setState({ status: "ready", text });
      })
      .catch(() => {
        if (active) setState({ status: "error" });
      });
    return () => {
      active = false;
    };
  }, [taskId, attempt]);

  function retry() {
    setState({ status: "loading" });
    setAttempt((current) => current + 1);
  }

  async function copy() {
    if (!report) return;
    const ok = await copyText(report);
    if (ok) {
      setCopied(true);
      toast.success(t("copySuccess"));
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error(t("copyError"));
    }
  }

  let content: React.ReactNode;
  if (state.status === "loading") {
    content = (
      <div
        role="status"
        className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm"
      >
        <FileTextIcon className="size-8 opacity-40" />
        {t("loading")}
      </div>
    );
  } else if (state.status === "error") {
    content = (
      <div
        role="alert"
        className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-sm"
      >
        <p>{t("loadError")}</p>
        <Button size="sm" variant="outline" onClick={retry}>
          {t("retry")}
        </Button>
      </div>
    );
  } else if (report) {
    content = (
      <div className="max-h-[60vh] overflow-auto border border-border p-4">
        <Markdown text={report} />
      </div>
    );
  } else {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 border border-border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        {t("empty")}
      </div>
    );
  }

  return (
    <section className="min-w-0">
      <div className="mb-2 flex items-center justify-between">
        <h2 className="flex items-center gap-2 font-medium text-sm">
          <FileTextIcon className="size-4" /> {t("title")}
        </h2>
        <div className="flex gap-2">
          {report && (
            <Button size="sm" variant="outline" onClick={copy}>
              {copied ? <CheckIcon /> : <CopyIcon />} {t("copy")}
            </Button>
          )}
        </div>
      </div>
      {content}
    </section>
  );
}

type ArtifactState = { status: "loading" | "error" | "ready"; text: string | null };

// TaskReportArtifact is the report generated and stored when the task closed.
// A 404 is a real answer ("none"), not a failure, so it renders as an empty state.
function TaskReportArtifact({ taskId }: { taskId: string }) {
  const t = useTranslations("taskDetail.report");
  const [state, setState] = React.useState<ArtifactState>({ status: "loading", text: null });

  React.useEffect(() => {
    let active = true;
    setState({ status: "loading", text: null });
    api
      .reportArtifact(taskId)
      .then((text) => {
        if (active) setState({ status: "ready", text });
      })
      .catch(() => {
        if (active) setState({ status: "error", text: null });
      });
    return () => {
      active = false;
    };
  }, [taskId]);

  function download() {
    if (!state.text) return;
    const url = URL.createObjectURL(new Blob([state.text], { type: "text/markdown" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `report-${taskId}.md`;
    a.click();
    URL.revokeObjectURL(url);
  }

  let body: React.ReactNode;
  if (state.status === "loading") {
    body = <p className="p-6 text-center text-muted-foreground text-sm">{t("loading")}</p>;
  } else if (state.status === "error") {
    body = <p className="p-6 text-center text-destructive text-sm">{t("artifactLoadError")}</p>;
  } else if (state.text) {
    body = (
      <div className="max-h-[60vh] overflow-auto border border-border p-4">
        <Markdown text={state.text} />
      </div>
    );
  } else {
    body = (
      <p className="border border-border border-dashed p-6 text-center text-muted-foreground text-sm">
        {t("artifactEmpty")}
      </p>
    );
  }

  return (
    <section className="min-w-0" data-testid="report-artifact">
      <div className="mb-2 flex items-center justify-between">
        <h2 className="flex items-center gap-2 font-medium text-sm">
          <FileTextIcon className="size-4" /> {t("artifactTitle")}
        </h2>
        {state.text ? (
          <Button size="sm" variant="outline" onClick={download}>
            <DownloadIcon /> {t("download")}
          </Button>
        ) : null}
      </div>
      {body}
    </section>
  );
}

const COVERAGE_VARIANT: Record<CoverageEntry["outcome"], "default" | "secondary" | "outline" | "destructive"> = {
  tested: "default",
  not_applicable: "secondary",
  blocked: "destructive",
  skipped: "outline",
};

// CoverageLedger lists what the task actually tried per (target, technique),
// so "not listed" never reads as "clean".
function CoverageLedger({ taskId }: { taskId: string }) {
  const t = useTranslations("taskDetail.report");
  const [items, setItems] = React.useState<CoverageEntry[]>([]);
  const [state, setState] = React.useState<"loading" | "error" | "ready">("loading");

  React.useEffect(() => {
    let active = true;
    setState("loading");
    api
      .taskCoverageLedger(taskId)
      .then((rows) => {
        if (!active) return;
        setItems(rows);
        setState("ready");
      })
      .catch(() => {
        if (active) setState("error");
      });
    return () => {
      active = false;
    };
  }, [taskId]);

  let body: React.ReactNode;
  if (state === "loading") {
    body = <p className="p-6 text-center text-muted-foreground text-sm">{t("loading")}</p>;
  } else if (state === "error") {
    body = <p className="p-6 text-center text-destructive text-sm">{t("coverageLoadError")}</p>;
  } else if (items.length === 0) {
    body = <p className="p-6 text-center text-muted-foreground text-sm">{t("coverageEmpty")}</p>;
  } else {
    body = (
      <div className="max-h-[50vh] overflow-auto border border-border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("coverageTarget")}</TableHead>
              <TableHead>{t("coverageTechnique")}</TableHead>
              <TableHead className="w-32">{t("coverageOutcome")}</TableHead>
              <TableHead>{t("coverageNote")}</TableHead>
              <TableHead className="w-32">{t("coverageTime")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.map((row) => (
              <TableRow key={row.id}>
                <TableCell className="font-mono text-xs">{row.target}</TableCell>
                <TableCell className="text-xs">{row.technique}</TableCell>
                <TableCell>
                  <Badge variant={COVERAGE_VARIANT[row.outcome]}>{t(`coverageOutcomeKind.${row.outcome}`)}</Badge>
                </TableCell>
                <TableCell className="whitespace-pre-wrap text-xs">{row.note}</TableCell>
                <TableCell className="text-muted-foreground text-xs tabular-nums">
                  {new Date(row.created_at).toLocaleString(getDateLocale(), {
                    month: "2-digit",
                    day: "2-digit",
                    hour: "2-digit",
                    minute: "2-digit",
                  })}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    );
  }

  return (
    <section className="min-w-0" data-testid="coverage-ledger">
      <h2 className="mb-2 flex items-center gap-2 font-medium text-sm">
        <FileTextIcon className="size-4" /> {t("coverageTitle")}
      </h2>
      {body}
    </section>
  );
}
