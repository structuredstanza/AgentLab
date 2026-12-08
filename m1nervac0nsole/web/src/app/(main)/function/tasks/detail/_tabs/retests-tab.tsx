"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpRightIcon, ChevronLeftIcon, ChevronRightIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Separator } from "@/components/ui/separator";
import { Skeleton } from "@/components/ui/skeleton";
import { usePoll } from "@/hooks/use-poll";
import { api } from "@/lib/api";
import { isTerminalTaskStatus } from "@/lib/status";
import type { Finding, FindingsPage, TaskStatus } from "@/lib/types";

const PAGE_SIZE = 20;

function findingLabel(finding: Finding, unclassified: string) {
  return finding.name?.trim() || finding.vulnclass.trim() || unclassified;
}

export function RetestsTab({ taskId, taskStatus }: { taskId: string; taskStatus?: TaskStatus }) {
  const t = useTranslations("taskDetail");
  const [page, setPage] = React.useState(1);
  const [data, setData] = React.useState<FindingsPage | null>(null);
  const [selectedId, setSelectedId] = React.useState("");
  const [error, setError] = React.useState("");
  const [refreshVersion, setRefreshVersion] = React.useState(0);
  const refresh = React.useCallback(() => setRefreshVersion((version) => version + 1), []);
  const reqSeq = React.useRef(0);

  const load = React.useCallback(async () => {
    const seq = ++reqSeq.current;
    try {
      const result = await api.findingsPage({ task: taskId, page, pageSize: PAGE_SIZE, sort: "time" });
      if (seq !== reqSeq.current) return;
      const lastPage = Math.max(1, Math.ceil(result.total / PAGE_SIZE));
      if (page > lastPage) {
        setPage(lastPage);
        return;
      }
      setData(result);
      setSelectedId((current) =>
        result.items.some((finding) => finding.id === current) ? current : (result.items[0]?.id ?? ""),
      );
      setError("");
    } catch (e) {
      if (seq === reqSeq.current) setError((e as Error).message);
    }
  }, [taskId, page]);

  // Only this task's own findings, including those without graph nodes.
  // Fetch history only for the selection, and wait for each poll to finish.
  React.useEffect(() => {
    void refreshVersion; // Refresh triage immediately after a retest completes.
    void load();
    return () => {
      reqSeq.current++;
    };
  }, [load, refreshVersion]);

  usePoll(load, 3000, { enabled: !isTerminalTaskStatus(taskStatus), immediate: false });

  const loaded = data?.page === page;
  const findings = loaded ? data.items : [];
  const selected = findings.find((finding) => finding.id === selectedId);

  return (
    <div className="flex flex-col gap-4">
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>
            {t("retests.loadError", { error })}
            <Button variant="outline" size="sm" onClick={refresh}>
              {t("retests.retry")}
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(16rem,22rem)_minmax(0,1fr)]">
        <section className="min-w-0 border-border border-t pt-2">
          <h2 className="font-medium text-sm">
            {t("retests.selectTitle")}
            {data ? ` · ${data.total}` : ""}
          </h2>
          <p className="mb-2 text-muted-foreground text-xs">{t("retests.selectDesc")}</p>
          <div className="flex max-h-[32rem] flex-col overflow-y-auto">
            {!loaded && !error ? <Skeleton className="h-24 w-full" /> : null}
            {findings.map((finding, index) => (
              <React.Fragment key={finding.id}>
                {index > 0 ? <Separator className="my-1" /> : null}
                <Button
                  variant={finding.id === selectedId ? "secondary" : "ghost"}
                  className="h-auto w-full shrink-0 flex-col items-start gap-2 whitespace-normal py-3 text-left"
                  aria-label={t("retests.selectAria", { name: findingLabel(finding, t("findings.unclassified")) })}
                  aria-pressed={finding.id === selectedId}
                  onClick={() => setSelectedId(finding.id)}
                >
                  <span className="line-clamp-2 break-words">{findingLabel(finding, t("findings.unclassified"))}</span>
                  <span className="flex flex-wrap items-center gap-2">
                    <StatusBadge domain="severity" value={finding.severity} dot />
                    <StatusBadge domain="finding" value={finding.status} dot />
                  </span>
                </Button>
              </React.Fragment>
            ))}
            {loaded && findings.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>{t("retests.emptyTitle")}</EmptyTitle>
                  <EmptyDescription>{t("retests.emptyDesc")}</EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : null}
          </div>
          {data && data.total > PAGE_SIZE ? (
            <div className="flex items-center justify-between gap-2 border-border border-t pt-2">
              <Button
                variant="outline"
                size="icon-sm"
                aria-label={t("retests.prevPage")}
                disabled={page === 1}
                onClick={() => setPage(page - 1)}
              >
                <ChevronLeftIcon />
              </Button>
              <span className="text-muted-foreground text-xs">
                {t("retests.pageIndicator", { page, total: Math.ceil(data.total / PAGE_SIZE) })}
              </span>
              <Button
                variant="outline"
                size="icon-sm"
                aria-label={t("retests.nextPage")}
                disabled={page * PAGE_SIZE >= data.total}
                onClick={() => setPage(page + 1)}
              >
                <ChevronRightIcon />
              </Button>
            </div>
          ) : null}
        </section>
        {selected ? (
          <div className="flex min-w-0 flex-col gap-4">
            <div className="flex flex-col gap-2">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <h2 className="min-w-0 flex-1 break-words font-medium">
                  {findingLabel(selected, t("findings.unclassified"))}
                </h2>
                <Button asChild variant="ghost" size="sm">
                  <Link href={`/function/findings/detail?id=${selected.finding_id || selected.id}`}>
                    {t("retests.findingDetail")} <ArrowUpRightIcon data-icon="inline-end" />
                  </Link>
                </Button>
              </div>
              <p className="line-clamp-3 break-words text-muted-foreground text-sm">{selected.summary}</p>
            </div>
            <FindingRetestPanel
              key={selected.id}
              findingId={selected.finding_id || selected.id}
              findingName={findingLabel(selected, t("findings.unclassified"))}
              onCompleted={refresh}
            />
          </div>
        ) : null}
      </div>
    </div>
  );
}
