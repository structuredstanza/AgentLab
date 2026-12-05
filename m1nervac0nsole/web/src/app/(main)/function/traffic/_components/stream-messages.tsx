"use client";

import * as React from "react";

import { Loader2Icon } from "lucide-react";
import { useTranslations } from "next-intl";

import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { TrafficStreamMessage } from "@/lib/types";

// The recorder keeps one row per WebSocket frame plus a meta row, so the
// direction filter is applied server-side; seq values are never renumbered.
export function StreamMessages({ exchangeId }: { exchangeId: string }) {
  const t = useTranslations("traffic.stream");
  const [direction, setDirection] = React.useState("");
  const [messages, setMessages] = React.useState<TrafficStreamMessage[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    let alive = true;
    setLoading(true);
    setError("");
    api
      .trafficMessages(exchangeId, direction)
      .then((r) => {
        if (!alive) return;
        setMessages(r.messages ?? []);
        setTotal(r.total ?? 0);
      })
      .catch((e: Error) => {
        if (alive) setError(e.message);
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [exchangeId, direction]);

  return (
    <div className="space-y-3 p-5">
      <div className="flex flex-wrap items-center gap-2">
        <NativeSelect
          aria-label={t("directionLabel")}
          value={direction}
          size="sm"
          onChange={(e) => setDirection(e.target.value)}
        >
          <NativeSelectOption value="">{t("directionAll")}</NativeSelectOption>
          <NativeSelectOption value="c2s">{t("directionC2s")}</NativeSelectOption>
          <NativeSelectOption value="s2c">{t("directionS2c")}</NativeSelectOption>
        </NativeSelect>
        <span className="text-muted-foreground text-xs">{t("count", { count: total })}</span>
      </div>

      {loading ? (
        <div className="flex items-center gap-2 text-muted-foreground text-xs">
          <Loader2Icon className="size-3.5 animate-spin" />
          {t("loading")}
        </div>
      ) : null}
      {!loading && error ? <p className="text-destructive text-xs">{error}</p> : null}
      {!loading && !error && messages.length === 0 ? (
        <p className="text-muted-foreground text-xs">{t("empty")}</p>
      ) : null}
      {!loading && !error && messages.length > 0 ? (
        <div className="max-h-[32rem] overflow-auto border border-border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-16">{t("colSeq")}</TableHead>
                <TableHead className="w-16">{t("colDirection")}</TableHead>
                <TableHead className="w-20">{t("colKind")}</TableHead>
                <TableHead>{t("colType")}</TableHead>
                <TableHead className="w-20 text-right">{t("colSize")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {messages.map((m) => {
                let direction = m.direction;
                if (m.direction === "c2s") direction = t("directionC2sShort");
                if (m.direction === "s2c") direction = t("directionS2cShort");
                return (
                  <TableRow key={m.seq}>
                    <TableCell className="font-mono text-xs tabular-nums">{m.seq}</TableCell>
                    <TableCell className="font-mono text-xs">{direction}</TableCell>
                    <TableCell className="text-xs">{m.kind}</TableCell>
                    <TableCell className="font-mono text-xs">
                      {m.type ?? (m.close ? `${m.close.code} ${m.close.reason}` : "")}
                    </TableCell>
                    <TableCell className="text-right text-xs tabular-nums">{m.size}</TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      ) : null}
    </div>
  );
}
