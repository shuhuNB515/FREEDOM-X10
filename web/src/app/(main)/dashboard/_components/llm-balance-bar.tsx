"use client";

import * as React from "react";

import Link from "next/link";

import { AlertTriangleIcon, RefreshCwIcon, Settings2Icon, StarIcon, WalletIcon } from "lucide-react";
import { toast } from "sonner";

import {
  BalanceConfigDialog,
  formatMoney,
  type LLMBalanceItem,
} from "@/app/(main)/system/llm/_components/balance-config-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { api } from "@/lib/api";
import { formatTokens } from "@/lib/format";
import { setVisibleInterval } from "@/lib/polling";
import { cn } from "@/lib/utils";

function isLowBalance(item: LLMBalanceItem): boolean {
  if (item.unlimited || item.remaining === undefined) return false;
  const threshold = (item.currency ?? "USD").toUpperCase() === "CNY" ? 10 : 2;
  return item.remaining <= threshold;
}

function balanceTone(item: LLMBalanceItem): string {
  if (item.unlimited) return "border-cyan-400/50 bg-cyan-500/15 text-cyan-200";
  if (item.remaining !== undefined) {
    const low = isLowBalance(item);
    if (item.remaining <= 0) return "border-rose-500/70 bg-rose-500/20 text-rose-200";
    if (low) return "border-amber-500/60 bg-amber-500/15 text-amber-200";
    return "border-emerald-500/50 bg-emerald-500/15 text-emerald-200";
  }
  if (item.status === "no_key") return "border-muted-foreground/40 text-muted-foreground";
  return "border-sky-500/40 bg-sky-500/10 text-sky-200";
}

function formatClock(iso?: string): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function LLMBalanceBar() {
  const [items, setItems] = React.useState<LLMBalanceItem[]>([]);
  const [checkedAt, setCheckedAt] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);
  const [configItem, setConfigItem] = React.useState<LLMBalanceItem | null>(null);

  const fetchBalances = React.useCallback(async (force = false, silent = false) => {
    if (force && !silent) setRefreshing(true);
    try {
      const res = await api.llmBalances(force);
      setItems(res.items ?? []);
      setCheckedAt(res.checked_at || new Date().toISOString());
      if (force && !silent) toast.success("已同步所有模型通道最新余额");
    } catch (err) {
      if (force && !silent) toast.error(`刷新余额失败：${(err as Error).message}`);
    } finally {
      setLoading(false);
      if (!silent) setRefreshing(false);
    }
  }, []);

  React.useEffect(() => {
    void fetchBalances(false, true);
    // Auto-sync live balances every 2 minutes while tab is visible
    const stop = setVisibleInterval(() => {
      void fetchBalances(true, true);
    }, 120_000);
    return stop;
  }, [fetchBalances]);

  if (!loading && items.length === 0) return null;

  const lowChannels = items.filter(isLowBalance);

  return (
    <>
      <Card className="border-emerald-500/25 py-3">
        <CardContent className="space-y-2.5 px-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <WalletIcon className="size-4 text-emerald-400" />
              <span className="font-pixel text-xs font-bold tracking-wider text-emerald-200">
                LLM 通道余额与消耗雷达
              </span>
              <span className="text-[11px] text-muted-foreground">
                每 2 分钟自动同步{checkedAt ? ` · 上次 ${formatClock(checkedAt)}` : ""}
              </span>
            </div>
            <div className="flex items-center gap-1.5">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void fetchBalances(true, false)}
                disabled={refreshing}
                className="h-7 gap-1 px-2 text-[11px]"
              >
                <RefreshCwIcon className={cn("size-3", refreshing && "animate-spin")} />
                立即同步
              </Button>
              <Link href="/system/llm">
                <Button variant="ghost" size="sm" className="h-7 gap-1 px-2 text-[11px]">
                  <Settings2Icon className="size-3" />
                  模型管理
                </Button>
              </Link>
            </div>
          </div>

          {lowChannels.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 rounded-lg border border-amber-500/45 bg-amber-500/10 px-3 py-1.5 text-xs text-amber-200">
              <AlertTriangleIcon className="size-3.5 shrink-0 text-amber-400" />
              <span>
                低余额提醒：{lowChannels.map((c) => `${c.profile_name} (${formatMoney(c.remaining, c.currency)})`).join("、")}，建议及时充值或检查轮询备用模型。
              </span>
            </div>
          )}

          {loading ? (
            <div className="text-xs text-muted-foreground">正在查询各模型通道余额…</div>
          ) : (
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {items.map((item) => {
                const totalTok = item.local_input_tokens + item.local_output_tokens;
                const pct =
                  item.total && item.total > 0 && item.remaining !== undefined
                    ? Math.max(0, Math.min(100, (item.remaining / item.total) * 100))
                    : null;
                return (
                  <div
                    key={item.profile_id}
                    title={item.note || item.error || undefined}
                    className={cn(
                      "flex min-w-0 flex-col gap-1.5 overflow-hidden rounded-lg border bg-background/55 px-3 py-2 text-xs",
                      item.is_default ? "border-amber-400/45" : "border-border/65",
                    )}
                  >
                    <div className="flex items-center justify-between gap-1.5">
                      <div className="flex min-w-0 flex-1 items-center gap-1.5">
                        {item.is_default && <StarIcon className="size-3 shrink-0 fill-amber-400 text-amber-400" />}
                        <span className="truncate font-semibold">{item.profile_name}</span>
                        <span className="truncate font-mono text-[10px] text-muted-foreground">
                          {item.provider_label}
                        </span>
                      </div>
                      <div className="flex shrink-0 items-center gap-1">
                        <Badge variant="outline" className={cn("font-mono text-[10px]", balanceTone(item))}>
                          {item.unlimited
                            ? "无限额度"
                            : item.remaining !== undefined
                              ? `${item.source === "remote_api" ? "实时 " : "预算余 "}${formatMoney(item.remaining, item.currency)}`
                              : item.local_cost !== undefined
                                ? `已耗 ${formatMoney(item.local_cost, item.currency)}`
                                : `${formatTokens(totalTok)} tok`}
                        </Badge>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon"
                          className="size-5 text-cyan-400 hover:text-cyan-300"
                          title="配置该通道查额 Cookie/Token 或本地预算"
                          onClick={() => setConfigItem(item)}
                        >
                          <Settings2Icon className="size-3" />
                        </Button>
                      </div>
                    </div>
                    {pct !== null && (
                      <div className="h-1 w-full overflow-hidden rounded-full bg-muted">
                        <div
                          className={cn(
                            "h-full transition-all",
                            pct <= 15 ? "bg-rose-500" : pct <= 35 ? "bg-amber-400" : "bg-emerald-400",
                          )}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    )}
                    <div className="flex items-center justify-between gap-2 font-mono text-[10px] text-muted-foreground">
                      <span className="truncate">{item.model}</span>
                      <span className="shrink-0">
                        {item.local_calls > 0
                          ? `本台 ${item.local_calls}次 · ${formatTokens(totalTok)}`
                          : "本台暂无调用"}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      <BalanceConfigDialog
        item={configItem}
        open={configItem !== null}
        onOpenChange={(o) => !o && setConfigItem(null)}
        onSaved={(updated) => {
          setItems((prev) => prev.map((x) => (x.profile_id === updated.profile_id ? updated : x)));
          setCheckedAt(updated.checked_at || new Date().toISOString());
        }}
      />
    </>
  );
}
