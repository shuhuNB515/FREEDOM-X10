"use client";

import * as React from "react";

import { Loader2Icon, SaveIcon, WalletIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";

export type LLMBalanceItem = Awaited<ReturnType<typeof api.llmBalances>>["items"][number];

export function currencySymbol(currency?: string): string {
  switch ((currency ?? "USD").toUpperCase()) {
    case "CNY":
      return "¥";
    case "EUR":
      return "€";
    default:
      return "$";
  }
}

export function formatMoney(amount: number | undefined, currency?: string): string {
  if (amount === undefined || Number.isNaN(amount)) return "—";
  const sym = currencySymbol(currency);
  const abs = Math.abs(amount);
  const digits = abs < 1 && abs > 0 ? 4 : 2;
  return `${amount < 0 ? "-" : ""}${sym}${abs.toFixed(digits)}`;
}

export function BalanceConfigDialog({
  item,
  open,
  onOpenChange,
  onSaved,
}: {
  item: LLMBalanceItem | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSaved: (updated: LLMBalanceItem) => void;
}) {
  const [currency, setCurrency] = React.useState("USD");
  const [manualBudget, setManualBudget] = React.useState("");
  const [balanceUrl, setBalanceUrl] = React.useState("");
  const [authMode, setAuthMode] = React.useState<"auto" | "bearer" | "cookie">("auto");
  const [accessToken, setAccessToken] = React.useState("");
  const [clearAccessToken, setClearAccessToken] = React.useState(false);
  const [userId, setUserId] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    if (!open || !item) return;
    setCurrency(item.manual_currency || item.currency || "USD");
    setManualBudget(item.manual_budget !== undefined ? String(item.manual_budget) : "");
    setBalanceUrl(item.balance_url ?? "");
    setAuthMode(item.auth_mode ?? "auto");
    setAccessToken("");
    setClearAccessToken(false);
    setUserId(item.user_id ?? "");
  }, [open, item]);

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    if (!item || saving) return;
    const rawBudget = manualBudget.trim();
    let parsedBudget: number | undefined;
    let clearBudget = false;
    if (rawBudget === "") {
      clearBudget = true;
    } else {
      const n = Number(rawBudget);
      if (!Number.isFinite(n) || n < 0) {
        toast.error("预算金额必须为大于等于 0 的数字");
        return;
      }
      parsedBudget = n;
    }

    setSaving(true);
    try {
      const updated = await api.saveLLMBalanceConfig(item.profile_id, {
        manual_budget: parsedBudget,
        clear_budget: clearBudget,
        currency,
        balance_url: balanceUrl.trim(),
        auth_mode: authMode,
        access_token: accessToken.trim() || undefined,
        clear_access_token: clearAccessToken,
        user_id: userId.trim(),
      });
      toast.success(`已保存并刷新「${item.profile_name}」余额配置`);
      onSaved(updated);
      onOpenChange(false);
    } catch (err) {
      toast.error(`保存失败：${(err as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={(v) => !saving && onOpenChange(v)}>
      <DialogContent className="sm:max-w-lg" onClick={(e) => e.stopPropagation()}>
        <form onSubmit={handleSave} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-base">
              <WalletIcon className="size-4 text-cyan-400" />
              余额查询配置：{item?.profile_name}
            </DialogTitle>
            <DialogDescription className="text-xs">
              支持两种方式：自动/自定义远程查额接口（中转站 &amp; DeepSeek / OpenRouter / Kimi / SiliconFlow 官方）或本地充值预算自动扣减（OpenAI / Anthropic / Gemini 等）。
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4">
            <div className="space-y-2.5 rounded-lg border border-border/70 bg-muted/20 p-3">
              <div className="text-xs font-semibold text-cyan-300">一、中转站远程查额扩展（可选）</div>
              <p className="text-[11px] leading-relaxed text-muted-foreground">
                默认会自动用本模型 API Key 查询 DeepSeek / OpenRouter / Kimi / SiliconFlow 或 One-API 标准查额接口。若中转站关闭了 API Key 查额（如 New-API 需系统令牌查 <code className="font-mono">/api/user/self</code>），可在此补充：
              </p>
              <div className="space-y-1.5">
                <Label htmlFor="bal-url" className="text-xs">自定义查额 URL（可选；支持标准钱包/余额 JSON 接口）</Label>
                <Input
                  id="bal-url"
                  value={balanceUrl}
                  onChange={(e) => setBalanceUrl(e.target.value)}
                  placeholder="例如：https://your-gateway.example.com/api/user/self 或 /api/wallet/summary"
                  className="font-mono text-xs"
                  disabled={saving}
                />
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label className="text-xs">认证请求头类型</Label>
                  <Select value={authMode} onValueChange={(v) => setAuthMode(v as "auto" | "bearer" | "cookie")} disabled={saving}>
                    <SelectTrigger className="h-9 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="auto">自动识别（含 = 自动走 Cookie）</SelectItem>
                      <SelectItem value="cookie">Cookie 请求头（网页看板会话）</SelectItem>
                      <SelectItem value="bearer">Authorization: Bearer 令牌</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="bal-uid" className="text-xs">New-Api-User 用户 ID（可选）</Label>
                  <Input
                    id="bal-uid"
                    value={userId}
                    onChange={(e) => setUserId(e.target.value)}
                    placeholder="New-API 查 /api/user/self 时填数字 ID"
                    className="font-mono text-xs"
                    disabled={saving}
                  />
                </div>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="bal-token" className="text-xs">
                  看板 Cookie 或系统查额 Token {item?.has_access_token ? "（已加密保存）" : "（可选，本地加密存储）"}
                </Label>
                <Input
                  id="bal-token"
                  type="password"
                  value={accessToken}
                  onChange={(e) => setAccessToken(e.target.value)}
                  placeholder={item?.has_access_token ? "留空保持已保存凭证" : "粘贴网页看板 Cookie 字符串 或 Bearer Token"}
                  className="font-mono text-xs"
                  autoComplete="new-password"
                  disabled={saving}
                />
                {item?.has_access_token && (
                  <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-muted-foreground">
                    <input
                      type="checkbox"
                      checked={clearAccessToken}
                      onChange={(e) => setClearAccessToken(e.target.checked)}
                    />
                    清除已保存的查额凭证
                  </label>
                )}
              </div>
            </div>

            <div className="space-y-2.5 rounded-lg border border-border/70 bg-muted/20 p-3">
              <div className="text-xs font-semibold text-emerald-300">二、本地充值预算核算（官方渠道 / 兜底）</div>
              <p className="text-[11px] leading-relaxed text-muted-foreground">
                若该渠道不支持远端查余额（如 OpenAI / Anthropic / Gemini 官方），可填入你的充值预算并在模型高级设置中填写单价，系统会结合本平台真实 Token 消耗自动估算剩余额度。
              </p>
              <div className="grid grid-cols-3 gap-2">
                <div className="space-y-1.5">
                  <Label className="text-xs">币种</Label>
                  <Select value={currency} onValueChange={setCurrency} disabled={saving}>
                    <SelectTrigger className="h-9 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="USD">USD ($)</SelectItem>
                      <SelectItem value="CNY">CNY (¥)</SelectItem>
                      <SelectItem value="EUR">EUR (€)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="col-span-2 space-y-1.5">
                  <Label htmlFor="bal-budget" className="text-xs">充值 / 预算总额（留空清除）</Label>
                  <Input
                    id="bal-budget"
                    type="number"
                    min="0"
                    step="0.01"
                    value={manualBudget}
                    onChange={(e) => setManualBudget(e.target.value)}
                    placeholder="例如：50 或 200"
                    className="font-mono text-xs"
                    disabled={saving}
                  />
                </div>
              </div>
            </div>
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={saving}>
              取消
            </Button>
            <Button type="submit" disabled={saving} className="gap-1.5">
              {saving ? <Loader2Icon className="size-3.5 animate-spin" /> : <SaveIcon className="size-3.5" />}
              保存并刷新余额
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
