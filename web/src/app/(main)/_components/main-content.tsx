"use client";

import { type ReactNode, useEffect, useState } from "react";

import { usePathname } from "next/navigation";

import { Moon, Sparkles, Sun, X } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { persistPreference } from "@/lib/preferences/preferences-storage";
import { cn } from "@/lib/utils";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

import { SearchDialog } from "./sidebar/search-dialog";
import { TargetGatePostureBanner } from "./target-gate-posture-banner";

// Task detail pages stay as-is: they bring their own header/Tabs and padding, so no extra global header or padding is stacked here.
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // Static export enables trailingSlash, so the list page's own pathname is "/function/tasks/",
  // strip the trailing slash before the prefix test, or the list page would be mistaken for a detail page and lose the global header.
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

const RELEASES_URL = "https://github.com/BaaRai/ARTEX/releases";
const UPDATE_DISMISSED_KEY = "artex-update-dismissed";
const MECHA_BG_KEY = "artex_mecha_bg";

export function MainContent({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const resolvedThemeMode = usePreferencesStore((s) => s.resolvedThemeMode);
  const setThemeMode = usePreferencesStore((s) => s.setThemeMode);
  const [mechaBg, setMechaBg] = useState(true);
  // Only set when the backend has the opt-in update check on (ARTEX_UPDATE_CHECK) and found a newer release.
  const [latest, setLatest] = useState("");
  // Set when the server started with agent isolation degraded (server/isolation.go): the self-test failure.
  const [degraded, setDegraded] = useState<string | null>(null);

  useEffect(() => {
    const saved = getLocalStorageValue(MECHA_BG_KEY);
    const enabled = saved !== "off";
    setMechaBg(enabled);
    document.documentElement.setAttribute("data-mecha-bg", enabled ? "on" : "off");
  }, []);

  const toggleMechaBg = () => {
    const next = !mechaBg;
    setMechaBg(next);
    const val = next ? "on" : "off";
    setLocalStorageValue(MECHA_BG_KEY, val);
    document.documentElement.setAttribute("data-mecha-bg", val);
  };

  const toggleThemeMode = () => {
    const next = resolvedThemeMode === "dark" ? "light" : "dark";
    setThemeMode(next);
    void persistPreference("theme_mode", next);
  };

  useEffect(() => {
    api
      .health()
      .then((h) => {
        const l = h.latest_version ?? "";
        setLatest(l && getLocalStorageValue(UPDATE_DISMISSED_KEY) !== l ? l : "");
        setDegraded(h.isolation?.mode === "degraded" ? (h.isolation.reason ?? "") : null);
      })
      .catch(() => undefined);
  }, []);

  // Not dismissible: it stays as long as the server runs without agent isolation.
  const isolationBanner =
    degraded !== null ? (
      <div
        role="alert"
        title={degraded}
        className="flex shrink-0 items-center justify-center gap-2 border-b border-destructive/40 bg-destructive/10 px-4 py-1 text-destructive text-xs"
      >
        {t(
          "Agent isolation is degraded: agent shells, tools and file tools run with the server's identity and may read its keys, config and database credentials.",
        )}
      </div>
    ) : null;

  const updateBanner = latest ? (
    <div className="flex shrink-0 items-center justify-center gap-2 border-b bg-muted/50 px-4 py-1 text-xs">
      <a href={RELEASES_URL} target="_blank" rel="noreferrer" className="underline-offset-2 hover:underline">
        {t("ARTEX {version} is available. See the release notes.", { version: latest })}
      </a>
      <button
        type="button"
        aria-label={t("Dismiss update notice")}
        className="text-muted-foreground hover:text-foreground"
        onClick={() => {
          setLocalStorageValue(UPDATE_DISMISSED_KEY, latest);
          setLatest("");
        }}
      >
        <X className="size-3.5" />
      </button>
    </div>
  ) : null;

  if (isFullBleed(pathname)) {
    return (
      <>
        {isolationBanner}
        <TargetGatePostureBanner />
        {updateBanner}
        {children}
      </>
    );
  }

  return (
    <>
      {isolationBanner}
      <TargetGatePostureBanner />
      {updateBanner}
      <header
        className={cn(
          "flex h-12 shrink-0 items-center gap-2 border-b transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-12",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit] [html[data-navbar-style=sticky]_&]:bg-background/50 [html[data-navbar-style=sticky]_&]:backdrop-blur-md",
        )}
      >
        <div className="flex w-full items-center justify-between px-4 lg:px-6">
          <div className="flex items-center gap-1 lg:gap-2">
            <SidebarTrigger className="-ml-1" />
            <Separator
              orientation="vertical"
              className="mx-2 data-[orientation=vertical]:h-4 data-[orientation=vertical]:self-center"
            />
            <SearchDialog />
          </div>
          <div className="flex items-center gap-1.5">
            <Button
              type="button"
              variant={mechaBg ? "secondary" : "ghost"}
              size="sm"
              onClick={toggleMechaBg}
              className="font-pixel h-7 gap-1.5 px-2.5 text-[11px] tracking-wide"
              title="切换 16-bit 像素自由高达赛博主题"
            >
              <Sparkles className="size-3.5 text-cyan-400" />
              <span className="hidden sm:inline">{mechaBg ? "像素机甲: ON" : "像素机甲: OFF"}</span>
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              onClick={toggleThemeMode}
              className="size-7"
              title={resolvedThemeMode === "dark" ? "切换到亮色模式" : "切换到暗色赛博模式"}
              aria-label="切换明暗主题"
            >
              {resolvedThemeMode === "dark" ? <Sun className="size-3.5" /> : <Moon className="size-3.5" />}
            </Button>
          </div>
        </div>
      </header>
      <div className="min-h-0 min-w-0 flex-1 overflow-x-hidden p-4 has-data-[content-padding=false]:p-0 md:p-6 md:has-data-[content-padding=false]:p-0">
        {children}
      </div>
    </>
  );
}
