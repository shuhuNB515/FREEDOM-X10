import { t } from "@/i18n";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "FREEDOM-X10",
  subtitle: "自由之翼 · SRC 像素作战台",
  version: packageJson.version,
  copyright: `© ${currentYear}, FREEDOM-X10 (Powered by ARTEX AGPL-3.0).`,
  meta: {
    title: "FREEDOM-X10 — 自由之翼 SRC 像素安全作战台",
    description: "基于 ARTEX 开源内核二开的 EDUSRC / 企业 SRC / 补天多平台像素安全评估工作台",
  },
};
