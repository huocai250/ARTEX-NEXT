import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "ARTEX-NEXT",
  version: packageJson.version,
  copyright: `© ${currentYear}, ARTEX-NEXT.`,
  meta: {
    title: "ARTEX-NEXT — 自主渗透测试控制台",
    description: "LLM 驱动的自主渗透测试系统控制台",
  },
};
