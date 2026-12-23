import { existsSync, readFileSync } from "node:fs";
import { env } from "node:process";
import { URL } from "node:url";
import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

// Keep deployment-specific settings outside the public source and CI logs.
const local = new URL("./deployment.local.json", import.meta.url);
const domain: string = env.OIDC_DOMAIN ??
  (existsSync(local) ? JSON.parse(readFileSync(local, "utf8")).domain : "oidc.example.com");
if (typeof domain !== "string" || !/^[a-z0-9.-]+$/.test(domain) ||
    !domain.includes(".") || new URL("https://" + domain).hostname !== domain) {
  throw new Error("OIDC_DOMAIN must be a lowercase hostname without a scheme, port or path");
}

export default defineConfig({
  worker: {
    name: "oidc-lark",
    entrypoint,
    compatibilityDate: "2026-12-23",
    domains: [domain],
    workersDev: false,
    previewUrls: false,
    env: {
      ISSUER: bindings.text("https://" + domain),
      SIGNING_KEY: bindings.secret(),
      STATE_SECRET: bindings.secret(),
      FEISHU: bindings.secret(),
      CLIENTS: bindings.secret(),
    },
    exports: {
      AuthorizationCode: exports.durableObject({ storage: "sqlite" }),
    },
    observability: {
      enabled: true,
      redactQueryString: true,
      logs: { invocationLogs: false },
      traces: { enabled: true, headSamplingRate: 0.01 },
    },
  },
});
