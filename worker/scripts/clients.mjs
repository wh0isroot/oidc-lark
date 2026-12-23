import { readFileSync } from "node:fs";
import { parseClients } from "../src/config.ts";

const config = JSON.parse(readFileSync(new URL("../.cloudflare/output/v1/workers/default/worker.config.json", import.meta.url)));
try {
  parseClients(readFileSync(process.argv[2], "utf8"), config.env.ISSUER.value);
} catch {
  console.error("Invalid Worker clients. Check HTTPS redirects, reserved parameters and the self-check registration.");
  process.exit(1);
}
console.log(config.name);
