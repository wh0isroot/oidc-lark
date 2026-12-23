import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { readConfig } from "../src/config.ts";
import protocol from "../src/protocol.json" with { type: "json" };

const config = JSON.parse(readFileSync(new URL("../.cloudflare/output/v1/workers/default/worker.config.json", import.meta.url)));
const issuer = config.env.ISSUER.value;
const app = { app_id: process.env.FEISHU_APP_ID, app_secret: process.env.FEISHU_APP_SECRET };
if (!app.app_id || !app.app_secret) throw new Error("Set FEISHU_APP_ID and FEISHU_APP_SECRET first");
const dir = new URL("../.secrets/", import.meta.url);
const clientsFile = new URL("clients.json", dir);
const firstDeploy = new URL("initial.json", dir);
if (existsSync(clientsFile) || existsSync(firstDeploy)) throw new Error("Refusing to replace existing secrets");
const { privateKey } = generateKeyPairSync("rsa", { modulusLength: protocol.keyBits });
const clients = [{
  id: protocol.checkId,
  name: "OIDC sign-in check",
  secret: randomBytes(protocol.codeBytes).toString("base64url"),
  redirect_uris: [issuer + protocol.paths.checkCallback],
}];
const secrets = {
  FEISHU: JSON.stringify(app), CLIENTS: JSON.stringify(clients),
  STATE_SECRET: randomBytes(protocol.codeBytes).toString("hex"),
  SIGNING_KEY: JSON.stringify(privateKey.export({ format: "jwk" })),
};
readConfig({ ISSUER: issuer, ...secrets });
mkdirSync(dir, { recursive: true, mode: 0o700 });
chmodSync(dir, 0o700);
for (const [path, data] of [[clientsFile, clients], [firstDeploy, secrets]]) {
  writeFileSync(path, JSON.stringify(data, null, 2) + "\n", { mode: 0o600, flag: "wx" });
}
console.log("Private files written in .secrets/. Use initial.json only for the first deployment.");
