import type { JWK } from "jose";
import protocol from "./protocol.json" with { type: "json" };

export type Flow = "code" | "id_token";
export interface Client {
  id: string;
  secret?: string;
  redirect_uris: string[];
  response_types?: Flow[];
  response_mode?: "form_post";
}

export interface Config {
  issuer: string;
  app: { app_id: string; app_secret: string };
  clients: Map<string, Client>;
  stateKey: Uint8Array;
  signingKey: JWK;
}

export function allows(client: Client, flow: string): flow is Flow {
  return client.response_types?.length
    ? client.response_types.some((type) => type === flow)
    : flow === "code";
}

function requireConfig(condition: unknown): asserts condition {
  if (!condition) throw new Error("Invalid OIDC configuration");
}

function present(value: unknown): value is string {
  return typeof value === "string" && !!value.trim() && !value.startsWith("REPLACE_WITH");
}

function validateRedirect(raw: string) {
  requireConfig(present(raw) && !/[\s\\#]/.test(raw));
  const url = new URL(raw);
  requireConfig(url.protocol === "https:" && !url.username && !url.password);
  for (const param of ["code", "state", "error", "error_description", "id_token", "access_token"]) {
    requireConfig(!url.searchParams.has(param));
  }
}

export function readConfig(env: Env): Config {
  const issuer = env.ISSUER;
  requireConfig(new URL(issuer).origin === issuer && issuer.startsWith("https://"));
  const app: Config["app"] = JSON.parse(env.FEISHU);
  requireConfig(present(app.app_id) && present(app.app_secret));
  const stateKey = new TextEncoder().encode(env.STATE_SECRET);
  requireConfig(stateKey.length >= protocol.codeBytes);
  const signingKey: JWK = JSON.parse(env.SIGNING_KEY);
  requireConfig(signingKey.kty === "RSA" && signingKey.n && signingKey.e && signingKey.d);
  const clients = parseClients(env.CLIENTS, issuer);
  return { issuer, app, clients, stateKey, signingKey };
}

export function parseClients(json: string, issuer: string) {
  const entries: Client[] = JSON.parse(json);
  requireConfig(Array.isArray(entries) && entries.length);
  const clients = new Map<string, Client>();
  for (const client of entries) {
    requireConfig(present(client.id) && !clients.has(client.id));
    requireConfig(Array.isArray(client.redirect_uris) && client.redirect_uris.length);
    client.redirect_uris.forEach(validateRedirect);
    requireConfig(client.response_types === undefined ||
      (Array.isArray(client.response_types) && client.response_types.every(
        (type) => type === "code" || type === "id_token")));
    requireConfig(allows(client, "code") ? present(client.secret) : !client.secret);
    requireConfig(allows(client, "id_token") ? client.response_mode === "form_post" : !client.response_mode);
    if (client.id === protocol.checkId) {
      requireConfig(!allows(client, "id_token") && client.redirect_uris.length === 1 &&
        client.redirect_uris[0] === issuer + protocol.paths.checkCallback);
    }
    clients.set(client.id, client);
  }
  return clients;
}
