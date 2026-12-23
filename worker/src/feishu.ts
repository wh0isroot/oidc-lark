import type { Config } from "./config";
import { boundedText } from "./http";
import protocol from "./protocol.json";

const { feishu, paths, scope } = protocol;

export interface Claims {
  sub: string;
  name?: string;
  preferred_username?: string;
  picture?: string;
  email?: string;
  email_verified?: boolean;
  phone_number?: string;
}

export function authorizeURL(config: Config, state: string, scopes: string[]) {
  const url = new URL(feishu.authorize);
  const requested = scopes.includes(scope.phone) ? feishu.scopes + " " + feishu.phone : feishu.scopes;
  url.search = new URLSearchParams({
    response_type: "code", client_id: config.app.app_id, scope: requested,
    redirect_uri: config.issuer + paths.callback, state,
  }).toString();
  return url;
}

async function call(url: string, init: RequestInit) {
  const response = await fetch(url, {
    ...init, redirect: "error", signal: AbortSignal.timeout(feishu.timeoutMs),
  });
  if (!response.ok) throw new Error("Feishu HTTP error");
  const json: Record<string, unknown> = JSON.parse(await boundedText(response, feishu.maxBytes));
  if (json.code !== feishu.success || json.error) throw new Error("Feishu API error");
  return json;
}

function username(email: string, en: string, name: string) {
  const clean = (s: string) => s.replace(/[^a-zA-Z0-9_.-]/g, "").replace(/^[._-]+|[._-]+$/g, "");
  return (email.includes("@") && clean(email.split("@")[0])) ||
    (/^[\x00-\x7F]+$/.test(en) && clean(en)) || clean(name) || undefined;
}

export async function exchange(config: Config, code: string, scopes: string[]): Promise<Claims> {
  // v2 token responses are flat. v1 user_info wraps the fields in data.
  const token = await call(feishu.token, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      grant_type: "authorization_code", client_id: config.app.app_id,
      client_secret: config.app.app_secret, redirect_uri: config.issuer + paths.callback, code,
    }),
  });
  if (typeof token.access_token !== "string" || !token.access_token) throw new Error("Missing access token");
  const user = await call(feishu.userinfo, {
    headers: { Authorization: "Bearer " + token.access_token, Accept: "application/json" },
  });
  if (!user.data || typeof user.data !== "object") throw new Error("Missing user");
  const data = user.data as Record<string, unknown>;
  const string = (name: string) => typeof data[name] === "string" ? data[name] : "";
  if (!string("union_id")) throw new Error("Missing union_id");
  const claims: Claims = { sub: string("union_id") };
  const email = string("enterprise_email") || string("email");
  if (scopes.includes(scope.profile)) {
    claims.name = string("name") || undefined;
    claims.preferred_username = username(email, string("en_name"), string("name"));
    claims.picture = string("avatar_url") || undefined;
  }
  if (scopes.includes(scope.email) && email) {
    claims.email = email;
    claims.email_verified = !!string("enterprise_email");
  }
  if (scopes.includes(scope.phone)) claims.phone_number = string("mobile") || undefined;
  return claims;
}
