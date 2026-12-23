import { importJWK } from "jose";
import { authorize, callback } from "./authorize";
import { check, statusPage } from "./check";
import { readConfig } from "./config";
import { failure, protect, redirect } from "./http";
import { publicKey, token, userinfo } from "./token";
import protocol from "./protocol.json";

export { AuthorizationCode } from "./code";

const { paths } = protocol;
const routes = new Map<string, string>([
  ...Object.values(paths).map((path): [string, string] => [path, path === paths.token ? "POST" : "GET"]),
  ["/", "GET"],
]);

async function route(request: Request, env: Env, ctx: ExecutionContext) {
  const url = new URL(request.url);
  if (url.origin !== env.ISSUER) return failure("invalid_request");
  const method = routes.get(url.pathname);
  if (!method) return failure("not_found", 404);
  if (request.method !== method) return failure("method_not_allowed", 405, { Allow: method });
  if (url.pathname === paths.health) return new Response("ok\n");
  const config = readConfig(env);
  const { issuer } = config;
  switch (url.pathname) {
    case "/":
      return config.clients.has(protocol.checkId) ? statusPage("start") : redirect(new URL(paths.discovery, issuer));
    case paths.ready:
      await importJWK(config.signingKey, protocol.alg);
      return Response.json({ ready: true });
    case paths.discovery:
      return Response.json({
        issuer,
        authorization_endpoint: issuer + paths.authorize,
        token_endpoint: issuer + paths.token,
        userinfo_endpoint: issuer + paths.userinfo,
        jwks_uri: issuer + paths.jwks,
        ...protocol.discovery,
        code_challenge_methods_supported: ["S256"],
      });
    case paths.jwks: return Response.json({ keys: [publicKey(config)] });
    case paths.authorize: return authorize(url.searchParams, config);
    case paths.callback: return callback(request, url.searchParams, config, ctx);
    case paths.token: return token(request, config, ctx);
    case paths.userinfo: return userinfo(request, config);
    case paths.check:
    case paths.checkCallback: return check(request, url, config, ctx);
    default: return failure("not_found", 404);
  }
}

export default {
  async fetch(request, env, ctx) {
    try {
      return protect(await route(request, env, ctx));
    } catch {
      console.error({ event: "oidc_request_failed" });
      return protect(failure("server_error", 500));
    }
  },
} satisfies ExportedHandler<Env>;
