import type { FastifyInstance } from "fastify";
import { BEZ_CLIENT_VERSION } from "./bez-version.js";
import type { DbPool } from "./db.js";
import { bezWindowsInstallerScript } from "./windows-installer.js";
import { bearerToken, clientTokenFromRequest, clientTokenValid } from "./client-token.js";

import { WINDOWS_INSTALL_GRANT_PREFIX, redeemWindowsInstallGrant } from "./macos-install-grant.js";

export type WindowsRouteDependencies = {
  baseUrl: string;
  pool: DbPool;
};

/** Register the public bootstrap endpoint for the rootless Windows bez client. */
export function registerWindowsRoutes(app: FastifyInstance, dependencies: WindowsRouteDependencies): void {
  // The bootstrap carries a credential, so it is served only to a request
  // that presents the token of the client that installs itself.
  app.get("/install/bez-windows", async (request, reply) => {
    const query = request.query as {token?: unknown; format?: unknown} | undefined;
    const native = query?.format === "native";
    // Native setup credentials must never appear in URLs or browser history.
    const supplied = native ? (query?.token === undefined ? bearerToken(request.headers) : null) : clientTokenFromRequest(request);
    let token: string | null = null;
    if (supplied?.startsWith(WINDOWS_INSTALL_GRANT_PREFIX)) {
      const query = request.query as {token?: unknown} | undefined;
      if (query?.token === undefined && supplied === bearerToken(request.headers)) {
        token = await redeemWindowsInstallGrant(dependencies.pool, supplied);
      }
    } else if (supplied && await clientTokenValid(dependencies.pool, supplied)) {
      token = supplied;
    }
    if (!token) {
      return reply
        .code(401)
        .header("cache-control", "no-store")
        .type("text/plain; charset=utf-8")
        .send("The installer needs your personal token. Take the install command from your account page.");
    }
    if (native) {
      return reply.header("cache-control", "private, no-store")
        .header("referrer-policy", "no-referrer").header("x-content-type-options", "nosniff")
        .send({schema: "bez.native.provision.v1", version: BEZ_CLIENT_VERSION,
          baseUrl: dependencies.baseUrl, configToken: token});
    }
    return reply
      .type("text/plain; charset=utf-8")
      .header("cache-control", "no-store")
      .send(bezWindowsInstallerScript(dependencies.baseUrl, token));
  });
}
