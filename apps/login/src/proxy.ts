import { buildCSP } from "@/lib/server/csp";
import { createLogger } from "@/lib/server/logger";
import { getServiceConfig } from "@/lib/server/service-url";
import { NextRequest, NextResponse } from "next/server";
import { getIframeOrigins } from "./lib/server/security-settings";

const logger = createLogger("middleware");

export const config = {
  matcher: ["/:path*"],
};

export async function proxy(request: NextRequest) {
  // Add the original URL as a header to all requests
  const requestHeaders = new Headers(request.headers);

  // Extract "organization" search param from the URL and set it as a header if available
  const organization = request.nextUrl.searchParams.get("organization");
  if (organization) {
    requestHeaders.set("x-zitadel-i18n-organization", organization);
  }

  // Internal infrastructure routes — skip middleware entirely.
  // /healthy and /ready are Kubernetes/Docker health probes that must respond
  // without depending on a ZITADEL backend.
  const skipPaths = ["/healthy", "/ready"];
  if (skipPaths.includes(request.nextUrl.pathname)) {
    return NextResponse.next({ request: { headers: requestHeaders } });
  }

  const { serviceConfig } = getServiceConfig(request.headers);
  const { baseUrl, publicHost, instanceHost } = serviceConfig;

  // Build CSP headers using security settings fetched directly from the
  // ZITADEL API (no self-loopback through the load balancer).
  const responseHeaders = new Headers();

  const cspFetchEnabled = process.env.CSP_FETCH_ENABLED !== "false";

  if (cspFetchEnabled) {
    try {
      const iframeOrigins = await getIframeOrigins(baseUrl, instanceHost, publicHost);

      responseHeaders.set("Content-Security-Policy", buildCSP({ serviceUrl: baseUrl, iframeOrigins }));

      if (!iframeOrigins) {
        responseHeaders.set("X-Frame-Options", "deny");
      }
    } catch (err) {
      logger.error("Failed to load security settings for CSP, using default CSP", {
        error: err instanceof Error ? err.message : String(err),
      });
      responseHeaders.set("Content-Security-Policy", buildCSP({ serviceUrl: baseUrl }));
      responseHeaders.set("X-Frame-Options", "deny");
    }
  } else {
    responseHeaders.set("Content-Security-Policy", buildCSP({ serviceUrl: baseUrl }));
    responseHeaders.set("X-Frame-Options", "deny");
  }

  // AZDIGI: upstream forwards /.well-known, /oauth, /oidc, /saml, /idps/callback and /assets below the login to the
  // Zitadel API here. The login is open to the Internet and the API is not, so that would be a way around the front
  // door; no page of ours uses those paths (the front door serves the branding assets itself).
  return NextResponse.next({
    request: { headers: requestHeaders },
    headers: responseHeaders,
  });
}
