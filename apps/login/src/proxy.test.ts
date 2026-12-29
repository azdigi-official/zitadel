// The login's paths are open to the Internet, most of Zitadel's API is not. The login must not carry a request to it.
import { NextRequest } from "next/server";
import { beforeEach, describe, expect, test, vi } from "vitest";
import { proxy } from "./proxy";

vi.mock("@/lib/server/security-settings", () => ({ getIframeOrigins: vi.fn(async () => undefined) }));
vi.mock("./lib/server/security-settings", () => ({ getIframeOrigins: vi.fn(async () => undefined) }));

beforeEach(() => {
  vi.stubEnv("ZITADEL_API_URL", "http://api:8080");
  vi.spyOn(console, "error").mockImplementation(() => {});
});

const send = (path: string) =>
  proxy(
    new NextRequest(`https://login.example.test${path}`, {
      headers: { host: "login.example.test", "x-zitadel-login-client": "1" },
    }),
  );

describe("requests to the login", () => {
  test.each([
    "/.well-known/openid-configuration",
    "/oauth/v2/register",
    "/oauth/v2/device_authorization",
    "/oidc/v1/userinfo",
    "/saml/v2/metadata",
    "/idps/callback/1",
    "/assets/v1/1/policy/label/logo",
    "/assets/%2e%2e/v2/users",
    "/loginname",
  ])("%s is answered by the login itself", async (path) => {
    const response = await send(path);
    expect(response.headers.get("x-middleware-rewrite")).toBeNull();
    expect(response.headers.get("x-middleware-next")).toBe("1");
    expect(response.headers.get("access-control-allow-origin")).toBeNull();
    expect(response.headers.get("content-security-policy")).toBeTruthy();
    expect(response.headers.get("x-frame-options")).toBe("deny");
  });
});
