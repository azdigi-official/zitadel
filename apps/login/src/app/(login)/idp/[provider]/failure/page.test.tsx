import { cleanup, render } from "@testing-library/react";
import { afterEach, describe, expect, test, vi } from "vitest";
import Page from "./page";

vi.mock("next/headers", () => ({ headers: vi.fn(async () => new Headers()) }));
vi.mock("@/lib/server/service-url", () => ({ getServiceConfig: () => ({ serviceConfig: {} }) }));
vi.mock("@/lib/server/zitadel", () => ({
  getBrandingSettings: vi.fn(),
  getLoginSettings: vi.fn(),
  getUserByID: vi.fn(),
  listAuthenticationMethodTypes: vi.fn(),
}));
vi.mock("@/components/dynamic-theme", () => ({ DynamicTheme: ({ children }: any) => <div>{children}</div> }));
vi.mock("@/components/translated", () => ({
  Translated: ({ i18nKey, namespace }: any) => <span data-i18n-key={`${namespace}.${i18nKey}`} />,
}));

const open = async (error: string) =>
  render(await Page({ params: Promise.resolve({ provider: "oidc" }), searchParams: Promise.resolve({ error }) })).container;

describe("failure page of an external sign-in (AZDIGI)", () => {
  afterEach(cleanup);

  test("says what to do when the account could not be created, not an error code", async () => {
    const page = await open("user_creation_failed");
    expect(page.querySelector('[data-i18n-key="idp.errors.accountNotCreated"]')).not.toBeNull();
    expect(page.textContent).not.toContain("user_creation_failed");
  });
});
