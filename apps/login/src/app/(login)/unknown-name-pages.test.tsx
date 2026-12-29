// The pages a name leads to before anybody has signed in. They look a name up themselves, so what they show must not
// tell whether it belongs to a customer, with the organisation in the address of the page or without it.
import { resetWorld, world } from "@/lib/azdigi/testing/browser";
import { CUSTOMERS, STAFF } from "@/lib/azdigi/testing/fake-zitadel";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, test, vi } from "vitest";
import SetPasswordPage from "./password/set/page";
import VerifyPage from "./verify/page";

vi.mock("@/lib/server/service", () => ({ createServiceForHost: vi.fn(async () => world.zitadel.service()) }));
vi.mock("@/lib/server/service-url", () => ({ getServiceConfig: () => ({ serviceConfig: { baseUrl: "http://api" } }) }));
vi.mock("@/lib/server/zitadel", async (original) => {
  const real = await original<any>();
  return {
    ...real,
    // the accounts of the fake Zitadel have no display name
    searchUsers: vi.fn(async (query: unknown) => {
      const found = await real.searchUsers(query);
      for (const user of found.result ?? []) user.type.value.profile = { displayName: "Their Real Name" };
      return found;
    }),
    getBrandingSettings: vi.fn(async () => undefined),
    getDefaultOrg: vi.fn(async () => ({ id: "operators" })),
  };
});
vi.mock("next/headers", async () => (await import("@/lib/azdigi/testing/browser")).headersMock());
vi.mock("@/lib/server/session", () => ({ loadMostRecentSession: vi.fn(async () => undefined) }));
vi.mock("next-intl/server", () => ({ getTranslations: vi.fn(async () => (key: string) => key) }));
vi.mock("@/components/dynamic-theme", () => ({ DynamicTheme: ({ children }: any) => <main>{children}</main> }));
vi.mock("@/components/translated", () => ({ Translated: ({ i18nKey }: any) => <i>{i18nKey}</i> }));
vi.mock("@/components/user-avatar", () => ({
  UserAvatar: ({ loginName, displayName }: any) => (
    <b>
      {loginName}/{displayName}
    </b>
  ),
}));
// the user id is in the source of the page: a recorded debt, not looked at here
vi.mock("@/components/set-password-form", () => ({ SetPasswordForm: () => <form /> }));
vi.mock("@/components/verify-form", () => ({ VerifyForm: () => <form /> }));

const PAGES = { "/password/set": SetPasswordPage, "/verify": VerifyPage };
const NOBODY = "nobody@example.test";

beforeEach(() => {
  resetWorld();
  vi.spyOn(console, "error").mockImplementation(() => {});
});

const account = (name: string, org: string) =>
  world.zitadel.addUser({ username: `${name}@example.test`, email: `${name}@example.test`, verified: true, org }).email;

describe.each(Object.entries(PAGES))("%s", (_path, Page) => {
  const shown = async (loginName: string, organization?: string) => {
    const searchParams = Promise.resolve({ loginName, ...(organization ? { organization } : {}) });
    return renderToStaticMarkup((await Page({ searchParams })) as any).replaceAll(loginName, "NAME");
  };

  test.each([
    ["in the customers' organisation", CUSTOMERS],
    ["without an organisation", undefined],
  ])("looks the same for a customer and for a name nobody has, %s", async (_where, organization) => {
    const real = await shown(account("customer", CUSTOMERS), organization);
    expect(real).toContain("<form>");
    expect(real).not.toContain("Their Real Name");
    expect(await shown(NOBODY, organization)).toBe(real);
  });

  test("staff get the form, and their organisation decides itself what a name nobody has sees", async () => {
    expect(await shown(account("staff", STAFF), STAFF)).toContain("<form>");
    expect(await shown(NOBODY, STAFF)).not.toContain("<form>");
  });
});
