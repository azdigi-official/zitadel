import { beforeEach, describe, expect, test, vi } from "vitest";
import { idpCreationRefusal, idpTargetOrg } from "./idp-org";

vi.mock("server-only", () => ({}));
vi.mock("@/lib/azdigi/org-lookup", () => ({ registrationOrgId: vi.fn(async () => "customers") }));
vi.mock("@/lib/server/zitadel", () => ({ getLoginSettings: vi.fn(), listUsers: vi.fn() }));

const cfg = { baseUrl: "http://api" } as any;

describe("idpTargetOrg", () => {
  let getLoginSettings: any;
  beforeEach(async () => {
    getLoginSettings = vi.mocked((await import("@/lib/server/zitadel")).getLoginSettings);
    getLoginSettings.mockReset();
  });

  test("keeps a requested org that offers external IdPs and self-registration (Customers, Staging)", async () => {
    getLoginSettings.mockResolvedValue({ allowExternalIdp: true, allowRegister: true });
    expect(await idpTargetOrg(cfg, "staging")).toBe("staging");
    expect(getLoginSettings).toHaveBeenCalledWith({ serviceConfig: cfg, organization: "staging", fresh: true });
  });

  test("replaces a staff or operator org, or an unreadable one, by the registration org", async () => {
    getLoginSettings.mockResolvedValue({ allowExternalIdp: false, allowRegister: false, forceMfa: true });
    expect(await idpTargetOrg(cfg, "internal")).toBe("customers");
    getLoginSettings.mockResolvedValue({ allowExternalIdp: true, allowRegister: false });
    expect(await idpTargetOrg(cfg, "no-register")).toBe("customers");
    getLoginSettings.mockRejectedValue(new Error("unavailable"));
    expect(await idpTargetOrg(cfg, "broken")).toBe("customers");
  });

  test("uses the registration org when the request names none (upstream would take the default org)", async () => {
    expect(await idpTargetOrg(cfg, undefined)).toBe("customers");
    expect(getLoginSettings).not.toHaveBeenCalled();
  });
});

describe("idpCreationRefusal", () => {
  let listUsers: any;
  beforeEach(async () => {
    listUsers = vi.mocked((await import("@/lib/server/zitadel")).listUsers);
    listUsers.mockReset();
  });

  test("refuses an address the provider did not verify, without looking it up", async () => {
    expect(
      await idpCreationRefusal({ serviceConfig: cfg, organizationId: "customers", email: "a@b.c", emailVerified: false }),
    ).toBe("email_unverified");
    expect(
      await idpCreationRefusal({ serviceConfig: cfg, organizationId: "customers", email: undefined, emailVerified: true }),
    ).toBe("email_unverified");
    expect(listUsers).not.toHaveBeenCalled();
  });

  const user = (isVerified: boolean) => ({ type: { case: "human", value: { email: { email: "a@b.c", isVerified } } } });

  test("refuses an address that an account in the org has verified", async () => {
    listUsers.mockResolvedValue({ result: [user(false), user(true)] });
    expect(
      await idpCreationRefusal({ serviceConfig: cfg, organizationId: "customers", email: "a@b.c", emailVerified: true }),
    ).toBe("email_taken");
    expect(listUsers).toHaveBeenCalledWith({ serviceConfig: cfg, email: "a@b.c", organizationId: "customers", all: true });
  });

  test.each([
    ["without an account", []],
    ["that accounts only claim", [user(false), user(false)]],
  ])("allows an address %s", async (_label, result) => {
    listUsers.mockResolvedValue({ result });
    expect(
      await idpCreationRefusal({ serviceConfig: cfg, organizationId: "customers", email: "a@b.c", emailVerified: true }),
    ).toBeNull();
  });
});
