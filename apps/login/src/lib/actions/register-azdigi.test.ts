import { verifyEmailFromIdp } from "@/lib/azdigi/idp-email";
import * as orgLookup from "@/lib/azdigi/org-lookup";
import { sendVerificationOnce } from "@/lib/azdigi/verification-mail";
import * as sessionCookie from "@/lib/server/session-cookie";
import { setUserVerificationCheckCookie } from "@/lib/server/verification-check";
import * as zitadel from "@/lib/server/zitadel";
import { beforeEach, describe, expect, test, vi } from "vitest";
import { registerUser, registerUserAndLinkToIDP } from "./register";

vi.mock("@/lib/azdigi/verification-mail", () => ({ sendVerificationOnce: vi.fn(async () => true) }));
// AZDIGI: tested in lib/azdigi/idp-email.test.ts
vi.mock("@/lib/azdigi/idp-email", () => ({ verifyEmailFromIdp: vi.fn(async () => true) }));
vi.mock("next/headers", () => ({
  headers: vi.fn(async () => new Headers()),
  cookies: vi.fn(async () => ({ set: vi.fn() })),
}));
vi.mock("next-intl/server", () => ({ getTranslations: vi.fn(async () => (key: string) => key) }));
vi.mock("@/lib/server/service-url", () => ({
  getServiceConfig: vi.fn(() => ({ serviceConfig: { baseUrl: "http://api" } })),
}));
vi.mock("@/lib/azdigi/org-lookup", () => ({ registrationOrgId: vi.fn() }));
vi.mock("@/lib/server/verification-check", () => ({ setUserVerificationCheckCookie: vi.fn() }));
vi.mock("@/lib/server/fingerprint", () => ({ getBindingIdCookie: vi.fn(async () => ({ value: "binding-id" })) }));
vi.mock("@/lib/server/idp-flow-proof", () => ({ isIdpFlowProofValid: vi.fn(() => true) }));
vi.mock("@/lib/actions/flow", () => ({ completeFlowOrGetUrl: vi.fn(async () => ({ redirect: "/signedin" })) }));
vi.mock("@/lib/server/verify-helper", () => ({ checkEmailVerification: vi.fn(), checkMFAFactors: vi.fn() }));
vi.mock("@/lib/server/session-cookie", () => ({
  createSessionAndUpdateCookie: vi.fn(),
  createSessionForIdpAndUpdateCookie: vi.fn(),
}));
vi.mock("@/lib/server/zitadel", () => ({
  addHumanUser: vi.fn(),
  addIDPLink: vi.fn(),
  getLoginSettings: vi.fn(),
  getUserByID: vi.fn(),
  listAuthenticationMethodTypes: vi.fn(),
  retrieveIDPIntent: vi.fn(),
  getIDPByID: vi.fn(),
  createUser: vi.fn(),
  listUsers: vi.fn(),
}));
vi.mock("next/navigation", () => ({ redirect: vi.fn() }));

const cfg = { baseUrl: "http://api" };
const base = {
  email: "new@example.test",
  firstName: "New",
  lastName: "User",
  organization: "org-from-client",
  requestId: "oidc_1",
};

describe("registerUser (AZDIGI)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(orgLookup.registrationOrgId).mockResolvedValue("customers-id");
    vi.mocked(zitadel.getLoginSettings).mockResolvedValue({ allowRegister: true, allowLocalAuthentication: true } as any);
    vi.mocked(zitadel.listUsers).mockResolvedValue({ result: [] } as any);
    vi.mocked(zitadel.addHumanUser).mockResolvedValue({ userId: "u1" } as any);
    vi.mocked(zitadel.getUserByID).mockResolvedValue({ user: { userId: "u1", type: { case: "human", value: {} } } } as any);
    vi.mocked(sessionCookie.createSessionAndUpdateCookie).mockResolvedValue({
      session: { id: "s1", factors: { user: { id: "u1", loginName: "new@example.test", organizationId: "customers-id" } } },
    } as any);
  });

  test("ignores the organisation sent by the client and re-reads allowRegister fresh", async () => {
    await registerUser({ ...base, method: "otp" });
    expect(zitadel.getLoginSettings).toHaveBeenCalledWith({ serviceConfig: cfg, organization: "customers-id", fresh: true });
    expect(zitadel.addHumanUser).toHaveBeenCalledWith(
      expect.objectContaining({ organization: "customers-id", password: undefined }),
    );
  });

  test("email-code registration sends the code and goes to /verify (no passkey setup)", async () => {
    const res = await registerUser({ ...base, method: "otp", password: "should-be-dropped" } as any);
    expect(res).toEqual({
      redirect: "/verify?loginName=new%40example.test&organization=customers-id&requestId=oidc_1&userId=u1&codeSent=true",
    });
    expect(sendVerificationOnce).toHaveBeenCalledWith({ userId: "u1", isInvite: false, requestId: "oidc_1" });
  });

  // Whoever registers an address has not proven it is theirs. A password or passkey accepted at this point would still
  // work after the real owner verified the address.
  test.each(["password", "passkey", undefined] as const)(
    "a posted password is dropped and nothing can be set up before the address is verified (method %s)",
    async (method) => {
      const res = await registerUser({ ...base, method, password: "Posted-Directly-1!" } as any);

      expect(zitadel.addHumanUser).toHaveBeenCalledWith(expect.objectContaining({ password: undefined }));
      const checks = vi.mocked(sessionCookie.createSessionAndUpdateCookie).mock.calls[0][0].checks;
      expect(checks.password).toBeUndefined();
      expect(setUserVerificationCheckCookie).not.toHaveBeenCalled();
      // the mail carries the choice too: its link opens a page that knows nothing of this one
      expect(sendVerificationOnce).toHaveBeenCalledWith({
        userId: "u1",
        isInvite: false,
        requestId: "oidc_1",
        setup: method,
      });
      expect((res as { redirect: string }).redirect).toMatch(/^\/verify\?.*userId=u1.*codeSent=true/);
    },
  );

  test("refuses when registration is off or the organisation cannot be resolved", async () => {
    vi.mocked(zitadel.getLoginSettings).mockResolvedValue({ allowRegister: false } as any);
    expect(await registerUser({ ...base, method: "otp" })).toEqual({ error: "errors.registerNotAllowed" });
    vi.mocked(orgLookup.registrationOrgId).mockResolvedValue(undefined);
    expect(await registerUser({ ...base, method: "otp" })).toEqual({ error: "errors.registerNotAllowed" });
    expect(zitadel.addHumanUser).not.toHaveBeenCalled();
  });

  test("a pasted email loses its outer whitespace before the account is created", async () => {
    await registerUser({ ...base, email: "  new@example.test\t", method: "otp" });
    expect(zitadel.addHumanUser).toHaveBeenCalledWith(expect.objectContaining({ email: "new@example.test" }));
  });

  test.each(["new @example.test", "new@exa mple.test", "new\u00a0@example.test"])(
    "refuses an email with inner whitespace: %j",
    async (email) => {
      expect(await registerUser({ ...base, email, method: "otp" })).toEqual({ error: "errors.whitespace" });
      expect(orgLookup.registrationOrgId).not.toHaveBeenCalled();
      expect(zitadel.addHumanUser).not.toHaveBeenCalled();
    },
  );
});

// The form that completes a Google sign-up with a missing name posts straight to the server: what it says about the
// address or the organisation must not matter.
describe("registerUserAndLinkToIDP (AZDIGI)", () => {
  const command = {
    ...base,
    email: "victim@example.test",
    idpIntent: { idpIntentId: "intent-1", idpIntentToken: "token-1" },
    idpUserName: "typed",
  };
  const intent = (email: string, verified = true, hd: string | undefined = "corp.example") => ({
    idpInformation: {
      idpId: "google",
      userId: "g-1",
      userName: email,
      rawInformation: { email, email_verified: verified, hd },
    },
    addHumanUser: { email: { email, verification: { case: "isVerified", value: verified } } },
  });
  const created = () => [
    ...vi.mocked(zitadel.addHumanUser).mock.calls.map(([c]) => c.email),
    ...vi.mocked(zitadel.createUser).mock.calls.map(([c]) => (c.request.userType.value as any).email.email),
  ];

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(orgLookup.registrationOrgId).mockResolvedValue("customers-id");
    vi.mocked(zitadel.getLoginSettings).mockResolvedValue({ allowRegister: true, allowExternalIdp: true } as any);
    vi.mocked(zitadel.getIDPByID).mockResolvedValue({ id: "google", name: "Google", type: 10 } as any);
    vi.mocked(zitadel.listUsers).mockResolvedValue({ result: [] } as any);
    vi.mocked(zitadel.addHumanUser).mockResolvedValue({ userId: "u1" } as any);
    vi.mocked(zitadel.createUser).mockResolvedValue({ id: "u1" } as any);
    vi.mocked(zitadel.addIDPLink).mockResolvedValue({} as any);
    vi.mocked(zitadel.listAuthenticationMethodTypes).mockResolvedValue({ authMethodTypes: [] } as any);
    vi.mocked(verifyEmailFromIdp).mockResolvedValue(true);
    vi.mocked(sessionCookie.createSessionForIdpAndUpdateCookie).mockResolvedValue({
      id: "s1",
      factors: { user: { id: "u1", loginName: "me@corp.example", organizationId: "customers-id" } },
    } as any);
  });

  test("the address comes from Google, never from the form", async () => {
    vi.mocked(zitadel.retrieveIDPIntent).mockResolvedValue(intent("me@corp.example") as any);
    expect(await registerUserAndLinkToIDP(command)).toEqual({ redirect: "/signedin" });
    expect(created()).toEqual(["me@corp.example"]);
  });

  test("the identity is linked only to an address that Google has just proven", async () => {
    vi.mocked(zitadel.retrieveIDPIntent).mockResolvedValue(intent("me@corp.example") as any);
    vi.mocked(verifyEmailFromIdp).mockImplementation(async () => {
      expect(zitadel.addIDPLink).not.toHaveBeenCalled();
      return true;
    });
    await registerUserAndLinkToIDP(command);
    expect(zitadel.addIDPLink).toHaveBeenCalled();
  });

  test("an organisation without self-registration named by the form is replaced by the customer organisation", async () => {
    vi.mocked(zitadel.getLoginSettings).mockImplementation(
      async ({ organization }: any) => ({ allowRegister: organization === "customers-id", allowExternalIdp: true }) as any,
    );
    vi.mocked(zitadel.retrieveIDPIntent).mockResolvedValue(intent("me@corp.example") as any);
    expect(await registerUserAndLinkToIDP(command)).toEqual({ redirect: "/signedin" });
    const organisations = [
      ...vi.mocked(zitadel.addHumanUser).mock.calls.map(([c]) => c.organization),
      ...vi.mocked(zitadel.createUser).mock.calls.map(([c]) => c.request.organizationId),
    ];
    expect(organisations).toEqual(["customers-id"]);
  });

  test("no account for an address Google did not verify, nor a second one for an address in use", async () => {
    vi.mocked(zitadel.retrieveIDPIntent).mockResolvedValue(intent("me@corp.example", false) as any);
    expect(await registerUserAndLinkToIDP(command)).toHaveProperty("error");
    vi.mocked(zitadel.retrieveIDPIntent).mockResolvedValue(intent("me@corp.example") as any);
    vi.mocked(zitadel.listUsers).mockResolvedValue({
      result: [{ userId: "other", type: { case: "human", value: { email: { isVerified: true } } } }],
    } as any);
    expect(await registerUserAndLinkToIDP(command)).toHaveProperty("error");
    expect(created()).toEqual([]);
    expect(zitadel.addIDPLink).not.toHaveBeenCalled();
  });
});
