import { beforeEach, describe, expect, test, vi } from "vitest";
import { idpProvesAccountEmail, verifyEmailFromIdp } from "./idp-email";

vi.mock("server-only", () => ({}));
vi.mock("@zitadel/client", () => ({ create: vi.fn((_schema: unknown, data: unknown) => data) }));
const resendEmailCode = vi.fn();
const verifyEmail = vi.fn();
vi.mock("@/lib/server/service", () => ({ createServiceForHost: vi.fn(async () => ({ resendEmailCode, verifyEmail })) }));
vi.mock("@/lib/server/zitadel", () => ({ getUserByID: vi.fn() }));
// what the first verification removes is tested in lib/actions/first-verification.test.ts
vi.mock("@/lib/azdigi/first-verification", () => ({
  verifyAddress: vi.fn(async ({ redeem }: { redeem: () => Promise<unknown> }) => redeem()),
}));

const cfg = { baseUrl: "http://api" } as any;
const userWith = (email: { email: string; isVerified?: boolean }) => ({
  user: { type: { case: "human", value: { email } } },
});

describe("idpProvesAccountEmail", () => {
  test("only for the same, still unverified address that the provider verified", () => {
    expect(idpProvesAccountEmail({ email: "A@b.c" }, { email: "a@B.c ", verified: true })).toBe(true);
    expect(idpProvesAccountEmail({ email: "a@b.c", isVerified: true }, { email: "a@b.c", verified: true })).toBe(false);
    expect(idpProvesAccountEmail({ email: "a@b.c" }, { email: "a@b.c", verified: false })).toBe(false);
    expect(idpProvesAccountEmail({ email: "a@b.c" }, { email: "other@b.c", verified: true })).toBe(false);
    expect(idpProvesAccountEmail(undefined, { email: "a@b.c", verified: true })).toBe(false);
    expect(idpProvesAccountEmail({ email: "a@b.c" }, { email: undefined, verified: true })).toBe(false);
  });
});

describe("verifyEmailFromIdp", () => {
  let getUserByID: any;
  beforeEach(async () => {
    getUserByID = vi.mocked((await import("@/lib/server/zitadel")).getUserByID);
    getUserByID.mockReset();
    resendEmailCode.mockReset();
    verifyEmail.mockReset();
  });

  test("issues a code to the server (no mail) and redeems it at once", async () => {
    getUserByID.mockResolvedValue(userWith({ email: "a@b.c" }));
    resendEmailCode.mockResolvedValue({ verificationCode: "ABC123" });

    expect(
      await verifyEmailFromIdp({ serviceConfig: cfg, userId: "u1", providerEmail: "a@b.c", providerEmailVerified: true }),
    ).toBe(true);

    expect(resendEmailCode).toHaveBeenCalledWith({ userId: "u1", verification: { case: "returnCode", value: {} } }, {});
    expect(verifyEmail).toHaveBeenCalledWith({ userId: "u1", verificationCode: "ABC123" }, {});
  });

  test("does nothing when the provider did not prove this account's address", async () => {
    getUserByID.mockResolvedValue(userWith({ email: "a@b.c" }));
    expect(
      await verifyEmailFromIdp({ serviceConfig: cfg, userId: "u1", providerEmail: "x@b.c", providerEmailVerified: true }),
    ).toBe(false);
    getUserByID.mockResolvedValue(userWith({ email: "a@b.c", isVerified: true }));
    expect(
      await verifyEmailFromIdp({ serviceConfig: cfg, userId: "u1", providerEmail: "a@b.c", providerEmailVerified: true }),
    ).toBe(false);
    expect(resendEmailCode).not.toHaveBeenCalled();
  });

  test("never throws: a failure leaves the regular email-code step", async () => {
    getUserByID.mockResolvedValue(userWith({ email: "a@b.c" }));
    resendEmailCode.mockRejectedValue(new Error("permission denied"));
    expect(
      await verifyEmailFromIdp({ serviceConfig: cfg, userId: "u1", providerEmail: "a@b.c", providerEmailVerified: true }),
    ).toBe(false);
    expect(verifyEmail).not.toHaveBeenCalled();
  });
});
