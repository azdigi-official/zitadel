// Whoever registers an address decides how the account can be signed in to, long before its owner hears about it. These
// tests set such an account up, let the owner verify the address, and look at what still opens the account.
import { processIDPCallback } from "@/lib/actions/idp-intent";
import { sendVerification } from "@/lib/actions/verify";
import { otherBrowser, resetWorld, world } from "@/lib/azdigi/testing/browser";
import { CUSTOMERS, FakeUser, GOOGLE, NOTHING, STAFF } from "@/lib/azdigi/testing/fake-zitadel";
import { getOrSetBindingId } from "@/lib/server/fingerprint";
import { createIdpFlowProof } from "@/lib/server/idp-flow-proof";
import { AutoLinkingOption } from "@zitadel/proto/zitadel/idp/v2/idp_pb";
import { AuthenticationMethodType as M } from "@zitadel/proto/zitadel/user/v2/user_service_pb";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

vi.mock("@/lib/server/service", () => ({ createServiceForHost: vi.fn(async () => world.zitadel.service()) }));
vi.mock("@/lib/server/service-url", () => ({ getServiceConfig: () => ({ serviceConfig: { baseUrl: "http://api" } }) }));
vi.mock("@/lib/server/host", () => ({ getPublicHostWithProtocol: vi.fn(async () => "https://login.example.test") }));
vi.mock("next/headers", async () => (await import("@/lib/azdigi/testing/browser")).headersMock());
vi.mock("@/lib/server/cookies", async () => (await import("@/lib/azdigi/testing/browser")).cookiesMock());
vi.mock("@/lib/server/session-cookie", async () => (await import("@/lib/azdigi/testing/browser")).sessionCookieMock());
vi.mock("next-intl/server", () => ({ getTranslations: vi.fn(async () => (key: string) => key) }));
vi.mock("@/lib/actions/flow", () => ({ completeFlowOrGetUrl: vi.fn(async () => ({ redirect: "/signedin" })) }));

const PLANTED = "Planted-By-Attacker-1!";
const OWNER = "owner@gmail.com";

beforeEach(() => {
  vi.stubEnv("ZITADEL_SESSION_COOKIE_SECRET", "test-session-cookie-secret-at-least-32-chars");
  vi.stubEnv("EMAIL_VERIFICATION", "true");
  vi.spyOn(console, "warn").mockImplementation(() => {});
  resetWorld();
});
afterEach(() => vi.unstubAllEnvs());

/** An account in the owner's name with every way in the attacker could have added, and the attacker's session. */
function plantedAccount(extra: Partial<FakeUser> = {}) {
  const user = world.zitadel.addUser({
    email: OWNER,
    password: PLANTED,
    passkeys: ["attacker-passkey"],
    u2f: [
      { id: "attacker-key", ready: true },
      { id: "attacker-key-started", ready: false },
    ],
    totp: true,
    recoveryCodes: true,
    otpSms: true,
    phone: { phone: "+84900000000", isVerified: true },
    idpLinks: [{ idpId: GOOGLE, userId: "attacker-google", userName: "attacker@gmail.com" }],
    ...extra,
  });
  world.zitadel.addSession(user.id, { password: Date.now(), totp: Date.now() });
  user.code = "RIGHT";
  return user;
}

const verify = (user: FakeUser, code = "RIGHT") =>
  sendVerification({
    userId: user.id,
    loginName: user.email,
    organization: user.org,
    code,
    isInvite: false,
  }) as Promise<any>;

async function googleSignIn(
  email: string,
  { sub = "owner-google", hd, userId = "" }: { sub?: string; hd?: string; userId?: string } = {},
) {
  world.zitadel.idp.config.options = { autoLinking: AutoLinkingOption.EMAIL, isAutoCreation: true, isLinkingAllowed: true };
  const address = { email, verification: { case: "isVerified", value: true } };
  const profile = { givenName: "Google", familyName: "Owner" };
  world.zitadel.intents.set("intent-1", {
    userId,
    idpInformation: { idpId: GOOGLE, userId: sub, userName: email, rawInformation: { email, email_verified: true, hd } },
    ...(userId
      ? { updateHumanUser: { profile, email: address } }
      : { addHumanUser: { profile, email: address, username: email } }),
  });
  const binding = await getOrSetBindingId();
  return processIDPCallback({
    provider: "google",
    id: "intent-1",
    token: "intent-token",
    organization: CUSTOMERS,
    flowFingerprint: createIdpFlowProof(binding),
  });
}

describe("verifying the address with the mailed code", () => {
  test("nothing set up before the first verification opens the account any more", async () => {
    const user = plantedAccount();
    const res = await verify(user);
    expect(res).toHaveProperty("redirect");
    expect(user.verified).toBe(true);
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(NOTHING);
  });

  test("the owner gets in with a code from the mailbox and is not asked for the attacker's factors", async () => {
    const user = plantedAccount();
    world.sessions = [world.zitadel.addSession(user.id).id]; // the owner's own browser, which only named the account
    expect((await verify(user)).redirect).toMatch(/^\/otp\/email\?/);
    expect(user.otpEmail).toBe(true);
  });

  test("a password that was set and proven in this browser stays, everything else goes", async () => {
    const user = plantedAccount();
    const mine = world.zitadel.addSession(user.id, { password: Date.now() });
    world.sessions = [mine.id];
    await verify(user);
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual({ ...NOTHING, password: true, sessions: [mine.id] });
  });

  test("a proof older than the current password does not keep that password", async () => {
    const user = plantedAccount({ passwordChanged: Date.now() - 1000 });
    world.sessions = [world.zitadel.addSession(user.id, { password: Date.now() - 60_000 }).id];
    await verify(user);
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(NOTHING);
  });

  test("a session or phone left behind counts too, when no way to sign in is listed any more", async () => {
    const user = world.zitadel.addUser({ email: OWNER, phone: { phone: "+84900000000", isVerified: true }, code: "RIGHT" });
    world.zitadel.addSession(user.id, { webAuthN: Date.now() });
    await verify(user);
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(NOTHING);
  });

  test("a way in added while the old ones are being removed is removed as well", async () => {
    const user = plantedAccount();
    let added = false;
    world.zitadel.onCall = (method) => {
      if (method === "removePasskey" && !added) {
        added = true;
        queueMicrotask(() => user.passkeys.push("added-meanwhile"));
      }
    };
    await verify(user);
    world.zitadel.onCall = undefined;
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(NOTHING);
  });

  test("a wrong code changes nothing", async () => {
    const user = plantedAccount();
    const before = world.zitadel.usableBy(user.id, PLANTED);
    expect(await verify(user, "WRONG")).toEqual({ error: "errors.couldNotVerifyEmail" });
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(before);
    expect(user.verified).toBe(false);
  });

  test("an account created for a customer without any way to sign in is activated as before", async () => {
    const user = world.zitadel.addUser({ email: OWNER, code: "RIGHT" });
    world.sessions = [world.zitadel.addSession(user.id).id];
    expect((await verify(user)).redirect).toMatch(/^\/otp\/email\?/);
    expect(world.zitadel.sessions.has(world.sessions[0])).toBe(true);
  });

  test("a verified account keeps everything when a code is entered again", async () => {
    const user = plantedAccount({ verified: true });
    const before = world.zitadel.usableBy(user.id, PLANTED);
    await verify(user);
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(before);
  });

  test("staff accounts, which nobody can register, keep their methods", async () => {
    const user = plantedAccount({ org: STAFF });
    const before = world.zitadel.usableBy(user.id, PLANTED);
    await verify(user);
    expect(user.verified).toBe(true);
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(before);
  });
});

describe("Google proves the mailbox", () => {
  test("an account the owner had linked: Google stays, what else was set up goes", async () => {
    const user = plantedAccount({ idpLinks: [{ idpId: GOOGLE, userId: "owner-google", userName: OWNER }] });
    const res = await googleSignIn(OWNER, { userId: user.id });
    expect(res.redirect).toBe("/signedin");
    expect(user.verified).toBe(true);
    const left = world.zitadel.usableBy(user.id, PLANTED);
    expect(left).toEqual({ ...NOTHING, idpLinks: ["owner-google"], sessions: world.sessions });
  });

  test("an unverified account that somebody set up is not opened to both", async () => {
    const user = plantedAccount();
    await googleSignIn(OWNER);
    if (user.verified) {
      expect(world.zitadel.usableBy(user.id, PLANTED)).toMatchObject({ password: false, passkeys: [], totp: false });
    } else {
      expect(user.idpLinks.map((l) => l.userId)).toEqual(["attacker-google"]);
    }
  });

  test("an account created for a customer without any way to sign in is linked and verified at once", async () => {
    const user = world.zitadel.addUser({ email: OWNER });
    expect((await googleSignIn(OWNER)).redirect).toBe("/signedin");
    expect(user.verified).toBe(true);
    expect(world.zitadel.methods(user)).toEqual([M.IDP]);
  });
});

describe("removal interrupted halfway", () => {
  const steps = [
    "setPassword",
    "removeIDPLink",
    "removePasskey",
    "removeU2F",
    "removeTOTP",
    "removeOTPSMS",
    "deleteSession",
  ];

  test.each(steps)("%s fails: the old ways in open nothing, and a new code finishes the job", async (method) => {
    const user = plantedAccount();
    world.zitadel.fail[method] = 1000;
    const res = await verify(user);
    expect(res).toHaveProperty("error");

    // Zitadel already calls the address verified; the login must not, or the attacker's session would count again
    const { emailVerificationVerdict } = await import("@/lib/azdigi/issue");
    expect(await emailVerificationVerdict({ baseUrl: "http://api" }, user.id)).toMatchObject({ next: "verifyEmail" });

    world.zitadel.fail = {};
    otherBrowser();
    user.code = "SECOND";
    expect(await verify(user, "SECOND")).toHaveProperty("redirect");
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(NOTHING);
    expect(await emailVerificationVerdict({ baseUrl: "http://api" }, user.id)).toEqual({ ok: true });
  });

  test("when it cannot be noted that a removal is due, the code is not spent", async () => {
    const user = plantedAccount();
    world.zitadel.fail.setUserMetadata = 1000;
    expect(await verify(user)).toHaveProperty("error");
    expect(user.verified).toBe(false);
    expect(user.code).toBe("RIGHT");
  });
});
