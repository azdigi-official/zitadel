// Whoever registers an address decides how the account can be signed in to, long before its owner hears about it. These
// tests set such an account up, let the owner verify the address, and look at what still opens the account.
import { processIDPCallback } from "@/lib/actions/idp-intent";
import { registerUserAndLinkToIDP } from "@/lib/actions/register";
import { sendVerification } from "@/lib/actions/verify";
import { resetLimiters } from "@/lib/azdigi/rate-limit";
import { otherBrowser, resetWorld, world } from "@/lib/azdigi/testing/browser";
import { CUSTOMERS, FakeUser, GOOGLE, LOGIN, NOTHING, OPERATOR, STAFF } from "@/lib/azdigi/testing/fake-zitadel";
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
  vi.stubEnv("ZITADEL_SERVICE_USER_TOKEN", "login-client-token");
  vi.stubGlobal("fetch", (url: string, init: any) => world.zitadel.fetch(url, init));
  vi.spyOn(console, "warn").mockImplementation(() => {});
  resetWorld();
  resetLimiters();
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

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
      : {
          addHumanUser: {
            profile,
            email: address,
            username: email,
            idpLinks: [{ idpId: GOOGLE, userId: sub, userName: email }],
          },
        }),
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

// Once a customer has verified an address the account is theirs. When an operator changes the address afterwards, the
// new one has to be verified, but the customer's ways to sign in stay. The history tells such an account from one that
// its holder moved onto somebody else's address.
test("completing the sign-up with a missing name: Google runs the mailbox, so the account is verified and linked at once", async () => {
  await googleSignIn(OWNER); // stores the intent; the account it creates is dropped again
  world.zitadel.users.clear();
  world.zitadel.mails.length = 0;
  resetLimiters();
  const res = await registerUserAndLinkToIDP({
    firstName: "New",
    lastName: "Owner",
    organization: CUSTOMERS,
    idpIntent: { idpIntentId: "intent-1", idpIntentToken: "intent-token" },
    idpUserName: OWNER,
    flowFingerprint: createIdpFlowProof(await getOrSetBindingId()),
  });
  expect(res).toEqual({ redirect: "/signedin" });
  const [user] = Array.from(world.zitadel.users.values());
  expect(user.verified).toBe(true);
  expect(world.zitadel.methods(user)).toEqual([M.IDP]);
  expect(world.zitadel.mails).toEqual([]);
});

describe("another address on an account that was verified before", () => {
  const NEW = "new-address@gmail.com";
  const enter = (user: FakeUser) => verify(user, "NEW-ADDRESS");
  /** in use for a while: the address verified through the login, then every kind of method set up */
  async function accountInUse(email = OWNER) {
    const user = world.zitadel.addUser({ email, code: "RIGHT" });
    await verify(user);
    const { id: _id, events: _events, metadata: _metadata, ...methods } = plantedAccount();
    world.zitadel.users.delete(_id);
    world.zitadel.sessions.clear();
    Object.assign(user, { ...methods, email, verified: true, code: undefined });
    world.zitadel.addSession(user.id, { password: Date.now(), totp: Date.now() });
    otherBrowser();
    return user;
  }

  test("changed by an operator: password, passkey, authenticator, Google and sessions all stay", async () => {
    const user = await accountInUse();
    const before = world.zitadel.usableBy(user.id, PLANTED);
    world.zitadel.changeEmail(user, NEW, OPERATOR);
    expect(await enter(user)).toHaveProperty("redirect");
    expect(user.verified).toBe(true);
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(before);
  });

  test("changed by an operator, and Google signs in with the new address: linked after the code, the rest stays", async () => {
    const user = await accountInUse();
    world.zitadel.changeEmail(user, NEW, OPERATOR);
    expect((await googleSignIn(NEW, { sub: "new-google" })).redirect).toMatch(/^\/verify\?/);
    // the authenticator that stayed is still asked for
    expect((await verify(user, world.zitadel.mails.at(-1)!.code)).redirect).toMatch(/^\/(mfa|otp\/time-based)\?/);
    expect(world.zitadel.usableBy(user.id, PLANTED)).toMatchObject({
      password: true,
      passkeys: ["attacker-passkey"],
      totp: true,
      idpLinks: ["attacker-google", "new-google"],
    });
  });

  test("changed by the account's own holder: everything goes, the address may be somebody else's", async () => {
    const user = await accountInUse();
    world.zitadel.changeEmail(user, NEW, user.id);
    await enter(user);
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(NOTHING);
  });

  test.each([
    ["the holder last", [OPERATOR, "self"]],
    ["the holder first", ["self", OPERATOR]],
    ["nobody named", [""]],
  ])("changed several times or by nobody known (%s): everything goes", async (_label, editors) => {
    const user = await accountInUse();
    for (const by of editors) world.zitadel.changeEmail(user, NEW, by === "self" ? user.id : by);
    await enter(user);
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(NOTHING);
  });

  test("changed by an operator before the first address was ever verified: everything goes", async () => {
    const user = plantedAccount();
    world.zitadel.changeEmail(user, NEW, OPERATOR);
    await enter(user);
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(NOTHING);
  });

  test("only upper and lower case differ: the same mailbox, whoever changed it", async () => {
    const user = await accountInUse();
    const before = world.zitadel.usableBy(user.id, PLANTED);
    world.zitadel.changeEmail(user, "Owner@Gmail.com", user.id);
    await enter(user);
    expect(user.verified).toBe(true);
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(before);
  });

  test("a letter that only looks the same in lower case is another mailbox", async () => {
    const user = await accountInUse("mike\u212a@gmail.com"); // KELVIN SIGN, lower case "k"
    world.zitadel.changeEmail(user, "mikek@gmail.com", user.id);
    await enter(user);
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(NOTHING);
  });

  test("back to an address that was verified before the last one: another mailbox", async () => {
    const user = await accountInUse();
    world.zitadel.changeEmail(user, NEW, OPERATOR);
    user.code = undefined;
    // verified somewhere else than in this login, so the login has only the older address on record
    user.verified = true;
    user.events.push({ type: "user.human.email.verified", editor: OPERATOR });
    world.zitadel.changeEmail(user, OWNER, user.id);
    await enter(user);
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(NOTHING);
  });

  test("the history cannot be read: try again later, the code is not spent and nothing is removed", async () => {
    const user = await accountInUse();
    const before = world.zitadel.usableBy(user.id, PLANTED);
    world.zitadel.changeEmail(user, NEW, OPERATOR);
    world.zitadel.fail.history = 1000;
    expect(await enter(user)).toEqual({ error: "errors.tryAgainLater" });
    expect(user).toMatchObject({ verified: false, code: "NEW-ADDRESS" });
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(before);

    world.zitadel.fail = {};
    expect(await enter(user)).toHaveProperty("redirect");
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(before);
  });

  const codes = (n: number) => Array.from({ length: n }, () => ({ type: "user.human.otp.email.code.sent", editor: LOGIN }));

  test("the verification is several pages back in the history: found, everything stays", async () => {
    const user = await accountInUse();
    const before = world.zitadel.usableBy(user.id, PLANTED);
    world.zitadel.changeEmail(user, NEW, OPERATOR);
    user.events.push(...codes(2500));
    await enter(user);
    expect(user.verified).toBe(true);
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(before);
  });

  test("the history is too long to read to the end: try again later, nothing is spent or removed", async () => {
    const user = await accountInUse();
    const before = world.zitadel.usableBy(user.id, PLANTED);
    world.zitadel.changeEmail(user, NEW, OPERATOR);
    user.events.push(...codes(60_000));
    expect(await enter(user)).toEqual({ error: "errors.tryAgainLater" });
    expect(user).toMatchObject({ verified: false, code: "NEW-ADDRESS" });
    expect(world.zitadel.usableBy(user.id, PLANTED)).toEqual(before);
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

// Google signs people in with addresses of other providers too. It checked such an address once, when the Google
// account was made; the mailbox may have changed hands since (a former employee, a sold domain). Only for Gmail and
// Workspace does Google itself run the mailbox.
describe("Google with an address whose mailbox Google does not run", () => {
  const WORK = "owner@corp.example";
  const mail = () => world.zitadel.mails.at(-1)!;
  const enter = (code = mail().code, userId = mail().userId) =>
    sendVerification({ userId, loginName: WORK, organization: CUSTOMERS, code, isInvite: false }) as Promise<any>;
  const googleIds = (user: FakeUser) => user.idpLinks.map((l) => l.userId);

  test("an existing account is linked only after the mailed code, in this browser", async () => {
    const user = world.zitadel.addUser({ email: WORK, verified: true, otpEmail: true });

    expect((await googleSignIn(WORK)).redirect).toMatch(/^\/verify\?.*codeSent=true/);
    expect(googleIds(user)).toEqual([]);
    expect(world.sessions).toEqual([]);

    expect(await enter()).toEqual({ redirect: "/signedin" });
    expect(googleIds(user)).toEqual(["owner-google"]);
    // once: from now on Google alone is enough
    otherBrowser();
    expect(await googleSignIn(WORK, { userId: user.id })).toEqual({ redirect: "/signedin" });
  });

  test("a wrong code links nothing, and the right one still works afterwards", async () => {
    const user = world.zitadel.addUser({ email: WORK, verified: true, otpEmail: true });
    await googleSignIn(WORK);
    expect(await enter("WRONG")).toHaveProperty("error");
    expect(googleIds(user)).toEqual([]);
    expect(await enter()).toEqual({ redirect: "/signedin" });
  });

  test("the mailed link opened in another browser verifies, but does not link the Google account waiting here", async () => {
    const user = world.zitadel.addUser({ email: WORK });
    await googleSignIn(WORK);
    otherBrowser();
    await enter();
    expect(user.verified).toBe(true);
    expect(googleIds(user)).toEqual([]);
  });

  test("a waiting Google account is linked to the account it was meant for only", async () => {
    world.zitadel.addUser({ email: WORK, verified: true, otpEmail: true });
    await googleSignIn(WORK);
    const other = world.zitadel.addUser({ email: "other@corp.example", code: "OTHER" });
    await enter("OTHER", other.id);
    expect(googleIds(other)).toEqual([]);
  });

  test("a new address gets an account without any way in until the code is entered", async () => {
    expect((await googleSignIn(WORK)).redirect).toMatch(/^\/verify\?.*codeSent=true/);
    const user = world.zitadel.users.get(mail().userId)!;
    expect(user).toMatchObject({ email: WORK, org: CUSTOMERS, verified: false });
    expect(world.zitadel.methods(user)).toEqual([]);

    expect(await enter()).toEqual({ redirect: "/signedin" });
    expect(user.verified).toBe(true);
    expect(world.zitadel.methods(user)).toEqual([M.IDP]);
  });

  test("the answer does not say whether the address has an account", async () => {
    const shape = (redirect: string) => redirect.replace(/userId=[^&]+/, "userId=");
    const fresh = (await googleSignIn(WORK)).redirect!;
    resetWorld();
    resetLimiters();
    world.zitadel.addUser({ email: WORK, verified: true, password: "Owner-Password-1!" });
    expect(shape((await googleSignIn(WORK)).redirect!)).toBe(shape(fresh));
  });

  test("completing the sign-up with a missing name goes through the code as well", async () => {
    await googleSignIn(WORK); // stores the intent; the account it creates is dropped again
    world.zitadel.users.clear();
    resetLimiters();
    const res = (await registerUserAndLinkToIDP({
      firstName: "New",
      lastName: "Owner",
      organization: CUSTOMERS,
      idpIntent: { idpIntentId: "intent-1", idpIntentToken: "intent-token" },
      idpUserName: WORK,
      flowFingerprint: createIdpFlowProof(await getOrSetBindingId()),
    })) as { redirect: string };
    expect(res.redirect).toMatch(/^\/verify\?/);
    const user = world.zitadel.users.get(mail().userId)!;
    expect(world.zitadel.methods(user)).toEqual([]);
    expect(await enter()).toEqual({ redirect: "/signedin" });
    expect(googleIds(user)).toEqual(["owner-google"]);
  });

  test("an unverified account that somebody set up is cleared and linked with the code", async () => {
    const user = plantedAccount({ email: WORK });
    await googleSignIn(WORK);
    expect(user.verified).toBe(false);
    await enter();
    expect(world.zitadel.usableBy(user.id, PLANTED)).toMatchObject({
      password: false,
      passkeys: [],
      totp: false,
      idpLinks: ["owner-google"],
      sessions: world.sessions.slice(-1),
    });
  });

  test("a linked account whose address was never verified asks for the code and keeps Google", async () => {
    const user = plantedAccount({ email: WORK, idpLinks: [{ idpId: GOOGLE, userId: "owner-google", userName: WORK }] });
    expect((await googleSignIn(WORK, { userId: user.id })).redirect).toMatch(/^\/verify\?/);
    expect(await enter()).toEqual({ redirect: "/signedin" });
    expect(user.password).not.toBe(PLANTED);
    expect(googleIds(user)).toEqual(["owner-google"]);
  });

  test.each([
    ["Workspace of the same domain", WORK, "corp.example", true],
    ["Workspace of another domain", WORK, "other.example", false],
    ["Gmail", "owner@gmail.com", undefined, true],
    ["a look-alike of Gmail", "owner@gmail.com.example", undefined, false],
  ])("%s", async (_name, email, hd, direct) => {
    const user = world.zitadel.addUser({ email, verified: true, otpEmail: true });
    await googleSignIn(email, { hd });
    expect(googleIds(user)).toEqual(direct ? ["owner-google"] : []);
  });

  test("another provider does not become Google by sending the same claims", async () => {
    world.zitadel.idp = { ...world.zitadel.idp, name: "Company SSO", type: 1 };
    const user = world.zitadel.addUser({ email: OWNER, verified: true, otpEmail: true });
    await googleSignIn(OWNER);
    expect(googleIds(user)).toEqual([]);
  });
});
