// Somebody has an account of their own, verified and in use, prepares it, and moves it to an address that is not
// theirs. Zitadel lets them do all of that with the token of their own session. When the owner of that address verifies
// it, nothing the previous holder kept may open the account: no session, and no code they asked for earlier.
import { processIDPCallback } from "@/lib/actions/idp-intent";
import { registerPasskeyLink, verifyPasskeyRegistration } from "@/lib/actions/passkeys";
import { changePassword, resetPassword } from "@/lib/actions/password";
import { sendVerification } from "@/lib/actions/verify";
import { resetLimiters } from "@/lib/azdigi/rate-limit";
import { otherBrowser, resetWorld, world } from "@/lib/azdigi/testing/browser";
import { CUSTOMERS, FakeUser, GOOGLE, NOTHING, OPERATOR, STAFF } from "@/lib/azdigi/testing/fake-zitadel";
import { credentialCleanupPending } from "@/lib/azdigi/verified-address";
import { getOrSetBindingId } from "@/lib/server/fingerprint";
import { createIdpFlowProof } from "@/lib/server/idp-flow-proof";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

vi.mock("@/lib/server/service", () => ({ createServiceForHost: vi.fn(async () => world.zitadel.service()) }));
vi.mock("@/lib/server/service-url", () => ({ getServiceConfig: () => ({ serviceConfig: { baseUrl: "http://api" } }) }));
vi.mock("@/lib/server/host", () => ({
  getPublicHost: vi.fn(() => "login.example.test"),
  getPublicHostWithProtocol: vi.fn(async () => "https://login.example.test"),
}));
vi.mock("next/headers", async () => (await import("@/lib/azdigi/testing/browser")).headersMock());
vi.mock("next/server", async (original) => ({
  ...(await original<object>()),
  userAgent: () => ({ browser: {}, device: {}, os: {} }),
}));
vi.mock("@/lib/server/cookies", async () => (await import("@/lib/azdigi/testing/browser")).cookiesMock());
vi.mock("@/lib/server/session-cookie", async () => (await import("@/lib/azdigi/testing/browser")).sessionCookieMock());
vi.mock("next-intl/server", () => ({ getTranslations: vi.fn(async () => (key: string) => key) }));
vi.mock("@/lib/actions/flow", () => ({ completeFlowOrGetUrl: vi.fn(async () => ({ redirect: "/signedin" })) }));

const THEIRS = "Previous-Holder-1!";
const MINE = "Owner-Password-1!";
const ADDRESS = "owner@gmail.com";
const MINUTE = 60_000;

beforeEach(() => {
  vi.stubEnv("ZITADEL_SESSION_COOKIE_SECRET", "test-session-cookie-secret-at-least-32-chars");
  vi.stubEnv("EMAIL_VERIFICATION", "true");
  vi.stubEnv("ZITADEL_SERVICE_USER_TOKEN", "login-client-token");
  vi.stubGlobal("fetch", (url: string, init: any) => world.zitadel.fetch(url, init));
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
  resetWorld();
  resetLimiters();
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

const account = (extra: Partial<FakeUser> = {}) =>
  world.zitadel.addUser({ username: "holder@example.test", email: "holder@example.test", verified: true, ...extra });
const move = (user: FakeUser) => world.zitadel.changeEmail(user, ADDRESS, user.id);
const sendCode = (user: FakeUser, code = "NEW-ADDRESS", isInvite = false) =>
  sendVerification({ userId: user.id, loginName: user.username, organization: user.org, code, isInvite }) as Promise<any>;
const usable = (user: FakeUser) => world.zitadel.usableBy(user.id, THEIRS);
const emptySessions = (user: FakeUser, count: number) => {
  for (let i = 0; i < count; i++) world.zitadel.addSession(user.id);
};

describe("sessions beyond the first page", () => {
  test.each([120, 1100, 5200])("the holder's session behind %i newer ones is ended", async (count) => {
    const user = account();
    const kept = world.zitadel.addSession(user.id, { otpEmail: Date.now() });
    move(user);
    emptySessions(user, count);
    await sendCode(user);
    expect(user.verified).toBe(true);
    expect(world.zitadel.sessions.has(kept.id)).toBe(false);
  });

  test("sessions that disappear while they are read do not hide the one that stays", async () => {
    const user = account();
    const kept = world.zitadel.addSession(user.id, { otpEmail: Date.now() });
    move(user);
    emptySessions(user, 1005);
    let first = true;
    world.zitadel.onCall = (method) => {
      if (method !== "listSessions" || !first) return;
      first = false;
      // the holder ends a few of their own right after the first page was answered
      queueMicrotask(() =>
        Array.from(world.zitadel.sessions.keys())
          .slice(-10)
          .forEach((id) => world.zitadel.sessions.delete(id)),
      );
    };
    await sendCode(user);
    expect(world.zitadel.sessions.has(kept.id)).toBe(false);
  });

  test("the password just proven in this browser stays, however many sessions were opened since", async () => {
    const user = account({ password: MINE });
    move(user);
    world.sessions = [world.zitadel.addSession(user.id, { password: Date.now() }).id];
    emptySessions(user, 1100);
    await sendCode(user);
    expect(user.password).toBe(MINE);
    expect(Array.from(world.zitadel.sessions.keys())).toEqual(world.sessions);
  });
});

describe("codes the holder asked for before", () => {
  /** the action rejects when Zitadel refuses the code */
  const useReset = (user: FakeUser, code: string): Promise<unknown> =>
    changePassword({ userId: user.id, code, password: THEIRS }).catch((error) => ({ error: String(error) }));

  test.each([
    ["no password", {}, "end"],
    ["a password that is removed", { password: "Earlier-Password-1!" }, "end"],
    ["a password this browser has just proven", { password: MINE }, "proven"],
  ])("a reset code sets no password; the account had %s", async (_label, extra, proof) => {
    const user = account(extra);
    world.zitadel.addSession(user.id, { otpEmail: Date.now() });
    const { reset } = world.zitadel.ownCodes(user);
    move(user);
    if (proof === "proven") world.sessions = [world.zitadel.addSession(user.id, { password: Date.now() }).id];
    await sendCode(user);
    otherBrowser();
    expect(await useReset(user, reset)).toHaveProperty("error");
    expect(usable(user).password).toBe(false);
    if (proof === "proven") expect(user.password).toBe(MINE);
  });

  test("a reset code sets no password either when the methods and the session were gone before the owner came", async () => {
    const user = account();
    const { reset } = world.zitadel.ownCodes(user);
    move(user);
    await sendCode(user);
    otherBrowser();
    expect(await useReset(user, reset)).toHaveProperty("error");
    expect(usable(user)).toEqual(NOTHING);
  });

  test("a reset code asked for while the session was being ended, and used at once, sets no password", async () => {
    const user = account();
    const session = world.zitadel.addSession(user.id, { otpEmail: Date.now() });
    move(user);
    let reset: string | undefined;
    world.zitadel.onCall = (method) => {
      if (method === "deleteSession" && !reset) reset = world.zitadel.ownCodes(user).reset;
      if (method === "passwordReset" && user.resetCode === reset) {
        user.password = THEIRS;
        user.passwordChanged = Date.now();
        user.resetCode = undefined;
      }
    };
    await sendCode(user);
    world.zitadel.onCall = undefined;
    otherBrowser();
    if (reset) await useReset(user, reset);
    expect(world.zitadel.sessions.has(session.id)).toBe(false);
    expect(usable(user)).toEqual(NOTHING);
  });

  test("the owner can ask for a reset code right after the verification", async () => {
    const user = account();
    world.zitadel.addSession(user.id, { otpEmail: Date.now() });
    world.zitadel.ownCodes(user);
    move(user);
    await sendCode(user);
    expect(world.zitadel.mails).toEqual([]);
    await resetPassword({ loginName: ADDRESS, organization: CUSTOMERS });
    const { code } = world.zitadel.mails.at(-1)!;
    expect(await changePassword({ userId: user.id, code, password: MINE })).not.toHaveProperty("error");
    expect(user.password).toBe(MINE);
  });

  test("an invite code from before the verification is void with it", async () => {
    const user = account();
    world.zitadel.addSession(user.id, { otpEmail: Date.now() });
    const { invite } = world.zitadel.ownCodes(user);
    move(user);
    await sendCode(user);
    otherBrowser();
    expect(await sendCode(user, invite, true)).toEqual({ error: "errors.couldNotVerifyInvite" });
  });

  test("so is one asked for between the verification and the end of the session", async () => {
    const user = account();
    world.zitadel.addSession(user.id, { otpEmail: Date.now() });
    move(user);
    let invite: string | undefined;
    world.zitadel.onCall = (method) => {
      if (method === "deleteSession") invite ??= world.zitadel.ownCodes(user).invite;
    };
    await sendCode(user);
    world.zitadel.onCall = undefined;
    otherBrowser();
    expect(invite).toBeTruthy();
    expect(await sendCode(user, invite, true)).toEqual({ error: "errors.couldNotVerifyInvite" });
  });

  test("a passkey link starts no registration without a session", async () => {
    const user = account();
    world.zitadel.addSession(user.id, { otpEmail: Date.now() });
    const { passkeyLink } = world.zitadel.ownCodes(user);
    move(user);
    await sendCode(user);
    otherBrowser();
    expect(await registerPasskeyLink({ userId: user.id, code: passkeyLink.code, codeId: passkeyLink.id })).toHaveProperty(
      "error",
    );
    expect(user.startedPasskeys).toEqual([]);
  });

  test("a registration started with a passkey link before cannot be finished afterwards", async () => {
    const user = account();
    world.zitadel.addSession(user.id, { otpEmail: Date.now() });
    const { passkeyLink } = world.zitadel.ownCodes(user);
    const started = (await registerPasskeyLink({
      userId: user.id,
      code: passkeyLink.code,
      codeId: passkeyLink.id,
    })) as { passkeyId?: string };
    const theirBrowser = { cookies: world.cookies, sessions: world.sessions };
    move(user);
    otherBrowser();
    await sendCode(user);
    Object.assign(world, theirBrowser);
    const passkeyId = started.passkeyId ?? user.startedPasskeys[0] ?? "none";
    await verifyPasskeyRegistration({ userId: user.id, passkeyId, publicKeyCredential: {} }).catch(() => undefined);
    expect(usable(user).passkeys).toEqual([]);
  });

  test("staff still set up a passkey with a link they were sent", async () => {
    const user = account({ org: STAFF });
    const { passkeyLink } = world.zitadel.ownCodes(user);
    const started = (await registerPasskeyLink({
      userId: user.id,
      code: passkeyLink.code,
      codeId: passkeyLink.id,
    })) as { passkeyId: string };
    await verifyPasskeyRegistration({ userId: user.id, passkeyId: started.passkeyId, publicKeyCredential: {} });
    expect(user.passkeys).toEqual([started.passkeyId]);
  });

  test("having verified the earlier address in a browser does not count for the new one", async () => {
    const user = account({ verified: false, code: "FIRST", events: [{ type: "user.human.added", editor: OPERATOR }] });
    // the mailed code cannot be turned on, so the browser is sent to the set-up pages with a proof
    world.zitadel.fail.addOTPEmail = 2;
    expect((await sendCode(user, "FIRST")).redirect).toMatch(/^\/authenticator\/set\?/);
    const theirBrowser = { cookies: world.cookies, sessions: world.sessions };
    move(user);
    otherBrowser();
    await sendCode(user);
    Object.assign(world, theirBrowser);
    expect(await changePassword({ userId: user.id, password: THEIRS })).toHaveProperty("error");
    expect(usable(user).password).toBe(false);
  });
});

// An invite code verifies the address of the account without a mail to it, if its holder asks for one and has it answered
// to themselves. So it only counts when somebody else sent it to the address the account still has.
describe("an invite code", () => {
  const mailInvite = (user: FakeUser) => (world.zitadel.service() as any).createInviteCode({ userId: user.id });
  const invite = (user: FakeUser) => sendCode(user, user.inviteCode, true);
  const invited = async (extra: Partial<FakeUser> = {}) => {
    const user = account({ verified: false, events: [{ type: "user.human.added", editor: OPERATOR }], ...extra });
    await mailInvite(user);
    return user;
  };

  test("that the holder made themselves does not verify the address", async () => {
    const user = account();
    move(user);
    world.zitadel.ownCodes(user);
    expect(await invite(user)).toEqual({ error: "errors.couldNotVerifyInvite" });
    expect(user.verified).toBe(false);
  });

  test("that was mailed to the address before does not verify the next one", async () => {
    const user = await invited();
    move(user);
    expect(await invite(user)).toEqual({ error: "errors.couldNotVerifyInvite" });
    expect(user.verified).toBe(false);
  });

  test("that was mailed to this address verifies it, also after others the holder made", async () => {
    const user = account();
    move(user);
    world.zitadel.ownCodes(user);
    await mailInvite(user);
    expect(await invite(user)).toHaveProperty("redirect");
    expect(user.verified).toBe(true);
  });

  test("for staff is accepted as before", async () => {
    const user = await invited({ org: STAFF });
    move(user);
    expect(await invite(user)).toHaveProperty("redirect");
    expect(user.verified).toBe(true);
  });

  test("is not redeemed while the history cannot be read, and still works afterwards", async () => {
    const user = await invited();
    world.zitadel.fail.history = 1;
    expect(await invite(user)).toEqual({ error: "errors.tryAgainLater" });
    expect(await invite(user)).toHaveProperty("redirect");
  });
});

describe("around the removal", () => {
  const config = { baseUrl: "http://api" };

  test("a way in that shows up only after a look that found nothing is removed as well", async () => {
    const user = account({ password: THEIRS });
    move(user);
    let late = false;
    world.zitadel.onCall = (method) => {
      if (method === "listAuthenticationMethodTypes" && user.verified && user.password !== THEIRS && !late) {
        late = true;
        setTimeout(() => user.passkeys.push("late"), 1);
      }
    };
    await sendCode(user);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(late).toBe(true);
    expect(usable(user)).toEqual(NOTHING);
  });

  const listed = (method: string, run: () => void) => {
    world.zitadel.onCall = (called) => {
      if (called === method) run();
    };
  };

  test("sessions that only name the account are ended, but new ones do not keep the removal from finishing", async () => {
    const user = account({ password: THEIRS, passkeys: ["theirs"] });
    move(user);
    // somebody keeps typing the login name on the first page: each look at the sessions finds another one
    const opened: string[] = [];
    listed("listSessions", () => opened.push(world.zitadel.addSession(user.id).id));
    expect(await sendCode(user)).not.toHaveProperty("error");
    world.zitadel.onCall = undefined;
    expect(await credentialCleanupPending(config, user.id)).toBe(false);
    expect(usable(user)).toEqual(NOTHING);
    expect(opened.length).toBeGreaterThan(3);
  });

  test("so does a burst of more than one page of them", async () => {
    const user = account({ password: THEIRS });
    move(user);
    let looks = 0;
    listed("listSessions", () => {
      if (++looks === 4) emptySessions(user, 1100);
    });
    expect(await sendCode(user)).not.toHaveProperty("error");
    expect(looks).toBeGreaterThan(4);
    expect(usable(user)).toEqual(NOTHING);
  });

  test("a signed-in session that shows up late starts it again: what it asked for is void as well", async () => {
    const user = account({ password: THEIRS });
    move(user);
    let code: string | undefined;
    listed("listSessions", () => {
      if (code || !world.zitadel.calls.includes("passwordReset")) return;
      world.zitadel.addSession(user.id, { password: Date.now() });
      code = world.zitadel.ownCodes(user).reset;
    });
    expect(await sendCode(user)).not.toHaveProperty("error");
    expect(code).toBeDefined();
    expect(user.resetCode).not.toBe(code);
    expect(usable(user)).toEqual(NOTHING);
  });

  test("a session that signs in between being listed and being ended leaves nothing behind", async () => {
    const user = account({ password: THEIRS });
    move(user);
    world.zitadel.addSession(user.id);
    let code: string | undefined;
    listed("deleteSession", () => {
      if (code) return;
      code = world.zitadel.ownCodes(user).reset;
      user.passkeys.push("added-by-it");
    });
    expect(await sendCode(user)).not.toHaveProperty("error");
    expect(code).toBeDefined();
    expect(user.resetCode).not.toBe(code);
    expect(usable(user)).toEqual(NOTHING);
  });

  test("a password set with an old code just before it was voided is replaced, also when it shows up a look later", async () => {
    const user = account({ password: THEIRS });
    move(user);
    let looks = 0;
    listed("getUserByID", () => {
      // the first look after the code was voided reads the account twice and still sees the state before
      if (world.zitadel.calls.includes("passwordReset") && ++looks === 3) {
        user.password = THEIRS;
        user.passwordChanged = Date.now();
      }
    });
    await sendCode(user);
    expect(looks).toBeGreaterThan(2);
    expect(usable(user).password).toBe(false);
  });

  test.each([
    [5, true],
    [60, false],
  ])("a password proven %i minutes ago in this browser: kept %s", async (minutes, kept) => {
    const user = account({ password: MINE, passwordChanged: Date.now() - 1000 * MINUTE });
    move(user);
    world.sessions = [world.zitadel.addSession(user.id, { password: Date.now() - minutes * MINUTE }).id];
    await sendCode(user);
    expect(user.password === MINE).toBe(kept);
    expect(world.zitadel.sessions.has(world.sessions[0])).toBe(kept);
  });

  test("a wrong code leaves no trace on the account", async () => {
    const user = account({ password: THEIRS });
    move(user);
    expect(await sendCode(user, "WRONG")).toHaveProperty("error");
    expect(Object.keys(user.metadata)).toEqual([]);
  });

  test("a wrong code does not end the state in which an interrupted removal left the account", async () => {
    const user = account({ password: THEIRS });
    move(user);
    world.zitadel.fail.setPassword = 1000;
    expect(await sendCode(user)).toHaveProperty("error");
    expect(await credentialCleanupPending(config, user.id)).toBe(true);
    otherBrowser();
    expect(await sendCode(user, "WRONG")).toHaveProperty("error");
    expect(await credentialCleanupPending(config, user.id)).toBe(true);
  });

  test("a wrong code entered while the right one is being redeemed does not either", async () => {
    const user = account({ password: THEIRS });
    move(user);
    let wrong: Promise<unknown> | undefined;
    world.zitadel.onCall = (method) => {
      if (method === "verifyEmail" && !wrong) wrong = sendCode(user, "WRONG");
    };
    world.zitadel.fail.setPassword = 1000;
    expect(await sendCode(user)).toHaveProperty("error");
    await wrong;
    world.zitadel.onCall = undefined;
    expect(user.verified).toBe(true);
    expect(await credentialCleanupPending(config, user.id)).toBe(true);
  });

  test("when it is unknown whether the code was accepted, the account stays marked", async () => {
    const user = account({ password: THEIRS });
    move(user);
    world.zitadel.fail.verifyEmail = 1;
    expect(await sendCode(user)).toHaveProperty("error");
    expect(await credentialCleanupPending(config, user.id)).toBe(true);
  });
});

test("a sign-in at the provider that was finished before opens nothing once its link is gone", async () => {
  const link = { idpId: GOOGLE, userId: "linked-google", userName: "holder@example.test" };
  const user = account({ otpEmail: true, idpLinks: [link] });
  const flowFingerprint = createIdpFlowProof(await getOrSetBindingId());
  // Zitadel notes the account in the answer of the provider and does not look at the link again
  world.zitadel.intents.set("kept", { userId: user.id, idpInformation: { ...link, rawInformation: {} } });
  const open = () =>
    processIDPCallback({ provider: "google", id: "kept", token: "intent-token", organization: CUSTOMERS, flowFingerprint });
  const signedIn = () =>
    Array.from(world.zitadel.sessions.values()).filter((s) => s.userId === user.id && s.factors.intent).length;

  await open();
  expect(signedIn(), "while the link exists").toBe(1);

  move(user);
  const theirCookies = world.cookies;
  otherBrowser();
  await sendCode(user);
  expect(user).toMatchObject({ verified: true, idpLinks: [] });
  expect(signedIn()).toBe(0);

  world.cookies = theirCookies;
  expect((await open()).redirect).toMatch(/^\/idp\/google\/failure\?/);
  expect(signedIn()).toBe(0);
});

test("what the provider says about a linked user changes neither the address nor the phone", async () => {
  const user = account({
    otpEmail: true,
    idpLinks: [{ idpId: GOOGLE, userId: "linked-google", userName: "holder@example.test" }],
  });
  world.zitadel.idp.config.options = { isAutoUpdate: true, isLinkingAllowed: true };
  const profile = { givenName: "New", familyName: "Name" };
  const email = { email: ADDRESS, verification: { case: "isVerified", value: true } };
  const phone = { phone: "+84911111111", verification: { case: "isVerified", value: true } };
  const idpInformation = { idpId: GOOGLE, userId: "linked-google", userName: ADDRESS, rawInformation: {} };
  const answers = {
    current: {
      userAction: { case: "updateUser", value: { userType: { case: "human", value: { profile, email, phone } } } },
    },
    deprecated: { updateHumanUser: { profile, email, phone } },
  };
  for (const [name, answer] of Object.entries(answers)) {
    world.zitadel.intents.set("intent-1", { userId: user.id, idpInformation, ...answer });
    await processIDPCallback({
      provider: "google",
      id: "intent-1",
      token: "intent-token",
      organization: CUSTOMERS,
      flowFingerprint: createIdpFlowProof(await getOrSetBindingId()),
    });
    expect(world.zitadel.calls, name).toContain("updateUser");
    expect(user, name).toMatchObject({ email: "holder@example.test", verified: true });
    expect(user.phone, name).toBeUndefined();
    world.zitadel.calls.length = 0;
  }
});
