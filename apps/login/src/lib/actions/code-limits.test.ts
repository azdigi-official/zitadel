// How often one client may try a code from a mail, and how often it may have a password reset mail sent.
import { getDeviceAuthorizationRequest } from "@/lib/actions/oidc";
import { registerPasskeyLink } from "@/lib/actions/passkeys";
import { changePassword, resetPassword } from "@/lib/actions/password";
import { sendVerification } from "@/lib/actions/verify";
import { limiters, resetLimiters } from "@/lib/azdigi/rate-limit";
import { resetWorld, world } from "@/lib/azdigi/testing/browser";
import { CUSTOMERS, STAFF } from "@/lib/azdigi/testing/fake-zitadel";
import { Code, ConnectError } from "@connectrpc/connect";
import { headers } from "next/headers";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

vi.mock("@/lib/server/service", () => ({ createServiceForHost: vi.fn(async () => world.zitadel.service()) }));
vi.mock("@/lib/server/service-url", () => ({ getServiceConfig: () => ({ serviceConfig: { baseUrl: "http://api" } }) }));
vi.mock("@/lib/server/host", () => ({
  getPublicHost: vi.fn(() => "login.example.test"),
  getPublicHostWithProtocol: vi.fn(async () => "https://login.example.test"),
}));
// the real wait is tested in decoy.test.ts
vi.mock("@/lib/azdigi/decoy", async (original) => ({
  ...(await original<object>()),
  withMinimumDuration: (run: () => Promise<unknown>) => run(),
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

const PASSWORD = "New-Password-1!";
const from = (ip: string) =>
  vi.mocked(headers).mockImplementation(async () => new Headers({ "cf-connecting-ip": ip }) as any);

beforeEach(() => {
  vi.stubEnv("ZITADEL_SESSION_COOKIE_SECRET", "test-session-cookie-secret-at-least-32-chars");
  vi.stubEnv("EMAIL_VERIFICATION", "true");
  vi.stubEnv("ZITADEL_SERVICE_USER_TOKEN", "login-client-token");
  vi.stubGlobal("fetch", (url: string, init: any) => world.zitadel.fetch(url, init));
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
  resetWorld();
  resetLimiters();
  from("203.0.113.1");
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

const account = (name = "customer", org = CUSTOMERS) =>
  world.zitadel.addUser({ username: `${name}@example.test`, email: `${name}@example.test`, verified: true, org });
const settled = (action: Promise<unknown>) => action.catch(() => ({ error: "thrown" })) as Promise<any>;

describe("trying a password reset code", () => {
  const attempt = (userId: string, code: string) => settled(changePassword({ userId, code, password: PASSWORD }));

  test("the eleventh attempt of one client on an account is refused before Zitadel hears of it, the right code too", async () => {
    const user = account();
    user.resetCode = "RIGHT1";
    for (let i = 0; i < 10; i++) expect((await attempt(user.id, `WRONG${i}`)).error).not.toBe("tooManyCodeAttempts");
    const before = world.zitadel.calls.length;
    expect(await attempt(user.id, "RIGHT1")).toEqual({ error: "tooManyCodeAttempts" });
    expect(world.zitadel.calls.length).toBe(before);
    // nobody can keep the owner out: another client has attempts of its own
    from("203.0.113.2");
    expect((await attempt(user.id, "RIGHT1")).error).toBeUndefined();
    expect(user.password).toBe(PASSWORD);
  });

  test("one client tries codes on many accounts a hundred times, not more", async () => {
    for (let i = 0; i < 100; i++) await attempt(`user-${i}`, "WRONG0");
    expect(await attempt(account().id, "WRONG0")).toEqual({ error: "tooManyCodeAttempts" });
  });

  test("attempts to verify the address and to set a password are counted apart", async () => {
    const user = account();
    user.resetCode = "RIGHT1";
    for (let i = 0; i < 11; i++) await sendVerification({ userId: user.id, code: `WRONG${i}`, isInvite: false });
    expect((await attempt(user.id, "RIGHT1")).error).toBeUndefined();
  });

  test("without a code nothing is counted", async () => {
    const user = account();
    for (let i = 0; i < 12; i++) {
      const answer = await settled(changePassword({ userId: user.id, password: PASSWORD }));
      expect(answer.error).toBe("errors.verificationRequired");
    }
  });
});

describe("other codes a browser hands in", () => {
  test("the code of a staff passkey link", async () => {
    const user = account("staff", STAFF);
    const attempt = () => settled(registerPasskeyLink({ userId: user.id, codeId: "1", code: "WRONG" }));
    for (let i = 0; i < 10; i++) expect((await attempt()).error).not.toBe("tooManyCodeAttempts");
    const before = world.zitadel.calls.length;
    expect(await attempt()).toEqual({ error: "tooManyCodeAttempts" });
    expect(world.zitadel.calls.length).toBe(before);
  });

  test("the code a device shows", async () => {
    const attempt = () => settled(getDeviceAuthorizationRequest("BCDF-GHJK"));
    for (let i = 0; i < 100; i++) expect((await attempt()).error).not.toBe("tooManyCodeAttempts");
    expect((await attempt()).error).toBe("tooManyCodeAttempts");
  });
});

describe("asking for a password reset mail", () => {
  const ask = (loginName: string) => settled(resetPassword({ loginName, organization: CUSTOMERS }));
  /** no organisation in the address of the page: everybody is searched */
  const askAnywhere = (loginName: string) => settled(resetPassword({ loginName }));
  const TOO_MANY = { error: "tooManyCodeRequests" };

  test("one mail per account and minute, so the code in the mail before stays good", async () => {
    vi.useFakeTimers({ now: Date.now(), toFake: ["Date"] });
    const user = account();
    await ask(user.email);
    const code = user.resetCode;
    expect(await ask(user.email)).toEqual(TOO_MANY);
    expect(await ask(` ${user.email.toUpperCase()} `)).toEqual(TOO_MANY);
    expect(user.resetCode).toBe(code);
    expect(world.zitadel.mails).toHaveLength(1);
    vi.advanceTimersByTime(60_000);
    expect(await ask(user.email)).toEqual({});
    expect(world.zitadel.mails).toHaveLength(2);
  });

  test("what the browser says about the organisation gives a name no second turn", async () => {
    for (const name of [account().email, "nobody@example.test"]) {
      resetLimiters();
      expect(await askAnywhere(name)).toEqual({});
      for (const defaultOrganization of ["made-up-1", "made-up-2", CUSTOMERS]) {
        expect(await settled(resetPassword({ loginName: name, defaultOrganization }))).toEqual(TOO_MANY);
      }
      expect(await ask(name)).toEqual(TOO_MANY);
    }
  });

  test("another client or another way to name the account sends no second mail either", async () => {
    const user = world.zitadel.addUser({
      username: "old-name@example.test",
      email: "customer@example.test",
      verified: true,
      org: CUSTOMERS,
    });
    await ask(user.email);
    from("203.0.113.2");
    expect(await ask(user.email)).toEqual(TOO_MANY);
    // the account this browser is signing in to is found by its login name, whoever has that address
    world.sessions.push(world.zitadel.addSession(user.id).id);
    expect(await ask(user.username)).toEqual({});
    expect(world.zitadel.mails).toHaveLength(1);
  });

  test("an account and a name nobody has get the same answers, below and above the limits", async () => {
    const user = account();
    const answers = async (name: string) => {
      resetLimiters();
      const scoped = [await ask(name), await ask(name)];
      resetLimiters();
      return [...scoped, await askAnywhere(name), await askAnywhere(name)];
    };
    const real = await answers(user.email);
    expect(real[0]).toEqual({});
    expect(await answers("nobody@example.test")).toEqual(real);
  });

  test("an account Zitadel sends no reset mail for looks like a name nobody has", async () => {
    const user = account();
    const service = world.zitadel.service();
    vi.spyOn(world.zitadel, "service").mockReturnValue(
      new Proxy(service as any, {
        get: (target, method) =>
          method === "passwordReset"
            ? async () => {
                throw new ConnectError("not initialised", Code.FailedPrecondition);
              }
            : target[method],
      }),
    );
    expect(await ask(user.email)).toEqual({});
  });

  test("the client's budget for mails is the one for codes, and a refused request looks nobody up", async () => {
    while (limiters.otpSendPerIp.hit("ip:203.0.113.1").allowed);
    const user = account();
    expect(await ask(user.email)).toEqual(TOO_MANY);
    expect(await ask("nobody@example.test")).toEqual(TOO_MANY);
    expect(world.zitadel.calls).toEqual([]);
    expect(world.zitadel.mails).toHaveLength(0);
  });
});
