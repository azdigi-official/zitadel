// Customers can change their own login name and address (Zitadel lets them), a login name may look like somebody
// else's address, and the same address may be on several accounts. Whatever a stranger does with that, the owner of an
// address who types it, registers with it or comes from Google has to end up at the owner's account.
import { processIDPCallback } from "@/lib/actions/idp-intent";
import { sendLoginname } from "@/lib/actions/loginname";
import { resetPassword } from "@/lib/actions/password";
import { registerUser } from "@/lib/actions/register";
import { updateOrCreateSession } from "@/lib/actions/session";
import { resetLimiters } from "@/lib/azdigi/rate-limit";
import { otherBrowser, resetWorld, world } from "@/lib/azdigi/testing/browser";
import { CUSTOMERS, GOOGLE, OPERATOR, STAFF } from "@/lib/azdigi/testing/fake-zitadel";
import { getOrSetBindingId } from "@/lib/server/fingerprint";
import { createIdpFlowProof } from "@/lib/server/idp-flow-proof";
import { searchUsers } from "@/lib/server/zitadel";
import { AutoLinkingOption } from "@zitadel/proto/zitadel/idp/v2/idp_pb";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

vi.mock("@/lib/server/service", () => ({ createServiceForHost: vi.fn(async () => world.zitadel.service()) }));
vi.mock("@/lib/server/service-url", () => ({ getServiceConfig: () => ({ serviceConfig: { baseUrl: "http://api" } }) }));
vi.mock("@/lib/server/host", () => ({
  getPublicHost: vi.fn(() => "login.example.test"),
  getPublicHostWithProtocol: vi.fn(async () => "https://login.example.test"),
}));
vi.mock("next/headers", async () => (await import("@/lib/azdigi/testing/browser")).headersMock());
vi.mock("@/lib/server/cookies", async () => (await import("@/lib/azdigi/testing/browser")).cookiesMock());
vi.mock("@/lib/server/session-cookie", async () => (await import("@/lib/azdigi/testing/browser")).sessionCookieMock());
vi.mock("next-intl/server", () => ({ getTranslations: vi.fn(async () => (key: string) => key) }));
vi.mock("@/lib/actions/flow", () => ({ completeFlowOrGetUrl: vi.fn(async () => ({ redirect: "/signedin" })) }));

const ADDRESS = "owner@gmail.com";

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

const add = (user: Parameters<typeof world.zitadel.addUser>[0]) => world.zitadel.addUser(user);
/** the owner's account: the login name is the address they registered with, the address was changed since */
const owner = (extra = {}) =>
  add({ username: "owner-before@gmail.com", email: ADDRESS, verified: true, otpEmail: true, ...extra });
const search = async (searchValue: string, organizationId?: string, loginSettings: any = {}) => {
  const res = (await searchUsers({
    serviceConfig: { baseUrl: "http://api" },
    searchValue,
    organizationId,
    loginSettings,
  })) as any;
  return res.error ?? (res.result as { userId: string }[]).map((u) => u.userId);
};

describe("typing an address", () => {
  test("a stranger took it as their login name: the owner's account is found", async () => {
    add({ username: ADDRESS, email: "stranger@gmail.com", verified: true });
    const mine = owner();
    expect(await search(ADDRESS)).toEqual([mine.id]);
    expect(await search("Owner@Gmail.com", CUSTOMERS)).toEqual([mine.id]);
  });

  test("a stranger took it as their login name and the owner has no account: nobody is found", async () => {
    add({ username: ADDRESS, email: "stranger@gmail.com", verified: true });
    expect(await search(ADDRESS)).toEqual([]);
  });

  test("a stranger moved their account onto it, unverified: the verified account is found", async () => {
    add({ username: "stranger@gmail.com", email: ADDRESS });
    const mine = owner();
    expect(await search(ADDRESS)).toEqual([mine.id]);
    // more strangers than one request returns
    for (let i = 0; i < 5; i++) add({ username: `stranger${i}@gmail.com`, email: "Owner@gmail.com" });
    expect(await search(ADDRESS)).toEqual([mine.id]);
  });

  test("a stranger took both the login name and the address, unverified: the verified account is found", async () => {
    add({ username: ADDRESS, email: ADDRESS });
    const mine = owner();
    expect(await search(ADDRESS)).toEqual([mine.id]);
  });

  test("the login name and the address belong together: found alone, and among others once it is verified", async () => {
    const mine = add({ email: ADDRESS });
    expect(await search(ADDRESS)).toEqual([mine.id]);
    add({ username: "stranger@gmail.com", email: ADDRESS });
    expect(await search(ADDRESS)).toBe("errors.multipleUsersFound");
    mine.verified = true;
    expect(await search(ADDRESS)).toEqual([mine.id]);
  });

  test("no account, or more than one, has it verified: the error stays", async () => {
    add({ username: "a@gmail.com", email: ADDRESS });
    add({ username: "b@gmail.com", email: ADDRESS });
    expect(await search(ADDRESS)).toBe("errors.multipleUsersFound");
    owner();
    owner({ username: "c@gmail.com" });
    expect(await search(ADDRESS)).toBe("errors.multipleUsersFound");
  });

  test("a verified address does not decide between two accounts with the same phone number", async () => {
    const phone = { phone: "+84900000000", isVerified: true };
    add({ username: "a@gmail.com", email: "a@gmail.com", phone });
    add({ username: "b@gmail.com", email: "b@gmail.com", phone, verified: true });
    expect(await search(phone.phone)).toBe("errors.multipleUsersFound");
  });

  test("staff and login names that are no address are found as before", async () => {
    const staff = add({ username: "staff@azdigi.com", email: "new-staff@azdigi.com", verified: true, org: STAFF });
    expect(await search("staff@azdigi.com")).toEqual([staff.id]);
    const named = add({ username: "legacy-name", email: ADDRESS, verified: true });
    expect(await search("legacy-name")).toEqual([named.id]);
  });

  test("where signing in with an address is off, the login name stays the only way", async () => {
    const user = add({ username: ADDRESS, email: "other@gmail.com", verified: true });
    expect(await search(ADDRESS, CUSTOMERS, { disableLoginWithEmail: true, disableLoginWithPhone: true })).toEqual([
      user.id,
    ]);
  });
});

// An operator gives a customer in use a new address, which is unverified until the customer enters its code. Anybody can
// register with that address meanwhile, or move an account onto it.
describe("an address nobody has verified yet", () => {
  const MOVED = "moved@gmail.com";
  /** in use, verified before, moved to the new address by an operator */
  const customer = () => {
    const user = add({ username: "before@gmail.com", email: "before@gmail.com", verified: true, otpEmail: true });
    world.zitadel.changeEmail(user, MOVED, OPERATOR);
    return user;
  };
  /** moved their own verified account onto the address, and may have taken it as the login name, too */
  const mover = (username = "stranger@gmail.com") => {
    const user = add({ username, email: "stranger@gmail.com", verified: true });
    world.zitadel.changeEmail(user, MOVED, user.id);
    return user;
  };
  const register = async () => {
    await registerUser({ email: MOVED, firstName: "A", lastName: "Stranger", organization: "", method: "otp" });
    otherBrowser();
    return Array.from(world.zitadel.users.values()).at(-1)!;
  };

  test("a stranger registers with it: the customer's account is found, by code and by reset mail", async () => {
    const mine = customer();
    const other = await register();
    expect(other).toMatchObject({ username: MOVED, verified: false });
    expect(await search(MOVED)).toEqual([mine.id]);
    world.zitadel.mails.length = 0;
    const res = (await sendLoginname({ loginName: MOVED, organization: CUSTOMERS })) as { redirect: string };
    expect(new URLSearchParams(res.redirect.split("?")[1]).get("loginName")).toBe(mine.username);
    await resetPassword({ loginName: MOVED, organization: CUSTOMERS });
    expect(mine.resetCode).toBeTruthy();
    expect(other.resetCode).toBeUndefined();
  });

  test("a stranger takes it as address and login name: the customer's account is found", async () => {
    const mine = customer();
    mover(MOVED);
    mover();
    expect(await search(MOVED)).toEqual([mine.id]);
  });

  test("two customers were given the same address, or nobody was: nobody is preferred", async () => {
    customer();
    add({ username: "second@gmail.com", email: "second@gmail.com", verified: true });
    world.zitadel.changeEmail(Array.from(world.zitadel.users.values()).at(-1)!, MOVED, OPERATOR);
    expect(await search(MOVED)).toBe("errors.multipleUsersFound");
    resetWorld();
    add({ email: MOVED });
    mover();
    expect(await search(MOVED)).toBe("errors.multipleUsersFound");
  });

  test("the history cannot be read, or too many accounts have the address: nobody is preferred", async () => {
    customer();
    mover();
    world.zitadel.fail.history = 1000;
    expect(await search(MOVED)).toBe("errors.multipleUsersFound");
    world.zitadel.fail = {};
    for (let i = 0; i < 30; i++) add({ username: `copy${i}@gmail.com`, email: MOVED });
    world.zitadel.calls.length = 0;
    expect(await search(MOVED)).toBe("errors.multipleUsersFound");
    expect(world.zitadel.calls.filter((c) => c === "history")).toEqual([]);
  });
});

describe("the owner's way in while a stranger holds the login name", () => {
  beforeEach(() => add({ id: "stranger", username: ADDRESS, email: "stranger@gmail.com", verified: true, otpEmail: true }));

  test("sign-in continues with the owner's account", async () => {
    const mine = owner();
    const res = (await sendLoginname({ loginName: ADDRESS, organization: CUSTOMERS })) as { redirect: string };
    expect(res.redirect).toMatch(/^\/otp\/email\?/);
    expect(new URLSearchParams(res.redirect.split("?")[1]).get("loginName")).toBe(mine.username);
  });

  test("without an account of their own the answer is the one for an unknown address", async () => {
    const res = await sendLoginname({ loginName: ADDRESS, organization: CUSTOMERS });
    const unknown = await sendLoginname({ loginName: "nobody@gmail.com", organization: CUSTOMERS });
    expect(JSON.stringify(res)).toBe(JSON.stringify(unknown).replaceAll("nobody", "owner"));
  });

  test("the reset mail goes to the owner, and to nobody when the owner has no account", async () => {
    await resetPassword({ loginName: ADDRESS, organization: CUSTOMERS });
    expect(world.zitadel.mails).toEqual([]);
    const mine = owner();
    resetLimiters(); // a minute later
    await resetPassword({ loginName: ADDRESS, organization: CUSTOMERS });
    expect(world.zitadel.mails.map((m) => m.userId)).toEqual([mine.id]);
  });
});

test("the code page, opened for a login name that is somebody else's address, sends the stranger nothing", async () => {
  add({ id: "stranger", username: ADDRESS, email: "stranger@gmail.com", verified: true, otpEmail: true });
  const ask = (loginName: string) =>
    updateOrCreateSession({ loginName, organization: CUSTOMERS, challenges: { otpEmail: {} } as any });
  expect(await ask(ADDRESS)).toEqual(await ask("nobody@gmail.com"));
  expect(Array.from(world.zitadel.sessions.values())).toEqual([]);
});

test("forgotten password after the login name step: the pages now name the account by its old address", async () => {
  const mine = owner();
  const res = (await sendLoginname({ loginName: ADDRESS, organization: CUSTOMERS })) as { redirect: string };
  const loginName = new URLSearchParams(res.redirect.split("?")[1]).get("loginName")!;
  expect(loginName).not.toBe(ADDRESS);
  await resetPassword({ loginName, organization: CUSTOMERS });
  expect(world.zitadel.mails.map((m) => m.userId)).toEqual([mine.id]);
});

describe("a stranger's unverified copy of the address", () => {
  beforeEach(() => add({ id: "stranger", username: "stranger@gmail.com", email: ADDRESS }));

  const google = async () => {
    world.zitadel.idp.config.options = {
      autoLinking: AutoLinkingOption.EMAIL,
      isAutoCreation: true,
      isLinkingAllowed: true,
    };
    world.zitadel.intents.set("intent-1", {
      userId: "",
      idpInformation: { idpId: GOOGLE, userId: "owner-google", userName: ADDRESS, rawInformation: {} },
      addHumanUser: {
        username: ADDRESS,
        profile: { givenName: "Google", familyName: "Owner" },
        email: { email: ADDRESS, verification: { case: "isVerified", value: true } },
        idpLinks: [{ idpId: GOOGLE, userId: "owner-google", userName: ADDRESS }],
      },
    });
    return processIDPCallback({
      provider: "google",
      id: "intent-1",
      token: "intent-token",
      organization: CUSTOMERS,
      flowFingerprint: createIdpFlowProof(await getOrSetBindingId()),
    });
  };

  test("Google is linked to the verified account", async () => {
    const mine = owner();
    expect(await google()).toEqual({ redirect: "/signedin" });
    expect(mine.idpLinks.map((l) => l.userId)).toEqual(["owner-google"]);
    expect(world.zitadel.users.get("stranger")!.idpLinks).toEqual([]);
  });

  test("several of them do not keep the owner from a first sign-in with Google", async () => {
    add({ id: "stranger-2", username: "stranger2@gmail.com", email: ADDRESS });
    expect(await google()).toEqual({ redirect: "/signedin" });
    const mine = Array.from(world.zitadel.users.values()).at(-1)!;
    expect(mine).toMatchObject({ username: ADDRESS, email: ADDRESS, verified: true });
    expect(mine.idpLinks.map((l) => l.userId)).toEqual(["owner-google"]);
  });

  test("next to the account an operator moved to the address, Google asks for the code", async () => {
    const mine = add({ username: "before@gmail.com", email: "before@gmail.com", verified: true, otpEmail: true });
    world.zitadel.changeEmail(mine, ADDRESS, OPERATOR);
    expect(((await google()) as { redirect: string }).redirect).toMatch(/^\/verify\?/);
    expect(mine.idpLinks).toEqual([]);
    expect(world.zitadel.mails.map((m) => m.userId)).toEqual([mine.id]);
  });

  test("the owner can register with the address", async () => {
    const res = await registerUser({ email: ADDRESS, firstName: "New", lastName: "Owner", organization: "", method: "otp" });
    expect(res).toHaveProperty("redirect");
  });
});

test("no second account for an address that an account has verified; the answer is the one for a taken login name", async () => {
  const command = { firstName: "New", lastName: "Owner", organization: "", method: "otp" as const };
  add({ email: "taken@gmail.com", verified: true });
  owner();
  const taken = await registerUser({ ...command, email: "taken@gmail.com" });
  expect(await registerUser({ ...command, email: "Owner@gmail.com" })).toEqual(taken);
  expect(taken).toEqual({ error: "errors.couldNotCreateUser" });
  expect(world.zitadel.users.size).toBe(2);
});
