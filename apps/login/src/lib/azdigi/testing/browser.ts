// The server side of one browser for tests on the fake Zitadel: its cookies and the sessions it holds.
import { vi } from "vitest";
import { FakeZitadel } from "./fake-zitadel";

export const world = {
  zitadel: new FakeZitadel(),
  cookies: new Map<string, string>(),
  /** session ids of the browser, most recent last */
  sessions: [] as string[],
};

export function resetWorld() {
  world.zitadel = new FakeZitadel();
  world.cookies = new Map();
  world.sessions = [];
}

/** Opens a new browser: same accounts, no cookies. */
export function otherBrowser() {
  world.cookies = new Map();
  world.sessions = [];
}

const cookie = (id: string) => {
  const s = world.zitadel.sessions.get(id);
  const loginName = s && world.zitadel.users.get(s.userId)?.username;
  return {
    id,
    token: s?.token ?? "ended",
    loginName: loginName ?? "",
    organization: undefined,
    creationTs: "",
    expirationTs: "",
    changeTs: "",
  };
};

export const headersMock = () => ({
  headers: vi.fn(async () => new Headers()),
  cookies: vi.fn(async () => ({
    get: (name: string) => (world.cookies.has(name) ? { name, value: world.cookies.get(name) } : undefined),
    set: (c: { name: string; value: string; maxAge?: number }) =>
      c.maxAge === 0 ? world.cookies.delete(c.name) : world.cookies.set(c.name, c.value),
    delete: (name: string) => world.cookies.delete(name),
  })),
});

export const cookiesMock = () => ({
  getAllSessions: vi.fn(async () => world.sessions.map(cookie)),
  getSessionCookieById: vi.fn(async ({ sessionId }: { sessionId: string }) => {
    if (!world.sessions.includes(sessionId)) throw new Error("no such cookie");
    return cookie(sessionId);
  }),
  getSessionCookieByLoginName: vi.fn(async ({ loginName }: { loginName?: string }) =>
    world.sessions
      .map(cookie)
      .reverse()
      .find((c) => c.loginName === loginName),
  ),
});

export const sessionCookieMock = () => {
  const open = (userId: string, factors = {}) => {
    const s = world.zitadel.addSession(userId, factors);
    world.sessions.push(s.id);
    return world.zitadel.sessionPb(s);
  };
  return {
    createSessionAndUpdateCookie: vi.fn(async ({ checks }: any) => {
      const by = checks.user.search;
      const user = Array.from(world.zitadel.users.values()).find(
        (u) => (by.case === "userId" ? u.id : u.username) === by.value,
      );
      return { session: open(user!.id) };
    }),
    createSessionForIdpAndUpdateCookie: vi.fn(async ({ userId, idpIntent }: any) => {
      // An intent that names its user is accepted for that user, without a look at the link (measured on Zitadel
      // 4.20.5). Only for one that names nobody does the external identity have to be linked.
      const named = world.zitadel.intents.get(idpIntent?.idpIntentId)?.userId;
      const linked = !!world.zitadel.users.get(userId)?.idpLinks.length;
      if (named ? named !== userId : !linked) throw new Error("identity not linked");
      return open(userId, { intent: Date.now() });
    }),
  };
};
