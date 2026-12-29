// A small in-memory Zitadel for tests that have to look at the account afterwards ("does the old password still
// work?") instead of at the calls that were made. It answers at the level of the API clients, so the wrappers in
// lib/server/zitadel.ts run for real. Only what the verification and Google flows use exists; anything else throws.
import { Code, ConnectError } from "@connectrpc/connect";
import { AuthFactorState } from "@zitadel/proto/zitadel/user/v2/user_pb";
import { AuthenticationMethodType as M } from "@zitadel/proto/zitadel/user/v2/user_service_pb";

export const CUSTOMERS = "customers-id";
export const STAFF = "internal-id";
export const GOOGLE = "google-idp";

const now = () => Date.now();
const ts = (ms: number) => ({ seconds: BigInt(Math.floor(ms / 1000)), nanos: (ms % 1000) * 1_000_000 });
const links = (list: any[] = []) => list.map(({ idpId, userId, userName }) => ({ idpId, userId, userName }));
const notFound = () => new ConnectError("not found", Code.NotFound);

export type FakeUser = {
  id: string;
  org: string;
  /** the login name; Zitadel allows each only once, addresses as often as people like */
  username: string;
  email: string;
  verified: boolean;
  password?: string;
  passwordChanged?: number;
  passwordChangeRequired?: boolean;
  passkeys: string[];
  u2f: { id: string; ready: boolean }[];
  totp: boolean;
  recoveryCodes: boolean;
  otpSms: boolean;
  otpEmail: boolean;
  idpLinks: { idpId: string; userId: string; userName: string }[];
  phone?: { phone: string; isVerified: boolean };
  metadata: Record<string, string>;
  /** codes that wait to be redeemed, one per kind; only the first belongs to the address */
  code?: string;
  resetCode?: string;
  inviteCode?: string;
  inviteFailures?: number;
  /** a passkey link keeps its own code, however many there are */
  passkeyCodes: { id: string; code: string }[];
  /** registrations that were started but not finished; no API lists them */
  startedPasskeys: string[];
  state: number;
  /** what Zitadel records about the user, oldest first; the sequence is the position, starting at 1 */
  events: { type: string; editor: string }[];
};

/** who redeems codes and writes metadata */
export const LOGIN = "login-client";
export const OPERATOR = "console-operator";

export type FakeSession = {
  id: string;
  token: string;
  userId: string;
  factors: Partial<Record<"password" | "webAuthN" | "intent" | "totp" | "otpSms" | "otpEmail", number>>;
};

export class FakeZitadel {
  users = new Map<string, FakeUser>();
  sessions = new Map<string, FakeSession>();
  intents = new Map<string, any>();
  mails: { userId: string; code: string }[] = [];
  /** method name → error to throw, once per entry */
  fail: Record<string, number> = {};
  /** runs before a method answers; lets a test act in between, the way a second browser would */
  onCall?: (method: string) => void;
  calls: string[] = [];
  idp = { id: GOOGLE, name: "Google", type: 10, config: { options: {} as Record<string, unknown> } };
  private seq = 0;

  addUser(user: Partial<FakeUser> & { email: string }): FakeUser {
    const id = user.id ?? `u${++this.seq}`;
    const full: FakeUser = {
      id,
      org: CUSTOMERS,
      username: user.email,
      verified: false,
      passkeys: [],
      u2f: [],
      totp: false,
      recoveryCodes: false,
      otpSms: false,
      otpEmail: false,
      idpLinks: [],
      metadata: {},
      passkeyCodes: [],
      startedPasskeys: [],
      state: 1,
      events: [
        { type: "user.human.added", editor: LOGIN },
        ...(user.verified ? [{ type: "user.human.email.verified", editor: OPERATOR }] : []),
      ],
      ...user,
    };
    if (full.password && !full.passwordChanged) full.passwordChanged = now() - 60_000;
    this.users.set(id, full);
    return full;
  }

  private addUnique(user: Partial<FakeUser> & { email: string }): FakeUser {
    const name = (user.username ?? user.email).toLowerCase();
    if (Array.from(this.users.values()).some((u) => u.username.toLowerCase() === name)) {
      throw new ConnectError("User already exists", Code.AlreadyExists);
    }
    return this.addUser(user);
  }

  addSession(userId: string, factors: FakeSession["factors"] = {}): FakeSession {
    const id = `s${++this.seq}`;
    const session = { id, token: `t-${id}`, userId, factors };
    this.sessions.set(id, session);
    return session;
  }

  /** Somebody changes the address: the operator in Console, or the user with their own token (`by` = the user's id). */
  changeEmail(u: FakeUser, email: string, by: string) {
    u.email = email;
    u.verified = false;
    u.code = "NEW-ADDRESS";
    u.events.push({ type: "user.human.email.changed", editor: by }, { type: "user.human.email.code.added", editor: by });
  }

  /** the REST call for a user's history; the page limit is the one of Zitadel's v1 APIs */
  fetch = async (url: string | URL, init?: { headers?: Record<string, string>; body?: string }): Promise<Response> => {
    this.calls.push("history");
    const id = /\/management\/v1\/users\/([^/]+)\/changes\/_search$/.exec(String(url))?.[1];
    if (!id) throw new Error(`the fake Zitadel has no ${url}`);
    if (this.fail.history > 0) {
      this.fail.history--;
      return new Response("{}", { status: 503 });
    }
    const user = this.user(id);
    if (init?.headers?.["x-zitadel-orgid"] !== user.org) return new Response("{}", { status: 403 });
    const { limit = 1000, sequence = "0", asc = false } = JSON.parse(init.body ?? "{}").query ?? {};
    if (limit > 1000) return new Response("{}", { status: 400 });
    const found = user.events
      .map((e, i) => ({ sequence: `${i + 1}`, editorId: e.editor, eventType: { key: `EventTypes.${e.type}` } }))
      .filter((e) => Number(e.sequence) > Number(sequence));
    return Response.json({ result: (asc ? found : found.reverse()).slice(0, limit) });
  };

  methods(u: FakeUser): M[] {
    const out: M[] = [];
    if (u.password) out.push(M.PASSWORD);
    if (u.passkeys.length) out.push(M.PASSKEY);
    if (u.idpLinks.length) out.push(M.IDP);
    if (u.totp) out.push(M.TOTP);
    if (u.u2f.some((k) => k.ready)) out.push(M.U2F);
    if (u.otpSms) out.push(M.OTP_SMS);
    if (u.otpEmail) out.push(M.OTP_EMAIL);
    if (u.recoveryCodes) out.push(M.RECOVERY_CODE);
    return out;
  }

  private user(id: string): FakeUser {
    const user = this.users.get(id);
    if (!user) throw notFound();
    return user;
  }

  private userPb(u: FakeUser) {
    return {
      userId: u.id,
      state: u.state,
      preferredLoginName: u.username,
      loginNames: [u.username],
      details: { resourceOwner: u.org, sequence: BigInt(u.events.length) },
      type: {
        case: "human" as const,
        value: {
          email: { email: u.email, isVerified: u.verified },
          phone: u.phone,
          passwordChanged: u.passwordChanged ? ts(u.passwordChanged) : undefined,
          passwordChangeRequired: !!u.passwordChangeRequired,
        },
      },
    };
  }

  sessionPb(s: FakeSession) {
    const u = this.user(s.userId);
    const at = (ms: number | undefined) => (ms === undefined ? undefined : { verifiedAt: ts(ms) });
    return {
      id: s.id,
      creationDate: ts(now()),
      changeDate: ts(now()),
      factors: {
        user: { id: u.id, loginName: u.username, organizationId: u.org, verifiedAt: ts(now()) },
        password: at(s.factors.password),
        webAuthN: s.factors.webAuthN === undefined ? undefined : { ...at(s.factors.webAuthN), userVerified: true },
        intent: at(s.factors.intent),
        totp: at(s.factors.totp),
        otpSms: at(s.factors.otpSms),
        otpEmail: at(s.factors.otpEmail),
      },
    };
  }

  private newCode(u: FakeUser, kind: "code" | "resetCode" | "inviteCode" = "code"): string {
    return (u[kind] = `CODE${++this.seq}`);
  }

  /** the codes a holder can ask for with the token of their own session, answered to them instead of mailed */
  ownCodes(u: FakeUser) {
    const link = { id: `link${++this.seq}`, code: `CODE${this.seq}` };
    u.passkeyCodes.push(link);
    const initialised = !!u.password || u.passkeys.length > 0 || u.idpLinks.length > 0;
    u.inviteFailures = 0;
    if (!initialised) u.events.push({ type: "user.human.invite.code.added", editor: u.id });
    return {
      reset: this.newCode(u, "resetCode"),
      invite: initialised ? undefined : this.newCode(u, "inviteCode"),
      passkeyLink: link,
    };
  }

  private verified(u: FakeUser) {
    u.code = undefined;
    u.inviteCode = undefined;
    u.verified = true;
    u.events.push({ type: "user.human.email.verified", editor: LOGIN });
    return {};
  }

  private redeem(id: string, code: string) {
    const u = this.user(id);
    if (!u.code || u.code !== code) throw new ConnectError("invalid code", Code.InvalidArgument);
    return this.verified(u);
  }

  private api: Record<string, (req: any) => any> = {
    // users
    getUserByID: ({ userId }) => ({
      user: this.userPb(this.user(userId)),
      details: { resourceOwner: this.user(userId).org },
    }),
    listUsers: ({ queries, query }) => {
      const same = (a: string | undefined, b: string) => a?.toLowerCase() === b.toLowerCase();
      const matches = (u: FakeUser, { query: q }: any): boolean => {
        switch (q.case) {
          case "loginNameQuery":
            return same(u.username, q.value.loginName);
          case "userNameQuery":
            return same(u.username, q.value.userName);
          case "emailQuery":
            return same(u.email, q.value.emailAddress);
          case "phoneQuery":
            return u.phone?.phone === q.value.number;
          case "organizationIdQuery":
            return u.org === q.value.organizationId;
          case "orQuery":
            return q.value.queries.some((inner: any) => matches(u, inner));
          default:
            throw new Error(`the fake Zitadel has no ${q.case}`);
        }
      };
      const found = Array.from(this.users.values()).filter((u) => queries.every((q: any) => matches(u, q)));
      return {
        details: { totalResult: BigInt(found.length) },
        result: found.slice(0, query?.limit || 100).map((u) => this.userPb(u)),
      };
    },
    passwordReset: ({ userId, medium }) => {
      const code = this.newCode(this.user(userId), "resetCode");
      if (medium?.case === "returnCode") return { verificationCode: code };
      this.mails.push({ userId, code });
      return {};
    },
    addHumanUser: (req) => ({
      userId: this.addUnique({
        email: req.email.email,
        org: req.organization?.org?.value ?? CUSTOMERS,
        verified: req.email.verification?.case === "isVerified" && req.email.verification.value,
        password: req.passwordType?.case === "password" ? req.passwordType.value.password : undefined,
        idpLinks: links(req.idpLinks),
      }).id,
    }),
    createUser: (req) => {
      const human = req.userType.value;
      return {
        id: this.addUnique({
          username: req.username || human.email.email,
          email: human.email.email,
          org: req.organizationId,
          verified: human.email.verification?.case === "isVerified" && human.email.verification.value,
          idpLinks: links(human.idpLinks),
        }).id,
      };
    },
    listAuthenticationMethodTypes: ({ userId }) => ({ authMethodTypes: this.methods(this.user(userId)) }),
    sendEmailCode: ({ userId, verification }) => {
      const code = this.newCode(this.user(userId));
      if (verification?.case === "returnCode") return { verificationCode: code };
      this.mails.push({ userId, code });
      return {};
    },
    // unlike sendEmailCode it refuses when no code is waiting, as on an account that was just created
    resendEmailCode: ({ userId, verification }) => {
      if (!this.user(userId).code) throw new ConnectError("Code is empty (EMAIL-5w5ilin4yt)", Code.FailedPrecondition);
      const code = this.newCode(this.user(userId));
      if (verification?.case === "returnCode") return { verificationCode: code };
      this.mails.push({ userId, code });
      return {};
    },
    createInviteCode: ({ userId }) => {
      const u = this.user(userId);
      if (u.password || u.passkeys.length || u.idpLinks.length) {
        throw new ConnectError("User is already initialized (COMMAND-EF34g)", Code.FailedPrecondition);
      }
      u.inviteFailures = 0;
      u.events.push({ type: "user.human.invite.code.added", editor: LOGIN });
      this.mails.push({ userId, code: this.newCode(u, "inviteCode") });
      return {};
    },
    verifyEmail: ({ userId, verificationCode }) => this.redeem(userId, verificationCode),
    // the third wrong attempt voids the code
    verifyInviteCode: ({ userId, verificationCode }) => {
      const u = this.user(userId);
      if (u.inviteCode && u.inviteCode === verificationCode) return this.verified(u);
      u.inviteFailures = (u.inviteFailures ?? 0) + 1;
      if (u.inviteFailures >= 3) u.inviteCode = undefined;
      throw new ConnectError("Code is invalid (COMMAND-Wgn4q)", Code.InvalidArgument);
    },
    setPassword: ({ userId, newPassword, verification }) => {
      const u = this.user(userId);
      if (verification?.case === "verificationCode" && (!u.resetCode || u.resetCode !== verification.value)) {
        throw new ConnectError("Code is invalid (CODE-woT0xc)", Code.InvalidArgument);
      }
      u.resetCode = undefined;
      u.password = newPassword.password;
      u.passwordChanged = now();
      u.passwordChangeRequired = !!newPassword.changeRequired;
      return { details: { changeDate: ts(u.passwordChanged) } };
    },
    addOTPEmail: ({ userId }) => {
      this.user(userId).otpEmail = true;
      return {};
    },
    addIDPLink: ({ userId, idpLink }) => {
      for (const u of Array.from(this.users.values())) {
        if (u.idpLinks.some((l) => l.idpId === idpLink.idpId && l.userId === idpLink.userId)) {
          throw new ConnectError("already linked", Code.AlreadyExists);
        }
      }
      this.user(userId).idpLinks.push({ ...idpLink });
      return {};
    },
    listIDPLinks: ({ userId }) => ({ result: this.user(userId).idpLinks.map((l) => ({ ...l })) }),
    removeIDPLink: ({ userId, idpId, linkedUserId }) => {
      const u = this.user(userId);
      const left = u.idpLinks.filter((l) => !(l.idpId === idpId && l.userId === linkedUserId));
      if (left.length === u.idpLinks.length) throw notFound();
      u.idpLinks = left;
      return {};
    },
    listPasskeys: ({ userId }) => ({ result: this.user(userId).passkeys.map((id) => ({ id })) }),
    registerPasskey: ({ userId, code }) => {
      const u = this.user(userId);
      if (code) {
        const at = u.passkeyCodes.findIndex((c) => c.id === code.id && c.code === code.code);
        if (at < 0) throw new ConnectError("Code is invalid", Code.InvalidArgument);
        u.passkeyCodes.splice(at, 1);
      }
      const passkeyId = `pk${++this.seq}`;
      u.startedPasskeys.push(passkeyId);
      return { passkeyId };
    },
    // Zitadel finishes a started registration, whoever asks
    verifyPasskeyRegistration: ({ userId, passkeyId }) => {
      const u = this.user(userId);
      if (!u.startedPasskeys.includes(passkeyId)) throw notFound();
      u.startedPasskeys = u.startedPasskeys.filter((id) => id !== passkeyId);
      u.passkeys.push(passkeyId);
      return {};
    },
    removePasskey: ({ userId, passkeyId }) => {
      const u = this.user(userId);
      if (!u.passkeys.includes(passkeyId)) throw notFound();
      u.passkeys = u.passkeys.filter((id) => id !== passkeyId);
      return {};
    },
    listAuthenticationFactors: ({ userId, states }) => ({
      result: this.user(userId)
        .u2f.filter((k) => (states?.length ? states : [AuthFactorState.READY]).includes(k.ready ? 2 : 1))
        .map((k) => ({ state: k.ready ? 2 : 1, type: { case: "u2f", value: { id: k.id } } })),
    }),
    removeU2F: ({ userId, u2fId }) => {
      const u = this.user(userId);
      u.u2f = u.u2f.filter((k) => k.id !== u2fId);
      return {};
    },
    removeTOTP: ({ userId }) => {
      const u = this.user(userId);
      if (!u.totp) throw notFound();
      u.totp = false;
      return {};
    },
    removeOTPSMS: ({ userId }) => {
      const u = this.user(userId);
      if (!u.otpSms) throw notFound();
      u.otpSms = false;
      return {};
    },
    removeRecoveryCodes: ({ userId }) => {
      this.user(userId).recoveryCodes = false;
      return {};
    },
    removePhone: ({ userId }) => {
      const u = this.user(userId);
      if (!u.phone) throw notFound();
      u.phone = undefined;
      return {};
    },
    setUserMetadata: ({ userId, metadata }) => {
      for (const { key, value } of metadata) this.user(userId).metadata[key] = new TextDecoder().decode(value);
      this.user(userId).events.push({ type: "user.metadata.set", editor: LOGIN });
      return {};
    },
    deleteUserMetadata: ({ userId, keys }) => {
      for (const key of keys) delete this.user(userId).metadata[key];
      return {};
    },
    listUserMetadata: ({ userId }) => ({
      metadata: Object.entries(this.user(userId).metadata).map(([key, value]) => ({
        key,
        value: new TextEncoder().encode(value),
      })),
    }),
    updateUser: ({ userId, userType }) => {
      const u = this.user(userId);
      const { email, phone } = userType?.value ?? {};
      if (email?.email) {
        u.email = email.email;
        u.verified = email.verification?.case === "isVerified" && email.verification.value;
        u.events.push({ type: "user.human.email.changed", editor: LOGIN });
        if (u.verified) u.events.push({ type: "user.human.email.verified", editor: LOGIN });
      }
      if (phone?.phone) u.phone = { phone: phone.phone, isVerified: phone.verification?.case === "isVerified" };
      return {};
    },
    // identity provider
    retrieveIdentityProviderIntent: ({ idpIntentId }) => {
      const intent = this.intents.get(idpIntentId);
      if (!intent) throw notFound();
      return intent;
    },
    getIDPByID: () => ({ idp: this.idp }),
    // sessions
    // newest first, at most 100 unless the request asks for more (the server refuses more than 1000)
    listSessions: ({ queries, query }) => {
      const asked = (name: string) => queries.find((q: any) => q.query.case === name)?.query.value;
      const userId = asked("userIdQuery")?.id;
      const ids: string[] | undefined = asked("idsQuery")?.ids;
      const limit = query?.limit || 100;
      if (limit > 1000) throw new ConnectError("limit too high", Code.InvalidArgument);
      const all = Array.from(this.sessions.values())
        .filter((s) => s.userId === userId && (!ids || ids.includes(s.id)))
        .reverse();
      const offset = Number(query?.offset ?? 0);
      return {
        details: { totalResult: BigInt(all.length) },
        sessions: all.slice(offset, offset + limit).map((s) => this.sessionPb(s)),
      };
    },
    getSession: ({ sessionId, sessionToken }) => {
      const s = this.sessions.get(sessionId);
      if (!s || s.token !== sessionToken) throw notFound();
      return { session: this.sessionPb(s) };
    },
    deleteSession: ({ sessionId }) => {
      this.sessions.delete(sessionId);
      return {};
    },
    // settings
    getLoginSettings: ({ ctx }) => {
      const org = ctx?.resourceOwner?.value;
      return {
        settings: {
          allowRegister: org === CUSTOMERS,
          allowExternalIdp: org === CUSTOMERS,
          allowLocalAuthentication: true,
          allowUsernamePassword: true,
          secondFactors: [],
          multiFactors: [],
        },
      };
    },
    getActiveIdentityProviders: () => ({ identityProviders: [{ id: GOOGLE, name: "Google" }] }),
    getPasswordComplexitySettings: () => ({
      settings: { minLength: BigInt(10), requiresSymbol: true, requiresNumber: true },
    }),
    getSecuritySettings: () => ({ settings: {} }),
    listOrganizations: ({ queries }) => {
      const name = queries[0].query.value.name;
      return { result: name === "AZDIGI Customers" ? [{ id: CUSTOMERS }] : [] };
    },
  };

  /** Stand-in for createServiceForHost: every service answers from the same state. */
  service() {
    return new Proxy(
      {},
      {
        get: (_t, method: string) => {
          if (method === "then") return undefined;
          return async (req: any) => {
            this.calls.push(method);
            this.onCall?.(method);
            if (this.fail[method] > 0) {
              this.fail[method]--;
              throw new ConnectError(`${method} failed`, Code.Unavailable);
            }
            if (!this.api[method]) throw new Error(`the fake Zitadel has no ${method}`);
            return this.api[method](req);
          };
        },
      },
    );
  }

  /** What an outsider who set the account up can still sign in with. */
  usableBy(userId: string, attackerPassword: string) {
    const u = this.user(userId);
    return {
      password: u.password === attackerPassword,
      passkeys: u.passkeys,
      securityKeys: u.u2f.map((k) => k.id),
      totp: u.totp,
      recoveryCodes: u.recoveryCodes,
      smsCode: u.otpSms,
      phone: u.phone?.phone,
      idpLinks: u.idpLinks.map((l) => l.userId),
      sessions: Array.from(this.sessions.values())
        .filter((s) => s.userId === userId)
        .map((s) => s.id),
    };
  }
}

export const NOTHING = {
  password: false,
  passkeys: [],
  securityKeys: [],
  totp: false,
  recoveryCodes: false,
  smsCode: false,
  phone: undefined,
  idpLinks: [],
  sessions: [],
};
