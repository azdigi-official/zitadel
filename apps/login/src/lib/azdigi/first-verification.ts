import "server-only";

// AZDIGI: the first time the address of a self-registered account is verified.
//
// Anybody can register an account for an address that is not theirs and set up a password, a passkey, an authenticator
// or a linked Google account on it. When the owner of the address verifies it later, all of that would become a
// working way into the owner's account. So whatever was set up before the first verification is removed with it, and
// every session ends. One exception, decided by the project owner: a password that this very browser has just proven
// stays, because then the person at the mailbox and the person who set the password are the same.
//
// "First" means the first for the person who holds the account. A customer in use whose address an operator changes keeps
// everything; one who moves the account to another address themselves does not (address-history.ts).
//
// The holder of an account can also ask Zitadel for codes that open it later without a session: a password reset code, an
// invite code, a passkey link. Reset and invite codes are voided, after the last session has ended, because a session
// could ask for new ones. A passkey link cannot be voided, so the login accepts none here (lib/actions/passkeys.ts).
//
// Redeeming a code marks the address verified in the same Zitadel command, so the removal can only come after it, and
// it takes many calls. The mark in the user's metadata (verified-address.ts) covers the gap: it is written before the
// code is redeemed and deleted when a full look at the account finds nothing left. As long as it exists the login
// treats the address as not verified (no tokens, no valid session, nothing can be added), and the next code picks the
// removal up again. A crash in between therefore never leaves an account that opens for both.
import { getAllSessions } from "@/lib/server/cookies";
import { createLogger } from "@/lib/server/logger";
import { createServiceForHost } from "@/lib/server/service";
import {
  getPasswordComplexitySettings,
  getUserByID,
  listAuthenticationMethodTypes,
  ServiceConfig,
  setUserMetadata,
} from "@/lib/server/zitadel";
import { Code, ConnectError } from "@connectrpc/connect";
import { timestampMs } from "@zitadel/client";
import { Session } from "@zitadel/proto/zitadel/session/v2/session_pb";
import { SessionService } from "@zitadel/proto/zitadel/session/v2/session_service_pb";
import { AuthFactorState, HumanUser } from "@zitadel/proto/zitadel/user/v2/user_pb";
import { AuthenticationMethodType, AuthFactors, UserService } from "@zitadel/proto/zitadel/user/v2/user_service_pb";
import { randomBytes, randomUUID } from "crypto";
import { holderHasActed, holderIsProven, rememberVerifiedAddress } from "./address-history";
import { isSelfRegistrationOrg } from "./self-registration";
import { CREDENTIAL_CLEANUP_KEY, credentialCleanupMarks, credentialCleanupPending } from "./verified-address";

const logger = createLogger("azdigi-first-verification");

/** Five are needed when nothing gets in between; every late way in costs up to four more. */
const MAX_PASSES = 12;
const PASS_DELAY_MS = 250;
/** Zitadel's lists may lag behind by a moment: a way in that was just added has to be missing twice in a row */
const CLEAN_PASSES = 2;
/** the most Zitadel returns per request */
const PAGE_SIZE = 1000;
/** An account in normal use has a few dozen sessions. Of more than this many nobody can say they were all seen. */
const MAX_SESSION_PAGES = 5;
const PARALLEL = 20;

/**
 * How long ago this browser may have proven the password for it to stay. It covers entering the password, waiting for
 * the mailed code, also a second one, and entering it. Longer would keep somebody else's password when a computer is
 * shared.
 */
const PROVEN_PASSWORD_MAX_AGE_MS = 15 * 60_000;

/** The address is verified but old ways to sign in may be left; the next code continues the removal. */
export class CredentialCleanupError extends Error {
  constructor(cause: unknown) {
    super(`ways to sign in from before the verification could not be removed: ${String(cause)}`);
    this.name = "CredentialCleanupError";
  }
}

export type IdpIdentity = { idpId: string; userId: string };

export type AddressVerification = {
  /** ways to sign in from before the verification were removed; only what is listed in `methods` still works */
  cleaned: boolean;
  /** the methods that are left after a removal */
  methods: AuthenticationMethodType[];
  endedSessions: Set<string>;
};

/**
 * Verifies an address through `redeem` (which must make Zitadel check a code) and, the first time, removes every way
 * to sign in that existed before. Every path that verifies an address must go through here.
 *
 * Throws what `redeem` throws when the code is wrong, and AddressHistoryError when it cannot be told whether something
 * has to be removed (nothing has changed in both cases, the code still works); CredentialCleanupError when the address
 * is verified but the removal is not finished.
 */
export async function verifyAddress({
  serviceConfig,
  userId,
  redeem,
  keepIdpIdentity,
}: {
  serviceConfig: ServiceConfig;
  userId: string;
  redeem: () => Promise<unknown>;
  /** the external identity that proves the mailbox right now; its link is not somebody else's */
  keepIdpIdentity?: IdpIdentity;
}): Promise<AddressVerification> {
  const nothing: AddressVerification = { cleaned: false, methods: [], endedSessions: new Set() };
  const user = (await getUserByID({ serviceConfig, userId })).user;
  const human = user?.type.case === "human" ? user.type.value : undefined;
  if (!user || !human) {
    throw new Error("not a human user");
  }

  const earlierMarks = await credentialCleanupMarks(serviceConfig, userId);
  if (!earlierMarks.length) {
    const selfRegistered =
      !human.email?.isVerified && (await isSelfRegistrationOrg(serviceConfig, user.details?.resourceOwner));
    const wayIn = selfRegistered && (await hasWayIn(serviceConfig, userId, human));
    if (!wayIn || (await holderIsProven(serviceConfig, userId))) {
      if (selfRegistered && !wayIn) {
        // No session can ask for another code. This comes first, so that nothing is left to do after the code is
        // redeemed; redeeming voids an invite code by itself.
        await voidHoldersResetCode(serviceConfig, userId);
      }
      await redeem();
      await rememberVerifiedAddress(serviceConfig, userId);
      return nothing;
    }
  }
  const mark = `${CREDENTIAL_CLEANUP_KEY}.${randomUUID()}`;
  await setUserMetadata({ serviceConfig, userId, key: mark, value: "pending" });

  try {
    await redeem();
  } catch (error) {
    // Anybody can enter a wrong code for any account, so that must not leave a mark. When it is unknown whether Zitadel
    // accepted the code, the mark stays.
    if (isRefusal(error)) {
      await deleteMarks(serviceConfig, userId, [mark]).catch((cause: unknown) =>
        logger.warn("the mark of a refused code could not be deleted", { userId, error: String(cause) }),
      );
    }
    throw error;
  }

  try {
    const result = await removeWaysIn(serviceConfig, userId, keepIdpIdentity);
    await clearMarks(serviceConfig, userId, [...earlierMarks, mark]);
    await rememberVerifiedAddress(serviceConfig, userId);
    logger.info("removed the ways to sign in from before the first verification", {
      userId,
      sessions: result.endedSessions.size,
      left: result.methods,
    });
    return result;
  } catch (error) {
    logger.error("removing the ways to sign in from before the first verification failed", { userId, error: String(error) });
    throw new CredentialCleanupError(error);
  }
}

/** Has the session proven anything beyond knowing the account's name? */
function isAuthenticated(session: Session): boolean {
  const f = session.factors;
  return [f?.password, f?.webAuthN, f?.intent, f?.totp, f?.otpSms, f?.otpEmail, f?.recoveryCode].some(
    (factor) => !!factor?.verifiedAt,
  );
}

/**
 * Every session of the account. `complete` is false when there are too many, or when the list moved while it was read
 * and one may have been skipped: the holder can open and end sessions at any time.
 */
async function sessionsOf(serviceConfig: ServiceConfig, userId: string): Promise<{ all: Session[]; complete: boolean }> {
  const sessionService = await createServiceForHost(SessionService, serviceConfig);
  const seen = new Map<string, Session>();
  const totals = new Set<bigint>();
  for (let page = 0; page < MAX_SESSION_PAGES; page++) {
    const response = await sessionService.listSessions(
      {
        query: { limit: PAGE_SIZE, offset: BigInt(page * PAGE_SIZE) },
        queries: [{ query: { case: "userIdQuery", value: { id: userId } } }],
      },
      {},
    );
    const sessions = response.sessions ?? [];
    sessions.forEach((session) => seen.set(session.id, session));
    totals.add(response.details?.totalResult ?? BigInt(0));
    if (sessions.length < PAGE_SIZE) {
      return {
        all: Array.from(seen.values()),
        complete: page === 0 || (totals.size === 1 && totals.has(BigInt(seen.size))),
      };
    }
  }
  return { all: Array.from(seen.values()), complete: false };
}

/** The account's sessions among those in this browser's cookies, however many others there are. */
async function sessionsHere(serviceConfig: ServiceConfig, userId: string): Promise<Session[]> {
  const ids = (await getAllSessions(true)).map((s) => s.id);
  if (!ids.length) return [];
  const sessionService = await createServiceForHost(SessionService, serviceConfig);
  const response = await sessionService.listSessions(
    {
      query: { limit: PAGE_SIZE },
      queries: [{ query: { case: "userIdQuery", value: { id: userId } } }, { query: { case: "idsQuery", value: { ids } } }],
    },
    {},
  );
  return (response.sessions ?? []).filter((s) => ids.includes(s.id));
}

async function methodsOf(serviceConfig: ServiceConfig, userId: string): Promise<AuthenticationMethodType[]> {
  return (await listAuthenticationMethodTypes({ serviceConfig, userId })).authMethodTypes ?? [];
}

/**
 * A verified phone counts as well: with it, a session that only names the account can turn on codes by SMS. So does
 * a session that signed in with something that is no longer listed, and a list of sessions too long to read.
 */
async function hasWayIn(serviceConfig: ServiceConfig, userId: string, human: HumanUser): Promise<boolean> {
  const [methods, sessions] = await Promise.all([methodsOf(serviceConfig, userId), sessionsOf(serviceConfig, userId)]);
  return methods.length > 0 || !!human.phone?.isVerified || !sessions.complete || sessions.all.some(isAuthenticated);
}

/** The sessions this browser may keep: one that has just proven the current password, or that has proven nothing at all. */
async function ownSessions(serviceConfig: ServiceConfig, userId: string, passwordChanged: number | undefined) {
  const own = await sessionsHere(serviceConfig, userId);
  const oldest = Date.now() - PROVEN_PASSWORD_MAX_AGE_MS;
  const provenPassword = own.filter((s) => {
    const at = s.factors?.password?.verifiedAt;
    // a proof from before the last change is a proof of another password
    return !!at && passwordChanged !== undefined && timestampMs(at) >= Math.max(passwordChanged, oldest);
  });
  return {
    passwordProven: provenPassword.length > 0,
    keep: new Set([...provenPassword, ...own.filter((s) => !isAuthenticated(s))].map((s) => s.id)),
  };
}

const REMOVABLE = [
  AuthenticationMethodType.PASSKEY,
  AuthenticationMethodType.TOTP,
  AuthenticationMethodType.U2F,
  AuthenticationMethodType.OTP_SMS,
  AuthenticationMethodType.RECOVERY_CODE,
];

async function removeWaysIn(
  serviceConfig: ServiceConfig,
  userId: string,
  keepIdpIdentity: IdpIdentity | undefined,
): Promise<AddressVerification> {
  const userService = await createServiceForHost(UserService, serviceConfig);
  const sessionService = await createServiceForHost(SessionService, serviceConfig);
  const user = (await getUserByID({ serviceConfig, userId })).user;
  const human = user?.type.case === "human" ? user.type.value : undefined;
  if (!human) {
    throw new Error("user not readable");
  }
  const changedAt = (h: HumanUser) => (h.passwordChanged ? timestampMs(h.passwordChanged) : undefined);
  const own = await ownSessions(serviceConfig, userId, changedAt(human));
  const endedSessions = new Set<string>();

  // Zitadel has no command that removes a password. A random value nobody has seen takes the place of every one that was
  // not set by this function or proven in this browser, also of one that is set while this runs.
  let passwordRemoved = false;
  let trustedUntil = own.passwordProven ? changedAt(human) : undefined;
  const replacePassword = async () => {
    const { details } = await userService.setPassword(
      {
        userId,
        newPassword: {
          password: await unusablePassword(serviceConfig, user?.details?.resourceOwner),
          changeRequired: true,
        },
      },
      {},
    );
    trustedUntil = details?.changeDate ? timestampMs(details.changeDate) : Date.now();
    passwordRemoved = true;
  };

  let cleanPasses = 0;
  let codesVoided = false;
  for (let pass = 0; pass < MAX_PASSES; pass++) {
    if (pass > 0) {
      await new Promise((resolve) => setTimeout(resolve, PASS_DELAY_MS));
    }
    let removed = 0;
    // what opens the account on its own goes first, then the sessions, which could add it back, then the rest
    const before = (await getUserByID({ serviceConfig, userId })).user;
    if (before?.type.case !== "human") throw new Error("user not readable");
    if (
      (await methodsOf(serviceConfig, userId)).includes(AuthenticationMethodType.PASSWORD) &&
      (trustedUntil === undefined || (changedAt(before.type.value) ?? 0) > trustedUntil)
    ) {
      await replacePassword();
      removed++;
    }

    const remove = async (run: () => Promise<unknown>) => {
      if (await ignoringNotFound(run)) removed++;
    };

    const links = (await userService.listIDPLinks({ userId, query: { limit: 100 } }, {})).result ?? [];
    for (const link of links) {
      if (link.idpId === keepIdpIdentity?.idpId && link.userId === keepIdpIdentity.userId) continue;
      await remove(() => userService.removeIDPLink({ userId, idpId: link.idpId, linkedUserId: link.userId }, {}));
    }
    for (const passkey of (await userService.listPasskeys({ userId }, {})).result ?? []) {
      await remove(() => userService.removePasskey({ userId, passkeyId: passkey.id }, {}));
    }

    const sessions = await sessionsOf(serviceConfig, userId);
    // ending a session twice succeeds, so remember what was ended: the list may lag behind
    const toEnd = sessions.all.filter((s) => !own.keep.has(s.id) && !endedSessions.has(s.id));
    toEnd.sort((a, b) => Number(isAuthenticated(b)) - Number(isAuthenticated(a)));
    for (let i = 0; i < toEnd.length; i += PARALLEL) {
      await Promise.all(
        toEnd.slice(i, i + PARALLEL).map(async (session) => {
          await sessionService.deleteSession({ sessionId: session.id }, {});
          endedSessions.add(session.id);
          // A session that only names the account cannot add anything back, and everybody who types the login name opens
          // one: counted, they would keep this from ever finishing. To become more, it needs a way to sign in that is
          // still there, and that is counted on its own.
          if (isAuthenticated(session)) removed++;
        }),
      );
    }

    // a security key or authenticator whose set-up was only started could still be finished
    const keys = await userService.listAuthenticationFactors(
      { userId, authFactors: [AuthFactors.U2F], states: [AuthFactorState.READY, AuthFactorState.NOT_READY] },
      {},
    );
    for (const factor of keys.result ?? []) {
      const id = factor.type.case === "u2f" ? factor.type.value.id : undefined;
      if (id) await remove(() => userService.removeU2F({ userId, u2fId: id }, {}));
    }
    await remove(() => userService.removeTOTP({ userId }, {}));
    await remove(() => userService.removeOTPSMS({ userId }, {}));
    const listed = await methodsOf(serviceConfig, userId);
    if (listed.includes(AuthenticationMethodType.RECOVERY_CODE)) {
      await remove(() => userService.removeRecoveryCodes({ userId }, {}));
    }
    const current = (await getUserByID({ serviceConfig, userId })).user;
    if (current?.type.case === "human" && current.type.value.phone?.phone) {
      await remove(() => userService.removePhone({ userId }, {}));
    }

    const left = listed.filter((m) => REMOVABLE.includes(m) || (m === AuthenticationMethodType.IDP && !keepIdpIdentity));
    if (removed > 0 || left.length > 0 || !sessions.complete) {
      cleanPasses = 0;
      codesVoided = false;
      continue;
    }
    cleanPasses++;
    if (cleanPasses < CLEAN_PASSES) continue;
    if (!codesVoided) {
      // No session is left that could ask for a new one. What a code was used for until now has to be missing twice
      // in a row as well, since the lists lag behind.
      await voidResetCode(serviceConfig, userId);
      await voidInviteCode(serviceConfig, userId);
      codesVoided = true;
      cleanPasses = 0;
      continue;
    }
    return {
      cleaned: true,
      methods: listed.filter((m) => m !== AuthenticationMethodType.PASSWORD || !passwordRemoved),
      endedSessions,
    };
  }
  throw new Error(`still something to remove after ${MAX_PASSES} passes`);
}

/** Zitadel keeps one reset code per account: a new one, answered to the login and thrown away, voids the one before. */
async function voidResetCode(serviceConfig: ServiceConfig, userId: string) {
  const userService = await createServiceForHost(UserService, serviceConfig);
  await userService.passwordReset({ userId, medium: { case: "returnCode", value: {} } }, {});
}

/**
 * The same for an account without any way in. Anybody can enter a wrong code there, so a reset code that was mailed to
 * the owner is left alone: only a holder who has used the account's own token can have taken one for later. When that
 * cannot be told, the code is voided.
 */
async function voidHoldersResetCode(serviceConfig: ServiceConfig, userId: string) {
  if (await holderHasActed(serviceConfig, userId).catch(() => true)) await voidResetCode(serviceConfig, userId);
}

/** The third wrong attempt voids an invite code. A new one cannot replace it: Zitadel issues none next to a password. */
async function voidInviteCode(serviceConfig: ServiceConfig, userId: string) {
  const userService = await createServiceForHost(UserService, serviceConfig);
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      await userService.verifyInviteCode({ userId, verificationCode: "void-this-code" }, {});
    } catch (error) {
      if (!isRefusal(error)) throw error;
    }
  }
}

/** Zitadel looked at the request and refused it; nothing has changed. */
function isRefusal(error: unknown): boolean {
  return [Code.InvalidArgument, Code.FailedPrecondition, Code.NotFound].some((code) => hasCode(error, code));
}

/** True when something was removed, false when it was not there. */
async function ignoringNotFound(run: () => Promise<unknown>): Promise<boolean> {
  try {
    await run();
    return true;
  } catch (error) {
    if (isNotFound(error)) return false;
    throw error;
  }
}

const isNotFound = (error: unknown) => hasCode(error, Code.NotFound);

function hasCode(error: unknown, code: Code): boolean {
  return (
    (error instanceof ConnectError && error.code === code) ||
    (!!error && typeof error === "object" && "code" in error && error.code === code)
  );
}

async function deleteMarks(serviceConfig: ServiceConfig, userId: string, keys: string[]) {
  const userService = await createServiceForHost(UserService, serviceConfig);
  for (const key of keys) {
    // one by one: Zitadel refuses the whole request when one of them is gone already
    await ignoringNotFound(() => userService.deleteUserMetadata({ userId, keys: [key] }, {}));
  }
}

/** Deletes the marks and waits until they read as deleted, so the step that follows does not see the old state. */
async function clearMarks(serviceConfig: ServiceConfig, userId: string, keys: string[]) {
  await deleteMarks(serviceConfig, userId, keys);
  for (let i = 0; i < MAX_PASSES && (await credentialCleanupPending(serviceConfig, userId)); i++) {
    await new Promise((resolve) => setTimeout(resolve, PASS_DELAY_MS));
  }
}

const BCRYPT_MAX_BYTES = 72;

/** Random, never shown or stored anywhere else, and accepted by the organisation's complexity rules. */
async function unusablePassword(serviceConfig: ServiceConfig, organization: string | undefined): Promise<string> {
  const settings = await getPasswordComplexitySettings({ serviceConfig, organization });
  const length = Math.min(BCRYPT_MAX_BYTES, Math.max(48, Number(settings?.minLength ?? 0)));
  // the prefix satisfies every character class; the rest (at least 44 characters) carries the randomness
  return ("aA1!" + randomBytes(BCRYPT_MAX_BYTES).toString("base64url")).slice(0, length);
}
