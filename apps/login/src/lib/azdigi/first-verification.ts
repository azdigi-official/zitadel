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
// Redeeming a code marks the address verified in the same Zitadel command, so the removal can only come after it, and
// it takes many calls. The mark in the user's metadata (verified-address.ts) covers the gap: it is written before the
// code is redeemed and deleted when a full look at the account finds nothing left. As long as it exists the login
// treats the address as not verified (no tokens, no valid session, nothing can be added), and the next code picks the
// removal up again. A crash in between therefore never leaves an account that opens for both.
import { getAllSessions } from "@/lib/server/cookies";
import { createLogger } from "@/lib/server/logger";
import { createServiceForHost } from "@/lib/server/service";
import {
  getLoginSettings,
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
import { randomBytes } from "crypto";
import { holderIsProven, rememberVerifiedAddress } from "./address-history";
import { isOtpFirstOrg } from "./org-lookup";
import { CREDENTIAL_CLEANUP_KEY, credentialCleanupPending } from "./verified-address";

const logger = createLogger("azdigi-first-verification");

const MAX_PASSES = 10;
const PASS_DELAY_MS = 250;
const PAGE_SIZE = 100;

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

  const pending = await credentialCleanupPending(serviceConfig, userId);
  if (!pending) {
    if (
      human.email?.isVerified ||
      !(await isSelfRegistrationOrg(serviceConfig, user.details?.resourceOwner)) ||
      !(await hasWayIn(serviceConfig, userId, human)) ||
      (await holderIsProven(serviceConfig, userId))
    ) {
      await redeem();
      await rememberVerifiedAddress(serviceConfig, userId);
      return nothing;
    }
    await setUserMetadata({ serviceConfig, userId, key: CREDENTIAL_CLEANUP_KEY, value: "pending" });
  }

  await redeem();

  try {
    const result = await removeWaysIn(serviceConfig, userId, keepIdpIdentity);
    await clearMark(serviceConfig, userId);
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

/**
 * Only organisations people can register in: nobody can put an account in a stranger's name into the others, where
 * accounts are created by an administrator and people are invited.
 */
async function isSelfRegistrationOrg(serviceConfig: ServiceConfig, organization: string | undefined): Promise<boolean> {
  if (await isOtpFirstOrg(serviceConfig, organization)) {
    return true;
  }
  const settings = await getLoginSettings({ serviceConfig, organization, fresh: true });
  if (!settings) {
    throw new Error("login settings not readable");
  }
  return settings.allowRegister;
}

/** Has the session proven anything beyond knowing the account's name? */
function isAuthenticated(session: Session): boolean {
  const f = session.factors;
  return [f?.password, f?.webAuthN, f?.intent, f?.totp, f?.otpSms, f?.otpEmail, f?.recoveryCode].some(
    (factor) => !!factor?.verifiedAt,
  );
}

async function sessionsOf(serviceConfig: ServiceConfig, userId: string): Promise<Session[]> {
  const sessionService = await createServiceForHost(SessionService, serviceConfig);
  const response = await sessionService.listSessions(
    {
      query: { limit: PAGE_SIZE },
      queries: [{ query: { case: "userIdQuery", value: { id: userId } } }],
    },
    {},
  );
  return response.sessions ?? [];
}

async function methodsOf(serviceConfig: ServiceConfig, userId: string): Promise<AuthenticationMethodType[]> {
  return (await listAuthenticationMethodTypes({ serviceConfig, userId })).authMethodTypes ?? [];
}

/**
 * A verified phone counts as well: with it, a session that only names the account can turn on codes by SMS. So does
 * a session that signed in with something that is no longer listed.
 */
async function hasWayIn(serviceConfig: ServiceConfig, userId: string, human: HumanUser): Promise<boolean> {
  const [methods, sessions] = await Promise.all([methodsOf(serviceConfig, userId), sessionsOf(serviceConfig, userId)]);
  return methods.length > 0 || !!human.phone?.isVerified || sessions.some(isAuthenticated);
}

/** The sessions this browser may keep: one that proved the current password, or that has proven nothing at all. */
async function ownSessions(serviceConfig: ServiceConfig, userId: string, passwordChanged: number | undefined) {
  const cookieIds = new Set((await getAllSessions(true)).map((s) => s.id));
  const own = (await sessionsOf(serviceConfig, userId)).filter((s) => cookieIds.has(s.id));
  const provenPassword = own.filter((s) => {
    const at = s.factors?.password?.verifiedAt;
    // a proof from before the last change is a proof of another password
    return !!at && passwordChanged !== undefined && timestampMs(at) >= passwordChanged;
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
  const own = await ownSessions(
    serviceConfig,
    userId,
    human.passwordChanged ? timestampMs(human.passwordChanged) : undefined,
  );
  const endedSessions = new Set<string>();

  // What opens the account on its own goes first, then the sessions, which could add it back, then the rest.
  const passwordRemoved =
    !own.passwordProven && (await methodsOf(serviceConfig, userId)).includes(AuthenticationMethodType.PASSWORD);
  if (passwordRemoved) {
    // Zitadel has no command that removes a password. A random value nobody has seen takes its place.
    await userService.setPassword(
      {
        userId,
        newPassword: {
          password: await unusablePassword(serviceConfig, user?.details?.resourceOwner),
          changeRequired: true,
        },
      },
      {},
    );
  }

  for (let pass = 0; pass < MAX_PASSES; pass++) {
    if (pass > 0) {
      await new Promise((resolve) => setTimeout(resolve, PASS_DELAY_MS));
    }
    let removed = 0;
    const remove = async (run: () => Promise<unknown>) => {
      if (await ignoringNotFound(run)) removed++;
    };

    const links = (await userService.listIDPLinks({ userId, query: { limit: PAGE_SIZE } }, {})).result ?? [];
    for (const link of links) {
      if (link.idpId === keepIdpIdentity?.idpId && link.userId === keepIdpIdentity.userId) continue;
      await remove(() => userService.removeIDPLink({ userId, idpId: link.idpId, linkedUserId: link.userId }, {}));
    }
    for (const passkey of (await userService.listPasskeys({ userId }, {})).result ?? []) {
      await remove(() => userService.removePasskey({ userId, passkeyId: passkey.id }, {}));
    }

    for (const session of await sessionsOf(serviceConfig, userId)) {
      // ending a session twice succeeds, so remember what was ended: the list may lag behind
      if (own.keep.has(session.id) || endedSessions.has(session.id)) continue;
      await sessionService.deleteSession({ sessionId: session.id }, {});
      endedSessions.add(session.id);
      removed++;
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
    if (removed === 0 && left.length === 0) {
      return {
        cleaned: true,
        methods: listed.filter((m) => m !== AuthenticationMethodType.PASSWORD || !passwordRemoved),
        endedSessions,
      };
    }
  }
  throw new Error(`still something to remove after ${MAX_PASSES} passes`);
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

function isNotFound(error: unknown): boolean {
  return (
    (error instanceof ConnectError && error.code === Code.NotFound) ||
    (!!error && typeof error === "object" && "code" in error && error.code === Code.NotFound)
  );
}

/** Deletes the mark and waits until it reads as deleted, so the step that follows does not see the old state. */
async function clearMark(serviceConfig: ServiceConfig, userId: string) {
  const userService = await createServiceForHost(UserService, serviceConfig);
  await ignoringNotFound(() => userService.deleteUserMetadata({ userId, keys: [CREDENTIAL_CLEANUP_KEY] }, {}));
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
