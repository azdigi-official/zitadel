import "server-only";

// AZDIGI: has the holder of an account proven an address before, and who changed it since?
//
// The verified flag of the current address cannot tell a new account from one in use whose address was changed. The
// user's history can: Zitadel writes it itself and names who did each step. It carries no addresses, so the login
// keeps the last address it saw verified in the user's metadata, which users cannot write themselves (measured on
// Zitadel 4.20.5).
import { applyCustomHeaders } from "@/lib/server/custom-headers";
import { createLogger } from "@/lib/server/logger";
import { resolveAuthToken } from "@/lib/server/security-settings";
import { getUserByID, getUserMetadata, ServiceConfig, setUserMetadata } from "@/lib/server/zitadel";
import { isSelfRegistrationOrg } from "./self-registration";

const logger = createLogger("azdigi-address-history");

export const VERIFIED_ADDRESS_KEY = "azdigi.verified_address";

/** the most Zitadel returns per request */
const PAGE_SIZE = 1000;
const MAX_PAGES = 20;
const TIMEOUT_MS = 5000;

/** The history does not answer the question right now. Nothing may be decided from it, in either direction. */
export class AddressHistoryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AddressHistoryError";
  }
}

type Entry = { sequence: number; type: string; editorId: string };

const VERIFIED = ["user.human.email.verified", "user.email.verified"];
const CHANGED = ["user.human.email.changed", "user.email.changed"];
const INVITED = ["user.human.invite.code.added"];

/** One page of the user's history. Login V2's own APIs have no such call, and the v1 API is only served as REST. */
async function page(
  serviceConfig: ServiceConfig,
  user: { userId: string; organization: string },
  query: { asc: boolean; sequence?: number },
): Promise<Entry[]> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Authorization: `Bearer ${await resolveAuthToken()}`,
  };
  if (serviceConfig.instanceHost) headers["x-zitadel-instance-host"] = serviceConfig.instanceHost;
  if (serviceConfig.publicHost) headers["x-zitadel-public-host"] = serviceConfig.publicHost;
  applyCustomHeaders({
    set: (key, value) => {
      headers[key] = value;
    },
    remove: (key) => {
      delete headers[key];
    },
  });
  headers["x-zitadel-orgid"] = user.organization;

  const response = await fetch(
    `${serviceConfig.baseUrl}/management/v1/users/${encodeURIComponent(user.userId)}/changes/_search`,
    {
      method: "POST",
      headers,
      body: JSON.stringify({ query: { limit: PAGE_SIZE, asc: query.asc, sequence: `${query.sequence ?? 0}` } }),
      cache: "no-store",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    },
  );
  if (!response.ok) {
    throw new AddressHistoryError(`history not readable: ${response.status}`);
  }
  const body = (await response.json()) as { result?: any[] };
  return (body.result ?? []).map((change) => ({
    sequence: Number(change.sequence),
    type: String(change.eventType?.key ?? "").replace(/^EventTypes\./, ""),
    editorId: String(change.editorId ?? ""),
  }));
}

/** The last verification of an address (undefined: there was none) and every change of the address after it. */
async function sinceLastVerification(
  serviceConfig: ServiceConfig,
  user: { userId: string; organization: string },
): Promise<{ verified?: Entry; changes: Entry[] }> {
  const answer = (entries: Entry[]) => {
    const verified = entries.filter((e) => VERIFIED.includes(e.type)).at(-1);
    return {
      verified,
      changes: entries.filter((e) => CHANGED.includes(e.type) && e.sequence > (verified?.sequence ?? 0)),
    };
  };
  try {
    const newest = await page(serviceConfig, user, { asc: false });
    // every account has at least the event that created it; an empty answer is not one
    if (!newest.length) throw new AddressHistoryError("history is empty");
    const recent = answer(newest.reverse());
    if (recent.verified || newest.length < PAGE_SIZE) return recent;

    // the API only pages forward, so a verification further back is looked for from the beginning
    const relevant: Entry[] = [];
    let sequence = 0;
    for (let i = 0; i < MAX_PAGES; i++) {
      const entries = await page(serviceConfig, user, { asc: true, sequence });
      relevant.push(...entries.filter((e) => VERIFIED.includes(e.type) || CHANGED.includes(e.type)));
      if (entries.length < PAGE_SIZE) return answer(relevant);
      sequence = entries.at(-1)!.sequence;
    }
    throw new AddressHistoryError(`history has more than ${MAX_PAGES} pages`);
  } catch (error) {
    throw error instanceof AddressHistoryError ? error : new AddressHistoryError(String(error));
  }
}

/**
 * Has the holder ever done something on the account with the token of their own session, such as asking for a code or
 * changing the address? What happens through the login or an operator is recorded under other names. A history too
 * long to see at once counts as yes.
 */
export async function holderHasActed(serviceConfig: ServiceConfig, userId: string): Promise<boolean> {
  const user = await readUser(serviceConfig, userId);
  const newest = await page(serviceConfig, user, { asc: false });
  return newest.length >= PAGE_SIZE || newest.some((entry) => entry.editorId === userId);
}

/**
 * May an invite code verify the address of the account? Zitadel verifies the current address with it, wherever the code
 * went: holders can ask for one and have it answered to themselves, and one that was mailed stays valid when the address
 * changes. Only the newest code works, so it has to have been sent by somebody else, after the last change.
 *
 * Accounts that nobody can register are created and invited by an administrator; nothing is asked about them.
 * Throws AddressHistoryError when the history cannot answer.
 */
export async function inviteProvesAddress(serviceConfig: ServiceConfig, userId: string): Promise<boolean> {
  const user = await readUser(serviceConfig, userId);
  const open = await isSelfRegistrationOrg(serviceConfig, user.organization).catch((error: unknown) => {
    throw new AddressHistoryError(String(error));
  });
  if (!open) return true;
  const newest = await page(serviceConfig, user, { asc: false }).catch((error: unknown) => {
    throw error instanceof AddressHistoryError ? error : new AddressHistoryError(String(error));
  });
  const relevant = newest.find((entry) => INVITED.includes(entry.type) || CHANGED.includes(entry.type));
  return !!relevant && INVITED.includes(relevant.type) && !!relevant.editorId && relevant.editorId !== userId;
}

/** ASCII only: full lower-casing also maps some foreign letters onto plain ones, which are other mailboxes. */
const normalized = (address: string) => address.trim().replace(/[A-Z]/g, (letter) => letter.toLowerCase());

/**
 * Do the ways to sign in on this account belong to somebody who has verified an address on it, so that they stay when
 * the current address is verified?
 *
 * Yes when an address was verified before and either only others changed it since (an operator, a system), or it is
 * still the same mailbox. No when nothing was ever verified, and no when the holder changed the address: anybody can
 * register with their own address, verify it, and then move the account onto somebody else's.
 *
 * Throws AddressHistoryError when the history cannot answer.
 */
export async function holderIsProven(serviceConfig: ServiceConfig, userId: string): Promise<boolean> {
  const user = await readUser(serviceConfig, userId);
  const { verified, changes } = await sinceLastVerification(serviceConfig, user);
  if (!verified) return false;
  if (!changes.length || user.sequence < changes.at(-1)!.sequence) {
    // the address counts as unverified although nothing changed it, or the user was read before its last change
    throw new AddressHistoryError("user and history do not match yet");
  }
  if (changes.every((change) => change.editorId && change.editorId !== userId)) return true;
  const known = await lastVerifiedAddress(serviceConfig, userId);
  return known?.sequence === verified.sequence && known.address === normalized(user.address);
}

async function readUser(serviceConfig: ServiceConfig, userId: string) {
  const user = (await getUserByID({ serviceConfig, userId }).catch((error: unknown) => {
    throw new AddressHistoryError(String(error));
  }))!.user;
  const email = user?.type.case === "human" ? user.type.value.email : undefined;
  if (!user?.details?.resourceOwner || !email?.email) {
    throw new AddressHistoryError("user not readable");
  }
  return {
    userId,
    organization: user.details.resourceOwner,
    sequence: Number(user.details.sequence),
    address: email.email,
    isVerified: email.isVerified,
  };
}

async function lastVerifiedAddress(serviceConfig: ServiceConfig, userId: string) {
  try {
    const value = await getUserMetadata({ serviceConfig, userId, key: VERIFIED_ADDRESS_KEY });
    return value ? (JSON.parse(value) as { address: string; sequence: number }) : undefined;
  } catch (error) {
    throw new AddressHistoryError(String(error));
  }
}

/**
 * Notes the address that has just been verified, together with the verification it belongs to, so that a note that
 * was overtaken by a later verification elsewhere is recognised. Call it after every verification.
 *
 * Never throws: without the note, an account whose holder only changes the case of the address counts as moved.
 */
export async function rememberVerifiedAddress(serviceConfig: ServiceConfig, userId: string): Promise<void> {
  try {
    const user = await readUser(serviceConfig, userId);
    // read after the user: a change in between shows up here and the note is not written
    const { verified, changes } = await sinceLastVerification(serviceConfig, user);
    if (!user.isVerified || !verified || changes.length || user.sequence < verified.sequence) {
      logger.warn("the verified address could not be noted, the account has changed", { userId });
      return;
    }
    const value = JSON.stringify({ address: normalized(user.address), sequence: verified.sequence });
    await setUserMetadata({ serviceConfig, userId, key: VERIFIED_ADDRESS_KEY, value });
  } catch (error) {
    logger.warn("the verified address could not be noted", { userId, error: String(error) });
  }
}
