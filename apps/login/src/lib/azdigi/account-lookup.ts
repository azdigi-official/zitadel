// AZDIGI: which account an address belongs to.
//
// Customers can change their own login name and address (Zitadel allows it with the user's own token). A login name may
// therefore be somebody else's address, and an address may be on several accounts, since Zitadel only keeps login
// names unique. Only a verified address says whose it is.
import { equalsIgnoreCase } from "@/lib/server/auth-utils";
import { getSessionCookieByLoginName } from "@/lib/server/cookies";
import { getSession, getUserByID, listUsers, ServiceConfig } from "@/lib/server/zitadel";
import { User } from "@zitadel/proto/zitadel/user/v2/user_pb";
import { AddressHistoryError, holderIsProven } from "./address-history";
import { isSelfRegistrationOrg } from "./self-registration";

const emailOf = (user: User) => (user.type?.case === "human" ? user.type.value.email : undefined);

/** Each account costs a look at its history; more copies than this are not told apart. */
const MAX_COMPARED = 20;

/**
 * Of several accounts with the same address, the one it belongs to; all of them when that cannot be told.
 *
 * It belongs to the only account that has verified it. When none has, to the only account in use that somebody else, an
 * operator, moved to it (address-history.ts). Who has it as the login name says nothing: anybody can register with an
 * address that an operator has just given to a customer.
 */
export async function preferOwner(serviceConfig: ServiceConfig, users: User[]): Promise<User[]> {
  if (users.length < 2) return users;
  const verified = users.filter((user) => emailOf(user)?.isVerified);
  if (verified.length) return verified.length === 1 ? verified : users;
  if (users.length > MAX_COMPARED) return users;
  try {
    const proven = await Promise.all(users.map((user) => holderIsProven(serviceConfig, user.userId)));
    const owners = users.filter((_user, i) => proven[i]);
    return owners.length === 1 ? owners : users;
  } catch (error) {
    if (error instanceof AddressHistoryError) return users;
    throw error;
  }
}

/**
 * A typed address matched the login name of `match`. Returns the account to continue with, or undefined when the login
 * name does not decide it and the search has to go on by address, which reports several accounts as such.
 */
export async function accountForTypedAddress({
  serviceConfig,
  typed,
  match,
  organizationId,
}: {
  serviceConfig: ServiceConfig;
  typed: string;
  match: User;
  organizationId?: string;
}): Promise<User | undefined> {
  const own = emailOf(match);
  const sameAddress = equalsIgnoreCase(own?.email, typed);
  if (!typed.includes("@") || !own || (sameAddress && own.isVerified)) return match;
  if (!(await isSelfRegistrationOrg(serviceConfig, match.details?.resourceOwner))) return match;
  if (!sameAddress) return undefined;

  // nobody has proven the address on this account; somebody else may have
  const { result } = await listUsers({ serviceConfig, email: typed, organizationId, all: true });
  const holders = await preferOwner(serviceConfig, result ?? []);
  if (!holders.length) return match;
  return holders.length === 1 ? holders[0] : undefined;
}

/**
 * The account the login name step already chose in this browser. The pages after it name the account by its login name,
 * which may be an address the customer no longer has and which a search by address would not find again.
 */
export async function accountChosenHere(
  serviceConfig: ServiceConfig,
  loginName: string,
  organization?: string,
): Promise<User | undefined> {
  const cookie = await getSessionCookieByLoginName({ loginName, organization });
  if (!cookie) return undefined;
  const userId = await getSession({ serviceConfig, sessionId: cookie.id, sessionToken: cookie.token })
    .then((r) => r?.session?.factors?.user?.id)
    .catch(() => undefined);
  return userId ? (await getUserByID({ serviceConfig, userId })).user : undefined;
}

/** Has an account of the organisation verified this address? */
export async function addressIsTaken(serviceConfig: ServiceConfig, email: string, organizationId: string): Promise<boolean> {
  const { result } = await listUsers({ serviceConfig, email, organizationId, all: true });
  return (result ?? []).some((user) => emailOf(user)?.isVerified);
}
