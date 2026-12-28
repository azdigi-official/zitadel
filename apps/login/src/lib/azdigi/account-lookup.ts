// AZDIGI: which account an address belongs to.
//
// Customers can change their own login name and address (Zitadel allows it with the user's own token). A login name may
// therefore be somebody else's address, and an address may be on several accounts, since Zitadel only keeps login
// names unique. Only a verified address says whose it is.
import { equalsIgnoreCase } from "@/lib/server/auth-utils";
import { listUsers, ServiceConfig } from "@/lib/server/zitadel";
import { User } from "@zitadel/proto/zitadel/user/v2/user_pb";
import { isSelfRegistrationOrg } from "./self-registration";

const emailOf = (user: User) => (user.type?.case === "human" ? user.type.value.email : undefined);

/** Of several accounts with the same address, the only one that has verified it; otherwise all of them. */
export function preferVerified(users: User[]): User[] {
  if (users.length < 2) return users;
  const verified = users.filter((user) => emailOf(user)?.isVerified);
  return verified.length === 1 ? verified : users;
}

/**
 * A typed address matched the login name of `match`. Returns the account to continue with, or undefined when the login
 * name says nothing about the address and the search has to go on by address.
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
  const holders = preferVerified((await listUsers({ serviceConfig, email: typed, organizationId, all: true })).result ?? []);
  return holders.length === 1 ? holders[0] : match;
}

/** Has an account of the organisation verified this address? */
export async function addressIsTaken(serviceConfig: ServiceConfig, email: string, organizationId: string): Promise<boolean> {
  const { result } = await listUsers({ serviceConfig, email, organizationId, all: true });
  return (result ?? []).some((user) => emailOf(user)?.isVerified);
}
