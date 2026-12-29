import "server-only";

import { getUserByID, listUserMetadataKeys, ServiceConfig } from "@/lib/server/zitadel";

/**
 * User metadata that marks an account whose address has been (or is about to be) verified while ways to sign in from
 * before that moment may still exist (lib/azdigi/first-verification.ts). Only the login's own service user can write
 * it: Zitadel lets nobody change their own metadata, so an attacker's session cannot remove the mark.
 *
 * Every attempt writes a mark of its own, this key and a random ending. A wrong code can then take back its own mark
 * without touching the one of a removal that runs at the same time or was interrupted.
 */
export const CREDENTIAL_CLEANUP_KEY = "azdigi.credential_cleanup";

/** The marks on the account. Throws when they cannot be read. */
export const credentialCleanupMarks = (serviceConfig: ServiceConfig, userId: string): Promise<string[]> =>
  listUserMetadataKeys({ serviceConfig, userId, prefix: CREDENTIAL_CLEANUP_KEY });

/** Are ways to sign in from before the verification still to be removed? Throws when it cannot be read. */
export async function credentialCleanupPending(serviceConfig: ServiceConfig, userId: string): Promise<boolean> {
  return (await credentialCleanupMarks(serviceConfig, userId)).length > 0;
}

/**
 * Has the owner of the account's address proven it is theirs, and is everything gone that was set up before?
 *
 * Self-registration lets anybody create an account for any address. A way to sign in that is added before the owner
 * proves the address belongs to whoever registered it and would keep working afterwards, so every path that sets one
 * up asks this first. A user that cannot be read counts as not proven.
 */
export async function hasVerifiedAddress(serviceConfig: ServiceConfig, userId: string): Promise<boolean> {
  try {
    const [user, pending] = await Promise.all([
      getUserByID({ serviceConfig, userId }).then((r) => r?.user),
      credentialCleanupPending(serviceConfig, userId),
    ]);
    return user?.type?.case === "human" && user.type.value.email?.isVerified === true && !pending;
  } catch {
    return false;
  }
}
