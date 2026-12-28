import "server-only";

import { getUserByID, ServiceConfig } from "@/lib/server/zitadel";

/**
 * Has the owner of the account's address proven it is theirs?
 *
 * Self-registration lets anybody create an account for any address. A way to sign in that is added before the owner
 * proves the address belongs to whoever registered it and would keep working afterwards, so every path that sets one
 * up asks this first. A user that cannot be read counts as not proven.
 */
export async function hasVerifiedAddress(serviceConfig: ServiceConfig, userId: string): Promise<boolean> {
  const user = await getUserByID({ serviceConfig, userId })
    .then((r) => r?.user)
    .catch(() => undefined);
  return user?.type?.case === "human" && user.type.value.email?.isVerified === true;
}
