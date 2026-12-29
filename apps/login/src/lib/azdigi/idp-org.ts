import "server-only";

import { registrationOrgId } from "@/lib/azdigi/org-lookup";
import { getLoginSettings, ServiceConfig } from "@/lib/server/zitadel";
import { addressIsTaken } from "./account-lookup";

/**
 * The organisation an external sign-in (Google) may link to or create accounts in (#83).
 *
 * Upstream falls back to the instance's default organisation (the Console operators' org) when the request names
 * none, and accepts whatever organisation the request names. AZDIGI only offers external IdPs to the customer orgs,
 * so: the requested organisation when its own (fresh) settings allow both external IdPs and self-registration,
 * otherwise the registration organisation (AZDIGI Customers). Never the default org or a staff org.
 */
export async function idpTargetOrg(serviceConfig: ServiceConfig, requested?: string): Promise<string | undefined> {
  if (requested) {
    const settings = await getLoginSettings({ serviceConfig, organization: requested, fresh: true }).catch(() => undefined);
    if (settings?.allowExternalIdp && settings?.allowRegister) {
      return requested;
    }
  }
  return registrationOrgId(serviceConfig);
}

export type IdpCreationRefusal = "email_unverified" | "email_taken";

/**
 * Why an account must not be created from an external sign-in, or null when it may.
 *
 * - The provider did not verify the address: auto-linking skips such identities, so creating an account would give
 *   an unproven address its own account (and a second account for an existing customer).
 * - An account of the target org has verified the address, and auto-linking skipped it (several have). Copies nobody has
 *   verified do not count, as in the registration: anybody can put an address on their account, and the new account,
 *   verified, is then the one the address leads to.
 */
export async function idpCreationRefusal({
  serviceConfig,
  organizationId,
  email,
  emailVerified,
}: {
  serviceConfig: ServiceConfig;
  organizationId: string;
  email?: string;
  emailVerified: boolean;
}): Promise<IdpCreationRefusal | null> {
  if (!email || !emailVerified) {
    return "email_unverified";
  }
  return (await addressIsTaken(serviceConfig, email, organizationId)) ? "email_taken" : null;
}
