import "server-only";

import { createLogger } from "@/lib/server/logger";
import { createServiceForHost } from "@/lib/server/service";
import { getUserByID, ServiceConfig } from "@/lib/server/zitadel";
import { create } from "@zitadel/client";
import { ReturnEmailVerificationCodeSchema } from "@zitadel/proto/zitadel/user/v2/email_pb";
import { ResendEmailCodeRequestSchema, UserService } from "@zitadel/proto/zitadel/user/v2/user_service_pb";

const logger = createLogger("azdigi-idp-email");

/**
 * Should the account's address be marked verified because the external provider (Google) proved the same mailbox?
 * Only when the provider says it verified the address, the account's address is still unverified, and both are the
 * same address (case-insensitive: Zitadel and Google treat case variants as one mailbox).
 */
export function idpProvesAccountEmail(
  account: { email?: string; isVerified?: boolean } | undefined,
  provider: { email?: string; verified: boolean },
): boolean {
  const accountEmail = account?.email?.trim().toLowerCase();
  const providerEmail = provider.email?.trim().toLowerCase();
  return (
    !!accountEmail && !!providerEmail && provider.verified && account?.isVerified !== true && accountEmail === providerEmail
  );
}

/**
 * Marks a migrated customer's address verified after a sign-in with a provider that proved the mailbox (#83), so the
 * login does not send them to the email-code step (lib/azdigi/issue.ts refuses tokens for unverified addresses).
 *
 * Zitadel refuses SetEmail with the unchanged address (COMMAND-Uch5e), so a verification code is issued to this server
 * (returnCode: no mail is sent, the code never leaves the server) and redeemed at once. That emits only
 * `user.human.email.code.added` and `user.human.email.verified`, never `email.changed` (measured 29/11/2026).
 *
 * Never throws: on any failure the user simply gets the regular email-code step.
 */
export async function verifyEmailFromIdp({
  serviceConfig,
  userId,
  providerEmail,
  providerEmailVerified,
}: {
  serviceConfig: ServiceConfig;
  userId: string;
  providerEmail?: string;
  providerEmailVerified: boolean;
}): Promise<boolean> {
  try {
    const user = (await getUserByID({ serviceConfig, userId })).user;
    const human = user?.type.case === "human" ? user.type.value : undefined;
    if (!idpProvesAccountEmail(human?.email, { email: providerEmail, verified: providerEmailVerified })) {
      return false;
    }
    const userService = await createServiceForHost(UserService, serviceConfig);
    const issued = await userService.resendEmailCode(
      create(ResendEmailCodeRequestSchema, {
        userId,
        verification: { case: "returnCode", value: create(ReturnEmailVerificationCodeSchema, {}) },
      }),
      {},
    );
    if (!issued.verificationCode) {
      return false;
    }
    await userService.verifyEmail({ userId, verificationCode: issued.verificationCode }, {});
    logger.info("email marked verified from the identity provider", { userId });
    return true;
  } catch (error) {
    logger.warn("could not mark the email verified from the identity provider", { userId, error: String(error) });
    return false;
  }
}
