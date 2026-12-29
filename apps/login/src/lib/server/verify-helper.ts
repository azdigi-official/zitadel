import "server-only";

import { credentialCleanupPending } from "@/lib/azdigi/verified-address";
import { getServiceConfig } from "@/lib/server/service-url";
import { hasValidUserVerificationCheckCookie } from "@/lib/server/verification-check";
import { trySendVerification } from "@/lib/server/verification-email";
import { getUserByID, type ServiceConfig } from "@/lib/server/zitadel";
import { timestampDate } from "@zitadel/client";
import { Session } from "@zitadel/proto/zitadel/session/v2/session_pb";
import { PasswordExpirySettings } from "@zitadel/proto/zitadel/settings/v2/password_settings_pb";
import { HumanUser } from "@zitadel/proto/zitadel/user/v2/user_pb";
import moment from "moment";
import { headers } from "next/headers";

export function checkPasswordChangeRequired(
  expirySettings: PasswordExpirySettings | undefined,
  session: Session,
  humanUser: HumanUser | undefined,
  organization?: string,
  requestId?: string,
) {
  let isOutdated = false;
  if (expirySettings?.maxAgeDays && humanUser?.passwordChanged) {
    const maxAgeDays = Number(expirySettings.maxAgeDays); // Convert bigint to number
    const passwordChangedDate = moment(timestampDate(humanUser.passwordChanged));
    const outdatedPassword = passwordChangedDate.add(maxAgeDays, "days");
    isOutdated = moment().isAfter(outdatedPassword);
  }

  if (humanUser?.passwordChangeRequired || isOutdated) {
    const params = new URLSearchParams({
      loginName: session.factors?.user?.loginName as string,
    });

    if (organization || session.factors?.user?.organizationId) {
      params.append("organization", session.factors?.user?.organizationId as string);
    }

    if (requestId) {
      params.append("requestId", requestId);
    }

    return { redirect: "/password/change?" + params };
  }
}

export async function checkEmailVerified(
  session: Session,
  humanUser?: HumanUser,
  organization?: string,
  requestId?: string,
) {
  if (!humanUser?.email?.isVerified) {
    const codeSent = await trySendVerification({
      userId: session.factors?.user?.id as string,
      isInvite: false,
      requestId,
    });

    const paramsVerify = new URLSearchParams({
      loginName: session.factors?.user?.loginName as string,
      userId: session.factors?.user?.id as string, // verify needs user id
    });

    if (codeSent) {
      paramsVerify.append("codeSent", "true");
    }

    if (organization || session.factors?.user?.organizationId) {
      paramsVerify.append("organization", organization ?? (session.factors?.user?.organizationId as string));
    }

    if (requestId) {
      paramsVerify.append("requestId", requestId);
    }

    return { redirect: "/verify?" + paramsVerify };
  }
}

export async function checkEmailVerification(
  session: Session,
  humanUser?: HumanUser,
  organization?: string,
  requestId?: string,
  serviceConfig?: ServiceConfig,
) {
  if (process.env.EMAIL_VERIFICATION !== "true") {
    return;
  }

  // AZDIGI: a session gives no access while ways to sign in from before the first verification are still being removed
  // (lib/azdigi/issue.ts refuses it); a new code finishes that, so ask for it here instead of starting over
  const cleanupPending = async () =>
    !!serviceConfig &&
    (await credentialCleanupPending(serviceConfig, session.factors?.user?.id as string).catch(() => false));

  if (!humanUser?.email?.isVerified || (await cleanupPending())) {
    const codeSent = await trySendVerification({
      userId: session.factors?.user?.id as string,
      isInvite: false,
      requestId,
    });

    const params = new URLSearchParams({
      loginName: session.factors?.user?.loginName as string,
    });

    if (codeSent) {
      params.append("codeSent", "true");
    }

    if (requestId) {
      params.append("requestId", requestId);
    }

    if (organization || session.factors?.user?.organizationId) {
      params.append("organization", organization ?? (session.factors?.user?.organizationId as string));
    }

    return { redirect: `/verify?` + params };
  }
}

// Re-export MFA helpers for backward compatibility
export { checkMFAFactors, shouldEnforceMFA } from "@/lib/server/mfa-helper";

export async function checkUserVerification(userId: string): Promise<boolean> {
  // check if a verification was done earlier in this browser. The cookie value is an HMAC keyed with a
  // server-only secret (see verification-check.ts), so it can't be computed by the client.
  // AZDIGI: for the address the account has now, which may have changed since; an unreadable user counts as not verified
  const { serviceConfig } = getServiceConfig(await headers());
  const user = await getUserByID({ serviceConfig, userId })
    .then((response) => response?.user)
    .catch(() => undefined);
  const address = user?.type?.case === "human" ? user.type.value.email?.email : undefined;
  const valid = await hasValidUserVerificationCheckCookie(userId, address);

  if (!valid) {
    console.warn("User verification check failed.");
  }

  return valid;
}
