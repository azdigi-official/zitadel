"use server";

import { createLogger } from "@/lib/server/logger";
import {
  addOTPEmail,
  createInviteCode,
  getLoginSettings,
  getSession,
  getUserByID,
  listAuthenticationMethodTypes,
  verifyEmail,
  verifyInviteCode,
  verifyTOTPRegistration,
  sendEmailCode as zitadelSendEmailCode,
} from "@/lib/server/zitadel";

import { completeFlowOrGetUrl } from "@/lib/actions/flow";
import { AddressHistoryError, inviteProvesAddress } from "@/lib/azdigi/address-history";
import { clientIpFromHeaders } from "@/lib/azdigi/client-ip";
import { refuseCodeAttempt } from "@/lib/azdigi/code-attempts";
import { enrolmentAuthorizationError } from "@/lib/azdigi/enrolment-guard";
import { AddressVerification, CredentialCleanupError, verifyAddress } from "@/lib/azdigi/first-verification";
import { finishIdpCodeStep } from "@/lib/azdigi/idp-code-step";
import { isOtpFirstOrg } from "@/lib/azdigi/org-lookup";
import { claimVerifyPageSend, limiters } from "@/lib/azdigi/rate-limit";
import { getSessionCookieByLoginName } from "@/lib/server/cookies";
import { getPublicHostWithProtocol } from "@/lib/server/host";
import { checkMFAFactors } from "@/lib/server/mfa-helper";
import { getServiceConfig } from "@/lib/server/service-url";
import { loadMostRecentSession } from "@/lib/server/session";
import { createSessionAndUpdateCookie } from "@/lib/server/session-cookie";
import { setUserVerificationCheckCookie } from "@/lib/server/verification-check";
import { buildVerificationUrlTemplate } from "@/lib/server/verification-email";
import { create } from "@zitadel/client";
import { Session } from "@zitadel/proto/zitadel/session/v2/session_pb";
import { ChecksSchema } from "@zitadel/proto/zitadel/session/v2/session_service_pb";
import { AuthenticationMethodType } from "@zitadel/proto/zitadel/user/v2/user_service_pb";
import { getTranslations } from "next-intl/server";
import { headers } from "next/headers";

const logger = createLogger("verify");

export async function verifyTOTP(code: string, loginName?: string, organization?: string) {
  const _headers = await headers();
  const { serviceConfig } = getServiceConfig(_headers);

  return loadMostRecentSession({
    serviceConfig,
    sessionParams: {
      loginName,
      organization,
    },
  }).then(async (session) => {
    if (session?.factors?.user?.id) {
      // Enrollment must be authorized: a bare identify-only session must not be able to
      // activate a TOTP factor on the account (GHSA-45f2-5q3r-xgg6).
      // AZDIGI: an authenticator can satisfy the second factor on its own (lib/azdigi/enrolment-guard.ts)
      const enrollmentError = await enrolmentAuthorizationError({
        serviceConfig,
        session,
        userId: session.factors.user.id,
        method: "totp",
      });
      if (enrollmentError) {
        return { error: enrollmentError };
      }

      return verifyTOTPRegistration({ serviceConfig, code, userId: session.factors.user.id });
    } else {
      throw Error("No user id found in session.");
    }
  });
}

const SETUP_PATHS = new Map([
  ["password", "/password/set"],
  ["passkey", "/passkey/set"],
]);

type VerifyUserByEmailCommand = {
  userId: string;
  loginName?: string; // to determine already existing session
  organization?: string;
  code: string;
  isInvite: boolean;
  requestId?: string;
  /** AZDIGI: what a new customer chose at registration; only decides which set-up page an account without any method sees */
  setup?: string;
};

export async function sendVerification(command: VerifyUserByEmailCommand) {
  const _headers = await headers();
  // AZDIGI: before anything is asked of Zitadel or written to the account
  const refused = await refuseCodeAttempt("address", _headers, command.userId);
  if (refused) {
    return refused;
  }
  const t = await getTranslations("verify");
  const { serviceConfig } = getServiceConfig(_headers);

  // AZDIGI: the first verification also removes what was set up on the account before (lib/azdigi/first-verification.ts)
  let verification: AddressVerification;
  try {
    if (command.isInvite && !(await inviteProvesAddress(serviceConfig, command.userId))) {
      throw new Error("the invite code was not sent to the address of the account");
    }
    verification = await verifyAddress({
      serviceConfig,
      userId: command.userId,
      redeem: () =>
        command.isInvite
          ? verifyInviteCode({ serviceConfig, userId: command.userId, verificationCode: command.code })
          : verifyEmail({ serviceConfig, userId: command.userId, verificationCode: command.code }),
    });
  } catch (error) {
    // only somebody with the right code gets here: the code is spent, a new one continues
    if (error instanceof CredentialCleanupError) {
      return { error: t("errors.verificationUnfinished") };
    }
    // the code still works; whether earlier ways to sign in have to go cannot be told right now
    if (error instanceof AddressHistoryError) {
      logger.error("Could not read the history of the account:", { error });
      return { error: t("errors.tryAgainLater") };
    }
    // the same answer for a wrong code, an unknown user and an account that cannot be read
    logger.warn("Could not verify the address:", { error });
    return { error: t(command.isInvite ? "errors.couldNotVerifyInvite" : "errors.couldNotVerifyEmail") };
  }

  let session: Session | undefined;
  const userResponse = await getUserByID({ serviceConfig, userId: command.userId });

  if (!userResponse || !userResponse.user) {
    return { error: t("errors.couldNotLoadUser") };
  }

  const user = userResponse.user;

  // AZDIGI: a Google sign-in that was waiting for this code in this browser is linked and signed in now
  const linked = await finishIdpCodeStep(serviceConfig, user.userId);
  if (linked) {
    return linked;
  }

  const sessionCookie = await getSessionCookieByLoginName({
    loginName: command.loginName ?? user.preferredLoginName,
    organization: command.organization,
  });

  if (sessionCookie && !verification.endedSessions.has(sessionCookie.id)) {
    session = await getSession({ serviceConfig, sessionId: sessionCookie.id, sessionToken: sessionCookie.token })
      .then((response) => {
        if (response?.session) {
          return response.session;
        }
      })
      .catch((error) => {
        // user session is not found, so we create a new one
        logger.warn("[verify] user session is not found, so we create a new one", { error });
        return undefined;
      });
  }

  // load auth methods for user
  const authMethodResponse = await listAuthenticationMethodTypes({ serviceConfig, userId: user.userId });

  if (!authMethodResponse || !authMethodResponse.authMethodTypes) {
    return { error: t("errors.couldNotLoadAuthenticators") };
  }

  // AZDIGI: after a removal only these are left. The live list still names the password that was made unusable.
  if (verification.cleaned) {
    authMethodResponse.authMethodTypes = verification.methods;
  }

  const hasPrimaryMethod =
    authMethodResponse?.authMethodTypes?.some(
      (m: AuthenticationMethodType) =>
        m === AuthenticationMethodType.PASSWORD ||
        m === AuthenticationMethodType.PASSKEY ||
        m === AuthenticationMethodType.IDP,
    ) ?? false;

  // AZDIGI: in the OTP-first organisation the email code is the first factor of a freshly verified customer: grant
  // OTP_EMAIL (the address was just verified) and continue to /otp/email instead of the authenticator set-up
  const otpFirstOrg = user.type?.case === "human" && (await isOtpFirstOrg(serviceConfig, user.details?.resourceOwner));
  // AZDIGI: a customer who chose a password or passkey at registration sets it up now. The emailed code is granted
  // later (sendPassword) or on the next sign-in, because the set-up pages only accept an account without any method.
  const setupPath =
    !verification.cleaned && authMethodResponse.authMethodTypes.length === 0
      ? SETUP_PATHS.get(command.setup ?? "")
      : undefined;
  if (
    otpFirstOrg &&
    !setupPath &&
    !hasPrimaryMethod &&
    !authMethodResponse.authMethodTypes.includes(AuthenticationMethodType.OTP_EMAIL)
  ) {
    const granted = await addOTPEmail({ serviceConfig, userId: user.userId })
      .then(() => true)
      .catch((error: unknown) => {
        logger.warn("could not add the OTP_EMAIL method after verification", { userId: user.userId, error: String(error) });
        return false;
      });
    if (granted) {
      authMethodResponse.authMethodTypes = [...authMethodResponse.authMethodTypes, AuthenticationMethodType.OTP_EMAIL];
    }
  }
  const otpFirstReady = otpFirstOrg && authMethodResponse.authMethodTypes.includes(AuthenticationMethodType.OTP_EMAIL);

  // if no primary auth methods are found on the user, redirect to set one up
  // AZDIGI: not after a removal, the set-up pages refuse an account that still lists a password. Its owner continues
  // on the success page and resets the password by mail.
  if (!hasPrimaryMethod && !otpFirstReady && !verification.cleaned) {
    if (!session) {
      const checks = create(ChecksSchema, {
        user: {
          search: {
            case: "loginName",
            value: userResponse.user.preferredLoginName,
          },
        },
      });

      const result = await createSessionAndUpdateCookie({
        checks,
        requestId: command.requestId,
      });
      session = result.session;
    }

    if (!session) {
      return { error: t("errors.couldNotCreateSession") };
    }

    const params = new URLSearchParams({
      sessionId: session.id,
    });

    if (session.factors?.user?.loginName) {
      params.set("loginName", session.factors?.user?.loginName);
    }

    if (command.requestId) {
      params.set("requestId", command.requestId);
    }

    // remember the successful verification for this browser (signed with a server-only secret),
    // checks are done for users with invalid sessions and invalid userAgentId
    // AZDIGI: for the address the account has now
    const address = user.type?.case === "human" ? user.type.value.email?.email : undefined;
    await setUserVerificationCheckCookie(user.userId, address ?? "");

    if (setupPath) {
      params.set("userId", user.userId);
      params.set("initial", "true"); // /password/set: this browser has just verified the address, no second code
      if (user.details?.resourceOwner) params.set("organization", user.details.resourceOwner);
      return { redirect: `${setupPath}?${params}` };
    }

    return { redirect: `/authenticator/set?${params}` };
  }

  // if no session found only show success page,
  // if user is invited, recreate invite flow to not depend on session
  if (!session?.factors?.user?.id || (verification.cleaned && !hasPrimaryMethod && !otpFirstReady)) {
    const verifySuccessParams = new URLSearchParams({});

    if (command.userId) {
      verifySuccessParams.set("userId", command.userId);
    }

    if (("loginName" in command && command.loginName) || user.preferredLoginName) {
      verifySuccessParams.set(
        "loginName",
        "loginName" in command && command.loginName ? command.loginName : user.preferredLoginName,
      );
    }
    if (command.requestId) {
      verifySuccessParams.set("requestId", command.requestId);
    }
    if (command.organization) {
      verifySuccessParams.set("organization", command.organization);
    }

    return { redirect: `/verify/success?${verifySuccessParams}` };
  }

  // AZDIGI: fresh, these settings decide the next factor
  const loginSettings = await getLoginSettings({ serviceConfig, organization: user.details?.resourceOwner, fresh: true });

  // redirect to mfa factor if user has one, or redirect to set one up
  const mfaFactorCheck = await checkMFAFactors(
    serviceConfig,
    session,
    loginSettings,
    authMethodResponse.authMethodTypes,
    command.organization,
    command.requestId,
    { otpFirstOrg },
  );

  if (mfaFactorCheck?.redirect) {
    // AZDIGI: presentation context only, the OTP page checks the live verified email before showing success
    if (mfaFactorCheck.redirect.startsWith("/otp/email?")) {
      const params = new URLSearchParams(mfaFactorCheck.redirect.split("?")[1]);
      params.set("emailVerified", "true");
      return { redirect: "/otp/email?" + params };
    }
    return mfaFactorCheck;
  }

  // login user if no additional steps are required
  if (command.requestId && session.id) {
    return completeFlowOrGetUrl(
      {
        sessionId: session.id,
        requestId: command.requestId,
        organization: command.organization ?? session.factors?.user?.organizationId,
      },
      loginSettings?.defaultRedirectUri,
    );
  }

  // Regular flow - return URL for client-side navigation
  return completeFlowOrGetUrl(
    {
      loginName: session.factors.user.loginName,
      organization: session.factors?.user?.organizationId,
    },
    loginSettings?.defaultRedirectUri,
  );
}

type resendVerifyEmailCommand = {
  userId: string;
  isInvite: boolean;
  requestId?: string;
  /** AZDIGI: what a new customer chose at registration, so that the link in the new mail keeps it */
  setup?: string;
};

export async function resendVerification(command: resendVerifyEmailCommand) {
  const t = await getTranslations("verify");
  const _headers = await headers();

  // AZDIGI: a published action that mails any user id it is given, before sign-in. Every new code voids the previous
  // one, so it is held to the client IP's code budget (the same limiter as code requests; the IP comes only from the
  // proxy's trusted header) and to one mail per user and kind per minute, shared with the automatic send.
  const ip = clientIpFromHeaders(_headers);
  const perIp = ip ? limiters.otpSendPerIp.hit(`ip:${ip}`) : { allowed: true, retryAfterMs: 0 };
  if (!perIp.allowed) {
    return { error: t("errors.tooManyCodeRequests", { minutes: Math.max(1, Math.ceil(perIp.retryAfterMs / 60000)) }) };
  }
  if (!claimVerifyPageSend(command.userId, command.isInvite ? "invite" : "email")) {
    return { error: t("errors.tooManyCodeRequests", { minutes: 1 }) };
  }

  const { serviceConfig } = getServiceConfig(_headers);
  const hostWithProtocol = await getPublicHostWithProtocol(_headers);

  const basePath = process.env.NEXT_PUBLIC_BASE_PATH ?? "";
  const urlTemplate = buildVerificationUrlTemplate(
    hostWithProtocol,
    basePath,
    command.isInvite,
    command.requestId,
    command.setup,
  );

  return command.isInvite
    ? createInviteCode({
        serviceConfig,
        userId: command.userId,
        urlTemplate,
      }).catch((error) => {
        if (error.code === 9) {
          return { error: t("errors.userAlreadyVerified") };
        }
        return { error: t("errors.couldNotResendInvite") };
      })
    : zitadelSendEmailCode({
        serviceConfig,
        userId: command.userId,
        urlTemplate,
      });
}
