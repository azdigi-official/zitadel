"use server";

import { completeFlowOrGetUrl } from "@/lib/actions/flow";
import { accountChosenHere } from "@/lib/azdigi/account-lookup";
import { clientIpFromHeaders } from "@/lib/azdigi/client-ip";
import { refuseCodeAttempt } from "@/lib/azdigi/code-attempts";
import {
  hidingUnknownAccounts,
  hidingUnknownAccountsInSearch,
  withMinimumDuration,
  withMinimumDurationWhen,
} from "@/lib/azdigi/decoy";
import { estimateUnlockAt, orgKindFromSettings } from "@/lib/azdigi/lockout";
import { isOtpFirstOrg } from "@/lib/azdigi/org-lookup";
import { claimResetMail, claimResetMailTo } from "@/lib/azdigi/rate-limit";
import { hasVerifiedAddress } from "@/lib/azdigi/verified-address";
import { equalsIgnoreCase } from "@/lib/server/auth-utils";
import { getSessionCookieById, getSessionCookieByLoginName } from "@/lib/server/cookies";
import { isClassifiedError } from "@/lib/server/grpc/interceptors/error-classification";
import { getPublicHostWithProtocol } from "@/lib/server/host";
import { createLogger } from "@/lib/server/logger";
import { recordAuthAttempt, recordAuthFailure, recordAuthSuccess } from "@/lib/server/metrics";
import { getServiceConfig } from "@/lib/server/service-url";
import { createSessionAndUpdateCookie, setSessionAndUpdateCookie } from "@/lib/server/session-cookie";
import {
  checkEmailVerification,
  checkMFAFactors,
  checkPasswordChangeRequired,
  checkUserVerification,
} from "@/lib/server/verify-helper";
import {
  addOTPEmail,
  getLockoutSettings,
  getLoginSettings,
  getPasswordExpirySettings,
  getSession,
  getUserByID,
  listAuthenticationMethodTypes,
  passwordReset,
  searchUsers,
  setPassword,
  setUserPassword,
} from "@/lib/server/zitadel";
import { Code, create, Duration } from "@zitadel/client";
import { Checks, ChecksSchema } from "@zitadel/proto/zitadel/session/v2/session_service_pb";
import { LoginSettings } from "@zitadel/proto/zitadel/settings/v2/login_settings_pb";
import { User, UserState } from "@zitadel/proto/zitadel/user/v2/user_pb";
import { AuthenticationMethodType, SetPasswordRequestSchema } from "@zitadel/proto/zitadel/user/v2/user_service_pb";
import { getTranslations } from "next-intl/server";
import { headers } from "next/headers";

const logger = createLogger("password");

type ResetPasswordCommand = {
  loginName: string;
  organization?: string;
  defaultOrganization?: string;
  requestId?: string;
};

/**
 * AZDIGI: a minimum duration for every answer, so a name nobody has does not stand out. It replaces upstream's 2 s sleep for
 * such names, which came on top of the lookups and made them slower than an account.
 */
export async function resetPassword(command: ResetPasswordCommand) {
  return withMinimumDuration(() => resetPasswordNow(command), 2000, 500);
}

async function resetPasswordNow(command: ResetPasswordCommand) {
  const _headers = await headers();

  // AZDIGI: a published action that mails before sign-in, and every new code voids the one before. Refused by the typed
  // name, before the lookup: an account and a name nobody has get the same answer.
  const mail = claimResetMail(clientIpFromHeaders(_headers), command.loginName);
  if (!mail.allowed) {
    const tCode = await getTranslations("verify.errors");
    return { error: tCode("tooManyCodeRequests", { minutes: Math.max(1, Math.ceil(mail.retryAfterMs / 60000)) }) };
  }

  const { serviceConfig } = getServiceConfig(_headers);

  const t = await getTranslations("password");

  // Get the original host that the user sees with protocol
  const hostWithProtocol = await getPublicHostWithProtocol(_headers);

  // AZDIGI: customers' organisations hide who has an account (decoy.ts)
  const settingsOf = command.organization ?? command.defaultOrganization;
  const loginSettings = await hidingUnknownAccountsInSearch(
    serviceConfig,
    await getLoginSettings({ serviceConfig, organization: settingsOf }),
    { searched: command.organization, settingsOf },
  );

  if (!loginSettings) {
    return { error: t("errors.couldNotSendResetLink") };
  }

  if (loginSettings.hidePasswordReset) {
    return { error: t("errors.passwordResetNotAllowed") };
  }

  // AZDIGI: the account this browser is signing in to, before a search that may not find its login name again
  const chosen = await accountChosenHere(serviceConfig, command.loginName, command.organization);
  const searchResult = chosen
    ? { result: [chosen] }
    : await searchUsers({
        serviceConfig,
        searchValue: command.loginName,
        organizationId: command.organization,
        loginSettings,
      });

  if (
    !searchResult ||
    !("result" in searchResult) ||
    !searchResult.result ||
    searchResult.result.length !== 1 ||
    !searchResult.result[0].userId
  ) {
    if (loginSettings.ignoreUnknownUsernames) {
      return {};
    }
    return { error: t("errors.couldNotSendResetLink") };
  }
  const user = searchResult.result[0];
  const humanUser = user.type.case === "human" ? user.type.value : undefined;

  const userLoginSettings = await hidingUnknownAccounts(
    serviceConfig,
    await getLoginSettings({ serviceConfig, organization: user.details?.resourceOwner }),
    user.details?.resourceOwner,
  );

  if (userLoginSettings?.disableLoginWithEmail && userLoginSettings?.disableLoginWithPhone) {
    if (!equalsIgnoreCase(user.preferredLoginName, command.loginName)) {
      if (userLoginSettings?.ignoreUnknownUsernames) {
        return {};
      }
      return { error: t("errors.couldNotSendResetLink") };
    }
  } else if (userLoginSettings?.disableLoginWithEmail) {
    if (
      !equalsIgnoreCase(user.preferredLoginName, command.loginName) &&
      !equalsIgnoreCase(humanUser?.phone?.phone, command.loginName)
    ) {
      if (userLoginSettings?.ignoreUnknownUsernames) {
        return {};
      }
      return { error: t("errors.couldNotSendResetLink") };
    }
  } else if (userLoginSettings?.disableLoginWithPhone) {
    if (
      !equalsIgnoreCase(user.preferredLoginName, command.loginName) &&
      !equalsIgnoreCase(humanUser?.email?.email, command.loginName)
    ) {
      if (userLoginSettings?.ignoreUnknownUsernames) {
        return {};
      }
      return { error: t("errors.couldNotSendResetLink") };
    }
  }

  const userId = user.userId;
  const basePath = process.env.NEXT_PUBLIC_BASE_PATH ?? "";

  // AZDIGI: a mail went out within the last minute, asked for under another name of the account. Saying so would tell
  // that the name exists; the code in that mail stays good.
  if (!claimResetMailTo(userId)) {
    logger.info("password reset mail not repeated", { userId });
    return {};
  }

  // AZDIGI: never Zitadel's own answer, which names the organisation of an account that exists
  const sent = await passwordReset({
    serviceConfig,
    userId,
    urlTemplate:
      `${hostWithProtocol}${basePath}/password/set?code={{.Code}}&userId={{.UserID}}&organization={{.OrgID}}` +
      (command.requestId ? `&requestId=${command.requestId}` : ""),
  }).then(
    () => true,
    (error: unknown) => {
      logger.error("could not send the password reset mail", { userId, error: String(error) });
      return false;
    },
  );

  return sent || loginSettings.ignoreUnknownUsernames || userLoginSettings?.ignoreUnknownUsernames
    ? {}
    : { error: t("errors.couldNotSendResetLink") };
}

export type UpdateSessionCommand = {
  loginName: string;
  organization?: string;
  defaultOrganization?: string;
  checks: Checks;
  requestId?: string;
};

type SendPasswordResult =
  { error: string } | { redirect: string } | { samlData: { url: string; fields: Record<string, string> } };

/**
 * AZDIGI: refusals take a minimum time (decoy.ts withMinimumDurationWhen) so a wrong password for a real account and
 * one for an unknown name cannot be told apart by response time; a successful sign-in is not delayed.
 */
export async function sendPassword(command: UpdateSessionCommand): Promise<SendPasswordResult> {
  return withMinimumDurationWhen(
    () => sendPasswordNow(command),
    (result) => !!result && "error" in result,
  );
}

async function sendPasswordNow(command: UpdateSessionCommand): Promise<SendPasswordResult> {
  const _headers = await headers();
  const { serviceConfig } = getServiceConfig(_headers);
  const t = await getTranslations("password");

  recordAuthAttempt("password", command.organization);

  let sessionCookie = await getSessionCookieByLoginName({
    loginName: command.loginName,
    organization: command.organization,
  });

  let session;
  let user: User | undefined;
  let loginSettingsByContext: LoginSettings | undefined;
  let loginSettingsByUser: LoginSettings | undefined;

  // Perform policy check on context settings first if available, or fetch them if needed
  if (!sessionCookie) {
    if (!loginSettingsByContext) {
      // AZDIGI: the OTP-first organisation answers like ignoreUnknownUsernames (decoy.ts hidingUnknownAccounts)
      loginSettingsByContext = await hidingUnknownAccounts(
        serviceConfig,
        await getLoginSettings({ serviceConfig, organization: command.organization ?? command.defaultOrganization }),
        command.organization ?? command.defaultOrganization,
      );
    }

    if (loginSettingsByContext && !loginSettingsByContext.allowLocalAuthentication) {
      recordAuthFailure("password", "local_auth_not_allowed", command.organization);
      return { error: t("errors.localAuthenticationNotAllowed") };
    }
  }

  if (sessionCookie) {
    try {
      loginSettingsByUser = await getLoginSettings({ serviceConfig, organization: sessionCookie.organization });

      if (loginSettingsByUser) {
        if (!loginSettingsByUser.allowLocalAuthentication) {
          recordAuthFailure("password", "local_auth_not_allowed", command.organization);
          return { error: t("errors.localAuthenticationNotAllowed") };
        }

        let lifetime = loginSettingsByUser.passwordCheckLifetime;

        if (!lifetime || !lifetime.seconds) {
          logger.warn("No password lifetime provided, defaulting to 24 hours");
          lifetime = {
            seconds: BigInt(60 * 60 * 24), // default to 24 hours
            nanos: 0,
          } as Duration;
        }

        session = await setSessionAndUpdateCookie({
          recentCookie: sessionCookie,
          // Only the password check: any other check the caller sends would get the password check lifetime.
          checks: create(ChecksSchema, {
            password: { password: command.checks.password?.password },
          }),
          requestId: command.requestId,
          lifetime,
        });
      } else {
        // Force fallback if settings can't be loaded
        throw new Error("Could not load login settings");
      }
    } catch {
      logger.warn("[Password] Could not update session");
      // If the session was terminated or any other error occurred during update,
      // we fall back to creating a new session.
      sessionCookie = undefined;
      session = undefined;
    }
  }

  if (!sessionCookie) {
    if (!loginSettingsByContext) {
      // AZDIGI: the OTP-first organisation answers like ignoreUnknownUsernames (decoy.ts hidingUnknownAccounts)
      loginSettingsByContext = await hidingUnknownAccounts(
        serviceConfig,
        await getLoginSettings({ serviceConfig, organization: command.organization ?? command.defaultOrganization }),
        command.organization ?? command.defaultOrganization,
      );
    }

    // Force fallback if settings can't be loaded
    if (!loginSettingsByContext) {
      // this is a fake error message to hide that the user does not even exist
      recordAuthFailure("password", "settings_unavailable", command.organization);
      return { error: t("errors.couldNotVerifyPassword") };
    }

    const searchResult = await searchUsers({
      serviceConfig,
      searchValue: command.loginName,
      organizationId: command.organization,
      loginSettings: loginSettingsByContext,
    });

    if (
      searchResult &&
      "result" in searchResult &&
      searchResult.result &&
      searchResult.result.length === 1 &&
      searchResult.result[0].userId
    ) {
      user = searchResult.result[0];
      const humanUser = user.type.case === "human" ? user.type.value : undefined;

      const userLoginSettings = await getLoginSettings({ serviceConfig, organization: user.details?.resourceOwner });

      if (!userLoginSettings) {
        recordAuthFailure("password", "settings_unavailable", command.organization);
        return {
          error: t(
            loginSettingsByContext.ignoreUnknownUsernames
              ? "errors.failedToAuthenticateNoLimit"
              : "errors.couldNotVerifyPassword",
          ),
        };
      }
      if (!userLoginSettings.allowLocalAuthentication) {
        recordAuthFailure("password", "local_auth_not_allowed", command.organization);
        if (loginSettingsByContext?.ignoreUnknownUsernames) {
          return { error: t("errors.failedToAuthenticateNoLimit") };
        }
        return { error: t("errors.localAuthenticationNotAllowed") };
      }
      // AZDIGI: loginSettingsByUser is re-read fresh for the user's organisation below

      // recheck login settings after user discovery, as the search might have been done without org scope
      if (userLoginSettings.disableLoginWithEmail && userLoginSettings.disableLoginWithPhone) {
        if (!equalsIgnoreCase(user.preferredLoginName, command.loginName)) {
          // emulate user not found to prevent enumeration (use context settings not user settings)
          recordAuthFailure("password", "login_name_mismatch", command.organization);
          if (loginSettingsByContext?.ignoreUnknownUsernames) {
            return { error: t("errors.failedToAuthenticateNoLimit") };
          }
          return { error: t("errors.couldNotVerifyPassword") };
        }
      } else if (userLoginSettings.disableLoginWithEmail) {
        if (
          !equalsIgnoreCase(user.preferredLoginName, command.loginName) &&
          !equalsIgnoreCase(humanUser?.phone?.phone, command.loginName)
        ) {
          recordAuthFailure("password", "login_name_mismatch", command.organization);
          if (loginSettingsByContext?.ignoreUnknownUsernames) {
            return { error: t("errors.failedToAuthenticateNoLimit") };
          }
          return { error: t("errors.couldNotVerifyPassword") };
        }
      } else if (userLoginSettings.disableLoginWithPhone) {
        if (
          !equalsIgnoreCase(user.preferredLoginName, command.loginName) &&
          !equalsIgnoreCase(humanUser?.email?.email, command.loginName)
        ) {
          recordAuthFailure("password", "login_name_mismatch", command.organization);
          if (loginSettingsByContext?.ignoreUnknownUsernames) {
            return { error: t("errors.failedToAuthenticateNoLimit") };
          }
          return { error: t("errors.couldNotVerifyPassword") };
        }
      }

      const checks = create(ChecksSchema, {
        user: { search: { case: "userId", value: user.userId } },
        password: { password: command.checks.password?.password },
      });

      try {
        const result = await createSessionAndUpdateCookie({
          checks,
          requestId: command.requestId,
          lifetime: loginSettingsByContext?.passwordCheckLifetime,
        });
        session = result.session;
        sessionCookie = result.sessionCookie;
      } catch (error: any) {
        if ("failedAttempts" in error && error.failedAttempts) {
          recordAuthFailure("password", "invalid_password", command.organization);
          if (loginSettingsByContext?.ignoreUnknownUsernames) {
            return { error: t("errors.failedToAuthenticateNoLimit") };
          }
          const lockoutSettings = await getLockoutSettings({ serviceConfig, orgId: command.organization });

          const hasLimit =
            lockoutSettings?.maxPasswordAttempts !== undefined && lockoutSettings?.maxPasswordAttempts > BigInt(0);
          const locked = hasLimit && error.failedAttempts >= lockoutSettings?.maxPasswordAttempts;
          const messageKey = hasLimit ? "errors.failedToAuthenticate" : "errors.failedToAuthenticateNoLimit";
          // AZDIGI: the expected unlock time only while the unlock worker is on
          const unlockAt = locked ? estimateUnlockAt(new Date(), orgKindFromSettings(userLoginSettings)) : undefined;

          return {
            error: t(messageKey, {
              failedAttempts: error.failedAttempts,
              maxPasswordAttempts: hasLimit ? String(lockoutSettings?.maxPasswordAttempts ?? 0) : "?",
              lockoutMessage: locked
                ? unlockAt
                  ? t("errors.accountLockedUntil", { time: unlockAt })
                  : t("errors.accountLockedContactAdmin")
                : "",
            }),
          };
        }
        recordAuthFailure("password", "session_creation_failed", command.organization);
        if (loginSettingsByContext?.ignoreUnknownUsernames) {
          return { error: t("errors.failedToAuthenticateNoLimit") };
        }
        return { error: t("errors.couldNotCreateSessionForUser") };
      }
    } else {
      // this is a fake error message to hide that the user does not even exist
      recordAuthFailure("password", "user_not_found", command.organization);
      if (loginSettingsByContext?.ignoreUnknownUsernames) {
        return { error: t("errors.failedToAuthenticateNoLimit") };
      }
      return { error: t("errors.couldNotVerifyPassword") };
    }
  }

  if (!session?.factors?.user?.id) {
    recordAuthFailure("password", "session_invalid", command.organization);
    if (loginSettingsByContext?.ignoreUnknownUsernames) {
      return { error: t("errors.failedToAuthenticateNoLimit") };
    }
    return { error: t("errors.couldNotCreateSessionForUser") };
  }

  if (!user) {
    const userResponse = await getUserByID({ serviceConfig, userId: session?.factors?.user?.id });
    if (!userResponse.user) {
      recordAuthFailure("password", "user_not_found", command.organization);
      return { error: t("errors.userNotFound") };
    }
    user = userResponse.user;
  }

  if (!session?.factors?.user?.id || !sessionCookie) {
    recordAuthFailure("password", "session_invalid", command.organization);
    if (loginSettingsByContext?.ignoreUnknownUsernames) {
      return { error: t("errors.failedToAuthenticateNoLimit") };
    }
    return { error: t("errors.couldNotCreateSessionForUser") };
  }

  // AZDIGI: fresh, these settings decide whether a second factor is demanded. They are the settings of the user's own
  // organisation (upstream's fix: never the context organisation's, a user of a forced-MFA organisation must not skip
  // the second factor by signing in through another organisation's context).
  loginSettingsByUser = await getLoginSettings({
    serviceConfig,
    organization:
      session.factors?.user?.organizationId ??
      sessionCookie.organization ??
      command.organization ??
      command.defaultOrganization,
    fresh: true,
  });

  const otpFirstOrg = await isOtpFirstOrg(serviceConfig, session.factors?.user?.organizationId);

  const humanUser = user.type.case === "human" ? user.type.value : undefined;

  const expirySettings = await getPasswordExpirySettings({
    serviceConfig,
    orgId: command.organization ?? session.factors?.user?.organizationId,
  });

  // check if the user has to change password first
  const passwordChangedCheck = checkPasswordChangeRequired(
    expirySettings,
    session,
    humanUser,
    command.organization,
    command.requestId,
  );

  if (passwordChangedCheck?.redirect) {
    return passwordChangedCheck;
  }

  // throw error if user is in initial state here and do not continue
  if (user.state === UserState.INITIAL) {
    recordAuthFailure("password", "user_initial_state", command.organization);
    return { error: t("errors.initialUserNotSupported") };
  }

  // check to see if user was verified
  const emailVerificationCheck = await checkEmailVerification(
    session,
    humanUser,
    command.organization,
    command.requestId,
    serviceConfig,
  );

  if (emailVerificationCheck?.redirect) {
    return emailVerificationCheck;
  }

  // if password, check if user has MFA methods
  let authMethods;
  if (command.checks && command.checks.password && session.factors?.user?.id) {
    const response = await listAuthenticationMethodTypes({ serviceConfig, userId: session.factors.user.id });
    if (response.authMethodTypes && response.authMethodTypes.length) {
      authMethods = response.authMethodTypes;
    }
  }

  if (!authMethods) {
    recordAuthFailure("password", "no_auth_methods", command.organization);
    return { error: t("errors.couldNotVerifyPassword") };
  }

  const mfaFactorCheck = await checkMFAFactors(
    serviceConfig,
    session,
    loginSettingsByUser,
    authMethods,
    command.organization,
    command.requestId,
    { otpFirstOrg },
  );

  if (mfaFactorCheck?.redirect) {
    return mfaFactorCheck;
  }

  // AZDIGI: a customer who signed in with a password and has a verified email gets the OTP_EMAIL method, so the next
  // sign-in can be the email code alone
  if (otpFirstOrg && humanUser?.email?.isVerified && !authMethods.includes(AuthenticationMethodType.OTP_EMAIL)) {
    await addOTPEmail({ serviceConfig, userId: session.factors.user.id }).catch((error: unknown) => {
      logger.warn("could not add the OTP_EMAIL method", { userId: session.factors?.user?.id, error: String(error) });
    });
  }

  let result: Awaited<ReturnType<typeof completeFlowOrGetUrl>>;

  if (command.requestId && session.id) {
    // OIDC/SAML flow
    logger.info("Password auth: OIDC/SAML flow with requestId:", { requestId: command.requestId, sessionId: session.id });
    result = await completeFlowOrGetUrl(
      {
        sessionId: session.id,
        requestId: command.requestId,
        organization: command.organization ?? session.factors?.user?.organizationId,
      },
      loginSettingsByUser?.defaultRedirectUri,
    );
  } else {
    // Regular flow (no requestId)
    logger.info("Password auth: Regular flow with loginName:", { loginName: session.factors.user.loginName });
    result = await completeFlowOrGetUrl(
      {
        loginName: session.factors.user.loginName,
        organization: session.factors?.user?.organizationId,
      },
      loginSettingsByUser?.defaultRedirectUri,
    );
  }

  if (result && typeof result === "object") {
    if ("redirect" in result) {
      recordAuthSuccess("password", command.organization);
    } else if ("error" in result) {
      recordAuthFailure("password", "flow_error", command.organization);
    }
    return result;
  }

  recordAuthFailure("password", "navigation_failed", command.organization);
  return { error: "Authentication completed but navigation failed" };
}

// this function lets users with code set a password or users with valid User Verification Check
export async function changePassword(command: { code?: string; userId: string; password: string; organization?: string }) {
  const _headers = await headers();
  // AZDIGI: a new password the policy refuses costs an attempt too; the form checks the policy before it sends
  const refused = command.code ? await refuseCodeAttempt("password", _headers, command.userId) : undefined;
  if (refused) {
    return refused;
  }
  const { serviceConfig } = getServiceConfig(_headers);
  const t = await getTranslations("password");

  // check for init state
  const { user } = await getUserByID({ serviceConfig, userId: command.userId });

  if (!user || user.userId !== command.userId) {
    const loginSettings = await getLoginSettings({ serviceConfig, organization: command.organization });
    if (loginSettings?.ignoreUnknownUsernames) {
      return { error: t("set.errors.couldNotSetPassword") };
    }
    return { error: t("errors.couldNotSendResetLink") };
  }
  const userId = user.userId;

  if (user.state === UserState.INITIAL) {
    return { error: t("errors.userInitialStateNotSupported") };
  }

  // check if the user has no password set in order to set a password
  if (!command.code) {
    const authmethods = await listAuthenticationMethodTypes({ serviceConfig, userId });

    // if the user has no authmethods set, we need to check if the user was verified
    if (authmethods.authMethodTypes.length !== 0) {
      return {
        error: t("errors.codeOrVerificationRequired"),
      };
    }

    // check if a verification was done earlier
    const hasValidUserVerificationCheck = await checkUserVerification(user.userId);

    if (!hasValidUserVerificationCheck) {
      return { error: t("errors.verificationRequired") };
    }

    // AZDIGI: the first password needs a verified address (lib/azdigi/verified-address.ts). The answer is the one
    // above, so it says nothing about the account.
    if (!(await hasVerifiedAddress(serviceConfig, userId))) {
      return { error: t("errors.verificationRequired") };
    }
  }

  return setUserPassword({ serviceConfig, userId, password: command.password, code: command.code });
}

type CheckSessionAndSetPasswordCommand = {
  sessionId: string;
  currentPassword: string;
  password: string;
};

export async function checkSessionAndSetPassword({
  sessionId,
  currentPassword,
  password,
}: CheckSessionAndSetPasswordCommand) {
  const _headers = await headers();
  const { serviceConfig } = getServiceConfig(_headers);
  const t = await getTranslations("password");

  const sessionCookie = await getSessionCookieById({ sessionId });

  if (!sessionCookie) {
    return { error: "Could not load session cookie" };
  }

  let session;
  try {
    const sessionResponse = await getSession({
      serviceConfig,
      sessionId: sessionCookie.id,
      sessionToken: sessionCookie.token,
    });
    session = sessionResponse.session;
  } catch (error) {
    logger.error("Error getting session:", { error });
    return { error: "Could not load session" };
  }

  if (!session || !session.factors?.user?.id) {
    return { error: t("errors.couldNotLoadSession") };
  }

  const loginSettings = await getLoginSettings({
    serviceConfig,
    organization: sessionCookie.organization,
  });

  // the session cookie carries the user's organization, so these are the user's org settings
  if (loginSettings && !loginSettings.allowLocalAuthentication) {
    return { error: t("errors.localAuthenticationNotAllowed") };
  }

  let lifetime = loginSettings?.passwordCheckLifetime;
  if (!lifetime || !lifetime.seconds) {
    lifetime = {
      seconds: BigInt(60 * 60 * 24),
      nanos: 0,
    } as Duration;
  }

  const checks = create(ChecksSchema, {
    password: { password: currentPassword },
  });

  try {
    await setSessionAndUpdateCookie({
      recentCookie: sessionCookie,
      checks,
      lifetime,
      requestId: sessionCookie.requestId,
    });
  } catch (error: any) {
    if ("failedAttempts" in error && error.failedAttempts) {
      if (loginSettings?.ignoreUnknownUsernames) {
        return { error: t("errors.failedToAuthenticateNoLimit") };
      }
      const lockoutSettings = await getLockoutSettings({ serviceConfig, orgId: sessionCookie.organization });

      const hasLimit =
        lockoutSettings?.maxPasswordAttempts !== undefined && lockoutSettings?.maxPasswordAttempts > BigInt(0);
      const locked = hasLimit && error.failedAttempts >= lockoutSettings?.maxPasswordAttempts;
      const messageKey = hasLimit ? "errors.failedToAuthenticate" : "errors.failedToAuthenticateNoLimit";

      return {
        error: t(messageKey, {
          failedAttempts: error.failedAttempts,
          maxPasswordAttempts: hasLimit ? String(lockoutSettings?.maxPasswordAttempts ?? 0) : "?",
          lockoutMessage: locked ? t("errors.accountLockedContactAdmin") : "",
        }),
      };
    }
    if (loginSettings?.ignoreUnknownUsernames) {
      return { error: t("change.errors.couldNotVerifyPassword") };
    }
    return { error: t("change.errors.currentPasswordInvalid") };
  }

  const payload = create(SetPasswordRequestSchema, {
    userId: session.factors.user.id,
    newPassword: {
      password,
    },
  });

  return setPassword({ serviceConfig, payload }).catch((error) => {
    // throw error if failed precondition (ex. User is not yet initialized)
    if (isClassifiedError(error) && error.code === Code.FailedPrecondition && error.message) {
      return { error: t("errors.failedPrecondition") };
    }
    return { error: "Could not set password" };
  });
}
