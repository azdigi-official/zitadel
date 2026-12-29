"use server";

import { completeFlowOrGetUrl } from "@/lib/actions/flow";
import { addressIsTaken } from "@/lib/azdigi/account-lookup";
import { createAccountForCodeStep, startIdpCodeStep } from "@/lib/azdigi/idp-code-step";
import { verifyEmailFromIdp } from "@/lib/azdigi/idp-email";
import { intentMailbox, providerRunsMailbox } from "@/lib/azdigi/idp-mailbox";
import { idpCreationRefusal, idpTargetOrg } from "@/lib/azdigi/idp-org";
import { registrationOrgId } from "@/lib/azdigi/org-lookup";
import { sendVerificationOnce } from "@/lib/azdigi/verification-mail";
import { getBindingIdCookie } from "@/lib/server/fingerprint";
import { isIdpFlowProofValid } from "@/lib/server/idp-flow-proof";
import { createLogger } from "@/lib/server/logger";
import { getServiceConfig } from "@/lib/server/service-url";
import { createSessionAndUpdateCookie, createSessionForIdpAndUpdateCookie } from "@/lib/server/session-cookie";
import { checkMFAFactors } from "@/lib/server/verify-helper";
import {
  addHumanUser,
  addIDPLink,
  getIDPByID,
  getLoginSettings,
  listAuthenticationMethodTypes,
  retrieveIDPIntent,
} from "@/lib/server/zitadel";
import { Code, ConnectError, Duration, create } from "@zitadel/client";
import { Factors } from "@zitadel/proto/zitadel/session/v2/session_pb";
import { Checks, ChecksSchema } from "@zitadel/proto/zitadel/session/v2/session_service_pb";
import { getTranslations } from "next-intl/server";
import { headers } from "next/headers";

const logger = createLogger("register");

const MAX_SESSION_RETRIES = 3;
const RETRY_DELAYS_MS = [500, 1000, 2000];

/**
 * After user creation, backend projections (users, login_names) may not be updated yet.
 * This helper retries createSessionAndUpdateCookie on NotFound errors with increasing delays.
 */
async function createSessionWithRetry(command: { checks: Checks; requestId: string | undefined; lifetime?: Duration }) {
  let lastError: unknown;
  for (let attempt = 0; attempt < MAX_SESSION_RETRIES; attempt++) {
    try {
      return await createSessionAndUpdateCookie(command);
    } catch (error) {
      lastError = error;
      const isNotFound = error instanceof ConnectError && error.code === Code.NotFound;
      const isLastAttempt = attempt + 1 >= MAX_SESSION_RETRIES;
      if (!isNotFound || isLastAttempt) {
        throw error;
      }
      const delay = RETRY_DELAYS_MS[attempt] ?? 2000;
      logger.warn(
        `Session creation failed with NotFound (attempt ${attempt + 1}/${MAX_SESSION_RETRIES}), retrying in ${delay}ms...`,
      );
      await new Promise((resolve) => setTimeout(resolve, delay));
    }
  }
  throw lastError;
}

type RegisterUserCommand = {
  email: string;
  firstName: string;
  lastName: string;
  /** AZDIGI: ignored, self-registration always lands in the organisation named by AZDIGI_REGISTER_ORG_NAME */
  organization: string;
  requestId?: string;
  /** AZDIGI: what the user wants to set up once the address is verified; "otp" (or nothing) sets nothing up */
  method?: "otp" | "passkey" | "password";
};

export type RegisterUserResponse = {
  userId: string;
  sessionId: string;
  factors: Factors | undefined;
};
/** AZDIGI: an email is the login name; a pasted address keeps no outer whitespace and may hold none inside. */
async function emailWhitespaceError(email: unknown): Promise<string | undefined> {
  if (typeof email === "string" && !/\s/.test(email)) return undefined;
  const t = await getTranslations("loginname");
  return t("errors.whitespace");
}

export async function registerUser(
  command: RegisterUserCommand,
): Promise<{ error: string } | { redirect: string } | { samlData: { url: string; fields: Record<string, string> } }> {
  const t = await getTranslations("register");
  command = { ...command, email: typeof command.email === "string" ? command.email.trim() : command.email };
  const whitespace = await emailWhitespaceError(command.email);
  if (whitespace) return { error: whitespace };
  const _headers = await headers();
  const { serviceConfig } = getServiceConfig(_headers);

  // AZDIGI: the client never chooses the organisation, and its policy is read fresh before anything is created
  const organization = await registrationOrgId(serviceConfig);
  if (!organization) {
    return { error: t("errors.registerNotAllowed") };
  }
  const loginSettings = await getLoginSettings({ serviceConfig, organization, fresh: true });

  if (!loginSettings) {
    return { error: t("errors.couldNotGetLoginSettings") };
  }

  if (!loginSettings.allowRegister) {
    return { error: t("errors.registerNotAllowed") };
  }

  if (command.method === "password" && !loginSettings.allowLocalAuthentication) {
    return { error: t("errors.localAuthenticationNotAllowed") };
  }

  // AZDIGI: a second account for a verified address would leave its owner with an ambiguous sign-in. The login name of
  // the first may be another one, so Zitadel does not refuse it; the answer is the one for a taken login name.
  if (await addressIsTaken(serviceConfig, command.email, organization).catch(() => true)) {
    logger.info("Registration refused, the address is taken or could not be checked");
    return { error: t("errors.couldNotCreateUser") };
  }

  // AZDIGI: the account starts without any way to sign in, whatever the request carries. A password or passkey stored
  // before the address is verified would belong to whoever typed the address and keep working after its owner has
  // verified it.
  const addResponse = await addHumanUser({
    serviceConfig,
    email: command.email,
    firstName: command.firstName,
    lastName: command.lastName,
    password: undefined,
    organization,
  }).catch((error) => {
    logger.error("Failed to create user", { error });
    return null;
  });

  if (!addResponse) {
    return { error: t("errors.couldNotCreateUser") };
  }

  const checks = create(ChecksSchema, {
    user: { search: { case: "userId", value: addResponse.userId } },
  });

  const result = await createSessionWithRetry({
    checks,
    requestId: command.requestId,
  }).catch((error) => {
    logger.error("Failed to create session after user creation", { error });
    return null;
  });

  const session = result?.session;

  if (!session || !session.factors?.user) {
    return { error: t("errors.couldNotCreateSession") };
  }

  const user = session.factors.user;
  const params = new URLSearchParams({ loginName: user.loginName, organization: user.organizationId });

  if (command.requestId) {
    params.append("requestId", command.requestId);
  }

  // AZDIGI: verify the address first; sendVerification then leads to the chosen set-up, or grants the emailed code as
  // the first factor of a customer who chose none
  params.set("userId", user.id);
  const setup = command.method === "password" || command.method === "passkey" ? command.method : undefined;
  if (setup) {
    params.set("setup", setup);
  }
  if (await sendVerificationOnce({ userId: user.id, isInvite: false, requestId: command.requestId, setup })) {
    params.set("codeSent", "true");
  }
  return { redirect: "/verify?" + params };
}

type RegisterUserAndLinkToIDPommand = {
  firstName: string;
  lastName: string;
  /** AZDIGI: only a wish, lib/azdigi/idp-org.ts decides */
  organization: string;
  requestId?: string;
  idpIntent: {
    idpIntentId: string;
    idpIntentToken: string;
  };
  /** only used when the IDP did not provide a user name */
  idpUserName: string;
  flowFingerprint?: string;
};

export type registerUserAndLinkToIDPResponse = {
  userId: string;
  sessionId: string;
  factors: Factors | undefined;
};
export async function registerUserAndLinkToIDP(
  command: RegisterUserAndLinkToIDPommand,
): Promise<{ error: string } | { redirect: string } | { samlData: { url: string; fields: Record<string, string> } }> {
  const t = await getTranslations("register");

  const _headers = await headers();
  const { serviceConfig } = getServiceConfig(_headers);

  // AZDIGI: the same organisation rule as the automatic creation, never the one the browser names
  const organization = await idpTargetOrg(serviceConfig, command.organization);
  if (!organization) {
    return { error: t("errors.registerNotAllowed") };
  }

  const loginSettings = await getLoginSettings({ serviceConfig, organization, fresh: true });

  if (!loginSettings) {
    return { error: t("errors.couldNotGetLoginSettings") };
  }

  if (!loginSettings.allowRegister) {
    return { error: t("errors.registerNotAllowed") };
  }

  // the intent must belong to an IdP flow started in this browser (login CSRF)
  const bindingIdCookie = await getBindingIdCookie();
  if (!isIdpFlowProofValid(command.flowFingerprint, bindingIdCookie?.value)) {
    logger.warn("IDP flow fingerprint missing or mismatch on registration");
    return { error: t("errors.sessionMismatch") };
  }

  // The external identity to link is read from the intent, which proves the user authenticated at
  // the IDP. The browser only passes the intent id and token, so it can't link another identity.
  const intent = await retrieveIDPIntent({
    serviceConfig,
    id: command.idpIntent.idpIntentId,
    token: command.idpIntent.idpIntentToken,
  }).catch((error) => {
    logger.warn("registerUserAndLinkToIDP: could not retrieve IDP intent", { error });
    return undefined;
  });

  const idpInformation = intent?.idpInformation;

  if (!intent || !idpInformation?.idpId || !idpInformation.userId) {
    return { error: t("errors.couldNotLinkIDP") };
  }

  // AZDIGI: the address comes from the provider as well. One typed in the browser would let anybody hang their own
  // Google account on an account in somebody else's name.
  const mailbox = intentMailbox(intent);
  const refusal = await idpCreationRefusal({
    serviceConfig,
    organizationId: organization,
    email: mailbox.email,
    emailVerified: mailbox.verified,
  });
  if (refusal || !mailbox.email) {
    logger.info("Account creation from the identity provider refused", { reason: refusal });
    return { error: t("errors.couldNotCreateUser") };
  }

  // AZDIGI: only a provider that runs the mailbox proves it; otherwise the code comes first (lib/azdigi/idp-code-step.ts)
  const idp = await getIDPByID({ serviceConfig, id: idpInformation.idpId }).catch(() => undefined);
  const codeStep = {
    email: mailbox.email,
    organization,
    requestId: command.requestId,
    intentId: command.idpIntent.idpIntentId,
    intentToken: command.idpIntent.idpIntentToken,
  };
  if (!providerRunsMailbox(idp, intent)) {
    return createAccountForCodeStep({
      ...codeStep,
      serviceConfig,
      firstName: command.firstName,
      lastName: command.lastName,
    });
  }

  const addUserResponse = await addHumanUser({
    serviceConfig,
    email: mailbox.email,
    firstName: command.firstName,
    lastName: command.lastName,
    organization,
  });

  const verified = await verifyEmailFromIdp({
    serviceConfig,
    userId: addUserResponse.userId,
    providerEmail: mailbox.email,
    providerEmailVerified: mailbox.verified,
  });
  if (!verified) {
    return startIdpCodeStep({ ...codeStep, userId: addUserResponse.userId });
  }

  const idpLink = await addIDPLink({
    serviceConfig,
    idp: {
      id: idpInformation.idpId,
      userId: idpInformation.userId,
      userName: idpInformation.userName || command.idpUserName,
    },
    userId: addUserResponse.userId,
  });

  if (!idpLink) {
    return { error: t("errors.couldNotLinkIDP") };
  }

  const session = await createSessionForIdpAndUpdateCookie({
    requestId: command.requestId,
    userId: addUserResponse.userId, // the user we just created
    idpIntent: command.idpIntent,
    lifetime: loginSettings?.externalLoginCheckLifetime,
  });

  if (!session || !session.factors?.user) {
    return { error: t("errors.couldNotCreateSession") };
  }

  // const userResponse = await getUserByID({
  //   serviceConfig.baseUrl,
  //   userId: session?.factors?.user?.id,
  // });

  // if (!userResponse.user) {
  //   return { error: "User not found in the system" };
  // }

  // const humanUser = userResponse.user.type.case === "human" ? userResponse.user.type.value : undefined;

  // check to see if user was verified
  // const emailVerificationCheck = checkEmailVerification(session, humanUser, command.organization, command.requestId);

  // if (emailVerificationCheck?.redirect) {
  //   return emailVerificationCheck;
  // }

  // check if user has MFA methods
  let authMethods;
  if (session.factors?.user?.id) {
    const response = await listAuthenticationMethodTypes({ serviceConfig, userId: session.factors.user.id });
    if (response.authMethodTypes && response.authMethodTypes.length) {
      authMethods = response.authMethodTypes;
    }
  }

  // Always check MFA factors, even if no auth methods are configured
  // This ensures that force MFA settings are respected
  const mfaFactorCheck = await checkMFAFactors(
    serviceConfig,
    session,
    loginSettings,
    authMethods || [], // Pass empty array if no auth methods
    organization,
    command.requestId,
  );

  if (mfaFactorCheck?.redirect) {
    return mfaFactorCheck;
  }

  return completeFlowOrGetUrl(
    command.requestId && session.id
      ? {
          sessionId: session.id,
          requestId: command.requestId,
          organization: session.factors.user.organizationId,
        }
      : {
          loginName: session.factors.user.loginName,
          organization: session.factors.user.organizationId,
        },
    loginSettings?.defaultRedirectUri,
  );
}
