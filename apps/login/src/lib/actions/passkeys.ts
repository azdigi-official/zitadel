"use server";

import { completeFlowOrGetUrl } from "@/lib/actions/flow";
import { updateOrCreateSession } from "@/lib/actions/session";
import { refuseCodeAttempt } from "@/lib/azdigi/code-attempts";
import { ENROLMENT_REFUSED, enrolmentAuthorizationError } from "@/lib/azdigi/enrolment-guard";
import { rememberCodeStartedRegistration, wasStartedWithCode } from "@/lib/azdigi/passkey-registration-proof";
import { isSelfRegistrationOrg } from "@/lib/azdigi/self-registration";
import { hasVerifiedAddress } from "@/lib/azdigi/verified-address";
import { getSessionCookieById } from "@/lib/server/cookies";
import { getPublicHost } from "@/lib/server/host";
import { createLogger } from "@/lib/server/logger";
import { getServiceConfig } from "@/lib/server/service-url";
import { createSessionAndUpdateCookie } from "@/lib/server/session-cookie";
import { checkEmailVerification } from "@/lib/server/verify-helper";
import {
  createPasskeyRegistrationLink,
  getLoginSettings,
  getSession,
  getUserByID,
  registerPasskey,
  ServiceConfig,
  verifyPasskeyRegistration as zitadelVerifyPasskeyRegistration,
} from "@/lib/server/zitadel";
import { create } from "@zitadel/client";
import { Session } from "@zitadel/proto/zitadel/session/v2/session_pb";
import { Checks, ChecksSchema, GetSessionResponse } from "@zitadel/proto/zitadel/session/v2/session_service_pb";
import { User } from "@zitadel/proto/zitadel/user/v2/user_pb";
import {
  RegisterPasskeyResponse,
  VerifyPasskeyRegistrationRequestSchema,
} from "@zitadel/proto/zitadel/user/v2/user_service_pb";
import { getTranslations } from "next-intl/server";
import { headers } from "next/headers";
import { userAgent } from "next/server";

const logger = createLogger("passkeys");

type VerifyPasskeyCommand = {
  passkeyId: string;
  passkeyName?: string;
  publicKeyCredential: any;
  sessionId?: string;
  userId?: string;
};

type RegisterPasskeyCommand = {
  sessionId?: string;
  userId?: string;
  code?: string;
  codeId?: string;
};

/**
 * AZDIGI: a registration link sets up a passkey without a session. Holders can ask Zitadel for one themselves, and nobody
 * can void it: it would still work after the account went to another address and its owner. So links are off wherever
 * people can register; customers sign in with a mailed code and add the passkey from their account page.
 */
const linksAreOff = (serviceConfig: ServiceConfig, user: User) =>
  isSelfRegistrationOrg(serviceConfig, user.details?.resourceOwner);

export async function registerPasskeyLink(
  command: RegisterPasskeyCommand,
): Promise<RegisterPasskeyResponse | { error: string }> {
  if (!command.sessionId && !command.userId) {
    return { error: "Either sessionId or userId must be provided" };
  }

  const _headers = await headers();
  // AZDIGI: the code of a link (staff only, see above); Zitadel records wrong ones on the account but does not count them
  const refused = command.code
    ? await refuseCodeAttempt("passkey", _headers, command.userId ?? command.sessionId)
    : undefined;
  if (refused) {
    return refused;
  }
  const { serviceConfig } = getServiceConfig(_headers);
  const host = getPublicHost(_headers);

  let session: GetSessionResponse | undefined;
  let createdSession: Session | undefined;
  let currentUserId: string | undefined = undefined;
  let registerCode: { id: string; code: string } | undefined = undefined;

  if (command.sessionId) {
    // Session-based flow (existing logic)
    const sessionCookie = await getSessionCookieById({ sessionId: command.sessionId });

    if (!sessionCookie) {
      return { error: "Could not get session cookie" };
    }

    session = await getSession({ serviceConfig, sessionId: sessionCookie.id, sessionToken: sessionCookie.token });

    if (!session?.session?.factors?.user?.id) {
      return { error: "Could not determine user from session" };
    }

    currentUserId = session.session.factors.user.id;

    // AZDIGI: a passkey satisfies the login policy on its own (lib/azdigi/enrolment-guard.ts)
    const enrollmentError = await enrolmentAuthorizationError({
      serviceConfig,
      session: session.session,
      userId: currentUserId,
      method: "passkey",
    });

    if (enrollmentError) {
      return { error: enrollmentError };
    }

    // Generate registration code if not provided
    if (command.code && command.codeId) {
      registerCode = {
        id: command.codeId,
        code: command.code,
      };
    } else {
      const codeResponse = await createPasskeyRegistrationLink({ serviceConfig, userId: currentUserId });

      if (!codeResponse?.code?.code) {
        return { error: "Could not create registration link" };
      }

      registerCode = codeResponse.code;
    }
  } else if (command.userId && command.code && command.codeId) {
    currentUserId = command.userId;
    registerCode = {
      id: command.codeId,
      code: command.code,
    };

    // Check if user exists
    const userResponse = await getUserByID({ serviceConfig, userId: currentUserId });

    if (!userResponse || !userResponse.user) {
      return { error: "User not found" };
    }

    if (await linksAreOff(serviceConfig, userResponse.user)) {
      return { error: ENROLMENT_REFUSED };
    }

    // AZDIGI: a registration link does not stand in for a verified address (lib/azdigi/verified-address.ts)
    if (!(await hasVerifiedAddress(serviceConfig, currentUserId))) {
      return { error: ENROLMENT_REFUSED };
    }

    // Create a session for the user to continue the flow after passkey registration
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
      requestId: undefined, // No requestId in passkey registration context, TODO: consider if needed
    });
    createdSession = result.session;

    if (!createdSession) {
      return { error: "Could not create session" };
    }
  }

  if (!registerCode) {
    throw new Error("Missing code in response");
  }

  const [hostname] = host.split(":");

  if (!hostname) {
    throw new Error("Could not get hostname");
  }

  if (!currentUserId) {
    throw new Error("Could not determine user");
  }

  const registration = await registerPasskey({ serviceConfig, userId: currentUserId, code: registerCode, domain: hostname });
  // AZDIGI: Zitadel accepted the emailed code; only this browser may finish this registration without a session
  if (!command.sessionId && registration?.passkeyId) {
    await rememberCodeStartedRegistration(currentUserId, registration.passkeyId);
  }
  return registration;
}

export async function verifyPasskeyRegistration(command: VerifyPasskeyCommand) {
  const _headers = await headers();
  const { serviceConfig } = getServiceConfig(_headers);

  if (!command.sessionId && !command.userId) {
    throw new Error("Either sessionId or userId must be provided");
  }

  // if no name is provided, try to generate one from the user agent
  let passkeyName = command.passkeyName;
  if (!passkeyName) {
    const headersList = await headers();
    const userAgentStructure = { headers: headersList };
    const { browser, device, os } = userAgent(userAgentStructure);

    passkeyName = `${device.vendor ?? ""} ${device.model ?? ""}${
      device.vendor || device.model ? ", " : ""
    }${os.name}${os.name ? ", " : ""}${browser.name}`;
  }

  let loginName: string | undefined;
  let currentUserId: string;

  if (command.sessionId) {
    // Session-based flow
    const sessionCookie = await getSessionCookieById({
      sessionId: command.sessionId,
    });

    if (!sessionCookie) {
      throw new Error("Could not get session cookie");
    }

    const session = await getSession({ serviceConfig, sessionId: sessionCookie.id, sessionToken: sessionCookie.token });
    const userId = session?.session?.factors?.user?.id;

    if (!userId) {
      throw new Error("Could not get session");
    }

    // Same check as registerPasskeyLink: completing the registration must not be possible from a
    // session that may not add a passkey. The userId flow below is the emailed code flow, where
    // the code already authorized the registration that is being completed (AZDIGI: and only in
    // the browser that started it with that code).
    const setupError = await enrolmentAuthorizationError({
      serviceConfig,
      session: session?.session,
      userId,
      method: "passkey",
    });
    if (setupError) {
      return { error: setupError };
    }

    currentUserId = userId;
    loginName = session?.session?.factors?.user?.loginName;
  } else {
    // UserId-based flow
    currentUserId = command.userId!;

    // AZDIGI: without a session, only a registration this browser started with the emailed code
    if (!(await wasStartedWithCode(currentUserId, command.passkeyId))) {
      logger.warn("passkey registration refused: not started with a registration code in this browser", {
        userId: currentUserId,
      });
      return { error: ENROLMENT_REFUSED };
    }

    // Verify user exists
    const userResponse = await getUserByID({ serviceConfig, userId: currentUserId });

    if (!userResponse || !userResponse.user) {
      throw new Error("User not found");
    }

    // also what was started before the account got another address
    if (await linksAreOff(serviceConfig, userResponse.user)) {
      return { error: ENROLMENT_REFUSED };
    }

    loginName = userResponse.user.preferredLoginName;
  }

  const response = await zitadelVerifyPasskeyRegistration({
    serviceConfig,
    request: create(VerifyPasskeyRegistrationRequestSchema, {
      passkeyId: command.passkeyId,
      publicKeyCredential: command.publicKeyCredential,
      passkeyName,
      userId: currentUserId,
    }),
  });

  return { ...response, loginName };
}

type SendPasskeyCommand = {
  loginName?: string;
  sessionId?: string;
  organization?: string;
  checks?: Checks;
  requestId?: string;
};

export async function sendPasskey(command: SendPasskeyCommand) {
  let { loginName, sessionId, organization, checks, requestId } = command;

  const t = await getTranslations("passkey");

  const result = await updateOrCreateSession({
    loginName,
    sessionId,
    organization,
    checks,
    requestId,
  });

  if (result.error) {
    // try to interpret validation errors as translation keys if possible, or fallback to generic
    // For now returning the error string directly as key or default
    return { error: result.error };
  }

  // transformation to partial session for compatibility
  const session = {
    id: result.sessionId,
    factors: result.factors,
    // @ts-ignore
    challenges: result.challenges,
  };

  const _headers = await headers();
  const { serviceConfig } = getServiceConfig(_headers);
  const loginSettings = await getLoginSettings({ serviceConfig, organization });

  const userId = session?.factors?.user?.id;
  if (!userId) {
    return { error: t("verify.errors.couldNotFindSession") };
  }

  let userResponse;
  try {
    userResponse = await getUserByID({ serviceConfig, userId });
  } catch (error) {
    logger.error("Error fetching user by ID:", { error });
    return { error: t("verify.errors.couldNotGetUser") };
  }

  if (!userResponse.user) {
    return { error: t("verify.errors.userNotFound") };
  }

  const humanUser = userResponse.user.type.case === "human" ? userResponse.user.type.value : undefined;

  const emailVerificationCheck = await checkEmailVerification(
    session as any,
    humanUser,
    organization,
    requestId,
    serviceConfig,
  );

  if (emailVerificationCheck?.redirect) {
    return emailVerificationCheck;
  }

  let redirectResult;
  if (requestId && session.id) {
    redirectResult = await completeFlowOrGetUrl(
      {
        sessionId: session.id,
        requestId: requestId,
        organization: organization,
      },
      loginSettings?.defaultRedirectUri,
    );
  } else if (session?.factors?.user?.loginName) {
    redirectResult = await completeFlowOrGetUrl(
      {
        loginName: session.factors.user.loginName,
        organization: organization,
      },
      loginSettings?.defaultRedirectUri,
    );
  }

  // Check if we got a valid redirect result
  if (redirectResult && typeof redirectResult === "object") {
    return redirectResult;
  }

  // Fallback error if we couldn't determine where to redirect
  return { error: t("verify.errors.couldNotDetermineRedirect") };
}
