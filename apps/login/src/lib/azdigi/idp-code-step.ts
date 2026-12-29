import "server-only";

// AZDIGI: an external sign-in (Google) that does not prove the mailbox today (idp-mailbox.ts), or that meets an
// unverified account somebody already set up, waits for the code mailed to the address before anything is linked.
//
// What waits is remembered in a short-lived httpOnly cookie that only the server can produce, bound to this browser
// and to one account. The mailed link opened in another browser therefore verifies the address there, and never links
// the Google account of whoever started the sign-in here.
import { getBindingIdCookie, getOrSetBindingId, setBrowserCookie } from "@/lib/server/fingerprint";
import { isClassifiedError } from "@/lib/server/grpc/interceptors/error-classification";
import { validateIDPLinkingPermissions } from "@/lib/server/idp-linking";
import { createNewSessionFromIdpIntent } from "@/lib/server/idp-session";
import { createLogger } from "@/lib/server/logger";
import { createSignedProof, isSignedProofValid } from "@/lib/server/signed-proof";
import { addHumanUser, addIDPLink, getUserByID, retrieveIDPIntent, ServiceConfig } from "@/lib/server/zitadel";
import { Code, ConnectError } from "@connectrpc/connect";
import { cookies } from "next/headers";
import { sendVerificationOnce } from "./verification-mail";

const logger = createLogger("azdigi-idp-code-step");

const COOKIE = "azdigi.pendingIdpLink";
/** as long as Zitadel keeps the intent of the external sign-in */
const TTL_SECONDS = 3600;

type Pending = { userId: string; intentId: string; intentToken: string; organization?: string; requestId?: string };

const fields = (p: Pending, bindingId: string | undefined) => [
  p.userId,
  p.intentId,
  p.intentToken,
  // signed as well, so they cannot be swapped; "-" because a proof has no empty fields
  p.organization || "-",
  p.requestId || "-",
  bindingId,
];

async function remember(pending: Pending) {
  const proof = createSignedProof(
    "azdigi-pending-idp-link",
    fields(pending, await getOrSetBindingId()) as string[],
    TTL_SECONDS,
  );
  await setBrowserCookie(COOKIE, JSON.stringify({ ...pending, proof }), TTL_SECONDS);
}

async function recall(userId: string): Promise<Pending | undefined> {
  const value = (await cookies()).get(COOKIE)?.value;
  if (!value) return undefined;
  try {
    const { proof, ...pending } = JSON.parse(value) as Pending & { proof: string };
    const valid = isSignedProofValid("azdigi-pending-idp-link", proof, fields(pending, (await getBindingIdCookie())?.value));
    return valid && pending.userId === userId ? pending : undefined;
  } catch {
    return undefined;
  }
}

/** Mails the code and returns the page that asks for it. The answer is the same for a new and an existing account. */
export async function startIdpCodeStep({ email, ...pending }: Pending & { email: string }): Promise<{ redirect: string }> {
  await remember(pending);
  const params = new URLSearchParams({ loginName: email, userId: pending.userId, provider: "google" });
  if (pending.organization) params.set("organization", pending.organization);
  if (pending.requestId) params.set("requestId", pending.requestId);
  if (await sendVerificationOnce({ userId: pending.userId, isInvite: false, requestId: pending.requestId })) {
    params.set("codeSent", "true");
  }
  return { redirect: `/verify?${params}` };
}

/**
 * A new account for an address that still has to be proven: like a registration, it has no way to sign in, and the
 * external identity is linked only by finishIdpCodeStep.
 */
export async function createAccountForCodeStep({
  serviceConfig,
  firstName,
  lastName,
  ...step
}: Omit<Pending, "userId" | "organization"> & {
  serviceConfig: ServiceConfig;
  organization: string;
  email: string;
  firstName: string;
  lastName: string;
}): Promise<{ redirect: string }> {
  const { userId } = await addHumanUser({
    serviceConfig,
    email: step.email,
    firstName,
    lastName,
    organization: step.organization,
  });
  return startIdpCodeStep({ ...step, userId });
}

/**
 * After the mailed code was accepted for `userId`: links the external identity that waits in this browser and signs
 * in with it. Returns undefined when nothing waits or it cannot be completed; the caller then continues as after any
 * verification, since the address is proven either way.
 */
export async function finishIdpCodeStep(serviceConfig: ServiceConfig, userId: string) {
  const pending = await recall(userId);
  if (!pending) return undefined;
  await setBrowserCookie(COOKIE, "", 0);

  try {
    const intent = await retrieveIDPIntent({ serviceConfig, id: pending.intentId, token: pending.intentToken });
    const identity = intent.idpInformation;
    if (!identity?.idpId || !identity.userId || (intent.userId && intent.userId !== userId)) {
      return undefined;
    }
    const owner = (await getUserByID({ serviceConfig, userId })).user?.details?.resourceOwner;
    if (
      !owner ||
      !(await validateIDPLinkingPermissions({ serviceConfig, userOrganizationId: owner, idpId: identity.idpId }))
    ) {
      return undefined;
    }
    await addIDPLink({
      serviceConfig,
      idp: { id: identity.idpId, userId: identity.userId, userName: identity.userName },
      userId,
    }).catch((error: unknown) => {
      // linked meanwhile; if it is another account's, the session below is refused
      if (!isAlreadyExists(error)) throw error;
    });
    const result = await createNewSessionFromIdpIntent({
      userId,
      idpIntent: { idpIntentId: pending.intentId, idpIntentToken: pending.intentToken },
      requestId: pending.requestId,
      organization: pending.organization,
    });
    if (!result || "error" in result) {
      logger.warn("could not sign in with the identity linked after the code", { userId });
      return undefined;
    }
    return result;
  } catch (error) {
    logger.warn("could not link the waiting external identity", { userId, error: String(error) });
    return undefined;
  }
}

function isAlreadyExists(error: unknown): boolean {
  return (isClassifiedError(error) || error instanceof ConnectError) && error.code === Code.AlreadyExists;
}
