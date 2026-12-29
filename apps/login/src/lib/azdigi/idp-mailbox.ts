import type { retrieveIDPIntent } from "@/lib/server/zitadel";
import { IDPType } from "@zitadel/proto/zitadel/idp/v2/idp_pb";

type Intent = Awaited<ReturnType<typeof retrieveIDPIntent>>;

export type IntentMailbox = {
  email?: string;
  /** the provider says it verified the address */
  verified: boolean;
};

/**
 * The address an external sign-in returned. Zitadel puts it in the "create user" part of the intent for an unknown
 * identity and in the "update user" part for an identity that is already linked.
 */
export function intentMailbox(intent: Intent): IntentMailbox {
  const action = intent.userAction?.value;
  const human = action?.userType?.case === "human" ? action.userType.value : undefined;
  const email = human?.email ?? intent.addHumanUser?.email ?? intent.updateHumanUser?.email;
  return {
    email: email?.email?.trim() || undefined,
    verified: email?.verification?.case === "isVerified" && email.verification.value === true,
  };
}

const GMAIL_DOMAINS = ["gmail.com", "googlemail.com"];

/**
 * Does the provider run the mailbox itself, so that signing in there proves the address belongs to this person today?
 *
 * Google verifies any address, but only once, when it is added to a Google account. For an address of another
 * mail provider that says nothing about who reads the mailbox now: a former employee keeps a Google account with the
 * company address. Google documents two cases it is authoritative for: Gmail addresses, and Workspace accounts, which
 * carry the claim `hd`. The claim has to name the domain of the address; everything else confirms by mailed code.
 */
export function providerRunsMailbox(idp: { type?: IDPType; name?: string } | undefined, intent: Intent): boolean {
  if (!isGoogle(idp)) return false;
  const { email, verified } = intentMailbox(intent);
  const domain = email?.toLowerCase().split("@").pop();
  if (!verified || !domain) return false;
  return GMAIL_DOMAINS.includes(domain) || hostedDomain(intent) === domain;
}

/**
 * The Google provider type, or a generic OIDC provider an administrator named exactly "Google" (how the test stacks
 * stand in for Google). Type and name are set by whoever may manage providers: an administrator of the instance or an
 * owner of the organisation, who can add one of its own. Customers have neither role, and no claim changes them.
 */
function isGoogle(idp: { type?: IDPType; name?: string } | undefined): boolean {
  return idp?.type === IDPType.IDP_TYPE_GOOGLE || (idp?.type === IDPType.IDP_TYPE_OIDC && idp.name === "Google");
}

/** Zitadel stores the claims as they are for OIDC and wrapped in "User" for its Google provider. */
function hostedDomain(intent: Intent): string | undefined {
  const raw = intent.idpInformation?.rawInformation as Record<string, any> | undefined;
  const hd = raw?.hd ?? raw?.User?.hd;
  return typeof hd === "string" ? hd.trim().toLowerCase() : undefined;
}
