import type { retrieveIDPIntent } from "@/lib/server/zitadel";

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
