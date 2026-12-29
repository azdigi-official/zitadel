import { getLoginSettings, ServiceConfig } from "@/lib/server/zitadel";
import { LoginSettings } from "@zitadel/proto/zitadel/settings/v2/login_settings_pb";
import { isOtpFirstOrg, resolveOtpFirstOrgIds } from "./org-lookup";
import { otpFirstAlternatives, otpFirstParams } from "./otp-first";

/**
 * Account enumeration (M4 security test, owner decision 06/10/2026): in a customer (OTP-first) context an unknown login
 * name gets the same screens as a real customer — the email-code page with the same parameters, a code request that
 * "succeeds" without sending anything, and the same wrong-code / too-many-attempts answers. Nothing is sent and no session
 * exists. Staff organisations use Zitadel's ignoreUnknownUsernames (fake password page) instead.
 */

/** Real redirects carry the user's preferred login name (lower-case email); a decoy must not echo the typed casing. */
export function decoyLoginName(loginName: string): string {
  return loginName.trim().toLowerCase();
}

/** The OTP-first organisation a decoy pretends the account lives in, or undefined when the context is not a customer one. */
export async function decoyOrganization(
  serviceConfig: ServiceConfig,
  contextOrg: string | undefined,
): Promise<string | undefined> {
  if (contextOrg) {
    return (await isOtpFirstOrg(serviceConfig, contextOrg)) ? contextOrg : undefined;
  }
  const ids = Array.from(await resolveOtpFirstOrgIds(serviceConfig));
  return ids.length === 1 ? ids[0] : undefined;
}

/**
 * Real and decoy answers of the first-factor steps both take at least this long (with jitter), so response time does not
 * tell them apart: the real path (user search, session, send) stays below it in normal operation.
 */
export async function withMinimumDuration<T>(run: () => Promise<T>, minMs = 900, jitterMs = 300): Promise<T> {
  const until = Date.now() + minMs + Math.random() * jitterMs;
  try {
    return await run();
  } finally {
    const left = until - Date.now();
    if (left > 0) await new Promise((resolve) => setTimeout(resolve, left));
  }
}

/**
 * Like withMinimumDuration, but only answers the predicate picks wait (the refusals). Used for the password step: a
 * wrong password for a real account is checked by Zitadel (hashing, lockout settings, ~0.85 s measured 19/11/2026 on
 * v4.20.5) while an unknown name is answered at once, so the refusal's timing told whether the account exists. A
 * successful sign-in continues without the wait.
 */
export async function withMinimumDurationWhen<T>(
  run: () => Promise<T>,
  waitFor: (result: T) => boolean,
  minMs = 1500,
  jitterMs = 500,
): Promise<T> {
  const until = Date.now() + minMs + Math.random() * jitterMs;
  let result: T;
  try {
    result = await run();
  } catch (error) {
    await sleepUntil(until);
    throw error;
  }
  if (waitFor(result)) {
    await sleepUntil(until);
  }
  return result;
}

async function sleepUntil(until: number) {
  const left = until - Date.now();
  if (left > 0) await new Promise((resolve) => setTimeout(resolve, left));
}

/** `/otp/email?…` exactly as a real customer without a password gets it, or undefined outside a customer context. */
export async function decoyOtpRedirect(
  serviceConfig: ServiceConfig,
  { loginName, contextOrg, requestId }: { loginName: string; contextOrg: string | undefined; requestId?: string },
): Promise<{ redirect: string } | undefined> {
  const organization = await decoyOrganization(serviceConfig, contextOrg);
  if (!organization || !loginName.trim()) {
    return undefined;
  }
  const loginSettings = await getLoginSettings({ serviceConfig, organization, fresh: true });
  const params = otpFirstParams({
    loginName: decoyLoginName(loginName),
    organization,
    requestId,
    ...otpFirstAlternatives(loginSettings),
  });
  return { redirect: "/otp/email?" + params };
}

/**
 * Password and password-reset answers in the OTP-first organisation follow Zitadel's ignoreUnknownUsernames behaviour
 * (generic "could not authenticate", silent reset), as the email-code page offers the password link to everyone.
 */
export async function hidingUnknownAccounts(
  serviceConfig: ServiceConfig,
  settings: LoginSettings | undefined,
  organization: string | undefined,
): Promise<LoginSettings | undefined> {
  if (!settings || settings.ignoreUnknownUsernames || !(await isOtpFirstOrg(serviceConfig, organization))) {
    return settings;
  }
  return { ...settings, ignoreUnknownUsernames: true } as LoginSettings;
}

/**
 * The same for a step that looks a name up itself. Without an organisation in the request everybody is searched, also
 * the customers, whatever the settings the step falls back to say: a name nobody has must not stand out there either.
 */
export async function hidingUnknownAccountsInSearch(
  serviceConfig: ServiceConfig,
  settings: LoginSettings | undefined,
  { searched, settingsOf }: { searched: string | undefined; settingsOf: string | undefined },
): Promise<LoginSettings | undefined> {
  const hiding = await hidingUnknownAccounts(serviceConfig, settings, settingsOf);
  if (!hiding || hiding.ignoreUnknownUsernames || searched || !(await resolveOtpFirstOrgIds(serviceConfig)).size) {
    return hiding;
  }
  return { ...hiding, ignoreUnknownUsernames: true } as LoginSettings;
}
