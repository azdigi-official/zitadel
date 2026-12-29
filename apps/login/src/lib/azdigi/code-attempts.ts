import { getTranslations } from "next-intl/server";
import { clientIpFromHeaders } from "./client-ip";
import { claimCodeAttempt, CodeKind } from "./rate-limit";

/**
 * Every action that takes a code from the browser asks this first, before Zitadel hears of the code or anything is
 * written to the account. Returns the answer for a client that has tried too often. code-doors.test.ts lists the actions.
 */
export async function refuseCodeAttempt(
  kind: CodeKind,
  headers: { get(name: string): string | null },
  account?: string,
): Promise<{ error: string } | undefined> {
  const attempt = claimCodeAttempt(kind, clientIpFromHeaders(headers), account);
  if (attempt.allowed) return undefined;
  const t = await getTranslations("verify.errors");
  return { error: t("tooManyCodeAttempts", { minutes: Math.max(1, Math.ceil(attempt.retryAfterMs / 60000)) }) };
}
