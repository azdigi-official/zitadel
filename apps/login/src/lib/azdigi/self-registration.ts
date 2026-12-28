import { getLoginSettings, ServiceConfig } from "@/lib/server/zitadel";
import { isOtpFirstOrg } from "./org-lookup";

/**
 * Only in organisations people can register in may an account carry a stranger's address or login name. In the others
 * accounts are created by an administrator and people are invited. Throws when the settings cannot be read.
 */
export async function isSelfRegistrationOrg(
  serviceConfig: ServiceConfig,
  organization: string | undefined,
): Promise<boolean> {
  if (await isOtpFirstOrg(serviceConfig, organization)) {
    return true;
  }
  const settings = await getLoginSettings({ serviceConfig, organization, fresh: true });
  if (!settings) {
    throw new Error("login settings not readable");
  }
  return settings.allowRegister;
}
