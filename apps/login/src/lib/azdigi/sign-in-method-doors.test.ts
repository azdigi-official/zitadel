import { readdirSync, readFileSync } from "fs";
import path from "path";
import { describe, expect, test } from "vitest";

// Every place that verifies an address or gives an account a way to sign in. A new one fails here until somebody has
// decided how it keeps the rule: nothing is set up before the address is verified, and the first verification removes
// what was there (lib/azdigi/first-verification.ts).
const DOORS: Record<string, { files: Record<string, number>; rule: string }> = {
  "verifyEmail|verifyInviteCode": {
    files: { "lib/actions/verify.ts": 2, "lib/azdigi/idp-email.ts": 1 },
    rule: "only as `redeem` of verifyAddress",
  },
  addIDPLink: {
    files: { "lib/actions/idp-intent.ts": 2, "lib/actions/register.ts": 1, "lib/azdigi/idp-code-step.ts": 1 },
    rule: "after the enrolment gate, a mailbox the provider runs, or the mailed code",
  },
  createUser: { files: { "lib/actions/idp-intent.ts": 1 }, rule: "only when the provider runs the mailbox" },
  "addHumanUser|addHuman": {
    files: { "lib/actions/register.ts": 2, "lib/azdigi/idp-code-step.ts": 1 },
    rule: "never with a password or a link",
  },
  "setUserPassword|setPassword": {
    files: { "lib/actions/password.ts": 2, "lib/azdigi/first-verification.ts": 1 },
    rule: "with a mailed code, the current password, or hasVerifiedAddress",
  },
  "registerPasskey|zitadelVerifyPasskeyRegistration": {
    files: { "lib/actions/passkeys.ts": 2 },
    rule: "after the enrolment gate or hasVerifiedAddress",
  },
  "registerTOTP|verifyTOTPRegistration": {
    files: { "app/(login)/otp/[method]/set/page.tsx": 1, "lib/actions/verify.ts": 1 },
    rule: "after the enrolment gate",
  },
  "registerU2F|verifyU2FRegistration": { files: { "lib/actions/u2f.ts": 2 }, rule: "after the enrolment gate" },
  addOTPSMS: {
    files: { "lib/actions/otp.ts": 1, "lib/actions/azdigi/otp-channel.ts": 1 },
    rule: "after the enrolment gate or hasVerifiedAddress",
  },
  addOTPEmail: {
    files: { "lib/actions/otp.ts": 1, "lib/actions/password.ts": 1, "lib/actions/verify.ts": 1 },
    rule: "after the enrolment gate or for a verified address",
  },
};

const SRC = path.resolve(__dirname, "../..");

function sources(dir = SRC): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === "testing" ? [] : sources(full);
    return /\.tsx?$/.test(entry.name) && !/\.test\.tsx?$/.test(entry.name) ? [full] : [];
  });
}

const files = sources()
  .map((file) => ({ name: path.relative(SRC, file), text: readFileSync(file, "utf8") }))
  // defines the raw calls
  .filter(({ name }) => name !== "lib/server/zitadel.ts");

describe("the doors to an account", () => {
  test.each(Object.entries(DOORS))("%s", (calls, { files: expected, rule }) => {
    const found: Record<string, number> = {};
    for (const { name, text } of files) {
      const count = (text.match(new RegExp(`(?<!function )\\b(${calls})\\(`, "g")) ?? []).length;
      if (count) found[name] = count;
    }
    expect(found, `a call that is new or gone; the rule: ${rule}`).toEqual(expected);
  });

  test("an address is verified nowhere but inside verifyAddress", () => {
    for (const name of ["lib/actions/verify.ts", "lib/azdigi/idp-email.ts"]) {
      const text = files.find((f) => f.name === name)!.text;
      const start = text.indexOf("verifyAddress({");
      const redeem = text.indexOf("redeem:", start);
      expect(start, name).toBeGreaterThan(-1);
      expect(redeem, name).toBeGreaterThan(start);
      for (const match of Array.from(text.matchAll(/\b(verifyEmail|verifyInviteCode)\(/g))) {
        expect(match.index, `${name}: ${match[0]} before redeem`).toBeGreaterThan(redeem);
      }
    }
  });

  test("no account is created with a password", () => {
    const text = files.find((f) => f.name === "lib/actions/register.ts")!.text;
    expect(text).not.toMatch(/password: (?!undefined)/);
  });
});
