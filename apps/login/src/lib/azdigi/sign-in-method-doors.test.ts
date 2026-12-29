import { readdirSync, readFileSync } from "fs";
import path from "path";
import { describe, expect, test } from "vitest";

// Every place that verifies an address or gives an account a way to sign in. A new one fails here until somebody has
// decided how it keeps the rule: nothing is set up before the address is verified, and the first verification removes
// what was there (lib/azdigi/first-verification.ts).
/** they read the history and the security settings */
const FETCHES = ["lib/azdigi/address-history.ts", "lib/server/security-settings.ts"];

const DOORS: Record<string, { files: Record<string, number>; rule: string }> = {
  "verifyEmail|verifyInviteCode": {
    files: { "lib/actions/verify.ts": 2, "lib/azdigi/idp-email.ts": 1, "lib/azdigi/first-verification.ts": 1 },
    rule: "only as `redeem` of verifyAddress; first-verification.ts voids invite codes with it",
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
  "updateUser|updateHuman|updateHumanUser": {
    files: { "lib/actions/idp-intent.ts": 1 },
    rule: "never with an address or a phone number",
  },
  "setEmail|setPhone|verifyPhone": { files: {}, rule: "the login changes neither the address nor the phone number" },
  "setUserPassword|setPassword": {
    files: { "lib/actions/password.ts": 2, "lib/azdigi/first-verification.ts": 1 },
    rule: "with a mailed code, the current password, or hasVerifiedAddress",
  },
  passwordReset: {
    files: { "lib/actions/password.ts": 1, "lib/azdigi/first-verification.ts": 1 },
    rule: "mailed to the account's own address, or thrown away to void the code before it",
  },
  "createInviteCode|zitadelSendEmailCode|sendEmailCode|resendEmailCode": {
    files: { "lib/actions/verify.ts": 2, "lib/azdigi/idp-email.ts": 1, "lib/server/verification-email.ts": 2 },
    rule: "mailed to the account's own address; idp-email.ts redeems the code itself after the provider's proof",
  },
  createPasskeyRegistrationLink: { files: { "lib/actions/passkeys.ts": 1 }, rule: "after the enrolment gate" },
  "registerPasskey|verifyPasskeyRegistration": {
    files: { "lib/actions/passkeys.ts": 2, "components/register-passkey.tsx": 1 },
    rule: "after the enrolment gate; with a mailed code only where nobody can register",
  },
  "registerTOTP|verifyTOTPRegistration": {
    files: { "app/(login)/otp/[method]/set/page.tsx": 1, "lib/actions/verify.ts": 1 },
    rule: "after the enrolment gate",
  },
  "registerU2F|verifyU2FRegistration": { files: { "lib/actions/u2f.ts": 2 }, rule: "after the enrolment gate" },
  generateRecoveryCodes: { files: {}, rule: "the login offers no recovery codes" },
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
/** defines the wrappers around the raw calls */
const WRAPPERS = "lib/server/zitadel.ts";

function sources(dir = SRC): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === "testing" ? [] : sources(full);
    return /\.tsx?$/.test(entry.name) && !/\.test\.tsx?$/.test(entry.name) ? [full] : [];
  });
}

const all = sources().map((file) => ({ name: path.relative(SRC, file), text: readFileSync(file, "utf8") }));
const files = all.filter(({ name }) => name !== WRAPPERS);

const IMPORT = /^import\s[^;]*?from\s+"[^"]+";/gm;

/**
 * How often a file uses one of the calls: called, handed to another function, or under the name it was imported as.
 * Functions of the same name that the file defines itself are not the call.
 */
function uses(text: string, calls: string): number {
  const names = calls.split("|");
  const imports = (text.match(IMPORT) ?? []).join("\n");
  const code = text
    .replace(IMPORT, "")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|\s)\/\/.*$/gm, "");
  const own = new Set(names.filter((name) => new RegExp(`function ${name}\\b`).test(code)));
  const local = new Set<string>();
  for (const name of names) {
    const renamed = Array.from(imports.matchAll(new RegExp(`\\b${name} as (\\w+)`, "g"))).map((m) => m[1]);
    renamed.forEach((as) => local.add(as));
    if (!own.has(name) && !renamed.length) local.add(name);
  }
  const plain = Array.from(local).join("|");
  const bare = plain ? (code.match(new RegExp(`(?<![\\w."'/-])(${plain})\\b(?!["'\\w:-])`, "g")) ?? []).length : 0;
  // `intent.addHumanUser` is what a provider said, not a call
  const method = (code.match(new RegExp(`(?<!ntent)\\.(${calls})\\b`, "g")) ?? []).length;
  return bare + method;
}

describe("the doors to an account", () => {
  test.each(Object.entries(DOORS))("%s", (calls, { files: expected, rule }) => {
    const found: Record<string, number> = {};
    for (const { name, text } of files) {
      const count = uses(text, calls);
      if (count) found[name] = count;
    }
    expect(found, `a call that is new or gone; the rule: ${rule}`).toEqual(expected);
  });

  test("every way of writing such a call is counted", () => {
    const door = "verifyEmail|verifyInviteCode";
    const imported = 'import {\n  verifyEmail as check,\n} from "@/lib/server/zitadel";\n';
    expect(uses('import { verifyEmail } from "x";\nverifyEmail({});', door)).toBe(1);
    expect(uses(`${imported}await check({});`, door)).toBe(1);
    expect(uses("ready.then(verifyEmail);", door)).toBe(1);
    expect(uses("service.verifyInviteCode({}); const call = service.verifyEmail;", door)).toBe(2);
    expect(uses("// verifyEmail(\n/* verifyEmail( */ const a = { next: 'verifyEmail' };", door)).toBe(0);
    expect(uses("export async function verifyEmail() {}", door)).toBe(0);
  });

  // a new wrapper in lib/server/zitadel.ts would give a door another name
  test("the wrappers have the names listed above", () => {
    const text = all.find((f) => f.name === WRAPPERS)!.text;
    const names = Object.keys(DOORS).flatMap((calls) => calls.split("|"));
    const wrappers: Record<string, string[]> = {};
    for (const body of text.split(/^export (?=(?:async )?function )/m).slice(1)) {
      const wrapper = /function (\w+)/.exec(body)![1];
      const calls = names.filter((name) => new RegExp(`\\.${name}\\(`).test(body));
      if (calls.length && !names.includes(wrapper)) wrappers[wrapper] = calls;
    }
    expect(wrappers).toEqual({});
  });

  test("Zitadel is called without its clients only to read, and only from these files", () => {
    const found = all.filter(({ text }) => /\bfetch\(/.test(text) && /baseUrl/.test(text)).map(({ name }) => name);
    expect(found.sort()).toEqual(FETCHES);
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
    for (const { name, text } of files.filter((f) => uses(f.text, "createUser|addHumanUser|addHuman"))) {
      expect(text, name).not.toMatch(/passwordType|hashedPassword|password: (?!undefined|string)/);
    }
  });
});
