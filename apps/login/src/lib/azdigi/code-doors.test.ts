import { readdirSync, readFileSync } from "fs";
import path from "path";
import { describe, expect, test } from "vitest";

// Every server action that takes a code (or session checks, which carry codes) from the browser. A new one fails here
// until somebody has decided what keeps a client from guessing. Zitadel counts wrong passwords, codes of a sign-in and
// invites, nothing else.
const COUNTED = "refuseCodeAttempt, before Zitadel is asked";

const DOORS: Record<string, string> = {
  "verify.ts sendVerification": COUNTED,
  "password.ts changePassword": COUNTED,
  "passkeys.ts registerPasskeyLink": COUNTED,
  "oidc.ts getDeviceAuthorizationRequest": COUNTED,
  "session.ts updateOrCreateSession": "otpVerifyPerUser, below the number at which Zitadel locks the account",
  "passkeys.ts sendPasskey": "hands its checks to updateOrCreateSession",
  "idp-intent.ts processIDPCallback": "takes the token of a finished provider sign-in, long and random",
  "password.ts sendPassword": "takes the password only; Zitadel locks the account",
  "verify.ts verifyTOTP": "the set-up page has shown the secret to the same signed-in person: nothing to guess",
  "device.ts approveDeviceAuthorization": "only a code this browser has a signed proof for (oidc.ts)",
  "device.ts denyDeviceAuthorization": "only a code this browser has a signed proof for (oidc.ts)",
};

const SRC = path.resolve(__dirname, "../..");

function sources(dir = SRC): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === "testing" ? [] : sources(full);
    return /\.tsx?$/.test(entry.name) && !/\.test\.tsx?$/.test(entry.name) ? [full] : [];
  });
}

/** from `start` to the first `stop` outside of brackets, that included */
function upTo(text: string, start: number, stop: string): string {
  let depth = 0;
  for (let i = start; i < text.length; i++) {
    if ("({[<".includes(text[i])) depth++;
    if (")}]>".includes(text[i]) && text[i - 1] !== "=") depth--;
    if (!depth && text[i] === stop) return text.slice(start, i + 1);
  }
  throw new Error(`no ${stop}`);
}

/** What an action takes: its parameters, with the types of the same file they name written out. */
function parameters(source: string, action: string): { params: string; unknown: string[] } {
  const text = source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|\s)\/\/.*$/gm, "$1");
  let params = upTo(
    text,
    text.indexOf("(", text.search(new RegExp(`^export (async function|const) ${action}\\b`, "m"))),
    ")",
  );
  const unknown: string[] = [];
  const seen = new Set<string>();
  for (let name; (name = (params.match(/\b[A-Z]\w+/g) ?? []).find((n) => !seen.has(n)));) {
    seen.add(name);
    const type = new RegExp(`\\b(type|interface) ${name}\\b`).exec(text);
    if (type) params += upTo(text, type.index, type[1] === "type" ? ";" : "}");
    else unknown.push(name);
  }
  return { params, unknown };
}

/** types of other files; the codes they can carry are under names the pattern below finds in the action */
const LOOKED_INTO = ["Checks", "FinishFlowCommand", "FormData", "OtpChannel", "Record", "RequestChallenges"];

const TAKES_CODE = /\b(\w*code|codeId|checks|otp|totp|token)\??\s*[:,)]/i;

const actions = sources()
  .map((file) => ({ file, text: readFileSync(file, "utf8") }))
  .filter(({ text }) => /^\s*"use server";/m.test(text))
  .flatMap(({ file, text }) =>
    Array.from(text.matchAll(/^export (?:async function|const) (\w+)/gm)).map((m) => ({
      name: `${path.basename(file)} ${m[1]}`,
      ...parameters(text, m[1]),
      body: text.slice(m.index!, text.indexOf("\n}\n", m.index!)),
    })),
  );

describe("the actions that take a code", () => {
  test("are the ones listed", () => {
    const found = actions.filter(({ params }) => TAKES_CODE.test(params)).map(({ name }) => name);
    expect(found.sort()).toEqual(Object.keys(DOORS).sort());
  });

  // a type from another file could hide a code
  test("name no type that is not looked into", () => {
    expect(Array.from(new Set(actions.flatMap(({ unknown }) => unknown))).sort()).toEqual(LOOKED_INTO);
  });

  test.each(Object.keys(DOORS).filter((name) => DOORS[name] === COUNTED))("%s counts before it asks", (name) => {
    const { body } = actions.find((a) => a.name === name)!;
    const claim = body.indexOf("refuseCodeAttempt(");
    expect(claim).toBeGreaterThan(-1);
    expect(body.indexOf("if (refused)")).toBeGreaterThan(claim);
    expect(body.indexOf("getServiceConfig(")).toBeGreaterThan(claim);
  });
});
