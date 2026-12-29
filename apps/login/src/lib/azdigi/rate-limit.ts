/**
 * In-memory sliding-window limiters for the OTP server action. One login instance in M1; a shared store (Redis)
 * is a recorded debt. Buckets live on globalThis so dev hot reloads do not reset them.
 */
export type LimitResult = { allowed: boolean; remaining: number; retryAfterMs: number };

export class SlidingWindowLimiter {
  private readonly hits = new Map<string, number[]>();
  private lastPrune = 0;

  constructor(
    readonly limit: number,
    readonly windowMs: number,
    private readonly maxKeys = 50_000,
  ) {}

  /** Records one hit for the key and reports whether it stays within the limit. */
  hit(key: string, now = Date.now()): LimitResult {
    this.prune(now);
    const stamps = (this.hits.get(key) ?? []).filter((t) => now - t < this.windowMs);
    if (stamps.length >= this.limit) {
      this.hits.set(key, stamps);
      return { allowed: false, remaining: 0, retryAfterMs: stamps[0] + this.windowMs - now };
    }
    stamps.push(now);
    this.hits.set(key, stamps);
    return { allowed: true, remaining: this.limit - stamps.length, retryAfterMs: 0 };
  }

  /** Reports the state without recording a hit. */
  peek(key: string, now = Date.now()): LimitResult {
    const stamps = (this.hits.get(key) ?? []).filter((t) => now - t < this.windowMs);
    if (stamps.length >= this.limit) {
      return { allowed: false, remaining: 0, retryAfterMs: stamps[0] + this.windowMs - now };
    }
    return { allowed: true, remaining: this.limit - stamps.length, retryAfterMs: 0 };
  }

  clear(key: string) {
    this.hits.delete(key);
  }

  reset() {
    this.hits.clear();
  }

  private prune(now: number) {
    if (now - this.lastPrune < this.windowMs && this.hits.size < this.maxKeys) {
      return;
    }
    this.lastPrune = now;
    for (const [key, stamps] of Array.from(this.hits.entries())) {
      const live = stamps.filter((t) => now - t < this.windowMs);
      if (live.length === 0) {
        this.hits.delete(key);
      } else {
        this.hits.set(key, live);
      }
    }
    if (this.hits.size >= this.maxKeys) {
      // drop the oldest keys; being generous here only loosens the limit briefly
      for (const key of Array.from(this.hits.keys()).slice(0, this.hits.size - this.maxKeys + 1)) {
        this.hits.delete(key);
      }
    }
  }
}

const TEN_MINUTES = 10 * 60 * 1000;
const ONE_MINUTE = 60 * 1000;

type Limiters = {
  otpSendPerLogin: SlidingWindowLimiter;
  otpSendPerIp: SlidingWindowLimiter;
  otpVerifyPerUser: SlidingWindowLimiter;
  verifyPageSend: SlidingWindowLimiter;
  resetMail: SlidingWindowLimiter;
  codePerIpAndAccount: SlidingWindowLimiter;
  codePerIp: SlidingWindowLimiter;
};

const store = globalThis as typeof globalThis & { __azdigiLimiters?: Limiters };

function limitFromEnv(name: string, fallback: number): number {
  const value = Number(process.env[name]);
  return Number.isFinite(value) && value > 0 ? value : fallback;
}

export const limiters: Limiters = (store.__azdigiLimiters ??= {
  // code sends: 3 per login name and 20 per client IP in 10 minutes (AZDIGI_OTP_SEND_PER_LOGIN / _PER_IP override)
  otpSendPerLogin: new SlidingWindowLimiter(limitFromEnv("AZDIGI_OTP_SEND_PER_LOGIN", 3), TEN_MINUTES),
  otpSendPerIp: new SlidingWindowLimiter(limitFromEnv("AZDIGI_OTP_SEND_PER_IP", 20), TEN_MINUTES),
  // code attempts: 2 per user in 10 minutes — Zitadel v4.11 locks the user on the 3rd wrong code (observed 04/10/2026
  // with maxOtpAttempts=5) and never unlocks by itself, so the soft limit must sit below that
  otpVerifyPerUser: new SlidingWindowLimiter(limitFromEnv("AZDIGI_OTP_VERIFY_PER_USER", 2), TEN_MINUTES),
  verifyPageSend: new SlidingWindowLimiter(1, ONE_MINUTE),
  // a new reset code voids the one before, like verification codes
  resetMail: new SlidingWindowLimiter(1, ONE_MINUTE),
  // attempts with a code, right ones included (claimCodeAttempt)
  codePerIpAndAccount: new SlidingWindowLimiter(10, TEN_MINUTES),
  codePerIp: new SlidingWindowLimiter(100, TEN_MINUTES),
});

/**
 * Every new verification code voids the one before: a repeated automatic send (the fork's /verify page re-rendering,
 * now a repeated step that redirects to /verify) left the first code invalid (16/10/2026, two InviteUser mails in the
 * same second). One automatic send per user and kind per minute (verification-mail.ts); "resend" is a separate action.
 */
export function claimVerifyPageSend(userId: string, kind: "invite" | "email", now = Date.now()): boolean {
  return limiters.verifyPageSend.hit(`${kind}:${userId}`, now).allowed;
}

/** What a browser can hand in: the mailed code (or invite) for an address, a password reset code, the code of a staff
 * passkey link, the code a device shows. Each is counted apart. */
export type CodeKind = "address" | "password" | "passkey" | "device";

/**
 * May this client try a code? Zitadel does not count wrong ones (only invites, three), and most add to the account's
 * history, which the login has to read (address-history.ts).
 *
 * Ten per account in ten minutes leaves room for several codes, typing errors and new passwords the policy refuses; a
 * hundred in all for the people behind one office or carrier address. There is no budget for the account alone: anybody
 * could use it up and keep the owner out. Without a client address nothing is counted, for the same reason.
 */
export function claimCodeAttempt(
  kind: CodeKind,
  ip: string | undefined,
  account: string | undefined,
  now = Date.now(),
): LimitResult {
  if (!ip) return { allowed: true, remaining: 0, retryAfterMs: 0 };
  // an account that is used up does not cost the others behind the address anything
  const perAccount = account ? limiters.codePerIpAndAccount.hit(`${kind}|${ip}|${account}`, now) : undefined;
  return perAccount && !perAccount.allowed ? perAccount : limiters.codePerIp.hit(`${kind}|${ip}`, now);
}

/**
 * May a password reset mail be asked for? By the name as it was typed, before anybody looks it up: the answer cannot say
 * whether the name belongs to an account. The organisation is no part of the key: the browser sends it, and another value
 * would be another turn. claimResetMailTo keeps the same pace for the account behind several names.
 */
export function claimResetMail(ip: string | undefined, typedName: string, now = Date.now()): LimitResult {
  const perIp = ip ? limiters.otpSendPerIp.hit(`ip:${ip}`, now) : undefined;
  if (perIp && !perIp.allowed) return perIp;
  return limiters.resetMail.hit(`name:${typedName.trim().toLowerCase()}`, now);
}

export function claimResetMailTo(userId: string, now = Date.now()): boolean {
  return limiters.resetMail.hit(`user:${userId}`, now).allowed;
}

export function resetLimiters() {
  limiters.otpSendPerLogin.reset();
  limiters.otpSendPerIp.reset();
  limiters.otpVerifyPerUser.reset();
  limiters.verifyPageSend.reset();
  limiters.resetMail.reset();
  limiters.codePerIpAndAccount.reset();
  limiters.codePerIp.reset();
}
