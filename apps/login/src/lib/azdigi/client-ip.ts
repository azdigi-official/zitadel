import { isIPv6 } from "net";

/**
 * The client a rate limiter counts: an IPv4 address, or the /64 network of an IPv6 address. Only for counting; a place
 * that shows, logs or sends an address needs the header itself.
 *
 * In production Cloudflare sets CF-Connecting-IP, and Caddy lets nobody else in but private networks
 * (infra/caddy/azdigi-identity.caddy). Without that header the first X-Forwarded-For entry counts: Caddy has no
 * `trusted_proxies` there, so it replaces what a client sent with the address of its own peer; the local Traefik sends
 * a real one. Returns undefined when nothing usable is present (the limits per address are then skipped).
 */
export function clientIpFromHeaders(headers: { get(name: string): string | null }): string | undefined {
  const address =
    headers.get("cf-connecting-ip")?.trim() ||
    headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    headers.get("x-real-ip")?.trim();
  return address ? countedAddress(address) : undefined;
}

/**
 * One line or one server has a whole /64, so a full IPv6 address would be a new client with every request. IPv4 written
 * as IPv6 (`::ffff:a.b.c.d`) is that IPv4 address, not one network for all of them. Anything else stays as it is.
 */
function countedAddress(address: string): string {
  const bare = (/^\[([^\]]*)\](:\d+)?$/.exec(address)?.[1] ?? address).replace(/%.*$/, "");
  if (!isIPv6(bare)) return address;

  const hex = bare
    .toLowerCase()
    .replace(/(\d+)\.(\d+)\.(\d+)\.(\d+)$/, (_, a, b, c, d) =>
      [Number(a) * 256 + Number(b), Number(c) * 256 + Number(d)].map((n) => n.toString(16)).join(":"),
    );
  const [head, tail] = hex.split("::").map((part) => (part ? part.split(":") : []));
  const groups = [...head, ...Array(tail ? 8 - head.length - tail.length : 0).fill("0"), ...(tail ?? [])].map((group) =>
    parseInt(group, 16),
  );

  if (groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff) {
    return [groups[6] >> 8, groups[6] & 255, groups[7] >> 8, groups[7] & 255].join(".");
  }
  return `${groups
    .slice(0, 4)
    .map((group) => group.toString(16))
    .join(":")}::/64`;
}
