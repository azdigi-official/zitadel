import { describe, expect, test } from "vitest";
import { clientIpFromHeaders } from "./client-ip";

const h = (o: Record<string, string>) => ({ get: (n: string) => o[n.toLowerCase()] ?? null });

describe("clientIpFromHeaders", () => {
  test("prefers CF-Connecting-IP, then the first X-Forwarded-For entry, then X-Real-IP", () => {
    expect(clientIpFromHeaders(h({ "cf-connecting-ip": "1.1.1.1", "x-forwarded-for": "2.2.2.2, 3.3.3.3" }))).toBe("1.1.1.1");
    expect(clientIpFromHeaders(h({ "x-forwarded-for": " 2.2.2.2 , 3.3.3.3" }))).toBe("2.2.2.2");
    expect(clientIpFromHeaders(h({ "x-real-ip": "4.4.4.4" }))).toBe("4.4.4.4");
    expect(clientIpFromHeaders(h({}))).toBeUndefined();
  });

  // one line or one server has a whole /64: counted by full address it would never reach a limit
  test.each([
    ["2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"],
    ["2001:DB8:0001:0002::1", "2001:db8:1:2::/64"],
    ["2001:db8::1", "2001:db8:0:0::/64"],
    ["2001:db8:1:2::", "2001:db8:1:2::/64"],
    ["::1", "0:0:0:0::/64"],
    ["1::2:3:4:5:6:7", "1:0:2:3::/64"],
    ["[2001:db8:1:2::9]", "2001:db8:1:2::/64"],
    ["[2001:db8:1:2::9]:443", "2001:db8:1:2::/64"],
    ["fe80::1%eth0", "fe80:0:0:0::/64"],
    ["2001:db8:1:2::192.0.2.1", "2001:db8:1:2::/64"],
  ])("IPv6 %s counts as its network", (address, key) => {
    for (const name of ["cf-connecting-ip", "x-forwarded-for", "x-real-ip"]) {
      expect(clientIpFromHeaders(h({ [name]: address }))).toBe(key);
    }
  });

  test.each([
    ["::ffff:203.0.113.7", "203.0.113.7"],
    ["::FFFF:cb00:7107", "203.0.113.7"],
    ["0:0:0:0:0:ffff:203.0.113.7", "203.0.113.7"],
    ["[::ffff:203.0.113.7]", "203.0.113.7"],
  ])("IPv4 written as IPv6 %s counts as that IPv4 address", (address, key) => {
    expect(clientIpFromHeaders(h({ "cf-connecting-ip": address }))).toBe(key);
  });

  test.each(["unknown", "203.0.113.7:5000", "1:2:3", "2001:db8::1::2", "[oops]"])(
    "%s is no address and stays as it is",
    (value) => {
      expect(clientIpFromHeaders(h({ "cf-connecting-ip": value }))).toBe(value);
    },
  );
});
