import { describe, expect, it } from "vitest";
import { CallLimiter, HostRateLimiter } from "../../src/net/rate-limit.js";

describe("HostRateLimiter (R7.4)", () => {
  it("allows up to the window max and refuses beyond, per host", () => {
    let t = 0;
    const limiter = new HostRateLimiter(60_000, 30, () => t);
    expect(limiter.reserve("a.com", 10)).toBe(true);
    expect(limiter.reserve("a.com", 10)).toBe(true);
    expect(limiter.reserve("a.com", 10)).toBe(true);
    expect(limiter.reserve("a.com", 1)).toBe(false);
    expect(limiter.reserve("b.com", 10)).toBe(true);
    t = 60_000;
    expect(limiter.reserve("A.COM", 10)).toBe(true);
  });

  it("does not record a refused reservation", () => {
    const limiter = new HostRateLimiter(60_000, 5, () => 0);
    expect(limiter.reserve("a.com", 6)).toBe(false);
    expect(limiter.reserve("a.com", 5)).toBe(true);
  });

  it("CallLimiter exempts the pre-reserved host and delegates others", () => {
    const base = new HostRateLimiter(60_000, 2, () => 0);
    const call = new CallLimiter(base, "target.com");
    for (let i = 0; i < 10; i++) expect(call.reserve("target.com", 1)).toBe(true);
    expect(call.reserve("cdn.com", 2)).toBe(true);
    expect(call.reserve("cdn.com", 1)).toBe(false);
  });
});
