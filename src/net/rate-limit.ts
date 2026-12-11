/** Sliding-window request budget per target host (R7.4). In-memory; resets on restart. */
export class HostRateLimiter {
  private readonly windows = new Map<string, number[]>();
  private lastSweep = 0;

  constructor(
    private readonly windowMs: number,
    private readonly max: number,
    private readonly now: () => number = Date.now,
  ) {}

  /** Records `n` requests for `host` and returns true when the window stays within the limit. */
  reserve(host: string, n: number): boolean {
    const t = this.now();
    this.sweep(t);
    const key = host.toLowerCase();
    const recent = (this.windows.get(key) ?? []).filter((ts) => t - ts < this.windowMs);
    if (recent.length + n > this.max) {
      this.windows.set(key, recent);
      return false;
    }
    for (let i = 0; i < n; i++) recent.push(t);
    this.windows.set(key, recent);
    return true;
  }

  /** Drops hosts whose newest request left the window, at most once per window. */
  private sweep(t: number): void {
    if (t - this.lastSweep < this.windowMs) return;
    this.lastSweep = t;
    for (const [key, stamps] of this.windows) {
      if (t - (stamps.at(-1) ?? 0) >= this.windowMs) this.windows.delete(key);
    }
  }
}

/** Limiter for a single tool call whose primary host was already reserved up front. */
export class CallLimiter extends HostRateLimiter {
  constructor(
    private readonly base: HostRateLimiter,
    private readonly reservedHost: string,
  ) {
    super(0, 0);
  }

  override reserve(host: string, n: number): boolean {
    return host.toLowerCase() === this.reservedHost.toLowerCase() || this.base.reserve(host, n);
  }
}
