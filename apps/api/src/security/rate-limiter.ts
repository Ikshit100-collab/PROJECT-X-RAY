// In-memory sliding-window rate limiter keyed by client IP + bucket.
interface BucketEntry {
  timestamps: number[];
}

export class RateLimiter {
  private readonly buckets = new Map<string, BucketEntry>();

  check(key: string, maxRequests: number, windowMs: number): { allowed: boolean; retryAfterSec: number } {
    const now = Date.now();
    const cutoff = now - windowMs;
    const entry = this.buckets.get(key) ?? { timestamps: [] };
    entry.timestamps = entry.timestamps.filter((t) => t > cutoff);

    if (entry.timestamps.length >= maxRequests) {
      const oldest = entry.timestamps[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
      this.buckets.set(key, entry);
      return { allowed: false, retryAfterSec };
    }

    entry.timestamps.push(now);
    this.buckets.set(key, entry);

    // Occasional cleanup to prevent unbounded growth
    if (this.buckets.size > 5000) {
      for (const [k, v] of this.buckets.entries()) {
        if (v.timestamps.every((t) => t <= cutoff)) this.buckets.delete(k);
      }
    }

    return { allowed: true, retryAfterSec: 0 };
  }
}

export function isSafeAbsoluteInputPath(inputPath: string): { ok: boolean; reason?: string } {
  const trimmed = inputPath.trim();
  if (!trimmed) return { ok: false, reason: "Path is empty." };
  if (trimmed.includes("\0")) return { ok: false, reason: "Path contains illegal NUL byte." };
  // Block raw UNC device prefixes like \\.\ or \\?\
  if (/^\\\\[.?]\\/.test(trimmed)) return { ok: false, reason: "Device namespace paths are not allowed." };
  const isWinAbs = /^[A-Za-z]:[\\/]/.test(trimmed);
  const isPosixAbs = trimmed.startsWith("/");
  if (!isWinAbs && !isPosixAbs) return { ok: false, reason: "Path must be absolute." };
  if (trimmed.split(/[\\/]/).some((seg) => seg === "..")) {
    return { ok: false, reason: "Path traversal segments ('..') are not allowed." };
  }
  return { ok: true };
}
