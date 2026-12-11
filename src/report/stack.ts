import type { Stack } from "../core/types.js";

/** Most specific first: a Next.js app on Vercel gets next.config.js fixes, which Vercel honours. */
export function detectStack(headers: Record<string, string>): Stack | null {
  const powered = (headers["x-powered-by"] ?? "").toLowerCase();
  const server = (headers["server"] ?? "").toLowerCase();
  if (powered.includes("next.js") || Object.keys(headers).some((k) => k.startsWith("x-nextjs-"))) return "nextjs";
  if (headers["x-vercel-id"] || server === "vercel") return "vercel";
  if (server.startsWith("nginx")) return "nginx";
  if (server === "cloudflare") return "cloudflare";
  if (powered.includes("express")) return "express";
  return null;
}
