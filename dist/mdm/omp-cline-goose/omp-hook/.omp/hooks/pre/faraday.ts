// Installed at .omp/hooks/pre/faraday.ts (NOT directly inside .omp/hooks/).
// Oh My Pi fails closed when a pre-hook throws an Error.
import { spawnSync } from "node:child_process";

export default async function faradayPreHook(event: unknown): Promise<void> {
  const res = spawnSync("faraday", ["hook", "pre-tool", "--format", "agent-plugins"], {
    input: JSON.stringify(event ?? {}),
    encoding: "utf8",
    timeout: 2000,
  });
  if (res.error || res.status !== 0) {
    throw new Error(`[FARADAY FAIL-CLOSED] hook execution error: ${res.error?.message ?? res.stderr ?? res.status}`);
  }
  const parsed = JSON.parse((res.stdout || "{}").trim()) as { decision?: string; reason?: string };
  if (parsed.decision === "deny") {
    throw new Error(`[FARADAY BLOCK] ${parsed.reason ?? "blocked by policy"}`);
  }
}
