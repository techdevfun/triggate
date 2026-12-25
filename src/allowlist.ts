import { readFileSync } from "node:fs";
import { UsageError, type Finding, type SignalId, type SuppressedFinding } from "./types.js";

export interface AllowlistEntry {
  signal: SignalId | "*";
  path: string;
  reason: string;
  expires: string;
}

const SIGNALS = new Set(["T1", "T2", "T3", "T4", "T5", "T6", "T7", "*"]);
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

export function parseAllowlist(raw: string, source: string): AllowlistEntry[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new UsageError(`Allowlist ${source} is not valid JSON.`);
  }
  const entries: unknown = Array.isArray(parsed)
    ? parsed
    : (parsed as { entries?: unknown }).entries;
  if (!Array.isArray(entries)) {
    throw new UsageError(
      `Allowlist ${source} must be a JSON array or an object with an "entries" array.`,
    );
  }
  return entries.map((entry, i) => {
    const e = entry as Partial<AllowlistEntry>;
    const where = `Allowlist entry ${i + 1} in ${source}`;
    if (typeof e.signal !== "string" || !SIGNALS.has(e.signal)) {
      throw new UsageError(`${where}: "signal" must be one of T1 to T7 or "*".`);
    }
    if (typeof e.path !== "string" || e.path.trim() === "") {
      throw new UsageError(`${where}: "path" is required (substring or glob with *).`);
    }
    if (typeof e.reason !== "string" || e.reason.trim().length < 8) {
      throw new UsageError(
        `${where}: "reason" is required and must explain why this is legitimate (8+ characters).`,
      );
    }
    if (typeof e.expires !== "string" || !DATE_RE.test(e.expires)) {
      throw new UsageError(`${where}: "expires" is required as YYYY-MM-DD.`);
    }
    const when = new Date(`${e.expires}T00:00:00Z`);
    if (Number.isNaN(when.getTime()) || when.toISOString().slice(0, 10) !== e.expires) {
      throw new UsageError(`${where}: "expires" value ${e.expires} is not a real date.`);
    }
    return {
      signal: e.signal as SignalId | "*",
      path: e.path,
      reason: e.reason.trim(),
      expires: e.expires,
    };
  });
}

export function loadAllowlist(path: string): AllowlistEntry[] {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch {
    throw new UsageError(`Cannot read allowlist file: ${path}`);
  }
  return parseAllowlist(raw, path);
}

function pathMatches(pattern: string, file: string): boolean {
  if (!pattern.includes("*")) return file.includes(pattern);
  const escaped = pattern
    .split("*")
    .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
    .join(".*");
  return new RegExp(`^${escaped}$`).test(file);
}

export function applyAllowlist(
  findings: Finding[],
  entries: AllowlistEntry[],
  today: string,
): { active: Finding[]; suppressed: SuppressedFinding[]; expiredIgnored: number } {
  const active: Finding[] = [];
  const suppressed: SuppressedFinding[] = [];
  let expiredIgnored = 0;
  for (const finding of findings) {
    const match = entries.find(
      (e) =>
        (e.signal === "*" || e.signal === finding.signal) &&
        pathMatches(e.path, finding.file),
    );
    if (match && match.expires >= today) {
      suppressed.push({
        ...finding,
        allowlistReason: match.reason,
        allowlistExpires: match.expires,
      });
    } else {
      if (match) expiredIgnored++;
      active.push(finding);
    }
  }
  return { active, suppressed, expiredIgnored };
}
