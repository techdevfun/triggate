export type SignalId = "T1" | "T2" | "T3" | "T4" | "T5" | "T6" | "T7";
export type Verdict = "PASS" | "REVIEW" | "DENY";

export interface Finding {
  signal: SignalId;
  name: string;
  file: string;
  line: number;
  functionName: string | null;
  evidence: string;
  detail: string;
  weight: number;
}

export interface SuppressedFinding extends Finding {
  allowlistReason: string;
  allowlistExpires: string;
}

export interface ScanResult {
  verdict: Verdict;
  score: number;
  exitCode: number;
  scannedFiles: number;
  skippedFiles: number;
  findings: Finding[];
  suppressed: SuppressedFinding[];
  warnings: string[];
  bySignal: Record<SignalId, number>;
  explanation: string;
}

export interface SourceLine {
  line: number;
  text: string;
}

export const SIGNAL_NAMES: Record<SignalId, string> = {
  T1: "encoded-digest-constant",
  T2: "writable-path-exec",
  T3: "exact-size-gate",
  T4: "hash-gated-exec",
  T5: "log-suppression",
  T6: "magic-trigger",
  T7: "privilege-context",
};

export const SIGNAL_WEIGHTS: Record<SignalId, number> = {
  T1: 25,
  T2: 35,
  T3: 20,
  T4: 25,
  T5: 20,
  T6: 15,
  T7: 15,
};

export const SIGNAL_DESCRIPTIONS: Record<SignalId, string> = {
  T1: "A base64 or base64url literal that decodes to a digest length (16, 20, 32 or 64 bytes), especially inside an error, help or example string.",
  T2: "An exec, spawn or system call whose target comes from a world-writable location such as a temp directory.",
  T3: "An exact file-size equality check against a constant, a classic planted-file gate.",
  T4: "A digest comparison in the same file as an exec call, so execution may be gated on a hash match.",
  T5: "Conditional skipping or suppression of logging for an entry or job.",
  T6: "An environment, date, time or uid comparison that gates execution, a magic trigger condition.",
  T7: "Privilege context such as setuid, a root daemon, a systemd unit or sudoers. Context only: it raises other signals and never fails a scan alone.",
};

export class UsageError extends Error {}
