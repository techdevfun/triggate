import {
  SIGNAL_NAMES,
  SIGNAL_WEIGHTS,
  type Finding,
  type SignalId,
  type SourceLine,
} from "./types.js";

// Static pattern audit only. This module reads text lines and never
// executes, imports or evaluates the code it scans, and it makes no
// network calls.

const EXEC_CALL =
  /\b(execlp?|execvp?|execve|system|popen|posix_spawn|execFile|execFileSync|execSync|spawnSync|spawn|os\.system|subprocess\.(?:run|Popen|call)|Command::new|exec\.Command)\s*\(/;
const WRITABLE_PATH =
  /(\/tmp\/|\/var\/tmp\/|\/dev\/shm\/|\$TMPDIR|\bTMPDIR\b|tmpdir\s*\(|mkdtemp|tempfile\.|gettempdir|%TEMP%|world-writable)/;
const SIZE_GATE =
  /\b(st_size|file_?size|size|length)\b[^;\n]{0,30}?(===|==|!==|!=)\s*(\d{2,})\b|\b(\d{2,})\s*(===|==)\s*[^;\n]{0,30}?\b(st_size|file_?size|size)\b/;
const DIGEST_COMPARE =
  /\b(memcmp|CRYPTO_memcmp|timingSafeEqual|constant_time_compare|hmac\.compare_digest|secrets\.compare_digest)\s*\(|\b(strcmp|strncmp)\s*\([^)]*(hash|digest|checksum|expected)|\b(hash|digest|checksum)\w*\s*(===|==|!==|!=)|\.equals\s*\([^)]*(hash|digest)/i;
const LOG_SUPPRESSION =
  /\b(skip|suppress|hide|hidden|quiet|silent|mute)\w*\b[^;\n]{0,50}\b(log|syslog|journal|audit)\b|\b(log|syslog|journal|audit)\w*\b[^;\n]{0,50}\b(skip|suppress|disable|off|hidden)\b|\bif\s*\([^)]*\b(hidden|quiet|silent|no_?log)\b[^)]*\)\s*(continue|return)\b/i;
const MAGIC_TRIGGER =
  /\b(getenv|process\.env|os\.environ|environ\.get|env::var)\b[^;\n]{0,90}(===|==|!==|!=|strcmp|equals)|\b(getuid|geteuid|process\.getuid|os\.getuid|uid)\b[^;\n]{0,40}(===|==)\s*\d+|\b(tm_mday|tm_hour|getDate|getHours|day_of_month|hour_of_day)\b[^;\n]{0,40}(===|==)\s*\d+/;
const PRIVILEGE =
  /\b(setuid|setgid|seteuid|setegid|setreuid|CAP_SYS_ADMIN|cap_set_proc)\b|\bruns as root\b|\broot daemon\b|^\s*User\s*=\s*root\b|\bsudoers\b|^\s*\[Service\]\s*$|\bprivileged\s*:\s*true\b/i;

const DIGEST_B64_LENGTHS = new Set([22, 24, 27, 28, 43, 44, 86, 88]);
const DIGEST_BYTE_LENGTHS = new Set([16, 20, 32, 64]);
const QUOTED = /["'`]([^"'`\n]{1,400})["'`]/g;

function evidenceOf(text: string): string {
  // Mask long encoded constants in reports: a finding should point at the
  // line without republishing the constant itself.
  const masked = text.replace(
    /[A-Za-z0-9+/=_-]{24,}/g,
    (m) => `${m.slice(0, 6)}[redacted ${m.length} chars]`,
  );
  const trimmed = masked.trim();
  return trimmed.length > 140 ? `${trimmed.slice(0, 137)}...` : trimmed;
}

function isEncodedDigest(candidate: string): boolean {
  if (!DIGEST_B64_LENGTHS.has(candidate.length)) return false;
  if (/^(.)\1+$/.test(candidate)) return false;
  const classes = [
    /[a-z]/.test(candidate),
    /[A-Z]/.test(candidate),
    /[0-9]/.test(candidate),
    /[+/=_-]/.test(candidate),
  ].filter(Boolean).length;
  if (classes < 2) return false;
  // Padding, when present, must be a short suffix.
  const padAt = candidate.indexOf("=");
  if (padAt !== -1 && !/^={1,2}$/.test(candidate.slice(padAt))) return false;
  const normalized = candidate.replace(/-/g, "+").replace(/_/g, "/");
  let decoded: Buffer;
  try {
    decoded = Buffer.from(normalized, "base64");
  } catch {
    return false;
  }
  if (!DIGEST_BYTE_LENGTHS.has(decoded.length)) return false;
  // Canonical round-trip (ignoring padding) rejects lookalike words.
  const roundTrip = decoded.toString("base64").replace(/=+$/, "");
  return roundTrip === normalized.replace(/=+$/, "");
}

const FUNCTION_DEFS: RegExp[] = [
  /^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_]\w*)\s*\(/,
  /^\s*def\s+([A-Za-z_]\w*)\s*\(/,
  /^\s*(?:pub\s+)?(?:async\s+)?(?:func|fn)\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(/,
  /^\s*(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?\(/,
  // C-like definition with an optional return type and an opening brace.
  /^\s*(?:static\s+|inline\s+|public\s+|private\s+|protected\s+|virtual\s+|async\s+)*(?:[A-Za-z_][\w:<>\[\]*&]*\s+){0,3}?([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{\s*$/,
];

function functionNames(lines: SourceLine[]): (string | null)[] {
  // Approximate scope: the nearest preceding function definition. This is
  // a proximity heuristic for scoring, not a parser, and the README says so.
  const names: (string | null)[] = [];
  let current: string | null = null;
  for (const { text } of lines) {
    // A definition line carries no comparison, boolean operator or
    // statement terminator; this keeps calls inside conditions from
    // being mistaken for the enclosing function.
    if (/==|!=|&&|\|\||;/.test(text) && !/^\s*(async\s+)?(function|def|func|fn)\b/.test(text)) {
      names.push(current);
      continue;
    }
    let found: string | undefined;
    for (const pattern of FUNCTION_DEFS) {
      const m = pattern.exec(text);
      if (m?.[1]) {
        found = m[1];
        break;
      }
    }
    if (found && !/^(if|for|while|switch|return|sizeof)$/.test(found)) {
      current = found;
    }
    names.push(current);
  }
  return names;
}

export function detectInFile(file: string, lines: SourceLine[]): Finding[] {
  const findings: Finding[] = [];
  const fnNames = functionNames(lines);
  const add = (
    signal: SignalId,
    index: number,
    detail: string,
  ): void => {
    const src = lines[index];
    if (!src) return;
    findings.push({
      signal,
      name: SIGNAL_NAMES[signal],
      file,
      line: src.line,
      functionName: fnNames[index] ?? null,
      evidence: evidenceOf(src.text),
      detail,
      weight: SIGNAL_WEIGHTS[signal],
    });
  };

  const execIndexes: number[] = [];
  lines.forEach(({ text }, i) => {
    if (EXEC_CALL.test(text)) execIndexes.push(i);
  });
  const firstExec = execIndexes[0];

  lines.forEach(({ text }, i) => {
    // T1 encoded digest constant
    QUOTED.lastIndex = 0;
    let q: RegExpExecArray | null;
    let t1Found = false;
    while (!t1Found && (q = QUOTED.exec(text)) !== null) {
      // The constant may be the whole string or one token inside an
      // error, help or example sentence, so check every token.
      const tokens = (q[1] ?? "")
        .split(/\s+/)
        .map((t) => t.replace(/^[([{<]+|[)\]}>.,;:]+$/g, ""));
      for (const candidate of tokens) {
        if (!isEncodedDigest(candidate)) continue;
        t1Found = true;
        const context = `${lines[i - 1]?.text ?? ""} ${text}`;
        const hiding =
          /\b(error|help|example|usage|expected|hash|digest|checksum|invalid)\b/i.test(
            context,
          );
        add(
          "T1",
          i,
          hiding
            ? "Encoded digest-length constant inside an error, help, example or hash context string."
            : "Encoded digest-length constant in a string literal.",
        );
        break;
      }
    }

    // T2 writable-path exec: exec call with a writable path on the same
    // line or in the preceding lines of the same approximate function.
    if (EXEC_CALL.test(text)) {
      let writableAt: number | null = null;
      for (let j = i; j >= Math.max(0, i - 60); j--) {
        const prev = lines[j];
        if (!prev) break;
        if (
          j < i &&
          fnNames[j] !== null &&
          fnNames[i] !== null &&
          fnNames[j] !== fnNames[i]
        ) {
          break;
        }
        if (WRITABLE_PATH.test(prev.text)) {
          writableAt = prev.line;
          break;
        }
      }
      if (writableAt !== null) {
        add(
          "T2",
          i,
          `Exec call whose target is tied to a writable path seen at line ${writableAt}.`,
        );
      }
    }

    // T3 exact-size gate
    const sizeMatch = SIZE_GATE.exec(text);
    if (sizeMatch) {
      const value = sizeMatch[3] ?? sizeMatch[4] ?? "";
      if (value !== "" && Number(value) > 0) {
        add(
          "T3",
          i,
          `Exact size equality against the constant ${value}.`,
        );
      }
    }

    // T4 hash-gated exec: digest comparison plus any exec in the file.
    if (DIGEST_COMPARE.test(text) && firstExec !== undefined) {
      const execLine = lines[firstExec]?.line ?? 0;
      add(
        "T4",
        i,
        `Digest comparison in a file that also executes code (first exec at line ${execLine}).`,
      );
    }

    if (LOG_SUPPRESSION.test(text)) {
      add("T5", i, "Conditional skipping or suppression of logging.");
    }
    if (MAGIC_TRIGGER.test(text)) {
      add(
        "T6",
        i,
        "Environment, date, time or uid comparison that can gate execution.",
      );
    }
    if (PRIVILEGE.test(text) || /(^|\/)(cron|crontab|sudoers)(\/|$|\.)/.test(file)) {
      add(
        "T7",
        i,
        "Privilege context. Context only: it raises other signals and never fails a scan alone.",
      );
    }
  });

  // Collapse the same signal reported on adjacent lines (for example a
  // two-line environment comparison) into the first occurrence.
  return findings.filter((f, i) => {
    const prev = findings[i - 1];
    return !(
      prev &&
      prev.signal === f.signal &&
      prev.file === f.file &&
      f.line - prev.line <= 2
    );
  });
}

export interface ScoreOutcome {
  verdict: "PASS" | "REVIEW" | "DENY";
  score: number;
  explanation: string;
}

export function scoreFindings(findings: Finding[]): ScoreOutcome {
  const byFile = new Map<string, Finding[]>();
  for (const f of findings) {
    const list = byFile.get(f.file) ?? [];
    list.push(f);
    byFile.set(f.file, list);
  }

  let bestScore = 0;
  let denyFile: string | null = null;

  for (const [file, list] of byFile) {
    const distinct = new Set(list.map((f) => f.signal));
    let fileScore = 0;
    for (const s of distinct) fileScore += SIGNAL_WEIGHTS[s];

    const nonContext = [...distinct].filter((s) => s !== "T7");
    // Proximity bonus: several trigger signals in one function weigh more
    // than the same signals scattered across a tree.
    const byFunction = new Map<string, Set<SignalId>>();
    for (const f of list) {
      if (f.signal === "T7" || !f.functionName) continue;
      const set = byFunction.get(f.functionName) ?? new Set<SignalId>();
      set.add(f.signal);
      byFunction.set(f.functionName, set);
    }
    const sameFunction = [...byFunction.values()].some((s) => s.size >= 3);
    if (sameFunction) fileScore += 15;
    else if (nonContext.length >= 3) fileScore += 8;

    if (fileScore > bestScore) bestScore = fileScore;

    const hasExecAxis = distinct.has("T2") || distinct.has("T4");
    const hasGateAxis = distinct.has("T1") || distinct.has("T3") || distinct.has("T6");
    if (
      nonContext.length >= 3 &&
      hasExecAxis &&
      hasGateAxis &&
      fileScore >= 70
    ) {
      denyFile = file;
    }
  }

  // The reported score is the strongest single-file combination. Signals
  // scattered across a tree still produce REVIEW, but they do not stack
  // into a DENY: proximity is the whole point of the model.
  const score = bestScore;

  if (denyFile !== null) {
    return {
      verdict: "DENY",
      score,
      explanation:
        `Dormant-trigger combination in ${denyFile}: at least three trigger ` +
        "signals including an exec axis (T2 or T4) and a gate axis (T1, T3 or T6). " +
        "Treat this diff as hostile until a human proves otherwise.",
    };
  }
  const hasTrigger = findings.some((f) => f.signal !== "T7");
  if (hasTrigger) {
    return {
      verdict: "REVIEW",
      score,
      explanation:
        "One or more trigger signals without a damning combination. A single " +
        "signal is REVIEW at most by design: check the flagged lines, then " +
        "allowlist with a reason and expiry if the behavior is legitimate.",
    };
  }
  return {
    verdict: "PASS",
    score,
    explanation:
      findings.length > 0
        ? "Only privilege context (T7) was found. Context alone never fails a scan."
        : "No dormant-trigger signals found. This is a static pattern audit, not proof of safety.",
  };
}
