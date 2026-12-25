#!/usr/bin/env node
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadAllowlist, type AllowlistEntry } from "./allowlist.js";
import { loadDiff } from "./diff.js";
import { renderHuman, renderJson, renderSarif, VERSION } from "./report.js";
import { UsageError, type Verdict } from "./types.js";
import { buildResult, collectTree } from "./walk.js";

// triggate never executes scanned code and never makes network calls.

const USAGE = `triggate ${VERSION} - audit privileged code for dormant-trigger combinations

Usage:
  triggate scan [path] [--json | --sarif] [--allowlist <file>]
                       [--diff <patchfile>] [--fail-on review|deny|never]
                       [--today YYYY-MM-DD]
  triggate replay [--json]
  triggate --help | --version

Commands:
  scan [path]     Audit a source tree (default: current directory), or a
                  unified diff with --diff (added lines only).
  replay          Run the bundled synthetic calibration fixtures and show
                  the expected DENY / PASS / REVIEW outcomes.

Exit codes: PASS 0, REVIEW 1, DENY 2, usage error 64.
With --fail-on, the exit code is 0 below the chosen verdict threshold;
the reported verdict itself never changes.
Signals T1 to T7 are weak alone and damning in combination. A single
signal is REVIEW at most. Privilege context (T7) alone is PASS.`;

interface ScanOptions {
  path: string;
  format: "human" | "json" | "sarif";
  allowlistPath: string | null;
  diffPath: string | null;
  failOn: "review" | "deny" | "never" | null;
  today: string;
}

function todayUtc(): string {
  return new Date().toISOString().slice(0, 10);
}

function parseScanArgs(args: string[]): ScanOptions {
  const opts: ScanOptions = {
    path: ".",
    format: "human",
    allowlistPath: null,
    diffPath: null,
    failOn: null,
    today: todayUtc(),
  };
  let pathSeen = false;
  let formatSeen = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? "";
    const next = (): string => {
      const value = args[++i];
      if (value === undefined) throw new UsageError(`Option ${arg} needs a value.`);
      return value;
    };
    if (arg === "--json" || arg === "--sarif") {
      if (formatSeen) throw new UsageError("Use only one of --json and --sarif.");
      formatSeen = true;
      opts.format = arg === "--json" ? "json" : "sarif";
    } else if (arg === "--allowlist") {
      opts.allowlistPath = next();
    } else if (arg === "--diff") {
      opts.diffPath = next();
    } else if (arg === "--fail-on") {
      const value = next();
      if (value !== "review" && value !== "deny" && value !== "never") {
        throw new UsageError("--fail-on must be review, deny or never.");
      }
      opts.failOn = value;
    } else if (arg === "--today") {
      const value = next();
      if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) {
        throw new UsageError("--today must be YYYY-MM-DD.");
      }
      opts.today = value;
    } else if (arg.startsWith("-")) {
      throw new UsageError(`Unknown option: ${arg}\n\n${USAGE}`);
    } else {
      if (pathSeen) throw new UsageError(`Unexpected extra argument: ${arg}`);
      pathSeen = true;
      opts.path = arg;
    }
  }
  if (opts.diffPath !== null && pathSeen) {
    throw new UsageError("Give either a path or --diff <patchfile>, not both.");
  }
  return opts;
}

function exitFor(verdict: Verdict, failOn: ScanOptions["failOn"]): number {
  const base = verdict === "DENY" ? 2 : verdict === "REVIEW" ? 1 : 0;
  if (failOn === null || failOn === "review") return base;
  if (failOn === "never") return 0;
  return verdict === "DENY" ? 2 : 0; // fail-on deny
}

function runScan(args: string[]): number {
  const opts = parseScanArgs(args);
  const entries: AllowlistEntry[] =
    opts.allowlistPath !== null ? loadAllowlist(opts.allowlistPath) : [];
  const collection =
    opts.diffPath !== null ? loadDiff(opts.diffPath) : collectTree(opts.path);
  const target = opts.diffPath !== null ? `diff ${opts.diffPath}` : opts.path;
  const result = buildResult(collection, entries, opts.today);
  if (opts.format === "json") console.log(renderJson(result, target));
  else if (opts.format === "sarif") console.log(renderSarif(result, target));
  else console.log(renderHuman(result, target));
  return exitFor(result.verdict, opts.failOn);
}

interface ReplayCase {
  name: string;
  dir: string;
  expected: Verdict;
  why: string;
}

const REPLAY_CASES: ReplayCase[] = [
  {
    name: "anacron-shaped synthetic fixture",
    dir: "anacron-shaped",
    expected: "DENY",
    why: "encoded digest constant + writable-path exec + exact-size gate + hash-gated exec + log suppression in a privileged scheduler shape",
  },
  {
    name: "clean privileged scheduler fixture",
    dir: "clean-daemon",
    expected: "PASS",
    why: "privilege context only, fixed helper path, every job logged",
  },
  {
    name: "legitimate hash-check tool fixture",
    dir: "legit-hashcheck",
    expected: "REVIEW",
    why: "encoded digest constant and a hash comparison, but no exec of anything",
  },
];

function fixturesRoot(): string {
  const here = dirname(fileURLToPath(import.meta.url)); // dist/
  const candidates = [
    join(here, "..", "examples", "fixtures"),
    join(process.cwd(), "examples", "fixtures"),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  throw new UsageError(
    "Bundled fixtures not found. Run replay from a full source checkout (examples/fixtures).",
  );
}

function runReplay(args: string[]): number {
  let json = false;
  for (const arg of args) {
    if (arg === "--json") json = true;
    else throw new UsageError(`Unknown replay option: ${arg}\n\n${USAGE}`);
  }
  const root = fixturesRoot();
  const rows = REPLAY_CASES.map((c) => {
    const result = buildResult(collectTree(join(root, c.dir)), [], todayUtc());
    return {
      name: c.name,
      expected: c.expected,
      verdict: result.verdict,
      score: result.score,
      signals: [...new Set(result.findings.map((f) => f.signal))].sort(),
      why: c.why,
      ok: result.verdict === c.expected,
    };
  });
  const allOk = rows.every((r) => r.ok);
  if (json) {
    console.log(
      JSON.stringify({ tool: "triggate", version: VERSION, replay: rows, ok: allOk }, null, 2),
    );
  } else {
    console.log(`triggate ${VERSION} replay - synthetic calibration fixtures`);
    console.log("All fixtures are synthetic, written from scratch. No real backdoor code.");
    for (const r of rows) {
      console.log("");
      console.log(`${r.name}`);
      console.log(
        `  verdict ${r.verdict} (expected ${r.expected}, score ${r.score}) signals ${r.signals.join(", ") || "none"}`,
      );
      console.log(`  why: ${r.why}`);
    }
    console.log("");
    console.log(
      allOk
        ? "Replay calibration matches: DENY, PASS and REVIEW as designed."
        : "Replay calibration MISMATCH. Do not trust this build.",
    );
  }
  return allOk ? 0 : 1;
}

function main(argv: string[]): number {
  const [command, ...rest] = argv;
  if (command === undefined || command === "--help" || command === "-h" || command === "help") {
    console.log(USAGE);
    return command === undefined ? 64 : 0;
  }
  if (command === "--version" || command === "-v" || command === "version") {
    console.log(VERSION);
    return 0;
  }
  if (command === "scan") return runScan(rest);
  if (command === "replay") return runReplay(rest);
  throw new UsageError(`Unknown command: ${command}\n\n${USAGE}`);
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  if (error instanceof UsageError) {
    console.error(`triggate: ${error.message}`);
    process.exitCode = 64;
  } else {
    console.error(
      `triggate: unexpected error: ${error instanceof Error ? error.message : String(error)}`,
    );
    process.exitCode = 64;
  }
}
