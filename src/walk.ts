import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { basename, extname, join, relative, sep } from "node:path";
import { detectInFile, scoreFindings } from "./detect.js";
import { applyAllowlist, type AllowlistEntry } from "./allowlist.js";
import {
  UsageError,
  type Finding,
  type ScanResult,
  type SignalId,
  type SourceLine,
} from "./types.js";

const MAX_FILE_BYTES = 2_000_000;
const SKIP_DIRS = new Set([".git", "node_modules", "coverage", ".next", "__pycache__"]);
const SKIP_FILES = new Set([
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "Cargo.lock",
  "composer.lock",
  "go.sum",
]);
const BINARY_EXTS = new Set([
  ".gif", ".png", ".jpg", ".jpeg", ".webp", ".ico", ".pdf", ".zip", ".gz",
  ".tar", ".xz", ".bz2", ".7z", ".exe", ".dll", ".so", ".dylib", ".o", ".a",
  ".class", ".jar", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4",
  ".mov", ".wav", ".bin", ".dat", ".db", ".sqlite",
]);

export interface CollectedFile {
  displayPath: string;
  lines: SourceLine[];
}

export interface Collection {
  files: CollectedFile[];
  skippedFiles: number;
  warnings: string[];
}

function toDisplay(root: string, path: string): string {
  return relative(root, path).split(sep).join("/");
}

function readTextFile(
  path: string,
  displayPath: string,
  warnings: string[],
): CollectedFile | null {
  let buf: Buffer;
  try {
    buf = readFileSync(path);
  } catch {
    warnings.push(`Unreadable file skipped: ${displayPath}`);
    return null;
  }
  if (buf.length > MAX_FILE_BYTES) {
    warnings.push(
      `Huge file skipped (${buf.length} bytes, limit ${MAX_FILE_BYTES}): ${displayPath}`,
    );
    return null;
  }
  if (buf.subarray(0, 8192).includes(0)) return null; // binary content
  const text = buf.toString("utf8");
  const lines = text
    .split(/\r?\n/)
    .map((lineText, i) => ({ line: i + 1, text: lineText }));
  return { displayPath, lines };
}

export function collectTree(root: string): Collection {
  let rootStat;
  try {
    rootStat = lstatSync(root);
  } catch {
    throw new UsageError(`Path does not exist or cannot be read: ${root}`);
  }
  const warnings: string[] = [];
  const files: CollectedFile[] = [];
  let skippedFiles = 0;

  if (rootStat.isFile()) {
    const name = basename(root);
    if (SKIP_FILES.has(name) || BINARY_EXTS.has(extname(name).toLowerCase())) {
      return { files: [], skippedFiles: 1, warnings };
    }
    const one = readTextFile(root, name, warnings);
    if (one) files.push(one);
    else skippedFiles++;
    return { files, skippedFiles, warnings };
  }
  if (!rootStat.isDirectory()) {
    throw new UsageError(`Path is neither a file nor a directory: ${root}`);
  }

  const walk = (dir: string): void => {
    let entries: string[];
    try {
      entries = readdirSync(dir).sort();
    } catch {
      warnings.push(`Unreadable directory skipped: ${toDisplay(root, dir) || "."}`);
      return;
    }
    for (const entry of entries) {
      const path = join(dir, entry);
      let stat;
      try {
        stat = lstatSync(path);
      } catch {
        warnings.push(`Unreadable path skipped: ${toDisplay(root, path)}`);
        skippedFiles++;
        continue;
      }
      if (stat.isSymbolicLink()) {
        // Never follow symlinks: a scan must stay inside the tree it was
        // pointed at.
        skippedFiles++;
        continue;
      }
      if (stat.isDirectory()) {
        if (SKIP_DIRS.has(entry)) {
          skippedFiles++;
          continue;
        }
        walk(path);
        continue;
      }
      if (!stat.isFile()) {
        skippedFiles++;
        continue;
      }
      if (
        SKIP_FILES.has(entry) ||
        BINARY_EXTS.has(extname(entry).toLowerCase()) ||
        entry.endsWith(".min.js") ||
        entry.endsWith(".min.css") ||
        entry.endsWith(".map")
      ) {
        skippedFiles++;
        continue;
      }
      const display = toDisplay(root, path);
      const collected = readTextFile(path, display, warnings);
      if (collected) files.push(collected);
      else skippedFiles++;
    }
  };
  walk(root);
  return { files, skippedFiles, warnings };
}

export function buildResult(
  collection: Collection,
  entries: AllowlistEntry[],
  today: string,
): ScanResult {
  const all: Finding[] = [];
  for (const file of collection.files) {
    all.push(...detectInFile(file.displayPath, file.lines));
  }
  all.sort(
    (a, b) =>
      a.file.localeCompare(b.file) || a.line - b.line || a.signal.localeCompare(b.signal),
  );
  const { active, suppressed, expiredIgnored } = applyAllowlist(all, entries, today);
  const outcome = scoreFindings(active);
  const bySignal: Record<SignalId, number> = {
    T1: 0, T2: 0, T3: 0, T4: 0, T5: 0, T6: 0, T7: 0,
  };
  for (const f of active) bySignal[f.signal]++;

  const warnings = [...collection.warnings];
  if (expiredIgnored > 0) {
    warnings.push(
      `${expiredIgnored} finding(s) matched an expired allowlist entry and were not suppressed.`,
    );
  }

  return {
    verdict: outcome.verdict,
    score: outcome.score,
    exitCode: outcome.verdict === "DENY" ? 2 : outcome.verdict === "REVIEW" ? 1 : 0,
    scannedFiles: collection.files.length,
    skippedFiles: collection.skippedFiles,
    findings: active,
    suppressed,
    warnings,
    bySignal,
    explanation: outcome.explanation,
  };
}
