import { readFileSync } from "node:fs";
import type { Collection } from "./walk.js";
import { UsageError, type SourceLine } from "./types.js";

// Unified diff mode: only added lines are audited, with the file path and
// new-side line number taken from the patch. Removed and context lines are
// ignored, which is exactly the view a reviewer approving a privileged
// package diff needs. The trade-off is documented: a trigger split between
// added lines and pre-existing context can be missed, so scan the full
// tree in CI as well.

export function parseDiff(patchText: string): Collection {
  const byFile = new Map<string, SourceLine[]>();
  const warnings: string[] = [];
  let currentFile: string | null = null;
  let newLine = 0;
  let inHunk = false;
  let skippedFiles = 0;

  for (const raw of patchText.split(/\r?\n/)) {
    if (raw.startsWith("+++ ")) {
      const target = raw.slice(4).trim().split("\t")[0] ?? "";
      if (target === "/dev/null") {
        currentFile = null;
        skippedFiles++;
      } else {
        currentFile = target.replace(/^[ab]\//, "");
        if (!byFile.has(currentFile)) byFile.set(currentFile, []);
      }
      inHunk = false;
      continue;
    }
    if (raw.startsWith("Binary files ") || raw.startsWith("GIT binary patch")) {
      warnings.push("Binary diff content cannot be audited and was skipped.");
      inHunk = false;
      continue;
    }
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(raw);
    if (hunk) {
      newLine = Number(hunk[1]);
      inHunk = true;
      continue;
    }
    if (!inHunk || currentFile === null) continue;
    if (raw.startsWith("+")) {
      byFile.get(currentFile)?.push({ line: newLine, text: raw.slice(1) });
      newLine++;
    } else if (raw.startsWith("-")) {
      // Removed line: ignored, does not advance the new-side counter.
    } else if (raw.startsWith("\\")) {
      // "\ No newline at end of file" marker.
    } else {
      newLine++; // context line
    }
  }

  const files = [...byFile.entries()]
    .filter(([, lines]) => lines.length > 0)
    .map(([displayPath, lines]) => ({ displayPath, lines }));
  return { files, skippedFiles, warnings };
}

export function loadDiff(path: string): Collection {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    throw new UsageError(`Cannot read diff file: ${path}`);
  }
  if (text.includes("\0")) {
    throw new UsageError(`Diff file looks binary, expected a unified diff: ${path}`);
  }
  return parseDiff(text);
}
