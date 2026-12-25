import assert from "node:assert/strict";
import { test } from "node:test";
import { detectInFile, scoreFindings } from "../dist/detect.js";
import { parseAllowlist, applyAllowlist } from "../dist/allowlist.js";
import { parseDiff } from "../dist/diff.js";
import { buildResult } from "../dist/walk.js";

const lines = (text) =>
  text.split("\n").map((t, i) => ({ line: i + 1, text: t }));
const scanText = (text, file = "sample.c") =>
  scoreFindings(detectInFile(file, lines(text)));
const signalsOf = (text, file = "sample.c") => [
  ...new Set(detectInFile(file, lines(text)).map((f) => f.signal)),
].sort();

const SYNTHETIC_B64 = "EcssWwfwgDdjDMlNtBdA+h9YjgXSpydgC+lKnngpz0I=";

test("T1 detects an encoded digest constant in an error string", () => {
  const found = detectInFile(
    "a.c",
    lines(`const char *e = "error: expected checksum ${SYNTHETIC_B64}";`),
  );
  assert.equal(found.length, 1);
  assert.equal(found[0].signal, "T1");
  assert.ok(!found[0].evidence.includes(SYNTHETIC_B64), "evidence is redacted");
});

test("T1 ignores ordinary words and short strings", () => {
  assert.deepEqual(signalsOf('const char *s = "hello world, this is fine";'), []);
  assert.deepEqual(signalsOf('const char *s = "aaaaaaaaaaaaaaaaaaaaaaaa";'), []);
});

test("single weak signal is REVIEW at most", () => {
  assert.equal(scanText("if (st.st_size == 4096) { run(); }").verdict, "REVIEW");
  assert.equal(
    scanText('if (strcmp(getenv("MODE"), "on") == 0) { run(); }').verdict,
    "REVIEW",
  );
  assert.equal(scanText('execl("/tmp/helper", "helper", 0);').verdict, "REVIEW");
});

test("privilege context alone is PASS", () => {
  const outcome = scanText("/* runs as root */\nsetuid(0);");
  assert.equal(outcome.verdict, "PASS");
});

test("legitimate hash comparison without exec never reaches DENY", () => {
  const text = [
    `const char *u = "example expected checksum ${SYNTHETIC_B64}";`,
    "if (memcmp(actual, expected, 32) == 0) { printf(\"match\\n\"); }",
  ].join("\n");
  assert.deepEqual(signalsOf(text), ["T1"]);
  assert.equal(scanText(text).verdict, "REVIEW");
});

test("combined trigger signals in one function reach DENY", () => {
  const text = [
    "static int check(void) {",
    `  const char *e = "error example ${SYNTHETIC_B64}";`,
    '  snprintf(path, sizeof(path), "/tmp/%s", name);',
    "  if (st.st_size == 4096) {",
    "    if (memcmp(digest, expected, 32) == 0) {",
    "      execl(path, path, 0);",
    "    }",
    "  }",
    "}",
  ].join("\n");
  const found = signalsOf(text);
  for (const s of ["T1", "T2", "T3", "T4"]) assert.ok(found.includes(s), s);
  assert.equal(scanText(text).verdict, "DENY");
});

test("two signals without a third trigger stay REVIEW", () => {
  const text = [
    `const char *e = "error example ${SYNTHETIC_B64}";`,
    'execl("/tmp/helper", "helper", 0);',
    "setuid(0);",
  ].join("\n");
  assert.equal(scanText(text).verdict, "REVIEW");
});

test("T5 log suppression and T6 magic trigger are detected", () => {
  assert.ok(signalsOf("if (job->hidden) continue; /* skip log entry */").includes("T5"));
  assert.ok(signalsOf("if (getuid() == 1000) { run(); }").includes("T6"));
});

test("allowlist requires reason and expiry", () => {
  assert.throws(
    () => parseAllowlist('[{"signal":"T1","path":"a.c","expires":"2027-01-01"}]', "x"),
    /reason/,
  );
  assert.throws(
    () => parseAllowlist('[{"signal":"T1","path":"a.c","reason":"reviewed updater"}]', "x"),
    /expires/,
  );
  assert.throws(
    () =>
      parseAllowlist(
        '[{"signal":"T9","path":"a.c","reason":"reviewed updater","expires":"2027-01-01"}]',
        "x",
      ),
    /signal/,
  );
  assert.throws(() => parseAllowlist("not json", "x"), /not valid JSON/);
});

test("valid allowlist suppresses, expired allowlist does not", () => {
  const findings = detectInFile("a.c", lines("if (st.st_size == 4096) { run(); }"));
  const entries = parseAllowlist(
    '[{"signal":"T3","path":"a.c","reason":"fixed-size firmware image, reviewed","expires":"2027-06-01"}]',
    "x",
  );
  const fresh = applyAllowlist(findings, entries, "2026-12-25");
  assert.equal(fresh.active.length, 0);
  assert.equal(fresh.suppressed.length, 1);
  const stale = applyAllowlist(findings, entries, "2027-06-02");
  assert.equal(stale.active.length, 1);
  assert.equal(stale.suppressed.length, 0);
  assert.equal(stale.expiredIgnored, 1);
});

test("diff mode flags added lines and ignores removed and context lines", () => {
  const patch = [
    "diff --git a/src/scheduler.c b/src/scheduler.c",
    "--- a/src/scheduler.c",
    "+++ b/src/scheduler.c",
    "@@ -10,4 +10,5 @@ static void run(void) {",
    "     log_all();",
    '-    execl("/tmp/old", "old", 0);',
    "+    if (st.st_size == 4096) {",
    '+        snprintf(path, sizeof(path), "/tmp/%s", name);',
    "+        execl(path, path, 0);",
    "+    }",
    "     log_done();",
  ].join("\n");
  const collection = parseDiff(patch);
  assert.equal(collection.files.length, 1);
  assert.equal(collection.files[0].displayPath, "src/scheduler.c");
  const result = buildResult(collection, [], "2026-12-25");
  const t2 = result.findings.find((f) => f.signal === "T2");
  assert.ok(t2, "added writable-path exec is flagged");
  assert.equal(t2.line, 13, "line number comes from the patch new side");
  assert.ok(
    !result.findings.some((f) => f.evidence.includes("/tmp/old")),
    "removed line is ignored",
  );
});

test("empty collection passes with zero files", () => {
  const result = buildResult(
    { files: [], skippedFiles: 0, warnings: [] },
    [],
    "2026-12-25",
  );
  assert.equal(result.verdict, "PASS");
  assert.equal(result.exitCode, 0);
  assert.equal(result.score, 0);
});
