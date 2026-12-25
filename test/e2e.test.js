import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const CLI = join(ROOT, "dist", "cli.js");
const FIXTURES = join(ROOT, "examples", "fixtures");

function run(args, cwd = ROOT) {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    cwd,
    encoding: "utf8",
    timeout: 30000,
  });
  return { code: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

function tempTree(files) {
  const dir = mkdtempSync(join(tmpdir(), "triggate-test-"));
  for (const [name, content] of Object.entries(files)) {
    const path = join(dir, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, content);
  }
  return dir;
}

test("replay calibration: DENY, PASS, REVIEW", () => {
  const r = run(["replay"]);
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout, /anacron-shaped synthetic fixture/);
  assert.match(r.stdout, /verdict DENY \(expected DENY/);
  assert.match(r.stdout, /verdict PASS \(expected PASS/);
  assert.match(r.stdout, /verdict REVIEW \(expected REVIEW/);
});

test("fixture scans return calibrated exit codes", () => {
  assert.equal(run(["scan", join(FIXTURES, "anacron-shaped")]).code, 2);
  assert.equal(run(["scan", join(FIXTURES, "clean-daemon")]).code, 0);
  const legit = run(["scan", join(FIXTURES, "legit-hashcheck")]);
  assert.equal(legit.code, 1);
  assert.match(legit.stdout, /Verdict: REVIEW/);
});

test("json output has a stable shape", () => {
  const r = run(["scan", join(FIXTURES, "anacron-shaped"), "--json"]);
  assert.equal(r.code, 2);
  const parsed = JSON.parse(r.stdout);
  assert.equal(parsed.tool, "triggate");
  assert.equal(parsed.verdict, "DENY");
  assert.equal(parsed.exitCode, 2);
  assert.ok(parsed.score >= 70);
  assert.ok(Array.isArray(parsed.findings) && parsed.findings.length >= 5);
  for (const key of ["T1", "T2", "T3", "T4", "T5", "T7"]) {
    assert.ok(parsed.bySignal[key] >= 1, key);
  }
  const first = parsed.findings[0];
  for (const key of ["signal", "name", "file", "line", "evidence", "detail", "weight"]) {
    assert.ok(key in first, key);
  }
});

test("sarif output is valid JSON with rules and results", () => {
  const r = run(["scan", join(FIXTURES, "anacron-shaped"), "--sarif"]);
  assert.equal(r.code, 2);
  const parsed = JSON.parse(r.stdout);
  assert.equal(parsed.version, "2.1.0");
  const run0 = parsed.runs[0];
  assert.equal(run0.tool.driver.name, "triggate");
  assert.equal(run0.tool.driver.rules.length, 7);
  assert.ok(run0.results.length >= 5);
  assert.equal(run0.results[0].locations[0].physicalLocation.region.startLine > 0, true);
});

test("diff mode via CLI flags the sample diff as DENY", () => {
  const r = run(["scan", "--diff", join(ROOT, "examples", "sample.diff")]);
  assert.equal(r.code, 2, r.stdout);
  assert.match(r.stdout, /src\/scheduler\.c/);
});

test("allowlist suppresses with reason and expiry, expired does not", () => {
  const dir = tempTree({
    "tool.c": "if (st.st_size == 4096) { run(); }\n",
    "allow.json": JSON.stringify({
      entries: [
        {
          signal: "T3",
          path: "tool.c",
          reason: "fixed-size firmware image, reviewed by hand",
          expires: "2027-06-01",
        },
      ],
    }),
  });
  const fresh = run(["scan", dir, "--allowlist", join(dir, "allow.json"), "--today", "2026-12-25"]);
  assert.equal(fresh.code, 0, fresh.stdout);
  assert.match(fresh.stdout, /Suppressed by allowlist/);
  const stale = run(["scan", dir, "--allowlist", join(dir, "allow.json"), "--today", "2027-06-02"]);
  assert.equal(stale.code, 1, stale.stdout);
  assert.match(stale.stdout, /expired allowlist/);
});

test("allowlist without reason is a usage error", () => {
  const dir = tempTree({
    "tool.c": "int main(void) { return 0; }\n",
    "bad.json": '[{"signal":"T3","path":"tool.c","expires":"2027-06-01"}]',
  });
  const r = run(["scan", dir, "--allowlist", join(dir, "bad.json")]);
  assert.equal(r.code, 64);
  assert.match(r.stderr, /reason/);
});

test("binary, huge and unreadable inputs do not crash the scan", () => {
  const dir = tempTree({
    "clean.c": "int main(void) { return 0; }\n",
    "blob.bin": Buffer.from([0, 1, 2, 0, 255, 0, 9]),
    "huge.c": "x".repeat(2_100_000),
  });
  writeFileSync(join(dir, "raw.dat"), Buffer.from([0, 0, 0, 1]));
  const locked = join(dir, "locked.c");
  writeFileSync(locked, "int hidden;\n");
  chmodSync(locked, 0o000);
  try {
    const r = run(["scan", dir]);
    assert.ok([0, 1].includes(r.code), `exit ${r.code}: ${r.stdout} ${r.stderr}`);
    assert.match(r.stdout, /Verdict:/);
  } finally {
    chmodSync(locked, 0o644);
  }
});

test("empty directory passes", () => {
  const dir = mkdtempSync(join(tmpdir(), "triggate-empty-"));
  const r = run(["scan", dir]);
  assert.equal(r.code, 0);
  assert.match(r.stdout, /Verdict: PASS/);
});

test("usage errors exit 64 with a clear message", () => {
  assert.equal(run(["frobnicate"]).code, 64);
  assert.equal(run(["scan", "--json", "--sarif", "."]).code, 64);
  assert.equal(run(["scan", "/definitely/not/a/real/path"]).code, 64);
  assert.equal(run(["scan", "--diff"]).code, 64);
  assert.match(run(["frobnicate"]).stderr, /Unknown command/);
  assert.equal(run(["--help"]).code, 0);
  assert.equal(run(["--version"]).stdout.trim(), "0.1.0");
});

test("fail-on threshold changes exit code, not the verdict", () => {
  const legit = join(FIXTURES, "legit-hashcheck");
  assert.equal(run(["scan", legit, "--fail-on", "deny"]).code, 0);
  assert.equal(run(["scan", legit, "--fail-on", "review"]).code, 1);
  assert.equal(run(["scan", legit, "--fail-on", "never"]).code, 0);
  const bad = join(FIXTURES, "anacron-shaped");
  assert.equal(run(["scan", bad, "--fail-on", "deny"]).code, 2);
});

test("dogfood: own src passes with the shipped allowlist", () => {
  const r = run([
    "scan",
    join(ROOT, "src"),
    "--allowlist",
    join(ROOT, ".triggate-allowlist.json"),
    "--today",
    "2026-12-25",
  ]);
  assert.equal(r.code, 0, r.stdout);
  assert.match(r.stdout, /Verdict: PASS/);
});
