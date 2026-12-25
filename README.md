# triggate

Audit privileged code and diffs for dormant-trigger behavior combinations before they merge.
For maintainers and reviewers of root daemons, cron tools, updaters and other code that runs with power.
One offline CLI and GitHub Action returns PASS, REVIEW or DENY, with the exact lines that decided it.

![triggate demo](demo/triggate-demo.gif)

Full recorded output: [demo/transcript.txt](demo/transcript.txt). Every fixture in the demo is synthetic.

## Why this exists

In December 2026 a backdoor was disclosed in a widely shipped scheduler package. A commit that claimed to add hash checking hid an encoded digest constant inside an error-message string. The code watched a world-writable temp directory for a file of exactly the right size, kept the planted job out of the logs, and executed the file as root when the hash matched. It survived review for about a year because each piece looked harmless on its own and the commit message sounded like a security improvement.

Reviewers read intent. triggate scores behavior combinations instead: the encoded constant, the writable-path exec, the exact-size gate, the hash-gated exec, the log suppression, the magic trigger condition, and the privilege context that makes all of it dangerous.

## Demo in 30 seconds

```sh
node dist/cli.js replay
```

```text
triggate 0.1.0 replay - synthetic calibration fixtures
All fixtures are synthetic, written from scratch. No real backdoor code.

anacron-shaped synthetic fixture
  verdict DENY (expected DENY, score 170) signals T1, T2, T3, T4, T5, T6, T7

clean privileged scheduler fixture
  verdict PASS (expected PASS, score 15) signals T7

legitimate hash-check tool fixture
  verdict REVIEW (expected REVIEW, score 25) signals T1

Replay calibration matches: DENY, PASS and REVIEW as designed.
```

That calibration is the contract: a dormant-trigger combination is DENY, privilege context alone is PASS, and a legitimate hash checker that executes nothing is REVIEW at most, never DENY.

## Install from source

triggate is not published to npm yet, so install from source. Node 20 or 22 is required.

```sh
git clone https://github.com/techdevfun/triggate.git
cd triggate
npm install
npm run build
node dist/cli.js replay
```

There are zero runtime dependencies. The scanner never executes the code it scans and never makes network calls.

## Usage

```sh
# Audit a source tree
node dist/cli.js scan path/to/daemon

# Audit a unified diff, added lines only, with patch file and line numbers
git diff origin/main...HEAD > change.patch
node dist/cli.js scan --diff change.patch

# Machine-readable output for CI
node dist/cli.js scan path/to/daemon --json
node dist/cli.js scan path/to/daemon --sarif > triggate.sarif

# Suppress reviewed findings with a reason and an expiry date
node dist/cli.js scan path/to/daemon --allowlist triggate-allowlist.json

# Calibration fixtures
node dist/cli.js replay
```

Exit codes: PASS is 0, REVIEW is 1, DENY is 2, and a usage error is 64. With `--fail-on review|deny|never` the exit code is 0 below the chosen threshold; the reported verdict itself never changes. That is the knob the GitHub Action uses.

Binary files, lockfiles, minified files, source maps, files over 2 MB and symlinks are skipped and counted. Unreadable paths produce warnings, not crashes. An empty directory passes with zero files scanned.

## Signals

Each signal is weak alone. The combination, and how close the pieces sit to each other, is the finding.

| Signal | Name | Weight | What it looks for |
| --- | --- | ---: | --- |
| T1 | encoded-digest-constant | 25 | A base64 or base64url literal that decodes to 16, 20, 32 or 64 bytes, especially inside an error, help, example or hash string |
| T2 | writable-path-exec | 35 | An exec, spawn or system call whose target is tied to a temp directory or another world-writable path |
| T3 | exact-size-gate | 20 | An exact file-size equality check against a constant |
| T4 | hash-gated-exec | 25 | A digest comparison in the same file as an exec call |
| T5 | log-suppression | 20 | Conditional skipping or suppression of logging for an entry or job |
| T6 | magic-trigger | 15 | An environment, date, time or uid comparison that can gate execution |
| T7 | privilege-context | 15 | setuid, a root daemon, a systemd unit, sudoers, cron. Context only |

Evidence lines in reports mask long encoded constants, so a finding points at the line without republishing the constant.

## Scoring

- The score is the strongest single-file combination: the weights of the distinct signals in that file, plus a proximity bonus of 15 when at least three trigger signals share one function, or 8 when at least three share one file. Same function beats same file beats same tree, and signals scattered across a tree do not stack into a DENY.
- DENY requires at least three trigger signals in one file, including an exec axis (T2 or T4) and a gate axis (T1, T3 or T6), with a file score of at least 70.
- Any trigger signal without that combination is REVIEW. A single signal is REVIEW at most, by design.
- Privilege context (T7) alone is PASS. It raises the score of real combinations and never fails a scan by itself.

Function scope is approximated from the nearest preceding function definition. That is a proximity heuristic, not a parser, and the score explanation in every report says which rule fired.

## Allowlist

Legitimate updaters and hash-check tools will trip REVIEW. Suppress a finding only with a reason and an expiry date, so the exception has to be re-argued before it goes stale. Expired entries stop suppressing and the report says so.

```json
{
  "entries": [
    {
      "signal": "T3",
      "path": "src/firmware.c",
      "reason": "Fixed-size firmware image, size gate reviewed by hand",
      "expires": "2027-06-01"
    }
  ]
}
```

`signal` is one of T1 to T7 or `*`. `path` is a substring match, or a glob when it contains `*`. Entries without a reason of at least 8 characters or without a valid `expires` date are rejected as usage errors. Suppressed findings are listed in every report with their reason and expiry; they are never silently dropped.

This repository dogfoods itself in CI by scanning `src/` with the shipped `.triggate-allowlist.json`, because the detector patterns necessarily contain the shapes they search for, and the synthetic fixtures under `examples/` contain them on purpose. The allowlist entries carry reasons and an expiry, so the gate re-opens for review on its own.

## GitHub Action

Minimal permissions: the action only reads the checked-out code.

```yaml
name: triggate
on:
  pull_request:
permissions:
  contents: read
jobs:
  triggate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: techdevfun/triggate@v0.1.0
        with:
          path: .
          fail-on: deny
```

Inputs: `path` (default `.`), `diff` (a unified diff file to audit instead of a tree), `allowlist`, and `fail-on` (`review`, `deny` or `never`, default `deny`). The `verdict` output is PASS, REVIEW or DENY. For pull requests that touch privileged code, generate the diff in a step and pass it as `diff` so only added lines are judged, and run a full-tree scan on the default branch as the backstop.

## Honest limits

- This is a static pattern audit, not proof of malice or safety. A PASS means no known dormant-trigger shape was found, nothing more.
- Obfuscated, split, runtime-decoded or indirectly computed triggers can evade it. So can a trigger split across files, or between added diff lines and pre-existing context lines in diff mode.
- Legitimate updaters, installers and hash-check tools will trip REVIEW, and a few may reach DENY if they genuinely combine a digest gate with execution from a writable path. That combination deserves a human look even when it is legitimate.
- Pattern matching is language-agnostic and shallow on purpose. There is no AST, no dataflow and no taint tracking.
- Semgrep and CodeQL beat triggate on real parsing, dataflow, rule ecosystems and multi-language depth, and they can express every individual pattern here. What they do not ship is dormant-trigger combination scoring, a privilege-context severity model, or calibration fixtures for this exact failure mode. Trivy, Grype and OSV-Scanner beat triggate on known-vulnerability coverage, but a novel backdoor with no CVE yet is invisible to them. triggate complements those tools and human review of privileged diffs; it replaces none of them.
- No claim is made about detecting all backdoors. The claim is narrower: the specific combination that hid in a root scheduler for a year should never again look like a routine hash-checking commit.

## Roadmap

- More trigger shapes from real disclosures, each with a synthetic calibration fixture and a near-miss test.
- Optional AST-backed proximity for the most common daemon languages, keeping the zero-dependency core.
- SARIF upload examples for code scanning dashboards.
- npm publishing once the package name and release process are settled. Until then, install from source.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Calibration changes need tests, fixtures must be synthetic, and `npm run preflight` must pass.

## License

MIT. See [LICENSE](LICENSE).
