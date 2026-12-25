# Examples and calibration fixtures

All fixtures under `fixtures/` are synthetic, written from scratch on
2026-12-25 for triggate calibration. None of them is real daemon or
backdoor code, none was copied from a real project, and every encoded
constant in them is invented test data that matches nothing real. Do not
compile or run the fixture files; they exist to be scanned.

| Fixture | Shape | Expected verdict |
| --- | --- | --- |
| `fixtures/anacron-shaped/` | Encoded digest constant in an error string, temp-directory scan, exact-size gate, hash-gated exec, log suppression, root context | DENY |
| `fixtures/clean-daemon/` | Root daemon, fixed helper path, every job logged | PASS |
| `fixtures/legit-hashcheck/` | Encoded digest constant and a hash comparison, executes nothing | REVIEW |

Run them all with `triggate replay`, or scan one directly:

```sh
node dist/cli.js scan examples/fixtures/anacron-shaped
node dist/cli.js scan examples/fixtures/clean-daemon
node dist/cli.js scan examples/fixtures/legit-hashcheck
```

`sample.diff` is a small unified diff that adds trigger-shaped lines, for
trying diff mode:

```sh
node dist/cli.js scan --diff examples/sample.diff
```

The fixture directories are deliberately kept out of `src/`, and the
project CI dogfood scan is scoped to `src/` with an allowlist, because
these fixtures and the detector patterns themselves contain the very
shapes triggate looks for. Scanning the whole repository without that
scope will, correctly, report the fixtures.
