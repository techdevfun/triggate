# Contributing to triggate

Thanks for helping. triggate is a small, zero-runtime-dependency
TypeScript CLI. Keep it that way: new runtime dependencies need a very
good reason.

## Setup

```sh
npm install
npm run build
npm test
npm run preflight
node dist/cli.js replay
```

Node 20 or 22 is required.

## Ground rules

- Calibration is the product. A change that makes the synthetic
  anacron-shaped fixture pass, the clean daemon fail, or the legitimate
  hash-check tool reach DENY will not be merged.
- Every signal change needs a test: a positive case, a near-miss case,
  and the single-signal REVIEW ceiling where relevant.
- Fixtures must be synthetic and written from scratch. Never paste real
  backdoor code, real payload constants or real credentials into this
  repository, including in tests.
- The scanner must never execute scanned code and must never make
  network calls.
- Public files are plain ASCII English with no em or en dashes.
  `npm run preflight` enforces this.

## Reporting a false positive or a miss

Open an issue with the smallest code shape that reproduces it, the
verdict you got, and the verdict you expected. Redact any real constants
before posting.
