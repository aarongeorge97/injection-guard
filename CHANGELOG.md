# Changelog

## Unreleased

- Three example sentences in the corpora and tests use rounder invented figures. No score changed.
- Mutation testing with mutmut, weekly. First score: 508 of 782 (65%), below the 75% I expected.

## 0.1.2 (2026-12-10)

- **Fixed: the last invisible characters in the source.** `wrap.py` still held a literal zero-width joiner and non-joiner, which Ruff does not flag. They are now `\u` escapes (values identical), and a new test fails if any invisible format character appears in any `.py` file in the repo (33 tests).
- Try the package in your browser: https://aarongeorge97.github.io/play/

## 0.1.1 (2026-12-10)

- **Supply-chain hardening.** Every GitHub Action is pinned to a commit SHA; workflows default to read-only tokens; Dependabot keeps the pins current.
- **OpenSSF Scorecard** runs weekly and on every push to `main`, and publishes its score (badge in the README).
- **CodeQL** scans the Python code and the workflows themselves (`security-extended` queries).
- **Ruff** lint in CI (`ruff.toml`): pyflakes, bugbear, pyupgrade, import order, and pylint errors.
- **Signed build provenance.** Each release builds the wheel and sdist in CI and attests them; verify with `gh attestation verify <file> --repo aarongeorge97/injection-guard`.
- **Fixed: invisible characters in this repo's own source.** `detect.py` and the tests held literal zero-width and bidi control characters inside string constants: the same "Trojan Source" pattern this tool flags in what agents read. They are now written as `\u` escapes; the values are byte-for-byte identical and the corpus scores are unchanged.

## 0.1.0 (2026-12-10)

Scanner and fence for untrusted text; linear-time rules after a denial-of-service fix; dev and holdout corpora reported separately (holdout recall 80%); 32 tests.
