# Changelog

## 0.1.1 (2026-12-10)

- **Supply-chain hardening.** Every GitHub Action is pinned to a commit SHA; workflows default to read-only tokens; Dependabot keeps the pins current.
- **OpenSSF Scorecard** runs weekly and on every push to `main`, and publishes its score (badge in the README).
- **CodeQL** scans the Python code and the workflows themselves (`security-extended` queries).
- **Ruff** lint in CI (`ruff.toml`): pyflakes, bugbear, pyupgrade, import order, and pylint errors.
- **Signed build provenance.** Each release builds the wheel and sdist in CI and attests them; verify with `gh attestation verify <file> --repo aarongeorge97/injection-guard`.
- **Fixed: invisible characters in this repo's own source.** `detect.py`, `wrap.py` and the tests held literal zero-width and bidi control characters inside string constants: the same "Trojan Source" pattern this tool flags in what agents read. They are now written as `\u` escapes; the values are byte-for-byte identical and the corpus scores are unchanged. Ruff caught the bidi ones but not the zero-width joiners in `wrap.py`, so a new test fails if any invisible format character appears anywhere in the source (33 tests).

## 0.1.0 (2026-12-10)

Scanner and fence for untrusted text; linear-time rules after a denial-of-service fix; dev and holdout corpora reported separately (holdout recall 80%); 32 tests.
