# Contributing

Report the version, environment, minimal synthetic reproduction, expected behavior and actual behavior. Discuss architectural changes first; small fixes can arrive directly as pull requests.

Fork, create a focused branch, run README's checks, add behavioral regression tests and update docs. Distinguish offline evidence from native-engine/player evidence. Describe checks you could not run. Never suppress failing checks.

Contributions must be original or submitted with sufficient rights. By submitting you agree to license your contribution under MPL-2.0. Preserve authors' notices and identify third-party material in THIRD_PARTY_NOTICES.md. Do not contribute credentials, real data, machine paths, binaries or generated logs.

Released migrations are append-only. Treat changed applied checksums as drift; use reviewed forward migrations. Use parameterized database values, server-side authority and fail-closed/UNKNOWN semantics.

Maintainers review scope, correctness, licensing and tests. Follow CODE_OF_CONDUCT.md. Response times are best effort.

After intentional source changes, run tools/release.py manifest and review the complete changed file list/checksums, then tools/release.py verify. CI intentionally rejects an outdated release manifest.
