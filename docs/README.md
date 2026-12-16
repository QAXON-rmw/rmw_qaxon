# QAXON documentation

Start with the [project README](../README.md) for build, run, and quick-start
instructions.

## Architecture and configuration

| Document                                                 | What it covers                                                                                                                         |
| -------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| [Architecture and source map](reference/ARCHITECTURE.md) | Layers, file-by-file source map, data and control paths, sessions, shared-memory layout, wait sets, tests, and limitations.            |
| [Configuration reference](reference/CONFIGURATION.md)    | Runtime environment variables, broker transport, shared-memory sizing, gateway and broker behavior, QKD variables, and test overrides. |

## Security

| Document                                                             | What it covers                                                                                   |
| -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| [Cryptography](security/CRYPTOGRAPHY.md)                             | Key establishment, traffic protection, QKD envelope, fail-closed behavior, and the trust model.  |
| [Post-quantum security claims](security/POST_QUANTUM_SECURITY.md)    | Which post-quantum claims the implementation supports and which it does not.                     |
| [QKD deployment](security/QKD.md)                                    | ETSI GS QKD 014 integration, beta profiles, custom KME/SAE setup, and failure behavior.          |
| [Manual security validation](security/MANUAL_SECURITY_VALIDATION.md) | Two-host classic and QKD validation procedures using `scripts/validate_security_mode.sh`.        |
| [Security roadmap](security/SECURITY_ROADMAP.md)                     | Staged plan for mutual TLS, enclave propagation, SROS2 permissions, and authenticated discovery. |

## Development

| Document                                                   | What it covers                                                                    |
| ---------------------------------------------------------- | --------------------------------------------------------------------------------- |
| [Validation](development/VALIDATION.md)                    | Automated baseline, manual checks, CI coverage, and performance comparison scope. |
| [Improvement log and backlog](development/IMPROVEMENTS.md) | Landed performance and correctness work, open items, and rejected experiments.    |
| [Bundled qaxon-rustls](development/THIRD_PARTY_RUSTLS.md)  | Vendored rustls fork and subtree update procedure.                                |

## Historical design records

[`superpowers/plans/`](superpowers/plans/) and
[`superpowers/specs/`](superpowers/specs/) contain dated implementation plans
and design records. They are kept for history and are not current user or API
documentation. For current behavior, use the reference and security documents
listed above.

## Related documentation

- [Project README](../README.md)
- [Benchmark harness](../benchmarks/README.md)
- [Generated Rust API](https://QAXON-rmw.github.io/rmw_qaxon/)
- [QKD beta profiles](../qkd_beta_profiles/README.md)
