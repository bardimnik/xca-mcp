# Changelog

All notable changes to xca-mcp are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Manual `workflow_dispatch` trigger for the PyPI publish workflow.

## [0.1.0] - 2027-01-01

First release.

### Added

- MCP server (stdio transport) wrapping the XCA command line interface:
  the database password is passed via the environment, never on the
  command line, and `XCA_NO_GUI=1` is always set.
- Read-only tools: `xca_list_items`, `xca_get_item` (text/pem/print),
  `xca_list_issuers`, `xca_list_curves`, `xca_version`.
- Write tools: `xca_keygen`, `xca_import_files`, `xca_crlgen`,
  `xca_revoke`, `xca_unrevoke`, `xca_sign_request`.
- RSA-PSS signing (`--pss` / `--pss-saltlen`) for CRL generation and
  CSR signing.
- `xca_export_ssh`: SSH2 public key export by default, private key
  only to a file, including ECDSA P-384.
- CI: pytest matrix on Python 3.10/3.12/3.14, best-effort integration
  test against a real `xca` binary.
- Live smoke test client (`scripts/smoke.py`).
- Publishing to PyPI via Trusted Publisher (OIDC) on release.

### Fixed

- `xca_sign_request` rejects non-positive `days` instead of silently
  dropping `days=0`.

[Unreleased]: https://github.com/bardimnik/xca-mcp/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/bardimnik/xca-mcp/releases/tag/v0.1.0
