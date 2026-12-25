# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-25

### Added

- **Dual-MCP Architecture (harness-agnostic):**
  - `passwork-broker mcp-blind` — zero-exposure MCP profile exposing metadata and `{{pw:<id>:<field>}}` placeholders only, compatible with any `stdio`-capable MCP agent harness.
  - `passwork-broker mcp-ingest` — validated credential ingest and update MCP profile with built-in server-side formatting rules, compatible with any `stdio`-capable MCP agent harness (recommended with local/trusted models when pasting raw credentials).
  - Strictly zero delete tools in either MCP profile.
- **Ingest Guardrails & Hybrid Confirmation (`mcp-ingest`):**
  - Strict validation on `passwork_save_item` and `passwork_update_item` returning all issues in a single compact list.
  - Token, prefix, entropy, Hex/Base64, JWT, PEM, and password-duplication detection blocking secrets from `login`, `name`, `url`, `tags`, `description`, and `type="text"` custom fields, with `suggested_login` recommendations.
  - Target-vault duplicate item detection with disjoint-environment awareness (`prod` vs `dev`/`staging`/`test` on different hosts) and targeted search fallback for large vaults.
  - Unicode NFKC-normalized sibling-folder duplicate detection in `passwork_create_folder`.
  - Hybrid confirmation: native **MCP Elicitation (form mode)** when supported, falling back to a dedicated **`passwork_confirm_action(confirm_token)`** (`destructiveHint=True`) backed by an ephemeral per-process **AES-256-GCM** staged memory store (single-use, 300s TTL, bounded to 128 entries) and SHA-256 optimistic concurrency fingerprinting (`existing_secret_fingerprint`).
- **Blind Execution, Generation & Multi-Encoding Redaction (`mcp-blind`):**
  - `http_request_with_secret` (OS system CAs via `truststore`, Domain Binding, redirects disabled, `{{pw:<id>:basic_auth}}`), `exec_with_secret` (`shell=False`), `passwork_create_generated` (passwords, API tokens, Ed25519 SSH keys), and `capture_to_passwork` (`json_path` and `regex` capture for both HTTP and CLI outputs).
  - Domain Binding with IDN/punycode normalization, IPv4/IPv6 exact matching, port validation, and `allow-host:<host>` tag support.
  - Multi-encoding `SecretRedactor` scrubbing raw secrets, auth-scheme payloads, `login:password` pairs, Base64/URL-safe Base64, URL/`quote_plus`, HTML, JSON, CRLF/LF, PEM lines, and Passwork bootstrap tokens strictly **before** truncation.
  - Bootstrap token scrubbing (`access_token`, `refresh_token`, `master_key`, rotated tokens, decrypted client keys) across all error paths.
- **Zero-Secret Third-Party MCP Wrappers:**
  - `passwork-broker run-mcp` for local `stdio` MCP servers with in-memory environment secret injection and `stderr` scrubbing.
  - `passwork-broker proxy-mcp` for remote `Streamable HTTP` MCP servers with `--auth-mode basic|header|bearer`, Domain Binding, SSE, `Mcp-Session-Id`, strict `--item-id`/`--field` validation, and OS CA trust.
- **Cross-Platform Security & Context Efficiency:**
  - Cross-platform OS keyring (`keyring`: Windows DPAPI, macOS Keychain, Linux Secret Service) and OS CA trust store (`truststore`).
  - Compact UTF-8 JSON MCP responses (`structured_output=False`), compacted JSON tool schemas (`title`, `"default": null`, and `"additionalProperties": true` stripped), Pydantic `hide_input_in_errors=True`, and configurable response header/body/output budgets.
  - CLI subcommands `setup`, `doctor` (with bootstrap secret scrubbing), and `--version`.
- **Open-Source Release Preparation:**
  - MIT `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, bilingual `README.md` / `README.ru.md`, GitHub Issue/PR templates, `.github/workflows/ci.yml`, and `.github/workflows/release.yml`.

[0.1.0]: https://github.com/Lelushka/passwork-broker/releases/tag/v0.1.0
