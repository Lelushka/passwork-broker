# Contributing to `passwork-broker`

Thank you for considering contributing to `passwork-broker`! This project is a security-sensitive credential broker, so clarity, test coverage, and defensive design matter on every change.

## Development Setup

Python **3.10+** is required.

### Linux / macOS

```bash
git clone https://github.com/Lelushka/passwork-broker.git
cd passwork-broker
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

### Windows (PowerShell)

```powershell
git clone https://github.com/Lelushka/passwork-broker.git
cd passwork-broker
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## Running Tests, Linting, and Build Verification

```bash
# Run the full test suite
pytest -v

# Run ruff lint checks
ruff check src tests

# Verify sdist and wheel build cleanly
python -m build
```

## Project Architecture

```text
src/passwork_broker/
├── cli.py                # CLI entrypoints: setup, doctor, mcp-blind, mcp-ingest, run-mcp, proxy-mcp
├── keystore.py           # Cross-platform OS keyring storage (Windows DPAPI, macOS Keychain, Linux Secret Service)
├── tls.py                # Cross-platform OS CA store integration via truststore
├── passwork_adapter.py   # Passwork 7.8.2 API v1 adapter (metadata sanitization, placeholder resolution, no delete)
├── mcp_common.py         # Compact JSON responses, schema compaction, Pydantic input hiding, bootstrap error scrubbing
├── mcp_blind.py          # Blind MCP profile for any MCP host (zero raw secret exposure)
├── mcp_ingest.py         # Validated ingest MCP profile for any MCP host (elicitation + passwork_confirm_action)
├── mcp_wrappers.py       # Zero-secret stdio (run-mcp) and Streamable HTTP (proxy-mcp) MCP wrappers
├── guardrails.py         # Placeholder parsing, Domain Binding, JSON/regex secret capture
├── redactor.py           # Multi-encoding output redaction engine
├── generators.py         # Cryptographic password, API token, and Ed25519 SSH key generators
├── secret_detection.py   # Token/secret pattern & entropy heuristics, hostname checks, logical login suggestions
├── ingest_validation.py  # Strict field & payload validation for save/update
├── dedup.py              # Target-vault item duplicate detection and sibling folder checks
├── confirmation.py       # Secret overwrite detection, optimistic fingerprinting, AES-256-GCM staged confirmation store
└── ingest_policy.py      # Backwards-compatible public facade re-exporting ingest policy symbols
```

## Security & Hygiene Guidelines for Pull Requests

1. **No delete tools:** Never expose item or folder deletion tools in either MCP profile.
2. **Scrub before truncating:** Always register secrets (including Passwork bootstrap tokens via `error_result` / `register_bootstrap_secrets`) and run `SecretRedactor` **before** slicing or capping HTTP headers, HTTP bodies, or subprocess output.
3. **Zero plaintext secret storage:** Never write secrets to disk, logs, exception messages, or unencrypted in-memory confirmation tables.
4. **No real or internal identifiers:** Use synthetic dummy tokens and RFC 2606 domains (`example.com`, `internal.example`, `example.org`) in all tests, docstrings, and documentation.
5. **Cross-platform support:** Keep code, docs, and tests compatible with Windows, macOS, and Linux (do not assume Windows-only keyring or cert stores).
6. **Token efficiency:** Keep MCP tool schemas compact (no decorative fields, `structured_output=False`, omit redundant null keys where safe) and add tests for edge cases.

## Pull Request Checklist

- [ ] New behavior and edge cases are covered by unit/integration tests in `tests/`.
- [ ] `pytest -v` passes with zero failures or skipped tests.
- [ ] `ruff check src tests` passes with zero warnings/errors.
- [ ] Documentation (`README.md` / `README.ru.md` / `SECURITY.md`) is updated if CLI flags, MCP tools, or security guarantees changed.
- [ ] Diff contains no personal/internal hostnames, credentials, or unrelated refactors.
