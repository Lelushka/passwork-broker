## Summary

Describe what changed and why.

## Checklist

- [ ] No delete tools were added to either MCP profile.
- [ ] Secrets and Passwork bootstrap tokens are registered and scrubbed strictly before truncation or error return.
- [ ] No real secrets, tokens, or personal/internal hostnames appear in code, tests, or docs (use dummy values and `example.com`).
- [ ] `pytest -v` passes with zero failures or skipped tests.
- [ ] `ruff check src tests` passes with zero errors or warnings.
- [ ] Relevant documentation (`README.md`, `README.ru.md`, `SECURITY.md`, `CHANGELOG.md`) is updated if behavior changed.
