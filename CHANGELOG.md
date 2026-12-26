# Wyrmscan Changelog

## [v0.4] - 2026-12-26

### Changed
- AI backend switched from Anthropic/Claude to Google Gemini (free API key from Google AI Studio)
- New environment variables: `GEMINI_API_KEY`, optional `GEMINI_MODEL` (default `gemini-3.5-flash-lite`)
- Any environment variable with `gemini` and `key` in its name is accepted (e.g. `Gemini_ai_api_key`)
- Automatic fallback model when the selected model is busy or unavailable (404/429/503/504)
- Request timeout for API calls
- Requirements: `anthropic` replaced by `google-genai`
- Sudo password is now asked only when a tool must be installed (not at startup)

### Fixed
- HTTPS scheme is no longer lost: `parse_target()` returns `(host, port, scheme)` and web tools build `https://` URLs when needed
- Allowlist cache removed: edits to `targets.json` work immediately during a session
- XSS/LFI check now tests each parameter on the page/form where it was found, not on the site root
- Failed tool install no longer exits the whole program: the error is returned to the model so it can continue
- Tool output now includes stderr/exit reason when a tool fails
- API errors and rate limits (429) are retried with backoff and are not stored in chat history
- Chat history is trimmed so it does not grow without limit
- Duplicate `print_logo()` definition removed
- Tool install methods per tool: apt, gem (wpscan), pip (sublist3r, wafw00f), git (testssl.sh)
- Tool timeouts are handled without crashing the agent loop

### Agent behavior
- System prompt now requires both `web_param_check` and `sqlmap_test` on web targets: every form must be tested for SQL injection
- `sqlmap_test` tool description marks it as mandatory when any form is found
- `gobuster` finds a wordlist from several common paths instead of one hardcoded path

### Docs
- README updated for Gemini, new tool, fixed typos
- Added LICENSE file (MIT)

## [v0.3] - 2026-12-26

### Added
- Port notation support: accept `host:port` and `http[s]://host:port` formats
- All 11 tools now correctly target non-standard ports
- Port range validation (1–65535)
- URL parsing with scheme detection (http:// defaults to port 80, https:// to 443)
- `web_param_check` tool: reflected XSS and LFI detection on URL parameters and forms

### Fixed
- Web scanners no longer default to port 80 when target has explicit port
- SSL/TLS tools (sslscan, testssl) now accept host:port notation
- validate_target() parses and validates port separately from host
- Allowlist authorization is port-aware: exact host:port entry, else bare-host entry permits any port, else deny

### Technical
- Added `parse_target(target)` helper
- All tool runner signatures: `run_<tool>(host, port=None)`
- execute_tool() extracts port and passes it through to tool runners
- Audit log entries record host and port separately

## [v0.2] - 2026-12-26

### Added
- 8 new security tools: sqlmap, dirb, gobuster, whatweb, wpscan, sublist3r, wafw00f, testssl
- TOOL_REGISTRY expanded from 3 to 11 tools

### Security
- Fixed command injection vulnerabilities in tool execution
- Added secret redaction in audit logs and tool outputs
- Fixed TOCTOU race condition in target validation
- Hardened prompt injection defenses

## [v0.1] - 2026-12-26

### Initial Release
- Core agentic framework with Claude API integration
- 3 base tools: nmap, nikto, sslscan
- Target allowlist (targets.json)
- Audit logging (audit_log.jsonl)
- Interactive REPL with Uzbek language support
