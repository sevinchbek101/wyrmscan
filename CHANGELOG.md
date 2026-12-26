# Wyrmscan Changelog

## [v0.3] - 2026-12-26

### Added
- Port notation support: accept `host:port` and `http[s]://host:port` formats
- All 11 tools now correctly target non-standard ports
- Port range validation (1–65535)
- URL parsing with scheme detection (http:// defaults to port 80, https:// to 443)

### Fixed
- Web scanners (nikto, dirb, gobuster, sqlmap, whatweb, wpscan, wafw00f) no longer default to port 80 when target has explicit port
- SSL/TLS tools (sslscan, testssl) now accept host:port notation
- validate_target() parses and validates port separately from host
- Allowlist authorization is port-aware: exact host:port entry, else bare-host entry permits any port, else deny

### Technical
- Added `parse_target(target)` helper returning `(host, port)`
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