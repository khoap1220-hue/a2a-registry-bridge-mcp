# Changelog

All notable changes to `a2a-registry-bridge-mcp` are documented in this file.

## [1.0.0] - 2026-12-04

### Added
- Pure-Python RFC 8032 Ed25519 (`ed25519_public_key`, `ed25519_sign`, `ed25519_verify`) + RFC 8785 JCS (`jcs_canonicalize`) + RFC 7515 JWS signer/verifier with zero external dependencies (`dependencies = []`).
- `S4-REJECT-005` strict A2A `v1.0.1` ProtoJSON top-level key guard (`ALLOWED_V1_AGENT_CARD_KEYS`) and cross-SDK `cleanEmpty()` parity auditor.
- 6 read-only MCP tools (`a2a_search_registries`, `a2a_inspect_remote_agent`, `a2a_scaffold_signed_card`, `a2a_mcp_tools_to_skills`, `a2a_skills_to_mcp_tools`, `a2a_build_jsonrpc_envelope`).
- 3 Claude Desktop slash-prompts and 2 `a2a-bridge://` reference resources.
- Self-contained `.mcpb` v0.3 desktop bundle (`icon.png`, `manifest.json`, `a2a_bridge_launcher.py`), non-root `Dockerfile` (`USER 10001`), `glama.json`, and Official Anthropic MCP Registry `server.json`.
