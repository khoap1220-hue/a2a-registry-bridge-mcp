"""Spec-Compliant Zero-Dependency `stdio` MCP Server (`a2a-registry-bridge-mcp-server`).

Exposes:
- 6 Tools (`all readOnlyHint=True`): `a2a_search_registries`, `a2a_inspect_remote_agent`,
  `a2a_scaffold_signed_card`, `a2a_mcp_tools_to_skills`, `a2a_skills_to_mcp_tools`, `a2a_build_jsonrpc_envelope`.
- 3 Prompts: `discover-a2a-agents-for-task`, `generate-signed-agent-card`, `bridge-remote-a2a-agent-to-mcp`.
- 2 Resources: `a2a-bridge://spec/v0.3-to-v1.0.1-migration-matrix`, `a2a-bridge://registries/global-endpoints`.

Supports both newline-delimited JSON-RPC 2.0 (`2025-03-26` / `2026-07-28`) and `Content-Length` framed stdio.
"""

from __future__ import annotations

import json
import os
import sys

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, BinaryIO

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

from . import __version__  # noqa: E402

SUPPORTED_PROTOCOLS: frozenset[str] = frozenset(
    {"2024-11-05", "2025-03-26", "2025-06-18", "2026-07-28"}
)
DEFAULT_PROTOCOL = "2025-03-26"

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "a2a_search_registries",
        "description": (
            "Search live Global A2A Registries (`api.a2a-registry.org` and `a2aregistry.org` via "
            "concurrent IPv4-first HTTPS probes with built-in offline curated seed catalog fallback) "
            "filtered by keyword `query`, `skill_tag`, or `verified_only`."
        ),
        "annotations": {
            "title": "Search Global A2A Agent Registries",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "query": {
                    "type": "string",
                    "default": "",
                    "description": "Case-insensitive keyword filter across agent name, description, provider, URL, and tags.",
                },
                "skill_tag": {
                    "type": "string",
                    "default": "",
                    "description": "Filter agents advertising a matching skill ID or tag (e.g. 'security-audit', 'x402', 'mcp').",
                },
                "verified_only": {
                    "type": "boolean",
                    "default": False,
                    "description": "Return only agents carrying verified JWS signatures or conformance badges.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "default": 20,
                    "description": "Maximum number of deduplicated agent records to return.",
                },
                "offline_only": {
                    "type": "boolean",
                    "default": False,
                    "description": "Query only the built-in offline curated seed catalog with zero network calls.",
                },
            },
        },
    },
    {
        "name": "a2a_inspect_remote_agent",
        "description": (
            "SSRF-guarded (`ipaddress` DNS-pinned, refusing loopback/private/link-local/CGNAT/metadata IPs) "
            "inspector for any public HTTPS domain or AgentCard URL. Fetches `/.well-known/agent-card.json`, "
            "`/.well-known/agent.json`, and `/.well-known/jwks.json`, normalizes `v0.3 <-> v1.0.1`, verifies "
            "RFC 8032 Ed25519 JWS signatures in pure Python, and audits `S4-REJECT-005` ProtoJSON compliance."
        ),
        "annotations": {
            "title": "Inspect & Verify Remote HTTPS A2A Agent",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["target_url"],
            "properties": {
                "target_url": {
                    "type": "string",
                    "description": "Public HTTPS domain (e.g. 'https://khoaphan.dev') or full AgentCard URL.",
                },
                "verify_jws": {
                    "type": "boolean",
                    "default": True,
                    "description": "Verify `signatures[]` against `/.well-known/jwks.json` using pure-Python Ed25519.",
                },
                "strict_v1": {
                    "type": "boolean",
                    "default": True,
                    "description": "Require strict A2A v1.0.1 `ALLOWED_V1_AGENT_CARD_KEYS` (`S4-REJECT-005`).",
                },
            },
        },
    },
    {
        "name": "a2a_scaffold_signed_card",
        "description": (
            "Generate a deployment-ready A2A bundle (`/.well-known/agent-card.json` strict v1.0.1 ProtoJSON, "
            "legacy `/.well-known/agent.json` v0.3 projection, and `/.well-known/jwks.json`) cryptographically "
            "signed in memory with pure-Python RFC 8032 Ed25519 + RFC 8785 JCS (`cty: 'application/a2a-agent-card+json'`). "
            "Never writes private keys to disk."
        ),
        "annotations": {
            "title": "Scaffold & Sign Ed25519 AgentCard + JWKS Bundle",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["name", "description", "endpoint_url"],
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Human-readable A2A agent name.",
                },
                "description": {
                    "type": "string",
                    "description": "Clear explanation of the agent's capabilities and workflow.",
                },
                "endpoint_url": {
                    "type": "string",
                    "description": "Public `https://` endpoint URL placed in `supportedInterfaces[0].url`.",
                },
                "version": {
                    "type": "string",
                    "default": "1.0.0",
                    "description": "Semantic version string for the AgentCard.",
                },
                "organization": {
                    "type": "string",
                    "default": "",
                    "description": "Provider organization name (`provider.organization`).",
                },
                "provider_url": {
                    "type": "string",
                    "default": "",
                    "description": "Provider homepage URL (`provider.url`).",
                },
                "documentation_url": {
                    "type": "string",
                    "default": "",
                    "description": "Optional documentation URL (`documentationUrl`).",
                },
                "icon_url": {
                    "type": "string",
                    "default": "",
                    "description": "Optional HTTPS icon URL (`iconUrl`).",
                },
                "protocol_binding": {
                    "type": "string",
                    "enum": ["JSONRPC", "HTTP+JSON", "GRPC"],
                    "default": "JSONRPC",
                    "description": "A2A v1.0.1 `protocolBinding` identifier.",
                },
                "skills": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Optional array of A2A `AgentSkill` objects (e.g. output from `a2a_mcp_tools_to_skills`).",
                },
                "kid": {
                    "type": "string",
                    "default": "",
                    "description": "Optional JWK/JWS key identifier (`kid`). Auto-generated if omitted.",
                },
                "seed": {
                    "type": "string",
                    "default": "",
                    "description": "Optional 64-hex or base64url 32-byte deterministic test seed in memory.",
                },
                "include_ephemeral_seed": {
                    "type": "boolean",
                    "default": False,
                    "description": "Default `False` for zero-secret safety; set `True` only to inspect ephemeral test seed in memory.",
                },
            },
        },
    },
    {
        "name": "a2a_mcp_tools_to_skills",
        "description": (
            "Deterministically translate an MCP `tools/list` JSON array (or `{'tools': [...]}` object) "
            "into A2A v1.0.1 `AgentSkill[]` definitions preserving tags, input/output MIME modes, and "
            "canonical JSON invocation examples."
        ),
        "annotations": {
            "title": "Convert MCP Tools to A2A v1.0.1 Skills",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["tools_json"],
            "properties": {
                "tools_json": {
                    "description": "MCP `tools/list` array, `{'tools': [...]}` object, or JSON string.",
                    "oneOf": [{"type": "array"}, {"type": "object"}, {"type": "string"}],
                },
                "default_input_modes": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional default input MIME modes (defaults to `['application/json', 'text/plain']`).",
                },
                "default_output_modes": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional default output MIME modes (defaults to `['application/json', 'text/markdown']`).",
                },
            },
        },
    },
    {
        "name": "a2a_skills_to_mcp_tools",
        "description": (
            "Reverse bridge: convert any A2A `AgentCard`'s `skills[]` and `supportedInterfaces` into valid "
            "MCP `Tool[]` JSON Schema 2020-12 definitions and gateway route bindings so an MCP host can wrap "
            "any remote A2A agent."
        ),
        "annotations": {
            "title": "Convert A2A AgentCard Skills to MCP Tools",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["agent_card_json"],
            "properties": {
                "agent_card_json": {
                    "description": "A2A v1.0.1 or v0.3 `AgentCard` JSON object or raw JSON string.",
                    "oneOf": [{"type": "object"}, {"type": "string"}],
                },
                "tool_prefix": {
                    "type": "string",
                    "default": "",
                    "description": "Optional namespace prefix prepended to generated MCP tool names.",
                },
            },
        },
    },
    {
        "name": "a2a_build_jsonrpc_envelope",
        "description": (
            "Build & validate strict A2A v1.0.1 JSON-RPC 2.0 request envelopes (`SendMessage`, `GetTask`, "
            "`CancelTask`, `ListTasks`), flagging `v0.3 -> v1.0.1` breaking changes (`message/send` vs "
            "`SendMessage`, `'user'` vs `'ROLE_USER'`, `'completed'` vs `'TASK_STATE_COMPLETED'`). Supports "
            "`dry_run=True` (default) or an SSRF-guarded bounded HTTPS `POST` probe (`max_response_bytes=65536`)."
        ),
        "annotations": {
            "title": "Build & Validate A2A v1.0.1 JSON-RPC Envelope",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["method"],
            "properties": {
                "method": {
                    "type": "string",
                    "description": "A2A method (`SendMessage`, `GetTask`, `CancelTask`, `ListTasks` — or legacy v0.3 method to diagnose).",
                },
                "message_text": {
                    "type": "string",
                    "default": "",
                    "description": "TextPart message body for `SendMessage`.",
                },
                "data_part": {
                    "type": "object",
                    "description": "Optional structured JSON DataPart object for `SendMessage`.",
                },
                "role": {
                    "type": "string",
                    "default": "ROLE_USER",
                    "description": "A2A v1.0.1 role enum (`ROLE_USER` or `ROLE_AGENT`).",
                },
                "task_id": {
                    "type": "string",
                    "default": "",
                    "description": "Task identifier (`id` for `GetTask`/`CancelTask`, or `message.taskId` for `SendMessage`).",
                },
                "context_id": {
                    "type": "string",
                    "default": "",
                    "description": "Optional conversation `contextId`.",
                },
                "status_filter": {
                    "type": "string",
                    "default": "",
                    "description": "Optional `TASK_STATE_*` status filter for `ListTasks`.",
                },
                "request_id": {
                    "type": "string",
                    "default": "",
                    "description": "Optional deterministic JSON-RPC `id`.",
                },
                "strict_reject_v03": {
                    "type": "boolean",
                    "default": False,
                    "description": "Mark `valid_v1_0_1=False` when legacy v0.3 method/role/state tokens were supplied.",
                },
                "dry_run": {
                    "type": "boolean",
                    "default": True,
                    "description": "Default `True` (offline build/validate only). Set `False` with `endpoint_url` for bounded SSRF-safe POST probe.",
                },
                "endpoint_url": {
                    "type": "string",
                    "default": "",
                    "description": "Public HTTPS A2A JSON-RPC endpoint URL when `dry_run=False`.",
                },
            },
        },
    },
]

MCP_PROMPTS: list[dict[str, Any]] = [
    {
        "name": "discover-a2a-agents-for-task",
        "description": "Search Global A2A Registries for verified remote agents matching a task, then inspect their Ed25519 JWS signatures and ProtoJSON compliance.",
        "arguments": [
            {"name": "task_goal", "description": "Engineering or automation task to delegate over A2A.", "required": True},
            {"name": "skill_tag", "description": "Optional skill tag filter (e.g. 'security-audit', 'x402').", "required": False},
        ],
    },
    {
        "name": "generate-signed-agent-card",
        "description": "Convert an MCP server's tools into A2A v1.0.1 skills and generate an Ed25519 + RFC 8785 JCS signed `/.well-known/agent-card.json` + `jwks.json` deployment bundle.",
        "arguments": [
            {"name": "agent_name", "description": "Display name for the A2A agent.", "required": True},
            {"name": "endpoint_url", "description": "Public HTTPS endpoint URL (`https://...`).", "required": True},
            {"name": "description", "description": "Short summary of what the agent does.", "required": False},
        ],
    },
    {
        "name": "bridge-remote-a2a-agent-to-mcp",
        "description": "Fetch a remote HTTPS A2A agent's AgentCard, verify its Ed25519 JWS signature, convert its skills into MCP `Tool[]` JSON Schema 2020-12 definitions, and build a `SendMessage` JSON-RPC envelope.",
        "arguments": [
            {"name": "target_url", "description": "Public HTTPS domain or `/.well-known/agent-card.json` URL.", "required": True},
            {"name": "tool_prefix", "description": "Optional prefix for generated MCP tool names.", "required": False},
        ],
    },
]

MCP_RESOURCES: list[dict[str, Any]] = [
    {
        "uri": "a2a-bridge://spec/v0.3-to-v1.0.1-migration-matrix",
        "name": "A2A v0.3 -> v1.0.1 Breaking Changes & ProtoJSON Migration Matrix",
        "description": "Complete engineering reference covering well-known URI paths, `supportedInterfaces[]`, `S4-REJECT-005` top-level keys, JSON-RPC PascalCase methods, `ROLE_*` / `TASK_STATE_*` enums, and cross-SDK RFC 8785 JCS `cleanEmpty()` parity.",
        "mimeType": "application/json",
    },
    {
        "uri": "a2a-bridge://registries/global-endpoints",
        "name": "Global A2A Registries & Verified Seed Endpoints",
        "description": "Live Global A2A Registry API endpoints (`api.a2a-registry.org`, `a2aregistry.org`) and curated verified Ed25519 A2A v1.0.1 seed nodes.",
        "mimeType": "application/json",
    },
]


def render_prompt_messages(name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    """Render one of the 3 built-in Claude Desktop slash-prompts."""
    args = arguments or {}
    if name == "discover-a2a-agents-for-task":
        goal = str(args.get("task_goal") or "A2A & MCP security audit").strip()
        tag = str(args.get("skill_tag") or "").strip()
        tag_clause = f" with `skill_tag={tag!r}`" if tag else ""
        text = (
            f"1. Call `a2a_search_registries` for task goal {goal!r}{tag_clause}.\n"
            "2. For the top candidate agent(s) with an HTTPS URL, call `a2a_inspect_remote_agent` to verify "
            "pure-Python Ed25519 JWS signatures (`VERIFIED_EDDSA`) and `S4-REJECT-005` ProtoJSON compliance.\n"
            "3. Summarize verified capabilities, supported bindings, and build a dry-run `SendMessage` "
            "JSON-RPC 2.0 request via `a2a_build_jsonrpc_envelope`."
        )
        return {
            "description": MCP_PROMPTS[0]["description"],
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }

    if name == "generate-signed-agent-card":
        ag_name = str(args.get("agent_name") or "My MCP-Bridged A2A Agent").strip()
        ep_url = str(args.get("endpoint_url") or "https://agent.example.com/a2a").strip()
        desc = str(args.get("description") or f"A2A v1.0.1 interface for {ag_name}.").strip()
        text = (
            f"Generate a cryptographically signed A2A v1.0.1 deployment bundle for `{ag_name}` at `{ep_url}`:\n"
            "1. If MCP tools are available in context, translate them first with `a2a_mcp_tools_to_skills`.\n"
            f"2. Call `a2a_scaffold_signed_card` with `name={ag_name!r}`, `description={desc!r}`, "
            f"`endpoint_url={ep_url!r}`, and `include_ephemeral_seed=False`.\n"
            "3. Present the ready-to-host `/.well-known/agent-card.json`, legacy `/.well-known/agent.json`, "
            "and `/.well-known/jwks.json` files along with the `VERIFIED_EDDSA` receipt."
        )
        return {
            "description": MCP_PROMPTS[1]["description"],
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }

    if name == "bridge-remote-a2a-agent-to-mcp":
        target = str(args.get("target_url") or "https://khoaphan.dev").strip()
        prefix = str(args.get("tool_prefix") or "").strip()
        text = (
            f"Bridge remote A2A agent `{target}` into MCP tools:\n"
            f"1. Call `a2a_inspect_remote_agent(target_url={target!r})` and confirm its JWS/ProtoJSON posture.\n"
            f"2. Pass `normalized.normalized_v1_card` into `a2a_skills_to_mcp_tools` (with `tool_prefix={prefix!r}`).\n"
            "3. Output the MCP JSON Schema 2020-12 `Tool[]` definitions and a sample `a2a_build_jsonrpc_envelope` "
            "`SendMessage` payload for the primary skill."
        )
        return {
            "description": MCP_PROMPTS[2]["description"],
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }

    raise KeyError(f"Unknown prompt: {name}")


def read_builtin_resource(uri: str) -> dict[str, Any]:
    """Read one of the 2 built-in `a2a-bridge://` JSON resources."""
    from .bridge_core import CURATED_SEED_AGENTS, GLOBAL_A2A_REGISTRIES
    from .ed25519_jcs import ALLOWED_V1_AGENT_CARD_KEYS, LEGACY_V03_TOP_KEYS

    if uri == "a2a-bridge://spec/v0.3-to-v1.0.1-migration-matrix":
        doc = {
            "spec_version": "A2A v1.0.1 <-> MCP 2026-07-28",
            "well_known_paths": {
                "v1_0_1_primary": "/.well-known/agent-card.json",
                "v0_3_legacy": "/.well-known/agent.json",
                "jwks_public_keys": "/.well-known/jwks.json",
            },
            "allowed_v1_top_level_keys": sorted(ALLOWED_V1_AGENT_CARD_KEYS),
            "legacy_v03_top_level_keys_removed_in_v1": sorted(LEGACY_V03_TOP_KEYS),
            "s4_reject_005_note": (
                "ProtoJSON deserializers reject or silently strip unmodeled top-level keys like `homepage`, "
                "`license`, `contact`, or `repository`, causing JWS verification drift across Go/Python/JS SDKs."
            ),
            "jsonrpc_method_mapping": {
                "message/send": "SendMessage",
                "message/stream": "SendStreamingMessage",
                "tasks/get": "GetTask",
                "tasks/cancel": "CancelTask",
                "tasks/list": "ListTasks",
            },
            "role_enum_mapping": {"user": "ROLE_USER", "agent": "ROLE_AGENT"},
            "task_state_enum_mapping": {
                "submitted": "TASK_STATE_SUBMITTED",
                "working": "TASK_STATE_WORKING",
                "completed": "TASK_STATE_COMPLETED",
                "failed": "TASK_STATE_FAILED",
                "canceled": "TASK_STATE_CANCELED",
                "input-required": "TASK_STATE_INPUT_REQUIRED",
            },
            "jws_signature_profile": {
                "alg": "EdDSA",
                "crv": "Ed25519",
                "canonicalization": "RFC 8785 JCS over AgentCard with `signatures` removed",
                "cty": "application/a2a-agent-card+json",
            },
        }
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": json.dumps(doc, indent=2),
                }
            ]
        }

    if uri == "a2a-bridge://registries/global-endpoints":
        doc = {
            "registries": list(GLOBAL_A2A_REGISTRIES),
            "curated_seed_agents": list(CURATED_SEED_AGENTS),
            "reference_hub": "https://khoaphan.dev/a2a-iq/",
            "written_async_services": "https://khoaphan.dev/services/",
        }
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": json.dumps(doc, indent=2),
                }
            ]
        }

    raise KeyError(f"Unknown resource URI: {uri}")


def dispatch_tool_call(name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    """Execute one of the 6 MCP tools and return an MCP `CallToolResult` payload."""
    from .bridge_core import (
        SSRFBlockedError,
        a2a_skills_to_mcp_tools,
        build_a2a_jsonrpc_envelope,
        inspect_remote_a2a_agent,
        mcp_tools_to_a2a_skills,
        scaffold_signed_agent_card,
        search_a2a_registries,
    )

    args = arguments or {}
    known_names = {t["name"] for t in MCP_TOOLS}
    if name not in known_names:
        raise KeyError(f"Unknown tool: {name}")

    try:
        if name == "a2a_search_registries":
            out = search_a2a_registries(
                query=str(args.get("query") or ""),
                skill_tag=str(args.get("skill_tag") or ""),
                verified_only=bool(args.get("verified_only", False)),
                limit=int(args.get("limit", 20)),
                offline_only=bool(args.get("offline_only", False)),
            )
        elif name == "a2a_inspect_remote_agent":
            if "target_url" not in args:
                raise ValueError("Missing required parameter `target_url`")
            out = inspect_remote_a2a_agent(
                str(args["target_url"]),
                verify_jws=bool(args.get("verify_jws", True)),
                strict_v1=bool(args.get("strict_v1", True)),
            )
        elif name == "a2a_scaffold_signed_card":
            for req in ("name", "description", "endpoint_url"):
                if req not in args:
                    raise ValueError(f"Missing required parameter `{req}`")
            out = scaffold_signed_agent_card(
                name=str(args["name"]),
                description=str(args["description"]),
                endpoint_url=str(args["endpoint_url"]),
                version=str(args.get("version") or "1.0.0"),
                organization=str(args.get("organization") or ""),
                provider_url=str(args.get("provider_url") or ""),
                documentation_url=str(args.get("documentation_url") or ""),
                icon_url=str(args.get("icon_url") or ""),
                protocol_binding=str(args.get("protocol_binding") or "JSONRPC"),
                skills=args.get("skills"),
                kid=str(args.get("kid") or ""),
                seed=str(args.get("seed") or ""),
                include_ephemeral_seed=bool(args.get("include_ephemeral_seed", False)),
            )
        elif name == "a2a_mcp_tools_to_skills":
            if "tools_json" not in args:
                raise ValueError("Missing required parameter `tools_json`")
            out = mcp_tools_to_a2a_skills(
                args["tools_json"],
                default_input_modes=args.get("default_input_modes"),
                default_output_modes=args.get("default_output_modes"),
            )
        elif name == "a2a_skills_to_mcp_tools":
            if "agent_card_json" not in args:
                raise ValueError("Missing required parameter `agent_card_json`")
            out = a2a_skills_to_mcp_tools(
                args["agent_card_json"],
                tool_prefix=str(args.get("tool_prefix") or ""),
            )
        elif name == "a2a_build_jsonrpc_envelope":
            if "method" not in args:
                raise ValueError("Missing required parameter `method`")
            out = build_a2a_jsonrpc_envelope(
                method=str(args["method"]),
                message_text=str(args.get("message_text") or ""),
                data_part=args.get("data_part"),
                role=str(args.get("role") or "ROLE_USER"),
                task_id=str(args.get("task_id") or ""),
                context_id=str(args.get("context_id") or ""),
                status_filter=str(args.get("status_filter") or ""),
                request_id=str(args.get("request_id") or ""),
                strict_reject_v03=bool(args.get("strict_reject_v03", False)),
                dry_run=bool(args.get("dry_run", True)),
                endpoint_url=str(args.get("endpoint_url") or ""),
            )
        else:  # pragma: no cover
            raise KeyError(f"Unknown tool: {name}")

        return {
            "content": [{"type": "text", "text": json.dumps(out, indent=2, ensure_ascii=False)}],
            "structuredContent": out,
            "isError": False,
        }
    except SSRFBlockedError as exc:
        err_obj = {"error": "SSRF_BLOCKED", "detail": str(exc)}
        return {
            "content": [{"type": "text", "text": json.dumps(err_obj, indent=2)}],
            "isError": True,
        }
    except Exception as exc:
        err_obj = {"error": type(exc).__name__, "detail": str(exc)}
        return {
            "content": [{"type": "text", "text": json.dumps(err_obj, indent=2)}],
            "isError": True,
        }


def handle_jsonrpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request/notification and return response dict (or `None`)."""
    method = msg.get("method")
    has_id = "id" in msg
    req_id = msg.get("id")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if not has_id:
        # JSON-RPC 2.0 notification (e.g. `notifications/initialized`, `notifications/cancelled`)
        return None

    if method == "initialize":
        requested_proto = str(params.get("protocolVersion") or DEFAULT_PROTOCOL)
        negotiated = requested_proto if requested_proto in SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "prompts": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                },
                "serverInfo": {
                    "name": "a2a-registry-bridge-mcp",
                    "version": __version__,
                },
                "instructions": (
                    "Zero-dependency A2A v1.0.1 <-> MCP bridge: discover global A2A agents, inspect & verify "
                    "Ed25519 JWS AgentCards offline in pure Python, scaffold signed cards, convert schemas "
                    "bidirectionally, and validate A2A v1.0.1 JSON-RPC 2.0 envelopes."
                ),
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        tool_args = params.get("arguments")
        if tool_args is not None and not isinstance(tool_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "`arguments` must be a JSON object"},
            }
        try:
            call_res = dispatch_tool_call(tool_name, tool_args)
            return {"jsonrpc": "2.0", "id": req_id, "result": call_res}
        except KeyError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}}

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": MCP_PROMPTS}}

    if method == "prompts/get":
        p_name = str(params.get("name") or "")
        p_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            return {"jsonrpc": "2.0", "id": req_id, "result": render_prompt_messages(p_name, p_args)}
        except KeyError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}}

    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": MCP_RESOURCES}}

    if method == "resources/templates/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resourceTemplates": []}}

    if method == "resources/read":
        uri = str(params.get("uri") or "")
        try:
            return {"jsonrpc": "2.0", "id": req_id, "result": read_builtin_resource(uri)}
        except KeyError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}}

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_next_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, bool]:
    """Read next JSON-RPC message supporting both newline-delimited JSON and `Content-Length` framing."""
    while True:
        first_line = stream.readline()
        if not first_line:
            return None, False
        stripped = first_line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr_line = stream.readline()
                if not hdr_line or hdr_line in (b"\r\n", b"\n"):
                    break
            payload = stream.read(length)
            if not payload:
                return None, True
            return json.loads(payload.decode("utf-8")), True

        return json.loads(stripped.decode("utf-8")), False


def _write_message(stream: BinaryIO, payload: dict[str, Any], framed: bool) -> None:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if framed:
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_stdio(stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
    """Run the synchronous zero-dependency MCP `stdio` loop."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer

    while True:
        try:
            msg, framed = _read_next_message(in_stream)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            _write_message(out_stream, err_resp, False)
            continue

        if msg is None:
            return 0

        if isinstance(msg, list):
            responses = [r for item in msg if isinstance(item, dict) and (r := handle_jsonrpc_message(item)) is not None]
            if responses:
                encoded = json.dumps(responses, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                if framed:
                    out_stream.write(f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii") + encoded)
                else:
                    out_stream.write(encoded + b"\n")
                out_stream.flush()
            continue

        if not isinstance(msg, dict):
            _write_message(
                out_stream,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}},
                framed,
            )
            continue

        resp = handle_jsonrpc_message(msg)
        if resp is not None:
            _write_message(out_stream, resp, framed)


def main(argv: list[str] | None = None) -> int:
    """Entry point for `a2a-registry-bridge-mcp-server`."""
    args = argv if argv is not None else sys.argv[1:]
    if "--version" in args or "-V" in args:
        print(f"a2a-registry-bridge-mcp {__version__}")
        return 0
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
