"""Command-Line Interface (`a2a-registry-bridge-mcp`) — Selftest, Signer, Verifier & Server Runner."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

from . import __version__  # noqa: E402
from .bridge_core import (  # noqa: E402
    a2a_skills_to_mcp_tools,
    build_a2a_jsonrpc_envelope,
    mcp_tools_to_a2a_skills,
    scaffold_signed_agent_card,
    search_a2a_registries,
)
from .ed25519_jcs import (  # noqa: E402
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    verify_agent_card_jws,
)
from .mcp_server import MCP_PROMPTS, MCP_RESOURCES, MCP_TOOLS, serve_stdio  # noqa: E402


def run_selftest() -> dict[str, Any]:
    """Execute deterministic offline self-verification across RFC 8032, JCS/JWS, and all 6 bridge tools."""
    # 1. RFC 8032 Section 7.1 Test Vector 1
    tv1_sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    tv1_pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    tv1_sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    rfc8032_ok = (
        ed25519_public_key(tv1_sk) == tv1_pk
        and ed25519_sign(tv1_sk, b"") == tv1_sig
        and ed25519_verify(tv1_pk, b"", tv1_sig)
    )

    # 2. MCP -> A2A Skills -> Signed AgentCard -> JWS Verify -> MCP Tools round-trip
    skills_res = mcp_tools_to_a2a_skills(MCP_TOOLS[:2])
    bundle = scaffold_signed_agent_card(
        name="Selftest Bridge Node",
        description="Deterministic selftest verification node.",
        endpoint_url="https://khoaphan.dev/services/",
        skills=skills_res["skills"],
    )
    card_v1 = bundle["bundle_files"]["/.well-known/agent-card.json"]
    jwks_doc = bundle["bundle_files"]["/.well-known/jwks.json"]
    jws_res = verify_agent_card_jws(card_v1, jwks_doc)
    reverse_res = a2a_skills_to_mcp_tools(card_v1)

    # 3. Offline seed search & JSON-RPC v1.0.1 builder
    seed_search = search_a2a_registries(query="khoa phan", verified_only=True, offline_only=True)
    rpc_env = build_a2a_jsonrpc_envelope(method="SendMessage", message_text="Ping selftest", dry_run=True)

    passed = (
        rfc8032_ok
        and jws_res["verified"] is True
        and bundle["protojson_s4_audit"]["strict_v1_compliant"] is True
        and bundle["protojson_s4_audit"]["cross_sdk_jcs_safe"] is True
        and reverse_res["converted_count"] == 2
        and seed_search["total_matched"] >= 1
        and rpc_env["valid_v1_0_1"] is True
    )
    return {
        "passed": passed,
        "version": __version__,
        "tools_count": len(MCP_TOOLS),
        "prompts_count": len(MCP_PROMPTS),
        "resources_count": len(MCP_RESOURCES),
        "rfc8032_tv1_verified": rfc8032_ok,
        "jws_roundtrip_status": jws_res["status"],
        "protojson_strict_v1": bundle["protojson_s4_audit"]["strict_v1_compliant"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="a2a-registry-bridge-mcp",
        description="Zero-Dependency Bidirectional A2A v1.0.1 <-> MCP Bridge & Pure-Python Ed25519 Signer.",
    )
    parser.add_argument("--version", "-V", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("serve", help="Run the MCP stdio server (default when no subcommand is given).")

    p_self = sub.add_parser("selftest", help="Run deterministic offline cryptographic & schema self-tests.")
    p_self.add_argument("--json", action="store_true", help="Emit JSON report.")

    p_ver = sub.add_parser("verify-card", help="Verify a local `agent-card.json` against `jwks.json` offline.")
    p_ver.add_argument("card_path", type=Path, help="Path to `agent-card.json`.")
    p_ver.add_argument("jwks_path", type=Path, help="Path to `jwks.json`.")

    args = parser.parse_args(argv)
    if args.cmd in (None, "serve"):
        return serve_stdio()

    if args.cmd == "selftest":
        rep = run_selftest()
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(f"Selftest: {'PASS' if rep['passed'] else 'FAIL'} (v{rep['version']}, tools={rep['tools_count']})")
        return 0 if rep["passed"] else 1

    if args.cmd == "verify-card":
        card_doc = json.loads(args.card_path.read_text(encoding="utf-8"))
        jwks_doc = json.loads(args.jwks_path.read_text(encoding="utf-8"))
        res = verify_agent_card_jws(card_doc, jwks_doc)
        print(json.dumps(res, indent=2))
        return 0 if res["verified"] else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
