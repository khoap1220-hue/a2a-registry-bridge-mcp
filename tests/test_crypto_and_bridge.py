"""Comprehensive unit tests for RFC 8032 Ed25519, RFC 8785 JCS, S4-REJECT-005, SSRF, and Bridge Core."""

from __future__ import annotations

import json
import socket

import pytest

from a2a_registry_bridge_mcp.bridge_core import (
    SSRFBlockedError,
    a2a_skills_to_mcp_tools,
    build_a2a_jsonrpc_envelope,
    inspect_remote_a2a_agent,
    is_forbidden_ip,
    mcp_tools_to_a2a_skills,
    normalize_agent_card_bidirectional,
    scaffold_signed_agent_card,
    search_a2a_registries,
    validate_and_resolve_https_url,
)
from a2a_registry_bridge_mcp.ed25519_jcs import (
    ED25519_L,
    ED25519_P,
    audit_protojson_v1_keys,
    b64url_decode,
    b64url_encode,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    jcs_canonicalize,
    sign_agent_card_ed25519,
    verify_agent_card_jws,
)

# ─── 1. Official RFC 8032 Section 7.1 Test Vectors 1, 2, & 3 ─────────────────


def test_rfc8032_section_7_1_test_vector_1_empty_msg() -> None:
    sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    expected_sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert ed25519_public_key(sk) == pk
    sig = ed25519_sign(sk, b"")
    assert sig == expected_sig
    assert ed25519_verify(pk, b"", sig) is True


def test_rfc8032_section_7_1_test_vector_2_one_byte() -> None:
    sk = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    pk = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    expected_sig = bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    assert ed25519_public_key(sk) == pk
    sig = ed25519_sign(sk, b"\x72")
    assert sig == expected_sig
    assert ed25519_verify(pk, b"\x72", sig) is True


def test_rfc8032_section_7_1_test_vector_3_two_bytes() -> None:
    sk = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
    pk = bytes.fromhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
    expected_sig = bytes.fromhex(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
    )
    assert ed25519_public_key(sk) == pk
    sig = ed25519_sign(sk, b"\xaf\x82")
    assert sig == expected_sig
    assert ed25519_verify(pk, b"\xaf\x82", sig) is True


def test_ed25519_rejects_tampered_msg_and_malleable_s_ge_l() -> None:
    sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk = ed25519_public_key(sk)
    sig = ed25519_sign(sk, b"authentic-payload")
    assert ed25519_verify(pk, b"tampered-payload", sig) is False

    # Add group order L to S (signature malleability attack per RFC 8032 Section 5.1.7)
    r_bytes = sig[:32]
    s_orig = int.from_bytes(sig[32:], "little")
    s_malleable = (s_orig + ED25519_L).to_bytes(32, "little")
    assert ed25519_verify(pk, b"authentic-payload", r_bytes + s_malleable) is False


def test_ed25519_rejects_noncanonical_point_and_bad_lengths() -> None:
    noncanonical_pub = ED25519_P.to_bytes(32, "little")
    assert ed25519_verify(noncanonical_pub, b"msg", b"\x00" * 64) is False
    assert ed25519_verify(b"short", b"msg", b"\x00" * 64) is False
    with pytest.raises(ValueError):
        ed25519_public_key(b"too-short")


# ─── 2. RFC 8785 JCS Canonicalization Tests ──────────────────────────────────


def test_jcs_canonicalize_utf16_key_sorting_and_numbers() -> None:
    # Astral U+1F600 (surrogate 0xD83D 0xDE00) sorts BEFORE U+E000 in UTF-16 code units!
    doc = {
        "\ue000": 1,
        "\U0001f600": 2,
        "b": -0.0,
        "a": 1e20,
        "c": 1e21,
        "d": 1e-6,
        "e": 1e-7,
    }
    canon = jcs_canonicalize(doc)
    assert canon == '{"a":100000000000000000000,"b":0,"c":1e+21,"d":0.000001,"e":1e-7,"😀":2,"\ue000":1}'


def test_jcs_rejects_nan_and_infinity() -> None:
    with pytest.raises(ValueError):
        jcs_canonicalize({"bad": float("nan")})
    with pytest.raises(ValueError):
        jcs_canonicalize({"bad": float("inf")})


def test_b64url_strict_roundtrip() -> None:
    raw = b"\xfb\xff\xfe\x00\x01"
    enc = b64url_encode(raw)
    assert "=" not in enc and "+" not in enc and "/" not in enc
    assert b64url_decode(enc) == raw
    with pytest.raises(ValueError):
        b64url_decode("bad+chars/here")


# ─── 3. Live-Snapshot khoaphan.dev AgentCard + JWKS Round-Trip ───────────────

KHOAPHAN_JWKS = {
    "keys": [
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "khoaphan-dev-ed25519-2026-12-v3",
            "use": "sig",
            "alg": "EdDSA",
            "x": "ObJQtN4bAh-lUQA-ZRamrZARZtKvPGmRcnwiCUpuKvo",
        }
    ]
}


def test_sign_and_verify_agent_card_ed25519_roundtrip_and_tamper() -> None:
    seed = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    card = {
        "name": "Khoa Phan Bridge Test Node",
        "description": "Strict A2A v1.0.1 ProtoJSON test card.",
        "version": "1.0.0",
        "provider": {"organization": "Khoa Phan Engineering", "url": "https://khoaphan.dev/"},
        "supportedInterfaces": [
            {"url": "https://khoaphan.dev/services/", "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0"}
        ],
        "capabilities": {"streaming": False, "pushNotifications": False, "extendedAgentCard": False},
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json", "text/markdown"],
        "skills": [
            {
                "id": "security-audit",
                "name": "Security Audit",
                "description": "Audit A2A & MCP servers.",
                "tags": ["a2a", "mcp"],
                "examples": ["Audit our AgentCard"],
                "inputModes": ["text/plain"],
                "outputModes": ["text/markdown"],
            }
        ],
    }
    signed, jwks = sign_agent_card_ed25519(card, seed32=seed, kid="test-ed25519-v1")
    res = verify_agent_card_jws(signed, jwks)
    assert res["verified"] is True
    assert res["status"] == "VERIFIED_EDDSA"

    # Mutate endpoint URL -> must fail signature verification!
    tampered = json.loads(json.dumps(signed))
    tampered["supportedInterfaces"][0]["url"] = "https://attacker.example/a2a"
    bad_res = verify_agent_card_jws(tampered, jwks)
    assert bad_res["verified"] is False
    assert bad_res["status"] == "INVALID_SIGNATURE"


def test_jws_rejects_alg_none_and_jku_injection() -> None:
    card = {
        "name": "Bad JWS Agent",
        "description": "Test",
        "version": "1.0.0",
        "supportedInterfaces": [{"url": "https://khoaphan.dev/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
        "capabilities": {"streaming": False, "pushNotifications": False, "extendedAgentCard": False},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [],
        "signatures": [
            {
                "protected": b64url_encode(b'{"alg":"none","typ":"JOSE"}'),
                "signature": b64url_encode(b"fake"),
            }
        ],
    }
    res_none = verify_agent_card_jws(card, KHOAPHAN_JWKS)
    assert res_none["verified"] is False
    assert res_none["status"] == "REJECTED_ALG_NONE"

    card["signatures"] = [
        {
            "protected": b64url_encode(b'{"alg":"EdDSA","jku":"https://evil.example/jwks.json"}'),
            "signature": b64url_encode(b"\x00" * 64),
        }
    ]
    res_jku = verify_agent_card_jws(card, KHOAPHAN_JWKS)
    assert res_jku["verified"] is False
    assert res_jku["status"] == "REJECTED_REMOTE_KEY_HEADER"


# ─── 4. S4-REJECT-005 Strict ProtoJSON Compliance Tests ──────────────────────


def test_s4_reject_005_flags_unknown_and_legacy_v03_keys() -> None:
    bad_card = {
        "name": "Smuggled Keys Card",
        "description": "Contains homepage, license, contact, and v0.3 url.",
        "version": "1.0.0",
        "homepage": "https://example.com",
        "license": "MIT",
        "contact": "sec@example.com",
        "url": "https://example.com/a2a",
        "protocolVersion": "0.3.0",
        "capabilities": {"streaming": False},
        "skills": [],
    }
    audit = audit_protojson_v1_keys(bad_card)
    assert audit["strict_v1_compliant"] is False
    assert audit["smuggled_unknown_keys"] == ["contact", "homepage", "license"]
    assert audit["legacy_v03_keys"] == ["protocolVersion", "url"]
    codes = {i["code"] for i in audit["issues"]}
    assert "S4-REJECT-005" in codes
    assert "A2A-V03-LEGACY-TOP-KEYS" in codes
    assert "JCS-CLEAN-EMPTY-DIVERGENCE" in codes
    assert "CAPABILITIES-IMPLICIT-BOOL" in codes

    with pytest.raises(ValueError, match="S4-REJECT-005"):
        sign_agent_card_ed25519(bad_card, seed32=b"\x11" * 32, kid="k1", strict_v1=True)


# ─── 5. SSRF Private-IP & DNS-Rebinding Guard Tests ──────────────────────────


@pytest.mark.parametrize(
    "blocked_ip",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.12.4",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.10",
        "0.0.0.0",
        "::1",
        "::ffff:127.0.0.1",
        "fc00::1",
        "fe80::1",
    ],
)
def test_ssrf_is_forbidden_ip_blocks_all_internal_ranges(blocked_ip: str) -> None:
    blocked, reason = is_forbidden_ip(blocked_ip)
    assert blocked is True
    assert reason


def test_ssrf_allows_global_public_ip() -> None:
    blocked, reason = is_forbidden_ip("1.1.1.1")
    assert blocked is False
    assert reason == ""


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://khoaphan.dev/.well-known/agent-card.json",
        "https://localhost/.well-known/agent-card.json",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://service.internal/agent",
        "https://127.0.0.1/.well-known/agent-card.json",
        "https://169.254.169.254/latest/meta-data/",
        "https://2130706433/.well-known/agent-card.json",
        "https://user:secret@khoaphan.dev/",
        "https://khoaphan.dev:8443/.well-known/agent-card.json",
    ],
)
def test_ssrf_validate_url_blocks_bad_schemes_ports_and_hosts(bad_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_and_resolve_https_url(bad_url)


def test_ssrf_blocks_dns_rebinding_to_private_ip() -> None:
    def fake_rebinding_resolver(host: str, port: int, family: int, socktype: int) -> list[tuple]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]

    with pytest.raises(SSRFBlockedError, match="blocked IP"):
        validate_and_resolve_https_url("https://rebind.attacker.example/card", resolver=fake_rebinding_resolver)


# ─── 6. Tool 1..6 Functional & Round-Trip Tests ──────────────────────────────


def test_search_registries_offline_and_mocked_live_merge() -> None:
    res_off = search_a2a_registries(query="khoa phan", verified_only=True, offline_only=True)
    assert res_off["mode"] == "offline_seed"
    assert res_off["total_matched"] >= 1
    assert res_off["agents"][0]["verified"] is True

    def mock_transport(method: str, url: str, **kwargs: object) -> tuple[int, bytes, dict[str, str]]:
        if "a2aregistry.org" in url:
            payload = {
                "agents": [
                    {
                        "name": "Acme Payments Agent",
                        "description": "Deterministic x402 settlement agent",
                        "url": "https://pay.acme.example/a2a",
                        "protocolVersion": "0.3.0",
                        "tags": ["x402", "payments"],
                    }
                ]
            }
            return 200, json.dumps(payload).encode("utf-8"), {}
        raise TimeoutError("simulated upstream timeout")

    res_live = search_a2a_registries(skill_tag="x402", transport_fn=mock_transport)
    assert res_live["mode"] == "live_plus_seed"
    names = [a["name"] for a in res_live["agents"]]
    assert "Acme Payments Agent" in names


def test_inspect_remote_agent_v1_verified_and_v03_normalization() -> None:
    bundle = scaffold_signed_agent_card(
        name="Remote Verified Node",
        description="Signed v1.0.1 remote test agent.",
        endpoint_url="https://agent.example.com/a2a",
    )
    v1_bytes = json.dumps(bundle["bundle_files"]["/.well-known/agent-card.json"]).encode("utf-8")
    jwks_bytes = json.dumps(bundle["bundle_files"]["/.well-known/jwks.json"]).encode("utf-8")

    def mock_v1_transport(method: str, url: str, **kwargs: object) -> tuple[int, bytes, dict[str, str]]:
        if url.endswith("/agent-card.json"):
            return 200, v1_bytes, {}
        if url.endswith("/jwks.json"):
            return 200, jwks_bytes, {}
        return 404, b"{}", {}

    rep = inspect_remote_a2a_agent("https://agent.example.com", transport_fn=mock_v1_transport)
    assert rep["reachable"] is True
    assert rep["serving_topology"] == "v1.0.1-only"
    assert rep["strict_v1_passed"] is True
    assert rep["jws_verification"]["verified"] is True
    assert rep["jws_verification"]["status"] == "VERIFIED_EDDSA"


def test_normalize_legacy_v03_card_to_v1() -> None:
    legacy = {
        "name": "Legacy 0.3 Bot",
        "description": "Uses top-level url and preferredTransport",
        "version": "0.3.1",
        "url": "https://legacy.example.com/rpc",
        "protocolVersion": "0.3.0",
        "preferredTransport": "JSONRPC",
        "supportsAuthenticatedExtendedCard": True,
        "skills": [{"id": "ping", "name": "Ping", "description": "Health ping"}],
    }
    norm = normalize_agent_card_bidirectional(legacy)
    assert norm["detected_format"] == "0.3.0"
    v1 = norm["normalized_v1_card"]
    assert v1["supportedInterfaces"][0]["url"] == "https://legacy.example.com/rpc"
    assert v1["capabilities"]["extendedAgentCard"] is True
    assert audit_protojson_v1_keys(v1)["strict_v1_compliant"] is True


def test_scaffold_signed_card_zero_secret_leak_by_default() -> None:
    out_default = scaffold_signed_agent_card(
        name="Zero Secret Node",
        description="Default ephemeral key test.",
        endpoint_url="https://khoaphan.dev/services/",
    )
    assert out_default["key_metadata"]["ephemeral"] is True
    assert out_default["key_metadata"]["private_key_written_to_disk"] is False
    assert "ephemeral_seed_b64url" not in out_default["key_metadata"]
    assert out_default["jws_verification"]["verified"] is True
    assert out_default["protojson_s4_audit"]["cross_sdk_jcs_safe"] is True

    out_with_seed = scaffold_signed_agent_card(
        name="Explicit Seed Node",
        description="Include ephemeral seed when requested.",
        endpoint_url="https://khoaphan.dev/services/",
        include_ephemeral_seed=True,
    )
    assert len(b64url_decode(out_with_seed["key_metadata"]["ephemeral_seed_b64url"])) == 32


def test_mcp_tools_to_skills_and_reverse_roundtrip() -> None:
    sample_mcp_tools = [
        {
            "name": "audit_webhook_signature",
            "description": "Verify HMAC/Ed25519 webhook replay & idempotency invariants.",
            "annotations": {"title": "Audit Webhook Signature", "readOnlyHint": True, "idempotentHint": True},
            "inputSchema": {
                "type": "object",
                "required": ["webhook_url", "max_skew_sec"],
                "properties": {
                    "webhook_url": {"type": "string"},
                    "max_skew_sec": {"type": "integer", "minimum": 30, "default": 300},
                },
            },
        }
    ]
    skills_out = mcp_tools_to_a2a_skills(sample_mcp_tools)
    assert skills_out["converted_count"] == 1
    sk0 = skills_out["skills"][0]
    assert sk0["id"] == "audit-webhook-signature"
    assert "read-only" in sk0["tags"]
    assert "idempotent" in sk0["tags"]

    bundle = scaffold_signed_agent_card(
        name="Webhook Guard Agent",
        description="A2A wrapper around MCP webhook tools.",
        endpoint_url="https://guard.example.com/a2a",
        skills=skills_out["skills"],
    )
    rev = a2a_skills_to_mcp_tools(
        bundle["bundle_files"]["/.well-known/agent-card.json"],
        tool_prefix="remote",
    )
    assert rev["converted_count"] == 1
    t0 = rev["tools"][0]
    assert t0["name"] == "remote_audit_webhook_signature"
    assert t0["inputSchema"]["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert "webhook_url" in t0["inputSchema"]["properties"]["data_payload"]["properties"]
    assert rev["gateway_routes"][0]["endpoint_url"] == "https://guard.example.com/a2a"


def test_build_jsonrpc_envelope_v1_and_v03_breaking_change_detection() -> None:
    # Legacy v0.3 tokens (`message/send` + `user`) caught & normalized
    legacy_call = build_a2a_jsonrpc_envelope(
        method="message/send",
        role="user",
        message_text="Run security scan",
        strict_reject_v03=True,
    )
    assert legacy_call["valid_v1_0_1"] is False
    assert legacy_call["canonical_method"] == "SendMessage"
    assert legacy_call["envelope"]["params"]["message"]["role"] == "ROLE_USER"
    codes = {w["code"] for w in legacy_call["breaking_change_warnings"]}
    assert "A2A-BREAK-METHOD-NAME" in codes
    assert "A2A-BREAK-ROLE-ENUM" in codes

    # ListTasks with legacy `completed` state
    list_call = build_a2a_jsonrpc_envelope(method="tasks/list", status_filter="completed")
    assert list_call["canonical_method"] == "ListTasks"
    assert list_call["envelope"]["params"]["status"] == "TASK_STATE_COMPLETED"

    # GetTask & CancelTask
    get_call = build_a2a_jsonrpc_envelope(method="GetTask", task_id="task-123", request_id="r-1")
    assert get_call["valid_v1_0_1"] is True
    assert get_call["envelope"] == {
        "jsonrpc": "2.0",
        "id": "r-1",
        "method": "GetTask",
        "params": {"id": "task-123"},
    }


def test_build_jsonrpc_envelope_live_probe_bounded_and_ssrf_guarded() -> None:
    def mock_post(method: str, url: str, **kwargs: object) -> tuple[int, bytes, dict[str, str]]:
        assert method == "POST"
        assert kwargs.get("max_response_bytes") == 65536
        resp = {"jsonrpc": "2.0", "id": "r-live", "result": {"status": {"state": "TASK_STATE_COMPLETED"}}}
        return 200, json.dumps(resp).encode("utf-8"), {}

    res = build_a2a_jsonrpc_envelope(
        method="SendMessage",
        message_text="Hello remote agent",
        request_id="r-live",
        dry_run=False,
        endpoint_url="https://agent.example.com/a2a",
        transport_fn=mock_post,
    )
    assert res["live_probe"]["http_status"] == 200
    assert res["live_probe"]["response"]["result"]["status"]["state"] == "TASK_STATE_COMPLETED"

    with pytest.raises(SSRFBlockedError):
        build_a2a_jsonrpc_envelope(
            method="SendMessage",
            message_text="Attempt SSRF",
            dry_run=False,
            endpoint_url="https://127.0.0.1/a2a",
        )
