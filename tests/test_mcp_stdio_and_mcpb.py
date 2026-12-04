"""End-to-end MCP `stdio` JSON-RPC, Prompts, Resources, Schemas, and External-`cwd` `.mcpb` Boot Tests."""

from __future__ import annotations

import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pytest

from a2a_registry_bridge_mcp.cli import main as cli_main
from a2a_registry_bridge_mcp.mcp_server import (
    MCP_PROMPTS,
    MCP_RESOURCES,
    MCP_TOOLS,
    handle_jsonrpc_message,
    serve_stdio,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_all_6_mcp_tools_have_readonly_hint_and_strict_schemas() -> None:
    assert len(MCP_TOOLS) == 6
    expected_names = {
        "a2a_search_registries",
        "a2a_inspect_remote_agent",
        "a2a_scaffold_signed_card",
        "a2a_mcp_tools_to_skills",
        "a2a_skills_to_mcp_tools",
        "a2a_build_jsonrpc_envelope",
    }
    assert {t["name"] for t in MCP_TOOLS} == expected_names
    for tool in MCP_TOOLS:
        assert tool["annotations"]["readOnlyHint"] is True
        assert tool["annotations"]["destructiveHint"] is False
        assert tool["inputSchema"]["type"] == "object"
        assert tool["inputSchema"]["additionalProperties"] is False


def test_initialize_ping_and_protocol_negotiation() -> None:
    init_resp = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}
    )
    assert init_resp is not None
    assert init_resp["result"]["protocolVersion"] == "2025-03-26"
    assert init_resp["result"]["serverInfo"]["name"] == "a2a-registry-bridge-mcp"
    assert "tools" in init_resp["result"]["capabilities"]
    assert "prompts" in init_resp["result"]["capabilities"]
    assert "resources" in init_resp["result"]["capabilities"]

    # Notification returns None
    assert handle_jsonrpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

    # Ping returns {}
    ping_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert ping_resp == {"jsonrpc": "2.0", "id": 2, "result": {}}


@pytest.mark.parametrize(
    "prompt_name",
    [
        "discover-a2a-agents-for-task",
        "generate-signed-agent-card",
        "bridge-remote-a2a-agent-to-mcp",
    ],
)
def test_all_3_prompts_list_and_get(prompt_name: str) -> None:
    plist = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 10, "method": "prompts/list"})
    assert plist is not None
    assert len(plist["result"]["prompts"]) == 3
    assert len(MCP_PROMPTS) == 3

    pget = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 11, "method": "prompts/get", "params": {"name": prompt_name, "arguments": {}}}
    )
    assert pget is not None
    assert pget["result"]["messages"][0]["role"] == "user"
    assert len(pget["result"]["messages"][0]["content"]["text"]) > 40


@pytest.mark.parametrize(
    "resource_uri",
    [
        "a2a-bridge://spec/v0.3-to-v1.0.1-migration-matrix",
        "a2a-bridge://registries/global-endpoints",
    ],
)
def test_all_2_resources_list_and_read(resource_uri: str) -> None:
    rlist = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 20, "method": "resources/list"})
    assert rlist is not None
    assert len(rlist["result"]["resources"]) == 2
    assert len(MCP_RESOURCES) == 2

    rread = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 21, "method": "resources/read", "params": {"uri": resource_uri}}
    )
    assert rread is not None
    parsed = json.loads(rread["result"]["contents"][0]["text"])
    assert isinstance(parsed, dict)


def test_tools_call_dispatch_and_error_handling() -> None:
    # Offline search call via JSON-RPC
    res1 = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {"name": "a2a_search_registries", "arguments": {"offline_only": True, "verified_only": True}},
        }
    )
    assert res1 is not None and res1["result"]["isError"] is False
    assert res1["result"]["structuredContent"]["total_matched"] >= 1

    # SSRF block via tools/call returns graceful isError=True
    res_ssrf = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {"name": "a2a_inspect_remote_agent", "arguments": {"target_url": "https://127.0.0.1"}},
        }
    )
    assert res_ssrf is not None and res_ssrf["result"]["isError"] is True
    assert "SSRF_BLOCKED" in res_ssrf["result"]["content"][0]["text"]

    # Unknown tool returns -32602
    res_unk = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 32, "method": "tools/call", "params": {"name": "nonexistent_tool"}}
    )
    assert res_unk is not None and res_unk["error"]["code"] == -32602

    # Unknown method returns -32601
    res_m = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 33, "method": "unknown/method"})
    assert res_m is not None and res_m["error"]["code"] == -32601


def test_stdio_newline_and_content_length_framing() -> None:
    # 1. Newline-delimited stream
    nl_in = io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
    nl_out = io.BytesIO()
    assert serve_stdio(nl_in, nl_out) == 0
    assert json.loads(nl_out.getvalue().decode("utf-8").strip()) == {"jsonrpc": "2.0", "id": 1, "result": {}}

    # 2. Content-Length framed stream
    body = b'{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
    cl_in = io.BytesIO(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
    cl_out = io.BytesIO()
    assert serve_stdio(cl_in, cl_out) == 0
    raw_resp = cl_out.getvalue()
    assert raw_resp.startswith(b"Content-Length: ")
    _, json_part = raw_resp.split(b"\r\n\r\n", 1)
    assert len(json.loads(json_part.decode("utf-8"))["result"]["tools"]) == 6


def test_packaging_artifacts_manifest_server_json_icon_and_svg() -> None:
    # 1. server.json <= 100 char description & schema check
    server_json = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
    assert server_json["name"] == "io.github.khoap1220-hue/a2a-registry-bridge-mcp"
    assert len(server_json["description"]) <= 100
    assert server_json["packages"][0]["registryType"] == "mcpb"

    # 2. manifest.json v0.3 check
    manifest = json.loads((REPO_ROOT / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == "0.3"
    assert manifest["icon"] == "icon.png"
    assert manifest["server"]["mcp_config"]["args"] == ["-B", "${__dirname}/a2a_bridge_launcher.py"]
    assert len(manifest["tools"]) == 6
    assert len(manifest["prompts"]) == 3

    # 3. icon.png 256x256 RGBA PNG header verification
    png = (REPO_ROOT / "icon.png").read_bytes()
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    w, h, bit_depth, color_type = struct.unpack(">IIBB", png[16:26])
    assert (w, h, bit_depth, color_type) == (256, 256, 8, 6)

    # 4. SVG XML validity
    svg_root = ET.fromstring((REPO_ROOT / "assets" / "hero-a2a-bridge.svg").read_text(encoding="utf-8"))
    assert svg_root.tag.endswith("svg")


def test_cli_selftest_and_verify_card(tmp_path: Path) -> None:
    assert cli_main(["selftest", "--json"]) == 0

    # Scaffold a signed card to tmp_path and verify via CLI `verify-card`
    res = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "a2a_scaffold_signed_card",
                "arguments": {
                    "name": "CLI Verify Node",
                    "description": "CLI test card",
                    "endpoint_url": "https://khoaphan.dev/services/",
                },
            },
        }
    )
    assert res is not None
    bundle = res["result"]["structuredContent"]["bundle_files"]
    card_p = tmp_path / "agent-card.json"
    jwks_p = tmp_path / "jwks.json"
    card_p.write_text(json.dumps(bundle["/.well-known/agent-card.json"]), encoding="utf-8")
    jwks_p.write_text(json.dumps(bundle["/.well-known/jwks.json"]), encoding="utf-8")
    assert cli_main(["verify-card", str(card_p), str(jwks_p)]) == 0


def test_unpacked_mcpb_boot_from_external_tempdir_with_wiped_env() -> None:
    """Build `.mcpb` zip, unpack into `tempfile.gettempdir()`, wipe env vars, and verify <50ms internal boot."""
    base_tmp = Path(tempfile.mkdtemp(prefix="mcpb_ext_boot_", dir=tempfile.gettempdir()))
    try:
        mcpb_zip = base_tmp / "a2a-registry-bridge-mcp.mcpb"
        unpack_dir = base_tmp / "unpacked_bundle"
        work_cwd = base_tmp / "external_empty_cwd"
        work_cwd.mkdir(parents=True, exist_ok=True)

        with zipfile.ZipFile(mcpb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for rel in ("manifest.json", "icon.png", "LICENSE", "README.md", "a2a_bridge_launcher.py"):
                zf.write(REPO_ROOT / rel, arcname=rel)
            for py_file in sorted((REPO_ROOT / "src").rglob("*.py")):
                zf.write(py_file, arcname=py_file.relative_to(REPO_ROOT).as_posix())

        with zipfile.ZipFile(mcpb_zip, "r") as zf:
            zf.extractall(unpack_dir)

        launcher = unpack_dir / "a2a_bridge_launcher.py"
        assert launcher.is_file()

        # Wiped environment: NO PYTHONPATH, NO repo vars — only minimal OS runtime essentials
        minimal_env: dict[str, str] = {"PYTHONDONTWRITEBYTECODE": "1"}
        for k in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATH", "TEMP", "TMP", "HOME"):
            if k in os.environ:
                minimal_env[k] = os.environ[k]

        # Measure in-bundle import + initialize + tools/list execution time inside isolated external cwd!
        probe_code = (
            "import json, sys, time, io; "
            f"sys.path.insert(0, {str(unpack_dir / 'src')!r}); "
            "t0 = time.perf_counter(); "
            "from a2a_registry_bridge_mcp.mcp_server import serve_stdio; "
            "inp = io.BytesIO(b'{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\\n"
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\\n'); "
            "out = io.BytesIO(); "
            "serve_stdio(inp, out); "
            "dt_ms = (time.perf_counter() - t0) * 1000.0; "
            "lines = [json.loads(x) for x in out.getvalue().decode('utf-8').splitlines() if x.strip()]; "
            "print(json.dumps({'boot_and_rpc_ms': round(dt_ms, 2), 'tools': len(lines[1]['result']['tools'])}))"
        )
        samples_ms: list[float] = []
        for _ in range(2):
            proc_bench = subprocess.run(
                [sys.executable, "-B", "-c", probe_code],
                cwd=str(work_cwd),
                env=minimal_env,
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
            bench = json.loads(proc_bench.stdout.strip())
            assert bench["tools"] == 6
            samples_ms.append(float(bench["boot_and_rpc_ms"]))
        best_ms = min(samples_ms)
        assert best_ms < 50.0, f"Expected <50ms boot+RPC, got {samples_ms}ms"

        # Also verify direct launcher execution (`python -B <unpacked>/a2a_bridge_launcher.py`) from external_empty_cwd!
        stdin_payload = (
            '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}\n'
            '{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'
        )
        proc_launcher = subprocess.run(
            [sys.executable, "-B", str(launcher)],
            input=stdin_payload,
            cwd=str(work_cwd),
            env=minimal_env,
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        out_lines = [json.loads(line) for line in proc_launcher.stdout.splitlines() if line.strip()]
        assert len(out_lines) == 2
        assert out_lines[0]["result"]["serverInfo"]["name"] == "a2a-registry-bridge-mcp"
        assert len(out_lines[1]["result"]["tools"]) == 6
        assert list(unpack_dir.rglob("*.pyc")) == []
    finally:
        shutil.rmtree(base_tmp, ignore_errors=True)
