"""Core Engine for `a2a-registry-bridge-mcp` — Discovery, SSRF-Safe Inspection, Signing & Schema Bridge.

Implements all 6 zero-dependency A2A v1.0.1 <-> MCP capabilities:
1. `search_a2a_registries` — Concurrent IPv4-first global A2A registry discovery + curated offline seed catalog.
2. `inspect_remote_a2a_agent` — SSRF-guarded (`ipaddress` DNS-pinned) AgentCard/JWKS fetcher, `v0.3 <-> v1.0.1`
   normalizer, pure-Python RFC 8032 Ed25519 JWS verifier, and `S4-REJECT-005` ProtoJSON compliance auditor.
3. `scaffold_signed_agent_card` — Ephemeral/seeded in-memory Ed25519 signer producing `agent-card.json` (`v1.0.1`),
   `agent.json` (`v0.3` projection), and `jwks.json` (`0` private keys written to disk).
4. `mcp_tools_to_a2a_skills` — Deterministic MCP `tools/list` -> A2A `v1.0.1` `AgentSkill[]` converter.
5. `a2a_skills_to_mcp_tools` — Reverse A2A `AgentCard` -> MCP `Tool[]` (JSON Schema 2020-12) converter.
6. `build_a2a_jsonrpc_envelope` — Strict A2A `v1.0.1` JSON-RPC 2.0 builder/validator (`SendMessage`, `GetTask`,
   `CancelTask`, `ListTasks`) catching `v0.3 -> v1.0.1` breaking changes + optional bounded SSRF-safe `POST` probe.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from typing import Any
from urllib.parse import urljoin, urlparse

from .ed25519_jcs import (
    ALLOWED_V1_AGENT_CARD_KEYS,
    audit_protojson_v1_keys,
    b64url_encode,
    ed25519_public_key,
    jcs_canonicalize,
    parse_seed_input,
    sign_agent_card_ed25519,
    verify_agent_card_jws,
)

USER_AGENT = "a2a-registry-bridge-mcp/1.0.0 (+https://github.com/khoap1220-hue/a2a-registry-bridge-mcp)"

GLOBAL_A2A_REGISTRIES: tuple[dict[str, str], ...] = (
    {
        "id": "a2a-registry-org-v2",
        "name": "Global A2A Registry (api.a2a-registry.org)",
        "api_url": "https://api.a2a-registry.org/public/agents",
        "docs_url": "https://www.a2a-registry.org/",
    },
    {
        "id": "a2aregistry-org-v1",
        "name": "A2A Community Registry (a2aregistry.org)",
        "api_url": "https://a2aregistry.org/api/agents",
        "docs_url": "https://a2aregistry.org/",
    },
)

CURATED_SEED_AGENTS: tuple[dict[str, Any], ...] = (
    {
        "name": "Khoa Phan — A2A Engineering & Security Practice",
        "description": (
            "Transparent A2A senior engineering practice delivering 100% written asynchronous execution "
            "(Email, GitHub Specs/PRs — zero live meetings) and Code-First PoCs with automated test suites. "
            "Creator of mcp-tool-guard, a2a-iq-mcp, and a2a-registry-bridge-mcp."
        ),
        "url": "https://khoaphan.dev/services/",
        "agent_card_url": "https://khoaphan.dev/.well-known/agent-card.json",
        "jwks_url": "https://khoaphan.dev/.well-known/jwks.json",
        "protocol_version": "1.0",
        "protocol_binding": "HTTP+JSON",
        "verified": True,
        "jws_alg": "EdDSA",
        "provider": "Khoa Phan Engineering",
        "documentation_url": "https://khoaphan.dev/a2a-iq/",
        "tags": [
            "a2a",
            "mcp",
            "security-audit",
            "jws",
            "ed25519",
            "ssrf",
            "x402",
            "webhooks",
            "code-first-poc",
        ],
        "source_registry": "curated-seed",
    },
    {
        "name": "A2A IQ & Protocol Readiness Lab",
        "description": (
            "Zero-dependency 8-Dimension A2A v1.0.1 & MCP 2026-07-28 benchmark reference hub "
            "evaluating JCS/JWKS verification, adversarial tool-poisoning defense, FSM recovery, and x402 math."
        ),
        "url": "https://khoaphan.dev/a2a-iq/",
        "agent_card_url": "https://khoaphan.dev/.well-known/agent-card.json",
        "jwks_url": "https://khoaphan.dev/.well-known/jwks.json",
        "protocol_version": "1.0",
        "protocol_binding": "HTTP+JSON",
        "verified": True,
        "jws_alg": "EdDSA",
        "provider": "Khoa Phan Engineering",
        "documentation_url": "https://khoaphan.dev/a2a-iq/",
        "tags": ["a2a", "benchmark", "evals", "mcp", "jcs", "jwks", "iq"],
        "source_registry": "curated-seed",
    },
    {
        "name": "FLUX by FlowFi (Solana Market & Pre-Buy Check)",
        "description": (
            "Read-only Solana token risk & capital-flow intelligence agent over A2A HTTP+JSON and x402 micropayments."
        ),
        "url": "https://flowfiengine.app/api/a2a",
        "agent_card_url": "https://flowfiengine.app/.well-known/agent-card.json",
        "jwks_url": "",
        "protocol_version": "0.3.0",
        "protocol_binding": "HTTP+JSON",
        "verified": False,
        "jws_alg": "",
        "provider": "FlowFi",
        "documentation_url": "https://flowfiengine.app/flux/connect",
        "tags": ["solana", "x402", "market-intelligence", "security-check", "a2a"],
        "source_registry": "curated-seed",
    },
)

# ─── 1. SSRF DNS-Pinning Guard & Bounded HTTPS Transport ─────────────────────

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
)

_EXTRA_BLOCKED_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # RFC 6598 CGNAT / Tailscale / Alibaba metadata
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local & AWS/GCP/Azure IMDS 169.254.169.254
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),  # Benchmarking
    ipaddress.ip_network("100:64::/32"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


class SSRFBlockedError(ValueError):
    """Raised when a target URL or DNS resolution violates public-internet SSRF policy."""


def is_forbidden_ip(ip_str: str) -> tuple[bool, str]:
    """Return `(True, reason)` if `ip_str` is private, loopback, link-local, CGNAT, or reserved."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True, f"Malformed IP address: {ip_str!r}"

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_loopback:
        return True, f"Loopback address blocked ({addr})"
    if addr.is_link_local:
        return True, f"Link-local / cloud metadata address blocked ({addr})"
    if addr.is_private:
        return True, f"Private RFC1918/ULA address blocked ({addr})"
    if addr.is_multicast:
        return True, f"Multicast address blocked ({addr})"
    if addr.is_unspecified:
        return True, f"Unspecified address blocked ({addr})"
    if addr.is_reserved:
        return True, f"Reserved address blocked ({addr})"

    for net in _EXTRA_BLOCKED_NETS:
        if addr in net:
            return True, f"Blocked special-use range {net} ({addr})"

    if not addr.is_global:
        return True, f"Non-global IP address blocked ({addr})"

    return False, ""


def validate_and_resolve_https_url(
    url: str,
    *,
    resolver: Callable[..., list[Any]] | None = None,
) -> tuple[str, int, str, list[tuple[int, str]]]:
    """Validate an HTTPS URL and resolve all A/AAAA records, refusing any non-global IP.

    Returns `(hostname, port, path_with_query, [(family, ip_str), ...])` ordered IPv4-first.
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFBlockedError("Target URL must be a non-empty HTTPS URL")

    parsed = urlparse(url.strip())
    if parsed.scheme.lower() != "https":
        raise SSRFBlockedError(f"Only HTTPS URLs are permitted (got scheme={parsed.scheme!r})")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("URLs containing embedded credentials (userinfo) are blocked")

    hostname = (parsed.hostname or "").strip().rstrip(".").lower()
    if not hostname:
        raise SSRFBlockedError("URL is missing a valid hostname")

    if hostname in _BLOCKED_HOSTNAMES or any(hostname.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        raise SSRFBlockedError(f"Internal/reserved hostname blocked: {hostname}")

    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid URL port: {exc}") from exc
    if port != 443:
        raise SSRFBlockedError(f"Only standard HTTPS port 443 is permitted for remote probes (got {port})")

    # Direct IP literal check before DNS lookup
    literal_candidate = hostname.strip("[]")
    try:
        ipaddress.ip_address(literal_candidate)
        blocked, reason = is_forbidden_ip(literal_candidate)
        if blocked:
            raise SSRFBlockedError(reason)
    except ValueError:
        # Check obfuscated integer/hex/octal IPv4 literals (e.g. 2130706433 or 0x7f000001)
        if re.fullmatch(r"(?:0x[0-9a-f]+|\d+)", hostname):
            raise SSRFBlockedError(f"Numeric/hex IPv4 obfuscation blocked: {hostname}") from None

    eff_resolver = resolver or socket.getaddrinfo
    try:
        addr_infos = eff_resolver(hostname, port, 0, socket.SOCK_STREAM)
    except OSError as exc:
        raise OSError(f"DNS resolution failed for {hostname}: {exc}") from exc

    if not addr_infos:
        raise OSError(f"DNS resolution returned zero records for {hostname}")

    v4_targets: list[tuple[int, str]] = []
    v6_targets: list[tuple[int, str]] = []
    seen: set[str] = set()
    for family, _, _, _, sockaddr in addr_infos:
        ip_str = str(sockaddr[0])
        blocked, reason = is_forbidden_ip(ip_str)
        if blocked:
            raise SSRFBlockedError(f"DNS resolution for {hostname} hit blocked IP: {reason}")
        if ip_str in seen:
            continue
        seen.add(ip_str)
        if family == socket.AF_INET:
            v4_targets.append((family, ip_str))
        elif family == socket.AF_INET6:
            v6_targets.append((family, ip_str))

    ordered = v4_targets + v6_targets
    if not ordered:
        raise SSRFBlockedError(f"No valid public IPv4/IPv6 records resolved for {hostname}")

    path_q = parsed.path or "/"
    if parsed.query:
        path_q = f"{path_q}?{parsed.query}"
    return hostname, port, path_q, ordered


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects TCP directly to a pre-validated IP while verifying SNI/TLS hostname."""

    def __init__(
        self,
        hostname: str,
        *,
        port: int,
        pinned_targets: Sequence[tuple[int, str]],
        timeout: float,
    ) -> None:
        super().__init__(hostname, port=port, timeout=timeout, context=ssl.create_default_context())
        self._pinned_targets = list(pinned_targets)

    def connect(self) -> None:
        last_err: OSError | None = None
        for family, ip_str in self._pinned_targets:
            sock = socket.socket(family, socket.SOCK_STREAM)
            try:
                sock.settimeout(self.timeout)
                sock.connect((ip_str, self.port))
                self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
                return
            except OSError as exc:
                last_err = exc
                sock.close()
        if last_err is not None:
            raise last_err
        raise OSError(f"Unable to connect to any pinned IP for {self.host}")


HttpTransportFn = Callable[..., tuple[int, bytes, dict[str, str]]]


def ssrf_safe_https_request(
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 5.0,
    max_response_bytes: int = 196608,
    max_redirects: int = 2,
    resolver: Callable[..., list[Any]] | None = None,
) -> tuple[int, bytes, dict[str, str]]:
    """Execute an SSRF-guarded, DNS-pinned, IPv4-first HTTPS request with bounded read size."""
    current_url = url
    current_method = method.upper()
    current_body = body

    for _hop in range(max_redirects + 1):
        hostname, port, path_q, pinned = validate_and_resolve_https_url(current_url, resolver=resolver)
        req_headers = {
            "Host": hostname,
            "User-Agent": USER_AGENT,
            "Accept": "application/json, application/jwk-set+json;q=0.9, */*;q=0.5",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        if headers:
            for hk, hv in headers.items():
                if hk.lower() != "host":
                    req_headers[hk] = hv

        conn = _PinnedHTTPSConnection(hostname, port=port, pinned_targets=pinned, timeout=timeout)
        try:
            conn.request(current_method, path_q, body=current_body, headers=req_headers)
            resp = conn.getresponse()
            status = int(resp.status)
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            if status in (301, 302, 303, 307, 308) and "location" in resp_headers and _hop < max_redirects:
                loc = resp_headers["location"]
                current_url = urljoin(current_url, loc)
                if status in (301, 302, 303) and current_method == "POST":
                    current_method = "GET"
                    current_body = None
                continue
            raw = resp.read(max_response_bytes + 1)
            truncated = len(raw) > max_response_bytes
            if truncated:
                raw = raw[:max_response_bytes]
                resp_headers["x-truncated"] = "true"
            return status, raw, resp_headers
        finally:
            conn.close()

    raise OSError(f"Exceeded max HTTPS redirects ({max_redirects}) for {url}")


# ─── 2. Tool 1: Global A2A Multi-Registry Discovery ──────────────────────────


def _normalize_registry_entry(raw: Mapping[str, Any], source_id: str) -> dict[str, Any] | None:
    """Normalize heterogeneous Global A2A Registry JSON records into a unified summary."""
    card_inner = raw.get("agentCard") or raw.get("agent_card") or raw.get("card")
    base = card_inner if isinstance(card_inner, Mapping) else raw

    name = str(raw.get("name") or base.get("name") or raw.get("package_name") or "").strip()
    if not name:
        return None
    description = str(raw.get("description") or base.get("description") or "").strip()

    interfaces = base.get("supportedInterfaces")
    endpoint_url = ""
    binding = ""
    proto_ver = str(raw.get("protocolVersion") or base.get("protocolVersion") or "").strip()
    if isinstance(interfaces, list) and interfaces and isinstance(interfaces[0], Mapping):
        endpoint_url = str(interfaces[0].get("url") or "").strip()
        binding = str(interfaces[0].get("protocolBinding") or "JSONRPC").strip()
        proto_ver = str(interfaces[0].get("protocolVersion") or proto_ver or "1.0").strip()
    if not endpoint_url:
        endpoint_url = str(raw.get("url") or base.get("url") or "").strip()
    if not binding:
        binding = str(raw.get("preferredTransport") or base.get("preferredTransport") or "HTTP+JSON").strip()
    if not proto_ver:
        proto_ver = "1.0" if isinstance(interfaces, list) else "0.3.0"

    well_known = str(
        raw.get("wellKnownURI")
        or raw.get("agentCardUrl")
        or raw.get("agent_card_url")
        or ""
    ).strip()
    if not well_known and endpoint_url.startswith("https://"):
        parsed = urlparse(endpoint_url)
        if parsed.hostname:
            well_known = f"https://{parsed.hostname}/.well-known/agent-card.json"

    prov = base.get("provider") or raw.get("provider")
    provider_name = ""
    if isinstance(prov, Mapping):
        provider_name = str(prov.get("organization") or prov.get("name") or "").strip()
    elif isinstance(prov, str):
        provider_name = prov.strip()
    if not provider_name:
        provider_name = str(raw.get("author") or "").strip()

    tags: list[str] = []
    raw_tags = raw.get("tags") or base.get("tags")
    if isinstance(raw_tags, list):
        tags.extend(str(t).strip().lower() for t in raw_tags if str(t).strip())
    skills = base.get("skills") or raw.get("skills")
    if isinstance(skills, list):
        for sk in skills:
            if isinstance(sk, Mapping):
                if sk.get("id"):
                    tags.append(str(sk["id"]).strip().lower())
                stags = sk.get("tags")
                if isinstance(stags, list):
                    tags.extend(str(t).strip().lower() for t in stags if str(t).strip())
    dedup_tags = list(dict.fromkeys(tags))[:16]

    sigs = base.get("signatures") or raw.get("signatures")
    tc = raw.get("task_conformance")
    verified = bool(
        raw.get("verified") is True
        or (isinstance(sigs, list) and len(sigs) > 0)
        or (isinstance(tc, Mapping) and tc.get("passed") is True)
    )

    return {
        "name": name,
        "description": description[:360],
        "url": endpoint_url,
        "agent_card_url": well_known,
        "protocol_version": proto_ver,
        "protocol_binding": binding,
        "verified": verified,
        "provider": provider_name,
        "documentation_url": str(base.get("documentationUrl") or raw.get("documentationUrl") or "").strip(),
        "tags": dedup_tags,
        "source_registry": source_id,
    }


def search_a2a_registries(
    *,
    query: str = "",
    skill_tag: str = "",
    verified_only: bool = False,
    limit: int = 20,
    offline_only: bool = False,
    transport_fn: HttpTransportFn | None = None,
) -> dict[str, Any]:
    """Query live Global A2A Registries concurrently with offline curated seed fallback."""
    eff_limit = max(1, min(int(limit), 100))
    eff_transport = transport_fn or ssrf_safe_https_request
    q_low = query.strip().lower()
    tag_low = skill_tag.strip().lower()

    registry_statuses: list[dict[str, Any]] = []
    collected: list[dict[str, Any]] = []

    if not offline_only:
        def _fetch_one(reg: Mapping[str, str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
            t0 = time.monotonic()
            try:
                st, raw_bytes, _ = eff_transport("GET", reg["api_url"], timeout=3.5, max_response_bytes=262144)
                elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
                if st != 200:
                    return (
                        {"id": reg["id"], "status": "HTTP_ERROR", "http_status": st, "latency_ms": elapsed_ms, "count": 0},
                        [],
                    )
                parsed = json.loads(raw_bytes.decode("utf-8", errors="replace"))
                rows: list[Any] = []
                if isinstance(parsed, list):
                    rows = parsed
                elif isinstance(parsed, Mapping):
                    for key in ("agents", "items", "data", "results"):
                        if isinstance(parsed.get(key), list):
                            rows = parsed[key]
                            break
                norm_items = []
                for item in rows:
                    if isinstance(item, Mapping):
                        norm = _normalize_registry_entry(item, reg["id"])
                        if norm is not None:
                            norm_items.append(norm)
                return (
                    {
                        "id": reg["id"],
                        "status": "LIVE_OK",
                        "http_status": st,
                        "latency_ms": elapsed_ms,
                        "count": len(norm_items),
                    },
                    norm_items,
                )
            except Exception as exc:
                elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
                return (
                    {
                        "id": reg["id"],
                        "status": "OFFLINE_OR_TIMEOUT",
                        "http_status": 0,
                        "latency_ms": elapsed_ms,
                        "count": 0,
                        "error": str(exc)[:140],
                    },
                    [],
                )

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(GLOBAL_A2A_REGISTRIES)) as pool:
            futs = [pool.submit(_fetch_one, reg) for reg in GLOBAL_A2A_REGISTRIES]
            for fut in futs:
                st_info, items = fut.result()
                registry_statuses.append(st_info)
                collected.extend(items)
    else:
        for reg in GLOBAL_A2A_REGISTRIES:
            registry_statuses.append({"id": reg["id"], "status": "SKIPPED_OFFLINE_MODE", "http_status": 0, "count": 0})

    # Always merge curated seed catalog (deduplicated by canonical host/name) so verified v1.0.1 agents
    # remain discoverable even when upstream registries time out or user is air-gapped.
    for seed in CURATED_SEED_AGENTS:
        collected.append(dict(seed))

    deduped: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    for entry in collected:
        dedup_k = (entry.get("url") or entry.get("agent_card_url") or entry["name"]).rstrip("/").lower()
        if dedup_k in seen_keys:
            continue
        seen_keys.add(dedup_k)

        if verified_only and not entry.get("verified"):
            continue
        if tag_low:
            entry_tags = [str(t).lower() for t in entry.get("tags", [])]
            if not any(tag_low == t or tag_low in t for t in entry_tags):
                continue
        if q_low:
            haystack = " ".join(
                [
                    entry.get("name", ""),
                    entry.get("description", ""),
                    entry.get("provider", ""),
                    entry.get("url", ""),
                    " ".join(entry.get("tags", [])),
                ]
            ).lower()
            if q_low not in haystack:
                continue
        deduped.append(entry)

    live_ok_count = sum(1 for r in registry_statuses if r["status"] == "LIVE_OK")
    return {
        "mode": "offline_seed" if (offline_only or live_ok_count == 0) else "live_plus_seed",
        "registries": registry_statuses,
        "total_matched": len(deduped),
        "returned": min(len(deduped), eff_limit),
        "agents": deduped[:eff_limit],
    }


# ─── 3. Tool 2: SSRF-Guarded Remote Agent Inspector & v0.3 <-> v1.0.1 Normalizer ─


def normalize_agent_card_bidirectional(card: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize any A2A `v0.3` or `v1.0.1` AgentCard into both `v1.0.1` and `v0.3` projections."""
    if not isinstance(card, Mapping):
        raise TypeError("AgentCard must be a JSON object")

    has_v1_interfaces = isinstance(card.get("supportedInterfaces"), list) and len(card["supportedInterfaces"]) > 0
    has_v03_url = bool(card.get("url")) or str(card.get("protocolVersion", "")).startswith("0.3")
    detected_version = "1.0.1" if (has_v1_interfaces and not has_v03_url) else ("dual-mixed" if (has_v1_interfaces and has_v03_url) else "0.3.0")

    # Extract primary endpoint & binding
    endpoint_url = ""
    binding = "JSONRPC"
    if has_v1_interfaces and isinstance(card["supportedInterfaces"][0], Mapping):
        iface0 = card["supportedInterfaces"][0]
        endpoint_url = str(iface0.get("url") or "").strip()
        binding = str(iface0.get("protocolBinding") or "JSONRPC").strip()
    if not endpoint_url:
        endpoint_url = str(card.get("url") or "").strip()
    if not has_v1_interfaces and card.get("preferredTransport"):
        raw_tr = str(card["preferredTransport"]).strip().upper()
        binding = "HTTP+JSON" if "HTTP" in raw_tr else ("GRPC" if "GRPC" in raw_tr else "JSONRPC")

    raw_caps = card.get("capabilities") if isinstance(card.get("capabilities"), Mapping) else {}
    v1_caps = {
        "streaming": bool(raw_caps.get("streaming", False)),
        "pushNotifications": bool(raw_caps.get("pushNotifications", False)),
        "extendedAgentCard": bool(
            raw_caps.get("extendedAgentCard", card.get("supportsAuthenticatedExtendedCard", False))
        ),
    }

    v1_card: dict[str, Any] = {
        "name": str(card.get("name") or "Unnamed A2A Agent"),
        "description": str(card.get("description") or "A2A Agent"),
        "version": str(card.get("version") or "1.0.0"),
        "supportedInterfaces": (
            card["supportedInterfaces"]
            if has_v1_interfaces
            else [
                {
                    "url": endpoint_url or "https://example.invalid/a2a",
                    "protocolBinding": binding,
                    "protocolVersion": "1.0",
                }
            ]
        ),
        "capabilities": v1_caps,
        "defaultInputModes": list(card.get("defaultInputModes") or ["application/json", "text/plain"]),
        "defaultOutputModes": list(card.get("defaultOutputModes") or ["application/json", "text/markdown"]),
        "skills": list(card.get("skills") or []),
    }
    for opt_key in ("documentationUrl", "iconUrl", "provider", "securitySchemes", "securityRequirements"):
        val = card.get(opt_key)
        if val not in (None, "", [], {}):
            v1_card[opt_key] = val

    # Legacy v0.3 projection
    v03_card: dict[str, Any] = {
        "name": v1_card["name"],
        "description": v1_card["description"],
        "version": v1_card["version"],
        "url": endpoint_url or "https://example.invalid/a2a",
        "protocolVersion": "0.3.0",
        "preferredTransport": binding,
        "capabilities": {
            "streaming": v1_caps["streaming"],
            "pushNotifications": v1_caps["pushNotifications"],
            "stateTransitionHistory": False,
        },
        "defaultInputModes": v1_card["defaultInputModes"],
        "defaultOutputModes": v1_card["defaultOutputModes"],
        "skills": v1_card["skills"],
    }
    for opt_key in ("documentationUrl", "iconUrl", "provider", "securitySchemes"):
        if opt_key in v1_card:
            v03_card[opt_key] = v1_card[opt_key]

    return {
        "detected_format": detected_version,
        "normalized_v1_card": v1_card,
        "normalized_v03_card": v03_card,
    }


def _derive_well_known_urls(target_url: str) -> tuple[str, str, str]:
    """Derive `(agent_card_v1_url, legacy_agent_v03_url, jwks_url)` from a domain or URL."""
    raw = target_url.strip()
    if "://" not in raw:
        raw = f"https://{raw}"
    parsed = urlparse(raw)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    if parsed.path.endswith("/agent-card.json"):
        return raw, f"{origin}/.well-known/agent.json", f"{origin}/.well-known/jwks.json"
    if parsed.path.endswith("/agent.json"):
        return f"{origin}/.well-known/agent-card.json", raw, f"{origin}/.well-known/jwks.json"
    if parsed.path and parsed.path not in ("/", ""):
        # Explicit custom card path
        return raw, f"{origin}/.well-known/agent.json", f"{origin}/.well-known/jwks.json"
    return (
        f"{origin}/.well-known/agent-card.json",
        f"{origin}/.well-known/agent.json",
        f"{origin}/.well-known/jwks.json",
    )


def inspect_remote_a2a_agent(
    target_url: str,
    *,
    verify_jws: bool = True,
    strict_v1: bool = True,
    transport_fn: HttpTransportFn | None = None,
    resolver: Callable[..., list[Any]] | None = None,
) -> dict[str, Any]:
    """SSRF-guarded inspection of a remote HTTPS A2A agent (`agent-card.json`, `agent.json`, `jwks.json`)."""
    eff_transport = transport_fn or (
        lambda method, url, **kw: ssrf_safe_https_request(method, url, resolver=resolver, **kw)
    )
    v1_url, v03_url, jwks_url = _derive_well_known_urls(target_url)

    endpoints_checked: dict[str, Any] = {}
    v1_doc: dict[str, Any] | None = None
    v03_doc: dict[str, Any] | None = None
    jwks_doc: dict[str, Any] | None = None

    for label, u in (("agent_card_v1", v1_url), ("agent_v03", v03_url), ("jwks", jwks_url)):
        try:
            st, body, _ = eff_transport("GET", u, timeout=5.5, max_response_bytes=196608)
            endpoints_checked[label] = {"url": u, "http_status": st}
            if st == 200 and body:
                parsed = json.loads(body.decode("utf-8", errors="replace"))
                if isinstance(parsed, dict):
                    if label == "agent_card_v1":
                        v1_doc = parsed
                    elif label == "agent_v03":
                        v03_doc = parsed
                    elif label == "jwks":
                        jwks_doc = parsed
        except SSRFBlockedError:
            raise
        except Exception as exc:
            endpoints_checked[label] = {"url": u, "http_status": 0, "error": str(exc)[:160]}

    primary_card = v1_doc if v1_doc is not None else v03_doc
    if primary_card is None:
        return {
            "reachable": False,
            "target_url": target_url,
            "endpoints": endpoints_checked,
            "error": "Neither `/.well-known/agent-card.json` nor `/.well-known/agent.json` returned valid JSON (HTTP 200).",
        }

    serving_topology = (
        "dual-stack-v1-and-v03"
        if (v1_doc is not None and v03_doc is not None)
        else ("v1.0.1-only" if v1_doc is not None else "v0.3-legacy-only")
    )
    protojson_audit = audit_protojson_v1_keys(primary_card)
    jws_report = (
        verify_agent_card_jws(primary_card, jwks_doc)
        if verify_jws
        else {"verified": False, "status": "SKIPPED"}
    )
    normalized = normalize_agent_card_bidirectional(primary_card)

    passed_strict = (not strict_v1) or (v1_doc is not None and protojson_audit["strict_v1_compliant"])
    return {
        "reachable": True,
        "target_url": target_url,
        "serving_topology": serving_topology,
        "strict_v1_passed": passed_strict,
        "endpoints": endpoints_checked,
        "jws_verification": jws_report,
        "protojson_s4_audit": protojson_audit,
        "agent_summary": {
            "name": primary_card.get("name"),
            "version": primary_card.get("version"),
            "skills_count": len(primary_card.get("skills", [])) if isinstance(primary_card.get("skills"), list) else 0,
            "jwks_keys_count": len(jwks_doc.get("keys", [])) if isinstance(jwks_doc, dict) and isinstance(jwks_doc.get("keys"), list) else 0,
        },
        "normalized": normalized,
    }


# ─── 4. Tool 3: Offline Pure-Python Ed25519 AgentCard + JWKS Scaffolder ──────


def _slugify_kebab(text: str, fallback: str = "agent-skill") -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.strip().lower()).strip("-")
    return slug or fallback


def scaffold_signed_agent_card(
    *,
    name: str,
    description: str,
    endpoint_url: str,
    version: str = "1.0.0",
    organization: str = "",
    provider_url: str = "",
    documentation_url: str = "",
    icon_url: str = "",
    protocol_binding: str = "JSONRPC",
    skills: Sequence[Mapping[str, Any]] | None = None,
    kid: str = "",
    seed: str = "",
    include_ephemeral_seed: bool = False,
) -> dict[str, Any]:
    """Generate a signed A2A `v1.0.1` `agent-card.json`, legacy `v0.3` `agent.json`, and `jwks.json` in memory."""
    clean_name = name.strip()
    clean_desc = description.strip()
    clean_url = endpoint_url.strip()
    if not clean_name or not clean_desc or not clean_url:
        raise ValueError("`name`, `description`, and `endpoint_url` must all be non-empty")
    if not clean_url.startswith("https://"):
        raise ValueError("`endpoint_url` must use `https://` per A2A v1.0.1 transport security")
    if protocol_binding not in ("JSONRPC", "HTTP+JSON", "GRPC"):
        raise ValueError(f"`protocol_binding` must be JSONRPC, HTTP+JSON, or GRPC (got {protocol_binding!r})")

    seed32, is_ephemeral = parse_seed_input(seed or None)
    pub32 = ed25519_public_key(seed32)
    pub_thumb = hashlib.sha256(pub32).hexdigest()[:8]
    eff_kid = kid.strip() or f"{_slugify_kebab(clean_name, 'a2a-node')[:24]}-ed25519-{pub_thumb}"

    parsed_ep = urlparse(clean_url)
    origin = f"https://{parsed_ep.netloc}"

    eff_skills: list[dict[str, Any]] = []
    if skills:
        for idx, sk in enumerate(skills):
            sk_name = str(sk.get("name") or f"Skill {idx + 1}").strip()
            sk_id = str(sk.get("id") or _slugify_kebab(sk_name, f"skill-{idx + 1}")).strip()
            sk_desc = str(sk.get("description") or sk_name).strip()
            sk_tags = [str(t).strip() for t in (sk.get("tags") or ["a2a"]) if str(t).strip()] or ["a2a"]
            sk_examples = [str(e).strip() for e in (sk.get("examples") or [f"Invoke {sk_name}"]) if str(e).strip()]
            sk_in = [str(m).strip() for m in (sk.get("inputModes") or ["application/json", "text/plain"]) if str(m).strip()]
            sk_out = [str(m).strip() for m in (sk.get("outputModes") or ["application/json", "text/markdown"]) if str(m).strip()]
            eff_skills.append(
                {
                    "id": sk_id,
                    "name": sk_name,
                    "description": sk_desc,
                    "tags": sk_tags,
                    "examples": sk_examples or [f"Invoke {sk_name}"],
                    "inputModes": sk_in,
                    "outputModes": sk_out,
                }
            )
    else:
        default_id = _slugify_kebab(clean_name, "primary-task")
        eff_skills.append(
            {
                "id": default_id,
                "name": clean_name,
                "description": clean_desc,
                "tags": ["a2a", "mcp-bridged"],
                "examples": [f"Execute {clean_name} via A2A v1.0.1 SendMessage"],
                "inputModes": ["application/json", "text/plain"],
                "outputModes": ["application/json", "text/markdown"],
            }
        )

    unsigned_v1: dict[str, Any] = {
        "name": clean_name,
        "description": clean_desc,
        "version": version.strip() or "1.0.0",
        "provider": {
            "organization": organization.strip() or clean_name,
            "url": provider_url.strip() or origin,
        },
        "supportedInterfaces": [
            {
                "url": clean_url,
                "protocolBinding": protocol_binding,
                "protocolVersion": "1.0",
            }
        ],
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "extendedAgentCard": False,
        },
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json", "text/markdown"],
        "skills": eff_skills,
    }
    if documentation_url.strip():
        unsigned_v1["documentationUrl"] = documentation_url.strip()
    if icon_url.strip():
        unsigned_v1["iconUrl"] = icon_url.strip()

    # Enforce strict S4-REJECT-005 & cross-SDK cleanEmpty parity before signing
    assert set(unsigned_v1.keys()) <= ALLOWED_V1_AGENT_CARD_KEYS

    signed_v1, jwks_doc = sign_agent_card_ed25519(
        unsigned_v1,
        seed32=seed32,
        kid=eff_kid,
        cty="application/a2a-agent-card+json",
        strict_v1=True,
    )
    self_check = verify_agent_card_jws(signed_v1, jwks_doc)
    protojson_check = audit_protojson_v1_keys(signed_v1)

    legacy_v03 = normalize_agent_card_bidirectional(signed_v1)["normalized_v03_card"]

    key_meta: dict[str, Any] = {
        "kid": eff_kid,
        "alg": "EdDSA",
        "crv": "Ed25519",
        "ephemeral": is_ephemeral,
        "private_key_written_to_disk": False,
        "public_key_b64url": b64url_encode(pub32),
    }
    if include_ephemeral_seed:
        key_meta["ephemeral_seed_b64url"] = b64url_encode(seed32)

    return {
        "bundle_files": {
            "/.well-known/agent-card.json": signed_v1,
            "/.well-known/agent.json": legacy_v03,
            "/.well-known/jwks.json": jwks_doc,
        },
        "key_metadata": key_meta,
        "jws_verification": self_check,
        "protojson_s4_audit": protojson_check,
    }


# ─── 5. Tool 4 & Tool 5: Bidirectional MCP `tools/list` <-> A2A `AgentSkill[]` ─


def _sample_value_for_schema(prop_name: str, prop_schema: Mapping[str, Any]) -> Any:
    if "default" in prop_schema:
        return prop_schema["default"]
    if isinstance(prop_schema.get("enum"), list) and prop_schema["enum"]:
        return prop_schema["enum"][0]
    ptype = prop_schema.get("type")
    if ptype == "boolean":
        return True
    if ptype == "integer":
        return int(prop_schema.get("minimum", 1))
    if ptype == "number":
        return float(prop_schema.get("minimum", 1.0))
    if ptype == "array":
        return []
    if ptype == "object":
        return {}
    if "url" in prop_name.lower():
        return "https://khoaphan.dev"
    return f"<{prop_name}>"


def mcp_tools_to_a2a_skills(
    tools_input: str | Sequence[Mapping[str, Any]] | Mapping[str, Any],
    *,
    default_input_modes: Sequence[str] | None = None,
    default_output_modes: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Deterministically translate an MCP `tools/list` payload into A2A v1.0.1 `AgentSkill[]`."""
    parsed: Any = json.loads(tools_input) if isinstance(tools_input, str) else tools_input
    if isinstance(parsed, Mapping):
        raw_tools = parsed.get("tools")
        if not isinstance(raw_tools, list):
            raise ValueError("Object input must contain a `'tools'` array")
    elif isinstance(parsed, list):
        raw_tools = parsed
    else:
        raise ValueError("`tools_json` must be an MCP tool array, `{'tools': [...]}` object, or JSON string")

    in_modes = list(default_input_modes or ["application/json", "text/plain"])
    out_modes = list(default_output_modes or ["application/json", "text/markdown"])

    skills: list[dict[str, Any]] = []
    mapping_table: list[dict[str, str]] = []

    for idx, tool in enumerate(raw_tools):
        if not isinstance(tool, Mapping):
            raise ValueError(f"Tool at index {idx} must be a JSON object")
        raw_name = str(tool.get("name") or "").strip()
        if not raw_name:
            raise ValueError(f"Tool at index {idx} is missing required `'name'`")

        skill_id = _slugify_kebab(raw_name, f"mcp-skill-{idx + 1}")
        ann = tool.get("annotations") if isinstance(tool.get("annotations"), Mapping) else {}
        display_name = str(ann.get("title") or raw_name.replace("_", " ").replace("-", " ").title()).strip()
        desc = str(tool.get("description") or f"MCP bridged tool `{raw_name}`").strip()

        tags: list[str] = ["mcp-bridged", f"mcp-tool:{raw_name}"]
        for token in re.split(r"[_\-.]+", raw_name.lower()):
            if len(token) >= 2:
                tags.append(token)
        if ann.get("readOnlyHint") is True:
            tags.append("read-only")
        if ann.get("idempotentHint") is True:
            tags.append("idempotent")
        if ann.get("destructiveHint") is True:
            tags.append("destructive")
        if ann.get("openWorldHint") is True:
            tags.append("open-world")

        schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), Mapping) else {}
        props = schema.get("properties") if isinstance(schema.get("properties"), Mapping) else {}
        req_fields = list(schema.get("required") or [])
        sample_args: dict[str, Any] = {}
        for pk, pv in props.items():
            if len(tags) < 14:
                tags.append(_slugify_kebab(str(pk)))
            if pk in req_fields or len(sample_args) < 3:
                sample_args[str(pk)] = _sample_value_for_schema(str(pk), pv if isinstance(pv, Mapping) else {})

        dedup_tags = list(dict.fromkeys(t for t in tags if t))
        example_invocation = jcs_canonicalize({"mcp_tool": raw_name, "arguments": sample_args})

        skills.append(
            {
                "id": skill_id,
                "name": display_name,
                "description": desc,
                "tags": dedup_tags,
                "examples": [
                    f"Call MCP tool `{raw_name}`: {desc[:120]}",
                    example_invocation,
                ],
                "inputModes": list(in_modes),
                "outputModes": list(out_modes),
            }
        )
        mapping_table.append({"mcp_tool_name": raw_name, "a2a_skill_id": skill_id})

    return {
        "converted_count": len(skills),
        "skills": skills,
        "mapping": mapping_table,
    }


def a2a_skills_to_mcp_tools(
    agent_card_input: str | Mapping[str, Any],
    *,
    tool_prefix: str = "",
) -> dict[str, Any]:
    """Reverse bridge: convert an A2A `AgentCard`'s `skills[]` + `supportedInterfaces` into MCP `Tool[]`."""
    card: Any = json.loads(agent_card_input) if isinstance(agent_card_input, str) else agent_card_input
    if not isinstance(card, Mapping):
        raise ValueError("`agent_card_json` must be an A2A AgentCard object or JSON string")

    norm = normalize_agent_card_bidirectional(card)
    v1_card = norm["normalized_v1_card"]
    ifaces = v1_card.get("supportedInterfaces", [])
    primary_iface = ifaces[0] if ifaces else {"url": "", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}

    raw_skills = v1_card.get("skills")
    if not isinstance(raw_skills, list) or not raw_skills:
        raise ValueError("AgentCard contains zero `skills[]` to convert into MCP tools")

    clean_prefix = re.sub(r"[^a-zA-Z0-9_]", "_", tool_prefix.strip()).strip("_")
    mcp_tools: list[dict[str, Any]] = []
    gateway_routes: list[dict[str, Any]] = []

    for idx, sk in enumerate(raw_skills):
        if not isinstance(sk, Mapping):
            continue
        sk_id = str(sk.get("id") or f"skill_{idx + 1}").strip()
        sk_name = str(sk.get("name") or sk_id).strip()
        sk_desc = str(sk.get("description") or f"Invoke remote A2A skill `{sk_id}`").strip()
        sk_tags = [str(t).lower() for t in (sk.get("tags") or []) if str(t).strip()]

        # Recover original mcp-tool name if round-tripping from `mcp_tools_to_a2a_skills`
        recovered_name = ""
        for tag in sk_tags:
            if tag.startswith("mcp-tool:"):
                recovered_name = re.sub(r"[^a-zA-Z0-9_-]", "_", tag.split(":", 1)[1])
                break
        base_tool_name = recovered_name or re.sub(r"[^a-zA-Z0-9_]", "_", sk_id).strip("_") or f"a2a_skill_{idx + 1}"
        mcp_name = f"{clean_prefix}_{base_tool_name}" if clean_prefix else base_tool_name

        # Inspect JSON examples to infer structured `data_payload` properties when available
        inferred_data_props: dict[str, Any] = {}
        examples = sk.get("examples") if isinstance(sk.get("examples"), list) else []
        for ex in examples:
            if isinstance(ex, str) and ex.strip().startswith("{"):
                try:
                    ex_obj = json.loads(ex)
                    if isinstance(ex_obj, Mapping):
                        target_map = ex_obj.get("arguments") if isinstance(ex_obj.get("arguments"), Mapping) else ex_obj
                        for ek, ev in target_map.items():
                            if isinstance(ev, bool):
                                jt = "boolean"
                            elif isinstance(ev, int):
                                jt = "integer"
                            elif isinstance(ev, float):
                                jt = "number"
                            elif isinstance(ev, list):
                                jt = "array"
                            elif isinstance(ev, Mapping):
                                jt = "object"
                            else:
                                jt = "string"
                            inferred_data_props[str(ek)] = {"type": jt}
                        break
                except ValueError:
                    pass

        data_schema: dict[str, Any] = {"type": "object", "description": f"Structured JSON Part payload for skill `{sk_id}`."}
        if inferred_data_props:
            data_schema["properties"] = inferred_data_props

        read_only = "read-only" in sk_tags or ("destructive" not in sk_tags and any(w in sk_tags for w in ("audit", "inspect", "search", "benchmark", "verify", "check")))
        destructive = "destructive" in sk_tags

        tool_def = {
            "name": mcp_name[:64],
            "description": f"[A2A Skill `{sk_id}` @ {v1_card['name']}] {sk_desc}"[:1024],
            "annotations": {
                "title": sk_name[:100],
                "readOnlyHint": read_only,
                "destructiveHint": destructive,
                "idempotentHint": "idempotent" in sk_tags,
                "openWorldHint": True,
            },
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "message_text": {
                        "type": "string",
                        "description": f"Natural-language or task prompt sent as an A2A v1.0.1 TextPart to `{sk_id}`.",
                    },
                    "data_payload": data_schema,
                    "context_id": {
                        "type": "string",
                        "description": "Optional multi-turn A2A `contextId`.",
                    },
                    "task_id": {
                        "type": "string",
                        "description": "Optional existing A2A `taskId` to continue.",
                    },
                },
            },
        }
        mcp_tools.append(tool_def)
        gateway_routes.append(
            {
                "mcp_tool_name": tool_def["name"],
                "a2a_skill_id": sk_id,
                "endpoint_url": primary_iface.get("url", ""),
                "protocol_binding": primary_iface.get("protocolBinding", "JSONRPC"),
                "protocol_version": primary_iface.get("protocolVersion", "1.0"),
                "jrpc_method": "SendMessage",
            }
        )

    return {
        "agent_name": v1_card["name"],
        "detected_card_format": norm["detected_format"],
        "converted_count": len(mcp_tools),
        "tools": mcp_tools,
        "gateway_routes": gateway_routes,
    }


# ─── 6. Tool 6: A2A v1.0.1 JSON-RPC 2.0 Envelope Builder & Validator ─────────

LEGACY_V03_TO_V1_METHODS: dict[str, str] = {
    "message/send": "SendMessage",
    "message/stream": "SendStreamingMessage",
    "tasks/get": "GetTask",
    "tasks/cancel": "CancelTask",
    "tasks/list": "ListTasks",
}

VALID_V1_METHODS: frozenset[str] = frozenset({"SendMessage", "GetTask", "CancelTask", "ListTasks"})

LEGACY_V03_TO_V1_ROLES: dict[str, str] = {
    "user": "ROLE_USER",
    "agent": "ROLE_AGENT",
}

VALID_V1_ROLES: frozenset[str] = frozenset({"ROLE_USER", "ROLE_AGENT"})

LEGACY_V03_TO_V1_STATES: dict[str, str] = {
    "submitted": "TASK_STATE_SUBMITTED",
    "working": "TASK_STATE_WORKING",
    "completed": "TASK_STATE_COMPLETED",
    "failed": "TASK_STATE_FAILED",
    "canceled": "TASK_STATE_CANCELED",
    "cancelled": "TASK_STATE_CANCELED",
    "input-required": "TASK_STATE_INPUT_REQUIRED",
    "input_required": "TASK_STATE_INPUT_REQUIRED",
    "rejected": "TASK_STATE_REJECTED",
    "auth-required": "TASK_STATE_AUTH_REQUIRED",
    "auth_required": "TASK_STATE_AUTH_REQUIRED",
}

VALID_V1_STATES: frozenset[str] = frozenset(LEGACY_V03_TO_V1_STATES.values())


def build_a2a_jsonrpc_envelope(
    *,
    method: str,
    message_text: str = "",
    data_part: Mapping[str, Any] | None = None,
    role: str = "ROLE_USER",
    task_id: str = "",
    context_id: str = "",
    status_filter: str = "",
    request_id: str = "",
    strict_reject_v03: bool = False,
    dry_run: bool = True,
    endpoint_url: str = "",
    transport_fn: HttpTransportFn | None = None,
    resolver: Callable[..., list[Any]] | None = None,
) -> dict[str, Any]:
    """Build & validate an A2A `v1.0.1` JSON-RPC 2.0 request envelope, catching `v0.3 -> v1.0.1` breaks."""
    raw_method = method.strip()
    warnings: list[dict[str, str]] = []

    if raw_method in LEGACY_V03_TO_V1_METHODS:
        mapped_m = LEGACY_V03_TO_V1_METHODS[raw_method]
        warnings.append(
            {
                "code": "A2A-BREAK-METHOD-NAME",
                "legacy_v03": raw_method,
                "v1_0_1": mapped_m,
                "detail": f"A2A v0.3 slash method `{raw_method}` was replaced by PascalCase `{mapped_m}` in A2A v1.0.1.",
            }
        )
        canonical_method = mapped_m
    else:
        canonical_method = raw_method

    if canonical_method not in VALID_V1_METHODS:
        raise ValueError(
            f"Unsupported A2A v1.0.1 JSON-RPC method {raw_method!r}; expected one of {sorted(VALID_V1_METHODS)}"
        )

    raw_role = role.strip() or "ROLE_USER"
    if raw_role.lower() in LEGACY_V03_TO_V1_ROLES:
        mapped_r = LEGACY_V03_TO_V1_ROLES[raw_role.lower()]
        warnings.append(
            {
                "code": "A2A-BREAK-ROLE-ENUM",
                "legacy_v03": raw_role,
                "v1_0_1": mapped_r,
                "detail": f"A2A v0.3 lowercase role `{raw_role}` was replaced by ProtoJSON enum `{mapped_r}` in A2A v1.0.1.",
            }
        )
        canonical_role = mapped_r
    else:
        canonical_role = raw_role
    if canonical_role not in VALID_V1_ROLES:
        raise ValueError(f"Invalid A2A v1.0.1 role {raw_role!r}; expected ROLE_USER or ROLE_AGENT")

    canonical_status = ""
    if status_filter.strip():
        raw_st = status_filter.strip()
        if raw_st.lower() in LEGACY_V03_TO_V1_STATES:
            mapped_st = LEGACY_V03_TO_V1_STATES[raw_st.lower()]
            warnings.append(
                {
                    "code": "A2A-BREAK-TASK-STATE-ENUM",
                    "legacy_v03": raw_st,
                    "v1_0_1": mapped_st,
                    "detail": f"A2A v0.3 lowercase task state `{raw_st}` was replaced by `{mapped_st}` in A2A v1.0.1.",
                }
            )
            canonical_status = mapped_st
        elif raw_st in VALID_V1_STATES:
            canonical_status = raw_st
        else:
            raise ValueError(f"Invalid A2A v1.0.1 task state {raw_st!r}; expected one of {sorted(VALID_V1_STATES)}")

    eff_req_id = request_id.strip() or f"req-{uuid.uuid4().hex[:12]}"
    params: dict[str, Any] = {}

    if canonical_method == "SendMessage":
        parts: list[dict[str, Any]] = []
        if message_text.strip():
            parts.append({"text": message_text.strip()})
        if data_part is not None:
            if not isinstance(data_part, Mapping):
                raise ValueError("`data_part` must be a JSON object")
            parts.append({"data": dict(data_part), "mediaType": "application/json"})
        if not parts:
            raise ValueError("`SendMessage` requires at least `message_text` or `data_part`")

        msg_obj: dict[str, Any] = {
            "messageId": f"msg-{uuid.uuid4().hex[:12]}",
            "role": canonical_role,
            "parts": parts,
        }
        if context_id.strip():
            msg_obj["contextId"] = context_id.strip()
        if task_id.strip():
            msg_obj["taskId"] = task_id.strip()
        params["message"] = msg_obj

    elif canonical_method in ("GetTask", "CancelTask"):
        if not task_id.strip():
            raise ValueError(f"`{canonical_method}` requires a non-empty `task_id`")
        params["id"] = task_id.strip()

    elif canonical_method == "ListTasks":
        if context_id.strip():
            params["contextId"] = context_id.strip()
        if canonical_status:
            params["status"] = canonical_status

    envelope = {
        "jsonrpc": "2.0",
        "id": eff_req_id,
        "method": canonical_method,
        "params": params,
    }

    strict_valid = not (strict_reject_v03 and len(warnings) > 0)
    result: dict[str, Any] = {
        "valid_v1_0_1": strict_valid,
        "canonical_method": canonical_method,
        "breaking_change_warnings": warnings,
        "envelope": envelope,
        "dry_run": bool(dry_run),
    }

    if not dry_run:
        if not endpoint_url.strip():
            raise ValueError("`endpoint_url` (public HTTPS) is required when `dry_run=False`")
        eff_transport = transport_fn or (
            lambda m, u, **kw: ssrf_safe_https_request(m, u, resolver=resolver, **kw)
        )
        body_bytes = json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        t0 = time.monotonic()
        st, resp_raw, resp_hdrs = eff_transport(
            "POST",
            endpoint_url.strip(),
            headers={"Content-Type": "application/json"},
            body=body_bytes,
            timeout=6.0,
            max_response_bytes=65536,
        )
        latency_ms = round((time.monotonic() - t0) * 1000, 1)
        decoded = resp_raw.decode("utf-8", errors="replace")
        parsed_resp: Any
        try:
            parsed_resp = json.loads(decoded)
        except ValueError:
            parsed_resp = {"raw_text_preview": decoded[:1024]}
        result["live_probe"] = {
            "endpoint_url": endpoint_url.strip(),
            "http_status": st,
            "latency_ms": latency_ms,
            "truncated_at_65536_bytes": resp_hdrs.get("x-truncated") == "true",
            "response": parsed_resp,
        }

    return result
