#!/usr/bin/env python3
"""KT external prober — runs on GitHub Actions, never on Omar's Muse VM.

Fetches public proxy aggregator lists, parses vless/vmess/trojan URIs,
probes each candidate with a real Xray data-plane test (an HTTP
generate_204 request that must traverse the node and come back 204),
ranks the survivors by measured data latency, and writes:

The ⚡ (address-changeable) mark is earned only by a second data-plane
test: every usable TLS+CDN-transport node is a swap candidate
(Cloudflare-fronted groups probed first) and is re-probed with its
address replaced by a Cloudflare edge IP while SNI/Host/path/
credentials stay pinned; ⚡ survives only where the swapped config
still returns 204 — the same test the app runs live. Selection gives
zap_class half the probe budget (CF-fronted first, reality capped),
and rescue passes probe deeper zap slices while usable TLS+CDN
candidates -- and, after the swap proof, proven ⚡ entries -- stay
under their floors, so ⚡ cannot starve on stale public lists or on
a candidate count that never converts into proven swaps.

  subscription.txt  Base64 body of latency-sorted, renamed URIs
                    (importable directly by PhantomTunnel)
  results.json      cycle details (counts, per-node latency, timestamp)

Direct TCP is used throughout: GitHub runners have ordinary internet
access, so every port and transport is probeable here — unlike the
Muse sandbox, where per-destination approval prompts make local
probing impossible without bothering the user.

Standard library only. No ss (out of scope by Omar's decision).
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

VERSION = "1.4.2"
ACTIVE_SCHEMES = ("vless", "vmess", "trojan")
TEST_HOST = "cp.cloudflare.com"
TEST_PORT = 80
TEST_PATH = "/generate_204"


# --------------------------------------------------------------------------- parsing


def b64decode_any(s: str) -> bytes:
    s = urllib.parse.unquote(s).replace("-", "+").replace("_", "/").strip()
    return base64.b64decode(s + "=" * (-len(s) % 4))


def fingerprint(uri: str) -> str:
    return hashlib.sha256(uri.strip().encode()).hexdigest()[:16]


def _qs(body: str) -> Dict[str, str]:
    q = body.split("?", 1)[1] if "?" in body else ""
    q = q.split("#")[0]
    return {k: v[0] for k, v in urllib.parse.parse_qs(q).items()}


def parse_uri(uri: str) -> Optional[dict]:
    """Parse a vless/vmess/trojan URI into everything the Xray outbound
    builder needs. Returns None for anything else (ss included)."""
    uri = uri.strip()
    if not uri or "://" not in uri:
        return None
    scheme = uri.split("://", 1)[0].lower()
    if scheme not in ACTIVE_SCHEMES:
        return None
    body = uri.split("://", 1)[1].split("#")[0]
    remark = uri.split("#", 1)[1] if "#" in uri else ""
    try:
        node: dict = {"scheme": scheme, "uri": uri,
                      "remark": urllib.parse.unquote(remark)}
        if scheme == "vmess":
            j = json.loads(b64decode_any(body))
            node["host"] = str(j["add"]).strip().strip("[]")
            node["port"] = int(j["port"])
            node["uuid"] = str(j.get("id", ""))
            node["alter_id"] = int(j.get("aid", 0) or 0)
            node["net"] = str(j.get("net", "tcp"))
            node["tls"] = str(j.get("tls", ""))
            node["sni"] = str(j.get("sni", "") or j.get("host", ""))
            node["ws_host"] = str(j.get("host", ""))
            node["path"] = str(j.get("path", "/"))
            node["scy"] = str(j.get("scy") or "auto")
        else:  # vless / trojan
            if "@" not in body:
                return None
            userinfo, rest = body.rsplit("@", 1)
            hostpart = rest.split("/")[0].split("?")[0]
            host, port = hostpart.rsplit(":", 1)
            node["host"] = host.strip().strip("[]")
            node["port"] = int(str(port).strip())
            params = _qs(body)
            node["params"] = params
            if scheme == "vless":
                node["uuid"] = urllib.parse.unquote(userinfo)
                node["flow"] = params.get("flow", "")
            else:
                node["password"] = urllib.parse.unquote(userinfo)
        if not node["host"] or not (0 < node["port"] < 65536):
            return None
        return node
    except (ValueError, KeyError, TypeError):
        return None


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _tls_server_name(node: dict) -> str:
    """Effective TLS server name, mirroring real clients: explicit SNI,
    else the WS/HTTP Host, else a domain address."""
    if node.get("scheme") == "vmess":
        sni = node.get("sni") or ""
        host_hdr = node.get("ws_host") or ""
    else:
        params = node.get("params") or {}
        sni = params.get("sni") or ""
        host_hdr = params.get("host") or ""
    server_name = sni or host_hdr
    if not server_name and not _is_ip_literal(node.get("host", "")):
        server_name = node.get("host", "")
    return server_name


def _wants_insecure(node: dict) -> bool:
    params = node.get("params") or {}
    return params.get("allowInsecure") in ("1", "true") or \
        params.get("insecure") in ("1", "true")


def node_net(node: dict) -> str:
    if node.get("scheme") == "vmess":
        return node.get("net", "tcp")
    return (node.get("params") or {}).get("type", "tcp")


def node_security(node: dict) -> str:
    if node.get("scheme") == "vmess":
        return "tls" if node.get("tls") == "tls" else "none"
    return (node.get("params") or {}).get(
        "security", "tls" if node.get("scheme") == "trojan" else "none")


# Cloudflare published ranges: a TLS node on a CDN-style transport whose
# front host or address resolves into these ranges is a CANDIDATE for
# address swapping. Candidacy alone no longer earns the ⚡ mark: the app
# runs its own live address-swap test and rejects candidates whose swap
# does not actually carry data (Omar's screenshots 2026-12-19: our ⚡70
# vs the app's 42 passing, vmess 29→4, trojan →0). ⚡ now requires a
# data-proven swap: the same config with its address replaced by a
# Cloudflare edge IP (SNI/Host/path/credentials pinned) must still
# return 204 through Xray. See prove_zap().
_CF_NETWORKS = [ipaddress.ip_network(c) for c in (
    "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "104.16.0.0/13",
    "104.24.0.0/14", "108.162.192.0/18", "131.0.72.0/22", "141.101.64.0/18",
    "162.158.0.0/15", "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
    "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)]
_CDN_TRANSPORTS = {"ws", "xhttp", "grpc", "httpupgrade", "h2", "http"}
_resolve_cache: dict = {}


def _resolve_ips(host: str) -> List[str]:
    host = host.strip("[]")
    if host in _resolve_cache:
        return _resolve_cache[host]
    ips: List[str] = []
    if _is_ip_literal(host):
        ips = [host]
    else:
        try:
            for info in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP):
                ips.append(info[4][0])
        except (socket.gaierror, UnicodeError, ValueError):
            ips = []
    _resolve_cache[host] = ips
    return ips


def _front_hosts(node: dict) -> List[str]:
    """Hosts whose Cloudflare-fronting makes the address swappable: the
    dial address itself, plus the front host Cloudflare routes by (the
    WS/HTTP Host header, else the TLS SNI). The primary publisher checks
    the front host first; checking only the address misses nodes whose
    address is a clean-IP domain while the Host is CF-fronted."""
    hosts: List[str] = []
    def add(h: str) -> None:
        h = (h or "").strip().strip("[]")
        if h and h not in hosts:
            hosts.append(h)
    if node.get("scheme") == "vmess":
        add(node.get("ws_host", ""))
        add(node.get("sni", ""))
    else:
        params = node.get("params") or {}
        add(params.get("host", ""))
        add(params.get("sni", ""))
    add(node.get("host", ""))
    return hosts


def is_swap_candidate(node: dict) -> bool:
    """Swap candidacy: TLS + CDN-style transport. Every usable node in
    this class is swap-probed (CF-fronted groups first); the swap probe
    itself is the proof, so a DNS pre-filter must never zero the
    candidate set (2026-12-19: usable tls+CDN was 0 after a single
    probe pass and candidacy never got a chance to matter)."""
    return node_security(node) == "tls" and node_net(node) in _CDN_TRANSPORTS


def address_changeable(node: dict, resolve=None) -> bool:
    """CF-fronted check (probe ORDERING, not candidacy): TLS + CDN-style
    transport + front host or address resolving into Cloudflare ranges.
    CF-fronted candidates are swap-probed first and selected first;
    candidacy itself is is_swap_candidate()."""
    if node_security(node) != "tls":
        return False
    if node_net(node) not in _CDN_TRANSPORTS:
        return False
    resolver = resolve or _resolve_ips
    for host in _front_hosts(node):
        for raw in resolver(host):
            try:
                ip = ipaddress.ip_address(raw)
            except ValueError:
                continue
            if any(ip in net for net in _CF_NETWORKS):
                return True
    return False


def swap_identity(node: dict) -> Tuple:
    """Everything about a node EXCEPT its dial address. Two entries with
    the same swap identity produce the identical Xray config once their
    address is replaced by the same Cloudflare IP, so one swap proof
    covers the whole group — and nothing outside it."""
    params = node.get("params") or {}
    return (node.get("scheme"),
            node.get("uuid") or node.get("password") or "",
            node.get("port"),
            node_net(node),
            node_security(node),
            _tls_server_name(node),
            params.get("host", "") or node.get("ws_host", ""),
            params.get("path", "") or node.get("path", ""),
            params.get("serviceName", ""),
            params.get("flow", ""),
            params.get("pbk", ""),
            params.get("sid", ""),
            node.get("alter_id"),
            node.get("scy"))


def mark_cdn(usable: List[dict], resolve=None) -> List[bool]:
    """Per-entry CF-FRONTED flags: an entry is CF-fronted when any
    member of its swap-identity group is CF-fronted (address_changeable).
    This orders swap probing (CF-fronted groups first); candidacy is
    is_swap_candidate() and the ⚡ mark is the swap proof itself."""
    indiv = [address_changeable(u["node"], resolve=resolve) for u in usable]
    cand_groups = {swap_identity(u["node"]) for u, f in zip(usable, indiv) if f}
    return [swap_identity(u["node"]) in cand_groups for u in usable]


# Well-known Cloudflare anycast edge IPs (inside _CF_NETWORKS) used as
# swap targets — the same set the local variant probe uses, so both
# publishers prove the same thing.
SWAP_IPS = ("104.16.132.229", "104.20.41.120", "172.66.40.1", "162.159.140.10")
MAX_SWAP_ATTEMPTS = 3


def swapped_node(node: dict, swap_ip: str) -> dict:
    """Copy of `node` with ONLY the dial address replaced by `swap_ip`.
    SNI/Host/path/credentials/port stay pinned: when the original relied
    on its domain address as the TLS server name, that name is written
    explicitly so the swapped config's TLS behavior is unchanged."""
    out = dict(node)
    out["host"] = swap_ip
    server_name = _tls_server_name(node)
    if node.get("scheme") == "vmess":
        if not out.get("sni") and server_name:
            out["sni"] = server_name
    else:
        params = dict(node.get("params") or {})
        if not params.get("sni") and server_name:
            params["sni"] = server_name
        out["params"] = params
    return out


def swap_probe_group(rep: dict, xray_bin: str, timeout: float,
                     deadline_ts: float, probe_fn=None):
    """Try to prove one representative node address-changeable: probe
    its swapped copies (up to MAX_SWAP_ATTEMPTS distinct CF IPs, never
    its own current address) IN PARALLEL until one returns usable.
    Parallel attempts cut worst-case group time from 3 sequential
    timeouts to one, which is what lets the swap reserve shrink and
    the probe phase grow. Returns (proven, swap_ip, latency_ms) --
    latency of the proving swap probe, the strength measure for
    ranking ⚡ entries. probe_fn(swapped_node, swap_ip) -> result
    dict is injectable for tests."""
    ips = [ip for ip in SWAP_IPS
           if ip != rep.get("host", "").strip("[]")][:MAX_SWAP_ATTEMPTS]
    if not ips or time.time() > deadline_ts:
        return False, None, None, []

    def attempt(ip):
        cand = swapped_node(rep, ip)
        if probe_fn is not None:
            return ip, probe_fn(cand, ip)
        return ip, probe_node(cand, xray_bin, timeout, deadline_ts)

    proven_ips = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(ips)) as pool:
        for ip, res in pool.map(attempt, ips):
            if res.get("verdict") == "usable":
                proven_ips.append((ip, res.get("latency_ms")))
    if proven_ips:
        proven_ips.sort(key=lambda x: (x[1] is None, x[1] or 0))
        return True, proven_ips[0][0], proven_ips[0][1], proven_ips
    return False, None, None, []


def prove_zap(usable: List[dict], xray_bin: Optional[str] = None,
              timeout: float = 15.0, deadline_ts: Optional[float] = None,
              resolve=None, probe_fn=None,
              concurrency: int = 1) -> Tuple[List[bool], List[dict], dict]:
    """Final ⚡ flags by data-proven address swap.

    Every usable TLS+CDN-transport group (is_swap_candidate) gets one
    representative swap-probed, CF-fronted groups first; a group keeps
    ⚡ only when the swapped config returns 204. Entries that fail (or
    are never probed before the deadline) stay published unmarked —
    their normal probe already proved them usable. Returns
    (flags, per-entry swap info, meta counts)."""
    candidates = [is_swap_candidate(u["node"]) for u in usable]
    cf_fronted = mark_cdn(usable, resolve=resolve)
    groups: Dict[Tuple, List[int]] = {}
    for i, u in enumerate(usable):
        groups.setdefault(swap_identity(u["node"]), []).append(i)
    cand_groups = {g for g, idxs in groups.items()
                   if any(candidates[i] for i in idxs)}
    # CF-fronted groups first: likeliest to prove, so a tight swap
    # budget is spent where ⚡ can actually be earned.
    ordered_groups = sorted(
        cand_groups,
        key=lambda g: (0 if any(cf_fronted[i] for i in groups[g]) else 1,
                       str(g)))
    if deadline_ts is None:
        deadline_ts = time.time() + 300.0
    can_probe = probe_fn is not None or bool(xray_bin)

    def run_group(g: Tuple) -> Tuple[Tuple, bool, Optional[str], bool]:
        idxs = groups[g]
        rep_i = next((i for i in idxs if candidates[i]), idxs[0])
        if not can_probe or time.time() > deadline_ts:
            return g, False, None, True
        proven, ip, lat, proven_ips = swap_probe_group(
            usable[rep_i]["node"], xray_bin or "", timeout, deadline_ts,
            probe_fn=probe_fn)
        return g, proven, (ip, lat, proven_ips), False

    proven_groups: Dict[Tuple, Tuple] = {}
    skipped = 0
    probed_groups = 0
    if concurrency and concurrency > 1 and len(cand_groups) > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            for g, proven, ip, was_skipped in pool.map(run_group, ordered_groups):
                if was_skipped:
                    skipped += 1
                else:
                    probed_groups += 1
                    if proven:
                        proven_groups[g] = ip
    else:
        for g in ordered_groups:
            g, proven, ip, was_skipped = run_group(g)
            if was_skipped:
                skipped += 1
            else:
                probed_groups += 1
                if proven:
                    proven_groups[g] = ip
    flags: List[bool] = []
    infos: List[dict] = []
    for i, u in enumerate(usable):
        g = swap_identity(u["node"])
        proven = g in proven_groups
        swap_ip, swap_lat, swap_ips = proven_groups.get(g, (None, None, []))
        flags.append(proven)
        infos.append({"zap_candidate": bool(candidates[i]),
                      "cf_fronted": bool(cf_fronted[i]),
                      "swap_proven": proven,
                      "swap_ip": swap_ip,
                      "swap_latency_ms": swap_lat,
                      "swap_ips": swap_ips})
    tls_cdn_usable = sum(1 for c in candidates if c)
    if proven_groups:
        zero_reason = None
    elif tls_cdn_usable == 0:
        zero_reason = "no_tls_cdn_usable"
    elif probed_groups == 0:
        zero_reason = "swap_budget_exhausted"
    else:
        zero_reason = "all_swap_probes_failed"
    meta = {"zap_candidates": tls_cdn_usable,
            "zap_candidate_groups": len(cand_groups),
            "cf_fronted_candidates": sum(1 for c in cf_fronted if c),
            "swap_probed_groups": probed_groups,
            "swap_proven": sum(1 for f in flags if f),
            "swap_proven_groups": len(proven_groups),
            "swap_skipped_deadline": skipped,
            "zap_zero_reason": zero_reason}
    return flags, infos, meta


def _stream_settings(node: dict, cert_pin: str = "") -> dict:
    """Build Xray streamSettings from parsed transport/security fields.

    cert_pin is a SHA-256 certificate fingerprint (hex) for nodes whose
    URI asks to skip verification (allowInsecure=1): Xray 26 removed
    allowInsecure, so the observed certificate is pinned instead
    (pinnedPeerCertSha256 + verifyPeerCertByName)."""
    scheme = node["scheme"]
    if scheme == "vmess":
        net = node.get("net", "tcp")
        security = "tls" if node.get("tls") == "tls" else "none"
        params: Dict[str, str] = {}
    else:
        params = node.get("params", {})
        net = params.get("type", "tcp")
        security = params.get("security", "tls" if scheme == "trojan" else "none")
    ss: dict = {"network": net, "security": security}
    sni = (params.get("sni") or node.get("sni") or "") if scheme != "vmess" else node.get("sni", "")
    host_hdr = params.get("host", "") if scheme != "vmess" else node.get("ws_host", "")
    path = params.get("path", "/") if scheme != "vmess" else node.get("path", "/")
    if security == "tls":
        tls: dict = {}
        server_name = _tls_server_name(node)
        if server_name:
            tls["serverName"] = server_name
        if cert_pin:
            tls["pinnedPeerCertSha256"] = cert_pin
            if server_name:
                tls["verifyPeerCertByName"] = server_name
        fp = params.get("fp", "")
        if fp:
            tls["fingerprint"] = fp
        alpn = params.get("alpn", "")
        if alpn:
            alpn_list = [a for a in alpn.split(",") if a]
            # WS/HTTPUpgrade need HTTP/1.1; an h2-only ALPN breaks the upgrade.
            if net in ("ws", "httpupgrade") and "http/1.1" not in alpn_list:
                alpn_list.append("http/1.1")
            tls["alpn"] = alpn_list
        ss["tlsSettings"] = tls
    elif security == "reality":
        reality: dict = {}
        if sni:
            reality["serverName"] = sni
        if params.get("fp"):
            reality["fingerprint"] = params["fp"]
        if params.get("pbk"):
            reality["publicKey"] = params["pbk"]
        if params.get("sid"):
            reality["shortId"] = params["sid"]
        if params.get("spx"):
            reality["spiderX"] = params["spx"]
        ss["realitySettings"] = reality
    if net == "ws":
        ws: dict = {"path": path or "/"}
        if host_hdr:
            ws["host"] = host_hdr
        ss["wsSettings"] = ws
    elif net == "grpc":
        # VMess carries the gRPC serviceName in its "path" field.
        service = params.get("serviceName", "")
        if scheme == "vmess" and not service:
            service = (path or "").lstrip("/")
        grpc: dict = {"serviceName": service}
        if params.get("authority"):
            grpc["authority"] = params["authority"]
        ss["grpcSettings"] = grpc
    elif net == "httpupgrade":
        hu: dict = {"path": path or "/"}
        if host_hdr:
            hu["host"] = host_hdr
        ss["httpupgradeSettings"] = hu
    elif net == "xhttp":
        xh: dict = {"path": path or "/"}
        if host_hdr:
            xh["host"] = host_hdr
        if params.get("mode"):
            xh["mode"] = params["mode"]
        ss["xhttpSettings"] = xh
    elif net == "tcp":
        if params.get("headerType") == "http":
            ss["tcpSettings"] = {"header": {"type": "http", "request": {
                "path": [path or "/"],
                "headers": {"Host": [host_hdr]} if host_hdr else {}}}}
    return ss


def build_outbound(node: dict, cert_pin: str = "") -> dict:
    """Full direct Xray outbound for one parsed node (no proxy chaining —
    the runner dials the node itself)."""
    scheme = node["scheme"]
    host, port = node["host"], node["port"]
    # Flat outbound settings: Xray-core 26.12.22 (2026-12-22) refuses the
    # nested vnext/servers lists; flat form is accepted since 25.10.15.
    if scheme == "vless":
        settings = {"address": host, "port": port,
                    "id": node.get("uuid", ""),
                    "encryption": (node.get("params") or {}).get("encryption") or "none"}
        if node.get("flow"):
            settings["flow"] = node["flow"]
    elif scheme == "vmess":
        settings = {"address": host, "port": port,
                    "id": node.get("uuid", ""),
                    "alterId": node.get("alter_id", 0),
                    "security": node.get("scy", "auto")}
    elif scheme == "trojan":
        settings = {"address": host, "port": port,
                    "password": node.get("password", "")}
    else:
        raise ValueError("unsupported scheme: %s" % scheme)
    return {"tag": "proxy", "protocol": scheme, "settings": settings,
            "streamSettings": _stream_settings(node, cert_pin=cert_pin)}


def build_xray_config(node: dict, socks_port: int, cert_pin: str = "") -> dict:
    """One-node Xray config: local SOCKS in, the node outbound out.
    Direct dial only — there is deliberately no dialerProxy anywhere."""
    return {"log": {"loglevel": "warning"},
            "inbounds": [{"tag": "in", "port": socks_port, "listen": "127.0.0.1",
                          "protocol": "socks", "settings": {"udp": False}}],
            "outbounds": [build_outbound(node, cert_pin=cert_pin)]}


def extract_uris(text: str) -> List[str]:
    """Extract active-scheme URIs from plain text, mixed text, JSON, or a
    whole-body base64 subscription. Deduplicated, order preserved."""
    found: List[str] = []
    seen = set()

    def add(cand: str) -> None:
        cand = cand.strip().rstrip(").,;\"']")
        if cand and cand not in seen:
            seen.add(cand)
            found.append(cand)

    def scan(blob: str) -> None:
        for line in blob.splitlines():
            line = line.strip()
            if "://" not in line:
                continue
            if line.split("://", 1)[0].lower() in ACTIVE_SCHEMES:
                add(line)
            else:
                for m in re.finditer(r"((?:%s)://[^\s\"'<>\]]+)" % "|".join(ACTIVE_SCHEMES), line):
                    add(m.group(1))

    scan(text)
    if not found:
        compact = re.sub(r"\s+", "", text)
        if len(compact) >= 40 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
            try:
                decoded = b64decode_any(compact).decode("utf-8", "replace")
                if "://" in decoded:
                    scan(decoded)
            except Exception:
                pass
    return found


# --------------------------------------------------------------------------- candidates


def node_signature(node: dict) -> str:
    """Endpoint+credential identity for dedupe: the same server republished
    by five aggregators is probed once."""
    params = node.get("params") or {}
    parts = [node.get("scheme"), node.get("host"), str(node.get("port")),
             node.get("uuid") or node.get("password") or "",
             node_net(node), node_security(node),
             _tls_server_name(node),
             params.get("host", "") or node.get("ws_host", ""),
             params.get("path", "") or node.get("path", ""),
             params.get("serviceName", ""), params.get("pbk", ""),
             params.get("sid", ""), params.get("flow", "")]
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:20]


def probe_priority(node: dict, source_idx: int) -> Tuple[int, int, int, int]:
    port = node.get("port") or 0
    port_rank = 0 if port == 443 else (1 if port == 80 else 2)
    sec = node_security(node)
    sec_rank = 0 if sec == "reality" else (1 if sec == "tls" else 2)
    net_rank = {"ws": 0, "grpc": 1, "httpupgrade": 2, "xhttp": 3, "tcp": 4}.get(node_net(node), 5)
    return (port_rank, sec_rank, net_rank, source_idx)


def _host_spread(ordered: List[dict], cap: int) -> List[dict]:
    """Round-robin across hosts in priority order: no single host may
    fill the batch, so one dead CDN front cannot eat the cycle budget."""
    if cap <= 0:
        return []
    by_host: Dict[Tuple, List[dict]] = {}
    host_order: List[Tuple] = []
    for n in ordered:
        h = (n.get("_src", 0), n.get("host", ""))
        if h not in by_host:
            by_host[h] = []
            host_order.append(h)
        by_host[h].append(n)
    # Interleave sources: one giant aggregator must not own the head.
    src_order = []
    for src, _h in host_order:
        if src not in src_order:
            src_order.append(src)
    grouped = {src: [h for h in host_order if h[0] == src] for src in src_order}
    host_order = []
    depth_src = 0
    while len(host_order) < sum(len(v) for v in grouped.values()):
        progressed = False
        for src in src_order:
            if depth_src < len(grouped[src]):
                host_order.append(grouped[src][depth_src]); progressed = True
        if not progressed:
            break
        depth_src += 1
    picked: List[dict] = []
    depth = 0
    while len(picked) < cap:
        progressed = False
        for h in host_order:
            if depth < len(by_host[h]):
                picked.append(by_host[h][depth])
                progressed = True
                if len(picked) >= cap:
                    break
        if not progressed:
            break
        depth += 1
    return picked


def _bucket(node: dict) -> str:
    """Selection strata. Reality nodes outrank everything in raw
    priority and number in the thousands across thousands of hosts, so
    an unstratified host-spread fills the whole cap with reality and
    TLS/vmess candidates are never probed at all (2026-12-19 fallback
    runs: 1600/1600 reality selected, zero ⚡, zero vmess published).
    Quotas guarantee every class is probed every cycle."""
    sec = node_security(node)
    if sec == "tls" and node_net(node) in _CDN_TRANSPORTS:
        return "zap_class"          # ⚡-eligible: TLS + CDN transport
    if node.get("scheme") == "vmess":
        return "vmess"
    if sec == "reality":
        return "reality"
    return "rest"


# zap_class gets most of the probe budget (Omar 2026-12-23: the
# largest possible count of address-changeable ⚡ nodes is the
# primary objective, total usable secondary). Measured 2026-12-23
# publish: 87 usable / 22 ⚡; zap probed 1454 -> 26 usable tls+CDN
# -> 11 swap groups -> 9 proven groups / 22 ⚡ entries, so the ⚡
# bottleneck is usable zap candidates, not swap-proof yield
# (9/11 groups proved). Reality (54/320 usable that run) keeps a
# floor share but never crowds out ⚡ attempts.
_BUCKET_QUOTAS = (("zap_class", 0.65), ("vmess", 0.10),
                  ("reality", 0.15), ("rest", 0.10))
# Unused quota flows to zap_class first and reality last, so reality
# can never crowd out ⚡ candidates through the redistribution fill.
_FILL_ORDER = ("zap_class", "vmess", "rest", "reality")
# Bound selection-time CF resolution: check the head of the zap pool.
_ZAP_FRONT_CHECK_LIMIT = 4000
# Zap rescue: if a probe pass leaves fewer usable tls+CDN nodes than
# this, probe another slice of the zap pool (see main()).
ZAP_MIN_USABLE = 60
ZAP_RESCUE_CAP = 1200
ZAP_RESCUE_ROUNDS = 3
# 31 Dec defect: 168 zap candidates converted to only 51 swap-proven
# entries pre-purification, yet rescue ran 0 rounds because the floor
# above counts CANDIDATES, not proven ⚡ -- and the cycle ended at
# 267s of a 780s budget. The floor that matters is proven entries:
# after prove_zap, while proven stays under ZAP_MIN_PROVEN and the
# total budget still has room for a probe slice plus a final swap
# proof, rescue probes deeper slices and proves only the new entries.
ZAP_MIN_PROVEN = 60
# Seconds kept back from the overall deadline for the final swap
# proof + purification/Egypt/write when a post-proof rescue round
# probes its slice.
ZAP_RESCUE_FINAL_RESERVE_S = 150.0


def zap_rescue_needed(proven: int, now: float, overall_deadline_ts: float,
                      rounds_done: int,
                      reserve_s: float = ZAP_RESCUE_FINAL_RESERVE_S) -> bool:
    """Post-proof rescue trigger: proven ⚡ under the floor, rounds
    left, and enough total budget remains for one more probe slice
    plus the final swap proof reserve. Candidate count is NOT an
    input -- 168 candidates / 51 proven must fire (31 Dec defect)."""
    return (proven < ZAP_MIN_PROVEN
            and rounds_done < ZAP_RESCUE_ROUNDS
            and now < overall_deadline_ts - reserve_s)


def publishable_zap_count(usable, flags, swap_infos) -> int:
    """⚡ entries that will survive the 0.7s purification, i.e. the
    count Omar actually receives. 1 Jan defect: 60 swap-proven
    pre-purification met the rescue floor exactly, rescue ran 0
    rounds, and purification then published only 12 ⚡. The rescue
    floor must be measured on publishable ⚡, never on raw
    pre-purification proof. Since 2 Jan the published speed adds
    the Egypt TCP leg, so the rescue count reserves 150ms for it
    (fastest proven config <= 700-150, Kaser exempt); counting at
    the full 700 would re-create the 60->12 collapse at the Egypt
    gate instead of purification."""
    count = 0
    for i, entry in enumerate(usable):
        if i >= len(flags) or not flags[i]:
            continue
        if entry["node"].get("_kaser"):
            count += 1
            continue
        swap_lat = (swap_infos[i].get("swap_latency_ms")
                    if i < len(swap_infos) else None)
        lats = [x for x in (entry.get("latency_ms"), swap_lat)
                if x is not None]
        if lats and min(lats) <= MAX_PUBLISHED_LATENCY_MS - 150:
            count += 1
    return count


def first_swap_deadline(now: float, overall_deadline_ts: float,
                        reserve_s: float = ZAP_RESCUE_FINAL_RESERVE_S) -> float:
    """Deadline for the first prove_zap pass. When the remaining
    budget could still fund a post-proof rescue round, the first
    proof may not eat the whole remainder (that would re-create the
    31 Dec starvation with a different cause); it gets half of the
    non-reserve remainder, and any groups it skips are completed by
    the final pass. Tight budgets keep the full remainder."""
    remaining = overall_deadline_ts - now
    if remaining <= reserve_s + 120.0:
        return overall_deadline_ts
    return min(overall_deadline_ts,
               now + max(60.0, (remaining - reserve_s) / 2.0))


def merge_swap_proof(usable, flags, infos, new_entries, new_flags,
                     new_infos):
    """Merge a later swap proof into an earlier one, OR-ing proof by
    swap identity: a group proven in either pass marks every entry
    of that identity in both, and a group that failed once but proves
    on a rescue representative gains ⚡ everywhere. New entries whose
    signature already exists are not duplicated (their proof still
    counts). Returns (usable, flags, infos, added_count)."""
    proven_info: Dict[Tuple, dict] = {}
    for entries, fl, inf in ((usable, flags, infos),
                             (new_entries, new_flags, new_infos)):
        for entry, flag, info in zip(entries, fl, inf):
            if flag:
                proven_info.setdefault(
                    swap_identity(entry["node"]), info)
    merged = list(usable)
    have = {node_signature(u["node"]) for u in merged}
    added = 0
    for entry in new_entries:
        if node_signature(entry["node"]) not in have:
            merged.append(entry)
            have.add(node_signature(entry["node"]))
            added += 1
    out_flags: List[bool] = []
    out_infos: List[dict] = []
    # Infos for appended entries come from new_infos by signature;
    # existing entries keep their own info unless proof upgrades it.
    new_info_by_sig = {node_signature(e["node"]): i
                       for e, i in zip(new_entries, new_infos)}
    for idx, entry in enumerate(merged):
        if idx < len(infos):
            info = dict(infos[idx])
        else:
            info = dict(new_info_by_sig.get(
                node_signature(entry["node"]),
                {"zap_candidate": is_swap_candidate(entry["node"]),
                 "cf_fronted": False, "swap_proven": False,
                 "swap_ip": None, "swap_latency_ms": None,
                 "swap_ips": []}))
        proof = proven_info.get(swap_identity(entry["node"]))
        if proof is not None:
            info["swap_proven"] = True
            if not info.get("swap_ip"):
                info["swap_ip"] = proof.get("swap_ip")
                info["swap_latency_ms"] = proof.get("swap_latency_ms")
                info["swap_ips"] = proof.get("swap_ips") or []
            out_flags.append(True)
        else:
            info["swap_proven"] = False
            out_flags.append(False)
        out_infos.append(info)
    return merged, out_flags, out_infos, added


def refresh_swap_meta(meta: dict, usable, flags, infos) -> dict:
    """Recompute swap_meta counts from the merged usable/flags/infos
    after rescue rounds, preserving probed/skipped accumulators."""
    candidates = [u for u in usable if is_swap_candidate(u["node"])]
    proven = sum(1 for f in flags if f)
    meta = dict(meta)
    meta["zap_candidates"] = len(candidates)
    meta["zap_candidate_groups"] = len(
        {swap_identity(u["node"]) for u in candidates})
    meta["cf_fronted_candidates"] = sum(
        1 for i in infos if i.get("cf_fronted"))
    meta["swap_proven"] = proven
    meta["swap_proven_groups"] = len(
        {swap_identity(u["node"]) for u, f in zip(usable, flags) if f})
    if proven:
        meta["zap_zero_reason"] = None
    elif not candidates:
        meta["zap_zero_reason"] = "no_tls_cdn_usable"
    elif not meta.get("swap_probed_groups"):
        meta["zap_zero_reason"] = "swap_budget_exhausted"
    else:
        meta["zap_zero_reason"] = "all_swap_probes_failed"
    return meta


def _zap_ordered(zap_nodes: List[dict], resolve=None) -> List[dict]:
    """Zap-class nodes in probe order: CF-fronted first (likeliest to
    earn ⚡), priority order within each tier. Resolution is bounded
    to the pool head and parallelised: sequential DNS over the
    4000-node head ate probe-phase seconds in the rescue pass.
    Unchecked nodes keep priority order after the checked
    non-fronted tier."""
    head = zap_nodes[:_ZAP_FRONT_CHECK_LIMIT]
    hosts = []
    seen = set()
    for n in head:
        for h in _front_hosts(n):
            if h not in seen:
                seen.add(h)
                hosts.append(h)
    resolver = resolve or _resolve_ips
    resolved: Dict[str, List[str]] = {}
    if hosts:
        with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
            for h, ips in zip(hosts, pool.map(
                    lambda h: (h, resolver(h)), hosts)):
                resolved[h] = ips[1] if isinstance(ips, tuple) else ips
    lookup = lambda h: resolved.get(h, [])
    fronted: List[dict] = []
    plain: List[dict] = []
    for i, n in enumerate(zap_nodes):
        if i < _ZAP_FRONT_CHECK_LIMIT and address_changeable(n, resolve=lookup):
            fronted.append(n)
        else:
            plain.append(n)
    return fronted + plain


# Measured zap yield by scheme (2026-12-23 publish, 22 ⚡ proven):
# vmess 17, trojan 4, vless 1 -- yet plain priority order filled
# the whole 800-slot zap quota from source 0 as trojan/vless with
# ZERO vmess (local simulation on the live pool: zap pool vless
# 17050 / vmess 2481 / trojan 1305, selected zap trojan 610 +
# vless 190 + vmess 0); vmess zap nodes were only reached by the
# rescue slice, which produced 22 of the 26 usable tls+CDN nodes.
# Scheme-weighted interleave inside each CF tier fixes the mix
# without dropping any scheme entirely.
_ZAP_SCHEME_PATTERN = ("vmess", "vmess", "trojan", "vless")


def _zap_pick(ordered: List[dict], cap: int, fronted_count: int) -> List[dict]:
    """Pick up to cap zap nodes: CF-fronted tier first, scheme-
    weighted (vmess:trojan:vless = 2:1:1) host-spread inside each
    tier, leftovers fill in order."""
    if cap <= 0:
        return []
    tiers = [ordered[:fronted_count], ordered[fronted_count:]]
    picked: List[dict] = []
    picked_ids = set()
    for tier in tiers:
        if len(picked) >= cap:
            break
        queues: Dict[str, List[dict]] = {}
        for scheme in ("vmess", "trojan", "vless"):
            queues[scheme] = _host_spread(
                [n for n in tier if n.get("scheme") == scheme], len(tier))
        queues["other"] = _host_spread(
            [n for n in tier if n.get("scheme") not in queues], len(tier))
        idx = {k: 0 for k in queues}
        pattern = list(_ZAP_SCHEME_PATTERN) + ["other"]
        progressed = True
        while len(picked) < cap and progressed:
            progressed = False
            for scheme in pattern:
                q = queues[scheme]
                while idx[scheme] < len(q) and id(q[idx[scheme]]) in picked_ids:
                    idx[scheme] += 1
                if idx[scheme] < len(q) and len(picked) < cap:
                    n = q[idx[scheme]]
                    idx[scheme] += 1
                    picked.append(n)
                    picked_ids.add(id(n))
                    progressed = True
    if len(picked) < cap:
        for n in ordered:
            if len(picked) >= cap:
                break
            if id(n) not in picked_ids:
                picked.append(n)
                picked_ids.add(id(n))
    return picked[:cap]


def _zap_fronted_count(zap_nodes: List[dict], ordered: List[dict],
                       resolve=None) -> int:
    """How many head nodes _zap_ordered put in the CF-fronted tier.
    Recomputed from the ordered list boundary: fronted nodes are
    exactly those address_changeable within the checked head; the
    resolver cache makes this cheap after _zap_ordered ran."""
    count = 0
    head_ids = {id(n) for n in zap_nodes[:_ZAP_FRONT_CHECK_LIMIT]}
    for n in ordered:
        if id(n) in head_ids and address_changeable(n, resolve=resolve):
            count += 1
        else:
            break
    return count


TRIED_TTL_S = 172800       # c10: do not re-test a failed fresh node for 48h
RETEST_AFTER_S = 3600      # c10: kept nodes re-tested hourly (cycle is ~2h)
DROP_AFTER_FAILS = 2       # c10: consecutive failures before drop+ban
MAX_KEPT_PER_PROTOCOL = 300
CARRY_MAX_AGE_S = 21600    # carried kept node must have proved data <6h ago
# Omar purification (29 Dec): quantity only from proven working nodes;
# carried entries are the dilution risk, so they face explicit floors.
QUALITY_MIN_CARRIED_OK_RATE = 0.5   # applies once history n>=4
QUALITY_MAX_CARRIED_LATENCY_MS = 5000
QUALITY_ELITE_MIN_TESTS = 3
QUALITY_ELITE_MIN_OK_RATE = 0.8
QUALITY_ELITE_MAX_LATENCY_MS = 2500
QUALITY_PROVEN_MIN_TESTS = 2
QUALITY_PROVEN_MIN_OK_RATE = 2.0 / 3.0
QUALITY_FAST_MS = 1000
MAX_PUBLISHED_PER_PROTOCOL = 300    # quality-first cap; Kaser exempt
# Omar order (30 Dec): non-Kaser published speed in the name must be
# 0.0s..0.7s. Name latency is entry latency_ms (display_name), so
# anything above 700ms is not published. Kaser is exempt. ⚡ meaning
# is unchanged: data-proven address swap only.
MAX_PUBLISHED_LATENCY_MS = 700
# Omar order (30 Dec, sharpened 2 Jan): the search must be judged
# from Egypt. Candidate data-proof still runs on the GitHub runner
# (hosted runners are not in Egypt and Globalping cannot run Xray),
# so Egypt is a hard publication gate, not a label: EVERY non-Kaser
# finalist (⚡ and non-⚡) must have a real Egypt-probe TCP leg
# (Globalping, country EG) for a data-proven config, and its name /
# 0.7s purification speed is egypt_tcp_ms + that config's runner
# data RTT -- an ESTIMATE, labelled as such, never a direct Egypt
# through-node measurement. No Egypt leg = not published; there is
# no runner-latency fallback. Kaser endpoints are never sent to the
# third party and stay exempt (permanence rule). True Egypt-origin
# data-proof needs an Egypt self-hosted runner/egress.
EGYPT_MEASURE_CAP = 240          # unique endpoints; unauth limit 250/h/IP
EGYPT_MEASURE_CAP_AUTH = 480     # authenticated limit 500/h
EGYPT_MEASURE_DEADLINE_S = 180
GLOBALPING_API = "https://api.globalping.io/v1/measurements"

def display_latency_ms(entry: dict):
    """Latency printed in the name / used by the 0.7s purification:
    Egypt estimate when measured; else the FASTEST data-proven
    config for this entry. A ⚡ entry publishes its original address
    and can change address, so both its own original-address RTT and
    the group representative's swapped-address RTT are proven
    configs. Using only the representative swap RTT dropped whole
    proven groups (101 proven -> 27 published, 30 Dec) even when
    every member's published original config was fast; using only
    the original RTT caused the earlier 107->40 collapse when the
    swapped config was the fast one. Min of the two proven RTTs is
    the speed the user can actually get from this entry."""
    est = entry.get("egypt_est_ms")
    if est is not None:
        return est
    lats = [x for x in (entry.get("latency_ms"),
                        entry.get("swap_latency_ms")) if x is not None]
    return min(lats) if lats else None

def _globalping_egypt_tcp(host: str, port: int, timeout: float = 20.0):
    """One Egypt-probe TCP connect timing (ms) or None. HTTP HEAD
    measurement: timings.tcp is reported even when TLS/HTTP fails,
    which is exactly the user-side leg we need."""
    body = json.dumps({
        "type": "http", "target": host,
        "locations": [{"country": "EG"}], "limit": 1,
        "measurementOptions": {"port": int(port), "protocol": "HTTPS",
                               "request": {"method": "HEAD", "path": "/"}},
    }).encode()
    headers = {"Content-Type": "application/json",
               "User-Agent": "kt-probe/%s" % VERSION}
    token = os.environ.get("GLOBALPING_TOKEN", "").strip()
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(GLOBALPING_API, data=body, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        mid = json.loads(resp.read().decode()).get("id")
    if not mid:
        return None
    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(1.5)
        req = urllib.request.Request(GLOBALPING_API + "/" + mid,
                                     headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode())
        if data.get("status") == "finished":
            for r in data.get("results", []):
                if r.get("probe", {}).get("country") != "EG":
                    continue
                tcp = (r.get("result", {}).get("timings") or {}).get("tcp")
                return int(tcp) if tcp is not None else None
            return None
    return None

def egypt_measure_entries(usable, flags=None, swap_infos=None,
                          cap: int = None,
                          deadline_s: float = EGYPT_MEASURE_DEADLINE_S,
                          measure_fn=None) -> dict:
    """Egypt gate for EVERY non-Kaser finalist (2 Jan): attach
    egypt_tcp_ms/egypt_est_ms only from a real EG-probe TCP leg.
    ⚡ entries measure both data-proven configs (original address
    and swapped address) and keep the faster Egypt estimate;
    non-⚡ measure their original address. ⚡ endpoints are
    measured first under the provider cap, then fastest non-⚡.
    Kaser is never sent to the third party. Unmeasured entries
    keep no egypt_est_ms and purify(require_egypt=True) drops
    them -- no runner-latency fallback."""
    if cap is None:
        cap = (EGYPT_MEASURE_CAP_AUTH
               if os.environ.get("GLOBALPING_TOKEN", "").strip()
               else EGYPT_MEASURE_CAP)
    stats = {"provider": "globalping", "probe_country": "EG",
             "method": "egypt_gate_all_non_kaser_tcp_plus_runner_data_estimate",
             "measured": 0, "failed": 0, "skipped_cap": 0,
             "unique_endpoints": 0, "cap": cap,
             "zap_measured": 0, "non_zap_measured": 0,
             "kaser_exempt": 0}
    if os.environ.get("KT_EGYPT_MEASURE", "1") == "0":
        stats["disabled"] = True
        return stats
    measure_fn = measure_fn or _globalping_egypt_tcp
    # endpoint -> [(entry_index, base_latency_ms, kind)]
    endpoints = {}
    def order_key(i):
        zap = bool(flags[i]) if flags is not None and i < len(flags) else False
        return (0 if zap else 1, usable[i].get("latency_ms") or 10**9)
    for i in sorted(range(len(usable)), key=order_key):
        entry = usable[i]; node = entry["node"]
        entry.pop("egypt_est_ms", None); entry.pop("egypt_tcp_ms", None)
        if node.get("_kaser"):
            entry["latency_source"] = "runner_data_kaser_exempt"
            entry["egypt_measured"] = False
            stats["kaser_exempt"] += 1
            continue
        port = int(node.get("port") or 443)
        configs = []
        if entry.get("latency_ms") is not None and node.get("host"):
            configs.append((node["host"], port,
                            int(entry["latency_ms"]), "original"))
        info = swap_infos[i] if swap_infos and i < len(swap_infos) else {}
        zap = bool(flags[i]) if flags is not None and i < len(flags) else False
        if zap and info.get("swap_ip"):
            swap_lat = info.get("swap_latency_ms",
                                entry.get("swap_latency_ms"))
            if swap_lat is not None:
                configs.append((info["swap_ip"], port,
                                int(swap_lat), "swapped"))
        entry["_egypt_configs"] = configs
        for host, prt, base, kind in configs:
            endpoints.setdefault((host, prt), []).append((i, base, kind))
    stats["unique_endpoints"] = len(endpoints)
    keys = list(endpoints)[:cap]
    stats["skipped_cap"] = len(endpoints) - len(keys)
    results = {}
    started = time.time()
    def one(key):
        try:
            return key, measure_fn(key[0], key[1])
        except Exception:
            return key, None
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        futs = [pool.submit(one, k) for k in keys]
        for fut in concurrent.futures.as_completed(futs):
            if time.time() - started > deadline_s:
                break
            key, tcp = fut.result()
            results[key] = tcp
    for i, entry in enumerate(usable):
        if entry["node"].get("_kaser"):
            continue
        best = None
        for host, prt, base, kind in entry.pop("_egypt_configs", []):
            tcp = results.get((host, prt))
            if tcp is None:
                continue
            est = int(base) + int(tcp)
            if best is None or est < best[0]:
                best = (est, int(tcp), int(base), kind)
        zap = bool(flags[i]) if flags is not None and i < len(flags) else False
        if best is not None:
            entry["egypt_est_ms"] = best[0]
            entry["egypt_tcp_ms"] = best[1]
            entry["egypt_base_ms"] = best[2]
            entry["egypt_config"] = best[3]
            entry["egypt_measured"] = True
            entry["latency_source"] = "egypt_tcp+runner_data_estimate"
            stats["measured"] += 1
            stats["zap_measured" if zap else "non_zap_measured"] += 1
        else:
            entry["egypt_measured"] = False
            entry["latency_source"] = "egypt_unmeasured"
            stats["failed"] += 1
    return stats

def _state_rank(node: dict, state: Optional[dict]) -> int:
    if not state:
        return 1
    sig = node_signature(node)
    if sig in state.get("banned", {}): return 4
    if sig in state.get("kept", {}) or sig in state.get("usable_sigs", ()): return 0
    tried = state.get("tried", {})
    if sig in tried and time.time() - tried[sig] < TRIED_TTL_S: return 3
    if sig in state.get("failed_sigs", ()): return 2
    return 1

def _rotation_key(node: dict, seed: str) -> str:
    return hashlib.sha256((seed + "|" + node_signature(node)).encode()).hexdigest()

def load_probe_state(path: str) -> dict:
    """Persistent c10-style memory across Actions cycles (probe_state.json
    committed by the workflow): kept nodes with ok/n/cf/latency history,
    tried-failed timestamps (48h TTL), banned-after-2-fails, dead meta.
    v1 sig-only files migrate transparently."""
    base = {"usable_sigs": set(), "failed_sigs": set(), "cycle": 0,
            "kept": {}, "tried": {}, "banned": {}, "dead": {},
            "kaser_proven": {},
            "tests": 0, "ok_tests": 0}
    try:
        d = json.load(open(path, encoding="utf-8"))
    except Exception:
        return base
    base["cycle"] = d.get("cycle", 0)
    base["usable_sigs"] = set(d.get("usable_sigs", []))
    base["failed_sigs"] = set(d.get("failed_sigs", []))
    for k in ("kept", "tried", "banned", "dead", "kaser_proven"):
        if isinstance(d.get(k), dict): base[k] = d[k]
    base["tests"] = d.get("tests", 0); base["ok_tests"] = d.get("ok_tests", 0)
    return base

def save_probe_state(path: str, probed_sigs, usable_sigs, cycle: int,
                     state: Optional[dict] = None) -> None:
    now = int(time.time())
    st = state or {}
    tried = {k: v for k, v in (st.get("tried") or {}).items()
             if now - v < TRIED_TTL_S}
    failed = sorted(set(probed_sigs) - set(usable_sigs))[-20000:]
    data = {"v": 2, "cycle": cycle,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "usable_sigs": sorted(set(usable_sigs))[-5000:],
            "failed_sigs": failed,
            "kept": st.get("kept") or {},
            "kaser_proven": st.get("kaser_proven") or {},
            "tried": dict(sorted(tried.items(), key=lambda kv: kv[1])[-30000:]),
            "banned": dict(sorted((st.get("banned") or {}).items(),
                                  key=lambda kv: kv[1])[-30000:]),
            "dead": dict(sorted((st.get("dead") or {}).items(),
                                key=lambda kv: kv[1].get("t", 0))[-1000:]),
            "tests": st.get("tests", 0), "ok_tests": st.get("ok_tests", 0)}
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    os.replace(tmp, path)

def update_probe_state(state: dict, outcomes, now: Optional[int] = None) -> dict:
    """c10 worker bookkeeping. outcomes: [(node, res)]. Usable -> kept
    history; kept failing DROP_AFTER_FAILS consecutively -> dead+banned
    (never re-enters); fresh failure -> tried (48h no retest). Kaser is
    exempt from ban/tried: Omar's own source is always re-probed."""
    now = now or int(time.time())
    kept, tried = state.setdefault("kept", {}), state.setdefault("tried", {})
    banned, dead = state.setdefault("banned", {}), state.setdefault("dead", {})
    stats = {"new_ok": 0, "dropped": 0, "carried_kept": len(kept)}
    seen = set()
    for node, res in outcomes:
        sig = node_signature(node)
        if sig in seen: continue
        seen.add(sig)
        if res.get("verdict") == "skipped": continue
        state["tests"] = state.get("tests", 0) + 1
        ok = res.get("verdict") == "usable"
        if ok: state["ok_tests"] = state.get("ok_tests", 0) + 1
        h = kept.get(sig)
        if ok:
            if h is None:
                h = kept[sig] = {"uri": node["uri"], "scheme": node["scheme"],
                                 "first": now, "n": 0, "ok": 0, "cf": 0,
                                 "kaser": 1 if node.get("_kaser") else 0}
                stats["new_ok"] += 1
            h.update(uri=node["uri"], last=now, lastok=now, cf=0,
                     lat=res.get("latency_ms"),
                     kaser=1 if node.get("_kaser") else h.get("kaser", 0))
            h["n"] += 1; h["ok"] += 1
            tried.pop(sig, None); banned.pop(sig, None)
        elif h is not None:
            h["last"] = now; h["n"] += 1; h["cf"] = h.get("cf", 0) + 1
            if h["cf"] >= DROP_AFTER_FAILS and not node.get("_kaser"):
                dead[sig] = {"t": now, "ok": h["ok"], "n": h["n"],
                             "why": res.get("stage", "?")}
                banned[sig] = now; del kept[sig]; stats["dropped"] += 1
        elif not node.get("_kaser"):
            tried[sig] = now
    stats["kept_total"] = len(kept); stats["banned_total"] = len(banned)
    stats["tried_total"] = len(tried)
    return stats

def record_kaser_proven(state: dict, usable, flags=None,
                        now: Optional[int] = None) -> int:
    """Merge-only permanent Kaser set (Omar permanence rule, 31 Dec
    defect): every Kaser entry that reaches a published feed -- base
    node AND its data-proven swap variants -- is recorded forever and
    never deleted by an update; deletion is Omar's manual act alone.
    The 05:05 feed carried \u2620\ufe0f7 = 3 base nodes + 4 swap variants,
    but only the 3 bases lived in kept-state, so the next all-fail
    cycle carried \u2620\ufe0f3. Recording the published set itself closes
    that hole. Returns the size of the proven set."""
    now = now or int(time.time())
    proven = state.setdefault("kaser_proven", {})
    for i, entry in enumerate(usable):
        node = entry["node"]
        if not node.get("_kaser"):
            continue
        sig = node_signature(node)
        zap = bool(flags[i]) if flags and i < len(flags) else False
        h = proven.get(sig)
        if h is None:
            h = proven[sig] = {"uri": node["uri"], "scheme": node["scheme"],
                               "first": now, "zap": False, "lat": None,
                               "lastok": 0}
        h["uri"] = node["uri"]; h["scheme"] = node["scheme"]
        h["zap"] = bool(h.get("zap") or zap)
        lat = entry.get("swap_latency_ms") or entry.get("latency_ms")
        if lat:
            h["lat"] = lat
        if not entry.get("kaser_failsafe"):
            h["lastok"] = max(int(h.get("lastok", 0) or 0),
                              int(entry.get("lastok", 0) or 0), now)
        h["last_seen"] = now
    return len(proven)


def apply_permanent_kaser_zap(state: dict, usable, flags, swap_infos):
    """Restore \u26a1 for Kaser entries already data-proven address-
    swappable in an earlier cycle (Omar 2 Jan: Kaser servers that
    accept address change were published without the power mark).

    Defect: kaser_proven recorded zap=True merge-only (8 entries)
    but naming used only this cycle's prove_zap flags, so a cycle
    where the runner could not re-prove the swap published only
    4 \u2620\ufe0f\u26a1 of 11 \u2620\ufe0f. Kaser permanence is merge-only for the
    servers AND their proven mark: once a swap returned real data
    (204), the mark is never stripped by a later runner failure.
    Proof covers the whole swap-identity group (base + variants
    produce the identical swapped config). Non-Kaser unchanged:
    \u26a1 still re-earned every cycle. Kaser is never sent to a
    third party; this reads only local recorded proof.
    Returns (flags, restored_count)."""
    proven_sigs = set()
    proven_groups = set()
    for sig, h in (state.get("kaser_proven") or {}).items():
        if not h.get("zap"):
            continue
        proven_sigs.add(sig)
        node = parse_uri(h.get("uri", ""))
        if node is not None:
            proven_groups.add(swap_identity(node))
    if not proven_sigs:
        return flags, 0
    out = list(flags)
    restored = 0
    for i, entry in enumerate(usable):
        node = entry["node"]
        if out[i] or not node.get("_kaser"):
            continue
        if (node_signature(node) in proven_sigs
                or swap_identity(node) in proven_groups):
            out[i] = True
            restored += 1
            if i < len(swap_infos):
                swap_infos[i]["swap_proven"] = True
                swap_infos[i]["kaser_zap_restored_permanent"] = True
    return out, restored


def seed_kaser_proven_from_subscription(state: dict, path: str) -> int:
    """Seed the permanent Kaser set from the previous published feed
    (subscription.txt in the checkout, before this cycle overwrites
    it): every \u2620\ufe0f entry there was data-proven when published, so
    state loss can never shrink \u2620\ufe0f below the last feed. Merge-only.
    Returns how many entries were newly seeded."""
    try:
        text = open(path, encoding="utf-8").read()
    except Exception:
        return 0
    proven = state.setdefault("kaser_proven", {})
    added = 0
    for uri in extract_uris(text):
        node = parse_uri(uri)
        if node is None:
            continue
        name = node.get("remark", "")
        if node["scheme"] == "vmess" and "\u2620" not in name:
            try:
                body = uri[len("vmess://"):].split("#", 1)[0]
                name = str(json.loads(b64decode_any(body)).get("ps", ""))
            except Exception:
                name = ""
        if "\u2620" not in name:
            continue
        sig = node_signature(node)
        if sig in proven:
            # Merge-only also for the mark: a previous feed that
            # carried \u2620\ufe0f\u26a1 is data-proven address-swap evidence;
            # state loss/rebuild must never strip it.
            if "\u26a1" in name:
                proven[sig]["zap"] = True
            continue
        proven[sig] = {"uri": uri, "scheme": node["scheme"], "first": 0,
                       "zap": "\u26a1" in name, "lat": None,
                       "lastok": 0, "last_seen": 0}
        added += 1
    return added


def carried_kept_entries(state: dict, probed_sigs, now: Optional[int] = None,
                         kaser_failsafe: bool = False):
    """Accumulation (c10 kept 1354): kept nodes not probed this cycle
    whose last data proof is <6h old and cf==0 stay published. They
    still must pass prove_zap this cycle to earn ⚡. Per-protocol cap
    300, ok-rate then latency (c10 ranking).

    Kaser permanence (Omar: kt must not fall, Kaser never deleted by
    an update, deletion manual by Omar only): Kaser is probed first
    every cycle, so the probed-skip silently zeroed \u2620\ufe0f whenever
    every Kaser node failed one cycle (30 Dec 01:01: \u2620\ufe0f7->0), and
    the zero-only fail-safe still shrank \u2620\ufe0f on partial-fresh cycles
    and whenever published swap variants were not in kept-state
    (31 Dec: \u2620\ufe0f7 -> \u2620\ufe0f3). So EVERY proven Kaser entry -- kept
    bases plus the recorded published set (kaser_proven, variants
    included) -- is carried every feed regardless of this cycle's
    probe outcome, with NO freshness limit; fresh usable entries
    dedupe against the carry in the caller. A Kaser \u26a1 once
    data-proven is permanent merge-only too (apply_permanent_
    kaser_zap); non-Kaser \u26a1 is re-earned every cycle. Non-Kaser
    keeps the 6h bound."""
    now = now or int(time.time())
    out = []
    for sig, h in (state.get("kept") or {}).items():
        kaser = bool(h.get("kaser"))
        if sig in probed_sigs and not kaser: continue
        if not kaser and now - h.get("lastok", 0) > CARRY_MAX_AGE_S: continue
        n_hist = int(h.get("n", 0) or 0); ok_hist = int(h.get("ok", 0) or 0)
        rate = ok_hist / max(1, n_hist)
        lat = h.get("lat")
        if not kaser:
            # No dead/unstable dilution: a carried node must be on a
            # clean streak, not slow, and (with enough history) at
            # least half successful. Kaser is exempt: Omar's own
            # source is re-probed every cycle and never silently lost.
            if h.get("cf", 0): continue
            if lat is None or lat > QUALITY_MAX_CARRIED_LATENCY_MS: continue
            if n_hist >= 4 and rate < QUALITY_MIN_CARRIED_OK_RATE: continue
        node = parse_uri(h.get("uri", ""))
        if node is None: continue
        node["_kaser"] = kaser
        node["_carried"] = True
        failsafe = bool(kaser and sig in probed_sigs)
        node["_kaser_failsafe"] = failsafe
        out.append({"node": node, "verdict": "usable",
                    "latency_ms": lat or 9999, "setup_ms": None,
                    "stage": "carried", "kaser_failsafe": failsafe,
                    "ok_rate": rate,
                    "history_n": n_hist, "history_ok": ok_hist,
                    "lastok": h.get("lastok", 0)})
    emitted = {node_signature(u["node"]) for u in out}
    for sig, h in (state.get("kaser_proven") or {}).items():
        if sig in emitted:
            continue
        node = parse_uri(h.get("uri", ""))
        if node is None:
            continue
        node["_kaser"] = True
        node["_carried"] = True
        failsafe = sig in probed_sigs
        node["_kaser_failsafe"] = failsafe
        out.append({"node": node, "verdict": "usable",
                    "latency_ms": h.get("lat") or 9999, "setup_ms": None,
                    "stage": "carried", "kaser_failsafe": failsafe,
                    "ok_rate": 1.0, "history_n": 0, "history_ok": 0,
                    "lastok": h.get("lastok", 0)})
        emitted.add(sig)
    out.sort(key=lambda u: (0 if u["node"].get("_kaser") else 1,
                            -u["ok_rate"], u["latency_ms"]))
    capped, counts = [], {}
    for u in out:
        if u["node"].get("_kaser"):
            capped.append(u)  # Kaser exempt from the carried cap
            continue
        p = u["node"]["scheme"]; counts[p] = counts.get(p, 0) + 1
        if counts[p] <= MAX_KEPT_PER_PROTOCOL: capped.append(u)
    return capped


def _wilson_lower(ok: int, n: int) -> float:
    """Wilson 95% lower bound: 1/1 must not outrank a proven 9/10."""
    if n <= 0: return 0.0
    z = 1.96; phat = ok / n
    denom = 1 + z * z / n
    centre = phat + z * z / (2 * n)
    spread = z * math.sqrt((phat * (1 - phat) + z * z / (4 * n)) / n)
    return max(0.0, (centre - spread) / denom)

def quality_profile(entry: dict, state: Optional[dict] = None,
                    now: Optional[int] = None) -> dict:
    now = now or int(time.time())
    h = ((state or {}).get("kept") or {}).get(node_signature(entry["node"]))
    if h:
        n_hist = int(h.get("n", 0) or 0); ok_hist = int(h.get("ok", 0) or 0)
        lastok = int(h.get("lastok", 0) or 0)
    else:
        n_hist = int(entry.get("history_n", 0) or 0)
        ok_hist = int(entry.get("history_ok", 0) or 0)
        lastok = int(entry.get("lastok", 0) or 0)
    carried = entry.get("stage") == "carried" or bool(entry["node"].get("_carried"))
    age = max(0, now - lastok) if (carried and lastok) else 0
    rate = ok_hist / max(1, n_hist)
    lat = entry.get("latency_ms")
    if (n_hist >= QUALITY_ELITE_MIN_TESTS and rate >= QUALITY_ELITE_MIN_OK_RATE
            and lat is not None and lat <= QUALITY_ELITE_MAX_LATENCY_MS):
        qclass, tier = 0, "elite"
    elif (n_hist >= QUALITY_PROVEN_MIN_TESTS
            and rate >= QUALITY_PROVEN_MIN_OK_RATE
            and lat is not None and lat <= QUALITY_MAX_CARRIED_LATENCY_MS):
        qclass, tier = 1, "proven"
    elif not carried and lat is not None and lat <= QUALITY_FAST_MS:
        qclass, tier = 2, "fresh_fast"
    elif not carried:
        qclass, tier = 3, "fresh"
    elif rate >= QUALITY_MIN_CARRIED_OK_RATE:
        qclass, tier = 4, "carried"
    else:
        qclass, tier = 5, "weak"
    return {"n": n_hist, "ok": ok_hist, "ok_rate": round(rate, 4),
            "wilson": round(_wilson_lower(ok_hist, n_hist), 4),
            "age_s": age, "carried": carried,
            "quality_class": qclass, "quality_tier": tier}

def purify_and_rank(usable, flags, swap_infos, state=None, now=None,
                    require_egypt=False):
    """Omar order: only data-proven working nodes publish. Lead with
    Kaser ☠️⚡, then ⚡, then Kaser ☠️, then the rest; inside each,
    elite/proven history before one-shot fresh, Wilson stability,
    effective (swap) latency, then proof freshness. Above the
    per-protocol cap the weakest are cut (Kaser exempt); under it,
    weak-but-proven fresh nodes stay last instead of diluting top."""
    now = now or int(time.time())
    rows = []
    for i, entry in enumerate(usable):
        prof = quality_profile(entry, state=state, now=now)
        entry.update({"ok_rate": prof["ok_rate"], "history_n": prof["n"],
                      "history_ok": prof["ok"], "proof_age_s": prof["age_s"],
                      "quality_tier": prof["quality_tier"],
                      "quality_wilson": prof["wilson"]})
        zap = bool(flags[i]); kaser = bool(entry["node"].get("_kaser"))
        group = 0 if (kaser and zap) else 1 if zap else 2 if kaser else 3
        swap_lat = (swap_infos[i].get("swap_latency_ms")
                    if zap and i < len(swap_infos) else None)
        if zap and swap_lat is not None:
            entry["swap_latency_ms"] = swap_lat
        eff_lat = display_latency_ms(entry)
        if eff_lat is None:
            eff_lat = swap_lat
        key = (group, prof["quality_class"], -prof["wilson"],
               eff_lat if eff_lat is not None else 10 ** 9, prof["age_s"])
        rows.append((key, i))
    rows.sort()
    out_u, out_f, out_i, counts = [], [], [], {}
    dropped_cap = 0; dropped_speed = 0; dropped_speed_zap = 0
    dropped_egypt = 0; dropped_egypt_zap = 0
    tiers: Dict[str, int] = {}
    for _key, i in rows:
        entry = usable[i]; scheme = entry["node"]["scheme"]
        if not entry["node"].get("_kaser"):
            if require_egypt and entry.get("egypt_est_ms") is None:
                # Egypt gate (2 Jan): no EG-probe leg, no publish.
                dropped_egypt += 1
                if flags[i]:
                    dropped_egypt_zap += 1
                continue
            lat = display_latency_ms(entry)
            if lat is None or lat > MAX_PUBLISHED_LATENCY_MS:
                dropped_speed += 1
                if flags[i]:
                    dropped_speed_zap += 1
                continue
            counts[scheme] = counts.get(scheme, 0) + 1
            if counts[scheme] > MAX_PUBLISHED_PER_PROTOCOL:
                dropped_cap += 1; continue
        tiers[entry["quality_tier"]] = tiers.get(entry["quality_tier"], 0) + 1
        out_u.append(entry); out_f.append(flags[i]); out_i.append(swap_infos[i])
    stats = {"quality_tiers": tiers, "quality_dropped_cap": dropped_cap,
             "quality_dropped_speed": dropped_speed,
             "quality_dropped_speed_zap": dropped_speed_zap,
             "quality_dropped_egypt_unmeasured": dropped_egypt,
             "quality_dropped_egypt_unmeasured_zap": dropped_egypt_zap,
             "egypt_gate_required": bool(require_egypt),
             "zap_published_after_purify": sum(1 for f in out_f if f),
             "quality_criteria": {
                 "max_published_latency_ms_non_kaser": MAX_PUBLISHED_LATENCY_MS,
                 "carried_max_age_s": CARRY_MAX_AGE_S,
                 "carried_min_ok_rate_n_ge_4": QUALITY_MIN_CARRIED_OK_RATE,
                 "carried_max_latency_ms": QUALITY_MAX_CARRIED_LATENCY_MS,
                 "elite": "n>=3, ok_rate>=0.8, latency<=2500ms",
                 "proven": "n>=2, ok_rate>=0.667, latency<=5000ms",
                 "order": "kaser_zap>zap>kaser>rest; elite>proven>fresh_fast>fresh>carried>weak; Wilson, latency, freshness",
                 "max_published_per_protocol": MAX_PUBLISHED_PER_PROTOCOL}}
    return out_u, out_f, out_i, stats

def baseline_direct(timeout: float = 8.0) -> str:
    """c10 baseline: direct 204 proves runner network itself is sane,
    separating host failure from node failure."""
    try:
        s = socket.create_connection(("www.gstatic.com", 443), timeout=timeout)
        s.settimeout(timeout)
        c = ssl.create_default_context().wrap_socket(
            s, server_hostname="www.gstatic.com")
        c.sendall(b"GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com"
                  b"\r\nConnection: close\r\n\r\n")
        line = c.recv(64).split(b"\r\n")[0]; c.close()
        return "ok" if b" 204" in line else "http"
    except Exception as exc:
        return type(exc).__name__

def source_stats(texts, candidates) -> list:
    """c10 per-source [links, unique-new] accounting (index only)."""
    seen, out = set(), []
    for idx, text in texts:
        links = extract_uris(text); new = 0
        for uri in links:
            node = parse_uri(uri)
            if node is None: continue
            sig = node_signature(node)
            if sig not in seen: seen.add(sig); new += 1
        out.append({"source": idx, "links": len(links), "unique_new": new})
    return out

def select_candidates(nodes: List[dict], cap: int, resolve=None,
                      state: Optional[dict] = None,
                      seed: Optional[str] = None) -> List[dict]:
    """Stratified priority selection with host spread per stratum.
    Each stratum gets its quota of the cap; zap_class slots go to
    CF-fronted nodes first. Unused quota flows bucket-aware
    (_FILL_ORDER: zap first, reality last)."""
    seed = seed or str(int(time.time() // 21600))
    if state and state.get("banned"):
        nodes = [n for n in nodes
                 if node_signature(n) not in state["banned"] or n.get("_kaser")]
    ordered = sorted(nodes, key=lambda n: (
        _state_rank(n, state), probe_priority(n, n.get("_src", 0))[:3],
        _rotation_key(n, seed)))
    if cap <= 0:
        return ordered
    if len(ordered) <= cap:
        return ordered
    buckets: Dict[str, List[dict]] = {}
    for n in ordered:
        buckets.setdefault(_bucket(n), []).append(n)
    zap_fronted = 0
    if buckets.get("zap_class"):
        raw_zap = buckets["zap_class"]
        buckets["zap_class"] = _zap_ordered(raw_zap, resolve=resolve)
        zap_fronted = _zap_fronted_count(raw_zap, buckets["zap_class"],
                                         resolve=resolve)
    picked: List[dict] = []
    picked_ids = set()
    for name, share in _BUCKET_QUOTAS:
        quota = max(1, int(round(cap * share)))
        if name == "zap_class":
            chosen = _zap_pick(buckets.get(name, []), quota, zap_fronted)
        else:
            chosen = _host_spread(buckets.get(name, []), quota)
        for n in chosen:
            picked.append(n)
            picked_ids.add(id(n))
    if len(picked) < cap:  # redistribute unused quota, zap first
        for name in _FILL_ORDER:
            if len(picked) >= cap:
                break
            rest = [n for n in buckets.get(name, []) if id(n) not in picked_ids]
            if name == "zap_class":
                chosen = _zap_pick(rest, cap - len(picked), len(rest))
            else:
                chosen = _host_spread(rest, cap - len(picked))
            for n in chosen:
                picked.append(n)
                picked_ids.add(id(n))
    # Probe order: zap_class first (⚡ is the primary objective; a
    # deadline cut must fall on reality/rest, never on zap), then
    # priority order inside each class.
    picked.sort(key=lambda n: (0 if _bucket(n) == "zap_class" else 1,
                               _state_rank(n, state),
                               probe_priority(n, n.get("_src", 0))[:3],
                               _rotation_key(n, seed)))
    return picked[:cap]


def zap_rescue_candidates(nodes: List[dict], probed_sigs, cap: int,
                          resolve=None, state=None, seed=None) -> List[dict]:
    """Next slice of unprobed zap_class nodes for a rescue pass:
    CF-fronted first, host-spread, excluding already-probed
    signatures. Empty when the zap pool is exhausted."""
    pool = [n for n in nodes
            if _bucket(n) == "zap_class"
            and node_signature(n) not in probed_sigs]
    seed = seed or str(int(time.time() // 21600))
    pool.sort(key=lambda n: (_state_rank(n, state),
                             probe_priority(n, n.get("_src", 0))[:3],
                             _rotation_key(n, seed)))
    ordered = _zap_ordered(pool, resolve=resolve)
    fronted = _zap_fronted_count(pool, ordered, resolve=resolve)
    return _zap_pick(ordered, cap, fronted)


def general_rescue_candidates(nodes: List[dict], probed_sigs, cap: int,
                              state=None, seed=None) -> List[dict]:
    pool = [n for n in nodes if node_signature(n) not in probed_sigs]
    seed = seed or str(int(time.time() // 21600))
    pool.sort(key=lambda n: (_state_rank(n, state),
                             probe_priority(n, n.get("_src", 0))[:3],
                             _rotation_key(n, seed)))
    return _host_spread(pool, cap)

def collect_candidates(source_texts: List[Tuple[int, str]]) -> List[dict]:
    """Parse + dedupe across sources. Each node remembers its earliest
    source index (curated lists sit earlier and rank higher)."""
    by_sig: Dict[str, dict] = {}
    for src_idx, text in source_texts:
        for uri in extract_uris(text):
            node = parse_uri(uri)
            if node is None:
                continue
            sig = node_signature(node)
            if sig not in by_sig:
                node["_src"] = src_idx
                node["_kaser"] = src_idx < 0
                by_sig[sig] = node
            elif src_idx < 0:
                by_sig[sig]["_kaser"] = True
    return list(by_sig.values())


# --------------------------------------------------------------------------- probing


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("short read")
        buf += chunk
    return buf


def socks5_connect(host: str, port: int, socks_port: int,
                   timeout: float) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    reply = _recv_exact(s, 2)
    if reply[0] != 5 or reply[1] != 0:
        s.close()
        raise OSError("socks5 greeting refused")
    hb = host.encode()
    if len(hb) > 255:
        s.close()
        raise OSError("host too long")
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", port))
    head = _recv_exact(s, 4)
    if head[1] != 0:
        s.close()
        raise OSError("socks5 connect refused")
    atyp = head[3]
    if atyp == 1:
        _recv_exact(s, 4)
    elif atyp == 3:
        ln = _recv_exact(s, 1)[0]
        _recv_exact(s, ln)
    elif atyp == 4:
        _recv_exact(s, 16)
    _recv_exact(s, 2)
    return s


def http_204_over(sock: socket.socket, host: str, path: str = TEST_PATH) -> bool:
    """Send a plain HTTP/1.1 GET; True on a 204 status line."""
    req = ("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n"
           "User-Agent: kt-probe/%s\r\n\r\n" % (path, host, VERSION))
    sock.sendall(req.encode())
    buf = b""
    while len(buf) < 8192 and b"\r\n\r\n" not in buf:
        try:
            chunk = sock.recv(1024)
        except (socket.timeout, OSError):
            break
        if not chunk:
            break
        buf += chunk
    return buf.startswith(b"HTTP/1.1 204") or buf.startswith(b"HTTP/1.0 204")


def classify_stage(log_text: str, default: str = "data") -> str:
    text = (log_text or "").lower()
    if "certificate" in text or "x509" in text or "tls handshake" in text \
            or "handshake failure" in text:
        return "cert"
    if "reality" in text and ("failed" in text or "error" in text):
        return "reality"
    if "bad handshake" in text or "websocket" in text and "failed to dial" in text \
            or "404" in text or "bad host" in text or "upgrade" in text \
            or "grpc" in text and "failed" in text:
        return "transport"
    if "invalid user" in text or "authentication failed" in text \
            or "password" in text and "invalid" in text:
        return "protocol"
    if "connection refused" in text or "no such host" in text \
            or "i/o timeout" in text or "connection reset" in text \
            or "network is unreachable" in text:
        return "tcp"
    return default


def fetch_cert_pin(node: dict, timeout: float) -> str:
    """SHA-256 fingerprint (hex) of the certificate the node presents,
    for the allowInsecure pin-retry. Empty string on any failure."""
    if node_security(node) != "tls":
        return ""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((node["host"], node["port"]), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=_tls_server_name(node) or node["host"]) as tls:
                der = tls.getpeercert(binary_form=True)
        return hashlib.sha256(der).hexdigest() if der else ""
    except Exception:
        return ""


def probe_once(node: dict, xray_bin: str, timeout: float,
               cert_pin: str = "") -> dict:
    """One data-plane probe. usable == real bytes traversed the node and
    the generate_204 answer came back 204. latency_ms is the data
    round-trip after the tunnel is up; setup_ms covers Xray start +
    tunnel establishment."""
    started = time.time()
    deadline = started + timeout
    socks_port = _free_port()
    tmpdir = tempfile.mkdtemp(prefix="ktprobe-")
    cfgpath = os.path.join(tmpdir, "x.json")
    logpath = os.path.join(tmpdir, "x.log")
    proc = None
    logfh = None
    try:
        with open(cfgpath, "w", encoding="utf-8") as fh:
            json.dump(build_xray_config(node, socks_port, cert_pin=cert_pin), fh)
        logfh = open(logpath, "wb")
        proc = subprocess.Popen([xray_bin, "run", "-c", cfgpath],
                                stdout=logfh, stderr=logfh)

        def stage_from_log(default: str) -> str:
            try:
                with open(logpath, "r", encoding="utf-8", errors="replace") as fh:
                    return classify_stage(fh.read(), default)
            except OSError:
                return default

        sock = None
        setup_ms = None
        while time.time() < deadline:
            if proc.poll() is not None:
                return {"verdict": "failed", "stage": stage_from_log("xray_start"),
                        "latency_ms": None, "setup_ms": None}
            remaining = deadline - time.time()
            try:
                sock = socks5_connect(TEST_HOST, TEST_PORT, socks_port,
                                      timeout=min(3.0, max(0.5, remaining)))
                setup_ms = int((time.time() - started) * 1000)
                break
            except OSError:
                if sock is not None:
                    sock.close()
                    sock = None
                time.sleep(0.15)
        if sock is None:
            return {"verdict": "failed", "stage": stage_from_log("tcp"),
                    "latency_ms": None, "setup_ms": None}
        try:
            sock.settimeout(max(0.5, deadline - time.time()))
            t0 = time.time()
            ok = http_204_over(sock, TEST_HOST, TEST_PATH)
            latency_ms = int((time.time() - t0) * 1000)
        finally:
            sock.close()
        if ok:
            return {"verdict": "usable", "stage": "data",
                    "latency_ms": latency_ms, "setup_ms": setup_ms}
        return {"verdict": "failed", "stage": stage_from_log("data"),
                "latency_ms": None, "setup_ms": setup_ms}
    except Exception:
        return {"verdict": "failed", "stage": "probe_error",
                "latency_ms": None, "setup_ms": None}
    finally:
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if logfh is not None:
            try:
                logfh.close()
            except Exception:
                pass
        shutil.rmtree(tmpdir, ignore_errors=True)


def probe_node(node: dict, xray_bin: str, timeout: float,
               deadline_ts: float) -> dict:
    if time.time() > deadline_ts:
        return {"verdict": "skipped", "stage": "deadline",
                "latency_ms": None, "setup_ms": None}
    first = probe_once(node, xray_bin, timeout)
    # Cert-pin retry only for URIs explicitly asking allowInsecure.
    # The blanket zap_class retry (2026-12-19) is retired on measured
    # evidence: cert_pin usable = 0 in every one of 11 sampled
    # publishes 2026-12-20..23 while cert-stage failures ran
    # 205-479 per cycle, each retry burning a pin fetch plus a
    # second full probe. That time now probes more zap candidates.
    # The retry still requires a real 204.
    if first["verdict"] == "failed" and first["stage"] == "cert" \
            and _wants_insecure(node) \
            and time.time() < deadline_ts:
        pin = fetch_cert_pin(node, timeout=min(10.0, timeout))
        if pin:
            second = probe_once(node, xray_bin, timeout, cert_pin=pin)
            second["cert_pin"] = True
            return second
    return first


# --------------------------------------------------------------------------- kaser stages


def record_kaser_attempt(store: dict, node: dict, res: dict) -> None:
    """Record one Kaser probe attempt for failure classification.

    Only verdict/stage are kept. No URI, host, port or credential ever
    enters the store, so results.json can explain every missing
    \u2620\ufe0f server without publishing Kaser connection details."""
    if not node.get("_kaser"):
        return
    store.setdefault(node_signature(node), []).append(
        {"verdict": res.get("verdict", "failed"),
         "stage": res.get("stage", "probe_error")})


def build_kaser_stages(store: dict, kaser_nodes: List[dict],
                       usable_sigs, fetched: int = 0,
                       fetch_error: Optional[str] = None) -> dict:
    """Per-Kaser-node failure classification for results.json.

    final_stage is the last attempt's stage (\u201cdata\u201d only when the
    node actually returned 204); attempt_stage_counts keeps every
    attempt so a transient first failure recovered by the retry pass
    stays visible instead of being silently overwritten."""
    usable_sigs = set(usable_sigs or ())
    nodes = []
    final_counts: Dict[str, int] = {}
    attempt_counts: Dict[str, int] = {}
    retry_attempted = 0
    retry_recovered = 0
    for node in kaser_nodes:
        sig = node_signature(node)
        attempts = list(store.get(sig, []))
        usable = sig in usable_sigs
        if len(attempts) > 1:
            retry_attempted += 1
            if usable and attempts[0].get("verdict") != "usable":
                retry_recovered += 1
        final_stage = attempts[-1]["stage"] if attempts else "not_probed"
        if not usable:
            final_counts[final_stage] = final_counts.get(final_stage, 0) + 1
        for a in attempts:
            attempt_counts[a["stage"]] = attempt_counts.get(a["stage"], 0) + 1
        nodes.append({
            "fingerprint": fingerprint(node["uri"]),
            "scheme": node.get("scheme"),
            "transport": node_net(node),
            "security": node_security(node),
            "attempts": [a["stage"] for a in attempts],
            "verdicts": [a["verdict"] for a in attempts],
            "final_stage": final_stage,
            "usable": usable,
            "retry_recovered": bool(
                usable and len(attempts) > 1
                and attempts[0].get("verdict") != "usable"),
        })
    probed = sum(1 for n in nodes if n["attempts"]
                 and n["verdicts"] != ["skipped"])
    return {
        "fetched": fetched,
        "candidates": len(kaser_nodes),
        "fetch_error": fetch_error,
        "probed": probed,
        "usable": sum(1 for n in nodes if n["usable"]),
        "failed": sum(1 for n in nodes if not n["usable"]),
        "retry_attempted": retry_attempted,
        "retry_recovered": retry_recovered,
        "final_stage_counts": final_counts,
        "attempt_stage_counts": attempt_counts,
        "nodes": nodes,
    }


# --------------------------------------------------------------------------- output


def display_name(node: dict, rank: int, latency_ms: int,
                 cdn: bool = False) -> str:
    """Primary-publisher name shape: [⚡ ]KT {scheme} {rank} {lat:.1f}s.
    `cdn` is the FINAL swap-proven ⚡ flag from prove_zap(); naming
    alone never grants ⚡. The app keys its address-change feature off
    that prefix and re-tests the swap live, so the mark must be earned
    by a real swapped-address 204, not by CF-fronting alone."""
    marks = ("☠️" if node.get("_kaser") else "") + ("⚡" if cdn else "")
    prefix = "\u200e" + marks + " " if marks else ""
    return "%sKT %s %d %.1fs" % (prefix, node["scheme"], rank, latency_ms / 1000.0)


def rename_uri(node: dict, rank: int, latency_ms: int,
               cdn: bool = False) -> str:
    name = display_name(node, rank, latency_ms, cdn=cdn)
    uri = node["uri"]
    if node["scheme"] == "vmess":
        # vmess names live in the ps field inside the base64 JSON.
        raw = uri[len("vmess://"):].split("#", 1)[0]
        raw += "=" * (-len(raw) % 4)
        obj = json.loads(base64.b64decode(raw).decode("utf-8"))
        obj["ps"] = name
        return "vmess://" + base64.b64encode(
            json.dumps(obj, ensure_ascii=False).encode("utf-8")).decode("ascii")
    base = uri.split("#", 1)[0]
    # Keep ⚡ literal in the fragment (primary-publisher parity):
    # PhantomTunnel detects address-changeable nodes by the ⚡ character
    # in the name, and not every parser percent-decodes the fragment
    # before checking. Only spaces are escaped, for URI safety.
    return base + "#" + name.replace(" ", "%20")


def _ranked(usable: List[dict]):
    """(entry, per-scheme rank) pairs, fastest first."""
    counters: dict = {}
    out = []
    for u in usable:
        scheme = u["node"]["scheme"]
        counters[scheme] = counters.get(scheme, 0) + 1
        out.append((u, counters[scheme]))
    return out


def swapped_uri(node: dict, swap_ip: str) -> str:
    """URI for the exact swapped config prove_zap data-proved."""
    uri = node["uri"]
    server_name = _tls_server_name(node)
    if node["scheme"] == "vmess":
        raw = uri[len("vmess://"):].split("#", 1)[0]
        raw += "=" * (-len(raw) % 4)
        obj = json.loads(base64.b64decode(raw).decode("utf-8"))
        obj["add"] = swap_ip
        if not obj.get("sni") and server_name:
            obj["sni"] = server_name
        return "vmess://" + base64.b64encode(
            json.dumps(obj, ensure_ascii=False).encode("utf-8")).decode("ascii")
    parts = urllib.parse.urlsplit(uri.split("#", 1)[0])
    auth = urllib.parse.quote(urllib.parse.unquote(parts.username or ""), safe="")
    if parts.password:
        auth += ":" + urllib.parse.quote(urllib.parse.unquote(parts.password), safe="")
    host = "[%s]" % swap_ip if ":" in swap_ip else swap_ip
    netloc = "%s@%s:%s" % (auth, host, parts.port or node.get("port", 443))
    query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    if not query.get("sni") and server_name:
        query["sni"] = server_name
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path,
                                    urllib.parse.urlencode(query), ""))

def expand_swap_variants(usable, flags, swap_infos, max_per_group=3):
    """Publish each data-proved swapped address once per identity group.
    This restores the old variant multiplication without diluting ⚡:
    every added entry is the exact config that returned 204."""
    out_u, out_f, out_i = list(usable), list(flags), list(swap_infos)
    existing = {node_signature(u["node"]) for u in usable}
    seen_groups = set(); added = 0
    for i, u in enumerate(list(usable)):
        if not flags[i]:
            continue
        group = swap_identity(u["node"])
        if group in seen_groups:
            continue
        seen_groups.add(group)
        for swap_ip, lat in (swap_infos[i].get("swap_ips") or [])[:max_per_group]:
            if swap_ip == u["node"].get("host"):
                continue
            node = swapped_node(u["node"], swap_ip)
            node["uri"] = swapped_uri(u["node"], swap_ip)
            sig = node_signature(node)
            if sig in existing:
                continue
            existing.add(sig)
            entry = dict(u); entry["node"] = node
            entry["latency_ms"] = lat if lat is not None else u["latency_ms"]
            entry["swap_latency_ms"] = entry["latency_ms"]
            entry.pop("egypt_est_ms", None); entry.pop("egypt_tcp_ms", None)
            info = dict(swap_infos[i]); info["variant"] = True
            info["swap_ip"] = swap_ip; info["swap_latency_ms"] = lat
            out_u.append(entry); out_f.append(True); out_i.append(info); added += 1
    return out_u, out_f, out_i, added

def build_subscription(usable: List[dict], flags: List[bool]) -> str:
    """Base64 subscription body: renamed URIs, fastest first. `flags`
    are the final swap-proven ⚡ flags from prove_zap()."""
    lines = [rename_uri(u["node"], rank, display_latency_ms(u), cdn=flags[i])
             for i, (u, rank) in enumerate(_ranked(usable))]
    return base64.b64encode("\n".join(lines).encode("utf-8")).decode("ascii")


def write_outputs(out_dir: str, usable: List[dict], meta: dict,
                  flags: Optional[List[bool]] = None,
                  swap_infos: Optional[List[dict]] = None,
                  swap_meta: Optional[dict] = None) -> dict:
    """Write subscription.txt + results.json. Without swap proof
    (flags=None) nothing is marked ⚡ — no proof, no mark."""
    os.makedirs(out_dir, exist_ok=True)
    sub_path = os.path.join(out_dir, "subscription.txt")
    preserved = False
    if flags is None:
        flags = [False] * len(usable)
    if swap_infos is None:
        swap_infos = [{"zap_candidate": False, "swap_proven": bool(f),
                       "swap_ip": None} for f in flags]
    if usable:
        body = build_subscription(usable, flags)
        with open(sub_path, "w", encoding="utf-8") as fh:
            fh.write(body + "\n")
    else:
        existing = ""
        if os.path.exists(sub_path):
            with open(sub_path, "r", encoding="utf-8", errors="replace") as fh:
                existing = fh.read().strip()
        if existing:
            # A transient total outage must not wipe a working list.
            preserved = True
        else:
            with open(sub_path, "w", encoding="utf-8") as fh:
                fh.write("")
    results = dict(meta)
    results["usable_count"] = len(usable)
    results["cdn_count"] = sum(1 for f in flags if f)
    if swap_meta:
        # Pre-purification proof counts stay visible under their own
        # names; swap_proven is the PUBLISHED ⚡ count. Overwriting
        # it with the pre-purification 101 hid the 101->27 drop.
        results.update(swap_meta)
        results["swap_proven_before_purification"] = \
            swap_meta.get("swap_proven")
    results["swap_proven"] = sum(1 for f in flags if f)
    results["swap_proven_published"] = results["swap_proven"]
    by_scheme: Dict[str, int] = {}
    for u in usable:
        by_scheme[u["node"]["scheme"]] = by_scheme.get(u["node"]["scheme"], 0) + 1
    results["usable_by_scheme"] = by_scheme
    if "kaser_stages" not in results:
        results["kaser_stages"] = build_kaser_stages({}, [], set())
    results["kaser_count"] = sum(1 for u in usable if u["node"].get("_kaser"))
    results["kaser_zap_count"] = sum(1 for i, u in enumerate(usable) if u["node"].get("_kaser") and flags[i])
    results["preserved_previous_subscription"] = preserved
    results["nodes"] = [
        {"rank": rank,
         "scheme": u["node"]["scheme"],
         "host": u["node"]["host"],
         "port": u["node"]["port"],
         "latency_ms": u["latency_ms"],
         "egypt_tcp_ms": u.get("egypt_tcp_ms"),
         "egypt_est_ms": u.get("egypt_est_ms"),
         "latency_source": u.get("latency_source", "runner_data"),
         "setup_ms": u.get("setup_ms"),
         "cert_pin": bool(u.get("cert_pin")),
         "cdn": 1 if flags[i] else 0,
         "zap_candidate": 1 if swap_infos[i].get("zap_candidate") else 0,
         "cf_fronted": 1 if swap_infos[i].get("cf_fronted") else 0,
         "swap_proven": 1 if swap_infos[i].get("swap_proven") else 0,
         "swap_ip": swap_infos[i].get("swap_ip"),
         "kaser": 1 if u["node"].get("_kaser") else 0,
         "quality_tier": u.get("quality_tier"),
         "ok_rate": u.get("ok_rate"), "history_tests": u.get("history_n"),
         "proof_age_s": u.get("proof_age_s"),
         "carried": 1 if u.get("stage") == "carried" else 0,
         "fingerprint": fingerprint(u["node"]["uri"]),
         "uri": rename_uri(u["node"], rank, display_latency_ms(u), cdn=flags[i])}
        for i, (u, rank) in enumerate(_ranked(usable))]
    with open(os.path.join(out_dir, "results.json"), "w", encoding="utf-8") as fh:
        json.dump(results, fh, ensure_ascii=False, indent=1)
    return results


# --------------------------------------------------------------------------- fetching


def fetch_source(url: str, timeout: float = 25.0) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "kt-probe/%s" % VERSION})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(12 * 1024 * 1024)
    return raw.decode("utf-8", "replace")



# --- Kaser source (Omar + friend Kaser's own service) ---------------------
# Signed /sub pull + AES-GCM envelope, same method as owner's kaser_pull.
# Runs inside kt publisher so PhantomTunnel needs no app update: Kaser
# nodes enter the permanent subscription marked ☠️; ⚡ only via prove_zap.
KASER_BASE = "https://kaser-vpn-tunnel.www-zozoatya.workers.dev"
_KASER_PARTS = [
    (0x77,0xec,0x1f,0xdd,0x1c,0x98,0x37,0xa6),(0x98,0xa7,0x5e,0x6e,0xff,0x31,0x67,0xf8),
    (0xab,0x59,0xe3,0x04,0x1a,0x0d,0xd6,0xfe),(0xd0,0x88,0xd6,0x74,0x24,0xa0,0x8e,0x65),
    (0x41,0x13,0x2d,0xae,0x1a,0xb9,0x70,0xce),(0x6d,0xbc,0x3e,0x33,0x06,0x59,0x77,0x8d),
    (0x80,0x21,0x7a,0x31,0xca,0x5a,0xc0,0x1b),(0x65,0x7e,0x25,0xab,0x78,0x86,0x12,0x31)]
def _kaser_key() -> bytes:
    k = bytearray()
    for i in range(0, 8, 2):
        k += bytes(a ^ b for a, b in zip(_KASER_PARTS[i], _KASER_PARTS[i+1]))
    return bytes(k)

def _gf_mul8(a,b):
    p=0
    for _ in range(8):
        if b&1: p^=a
        a=((a<<1)^0x1b)&0xff if a&0x80 else a<<1
        b>>=1
    return p
def _sbox_val(x):
    # AES sbox via GF inverse + affine
    inv=0
    if x:
        inv=1
        for _ in range(254): inv=_gf_mul8(inv,x)
        inv=_gf_mul8(inv,1)  # x^254
    s=inv
    for i in range(1,5): s ^= ((inv<<i)|(inv>>(8-i)))&0xff
    return (s ^ 0x63) & 0xff
_SBOX=[_sbox_val(i) for i in range(256)]
_RCON=(1,2,4,8,16,32,64,128,27,54)
def _aes_block(block,w):
    s=[[block[r+4*c] for c in range(4)] for r in range(4)]
    def ark(rnd):
        for c in range(4):
            for r in range(4): s[r][c]^=w[rnd*4+c][r]
    ark(0)
    for rnd in range(1,15):
        for r in range(4):
            for c in range(4): s[r][c]=_SBOX[s[r][c]]
        for r in range(1,4): s[r]=s[r][r:]+s[r][:r]
        if rnd!=14:
            for c in range(4):
                a=[s[r][c] for r in range(4)]
                s[0][c]=_gf_mul8(a[0],2)^_gf_mul8(a[1],3)^a[2]^a[3]
                s[1][c]=a[0]^_gf_mul8(a[1],2)^_gf_mul8(a[2],3)^a[3]
                s[2][c]=a[0]^a[1]^_gf_mul8(a[2],2)^_gf_mul8(a[3],3)
                s[3][c]=_gf_mul8(a[0],3)^a[1]^a[2]^_gf_mul8(a[3],2)
        ark(rnd)
    return bytes(s[r][c] for c in range(4) for r in range(4))
def _expand_key(key):
    w=[list(key[i*4:i*4+4]) for i in range(8)]
    for i in range(8,60):
        t=w[i-1][:]
        if i%8==0:
            t=t[1:]+t[:1]; t=[_SBOX[x] for x in t]; t[0]^=_RCON[i//8-1]
        elif i%8==4:
            t=[_SBOX[x] for x in t]
        w.append([w[i-8][j]^t[j] for j in range(4)])
    return w
def _gf128(x,y):
    z=0; v=y
    for i in range(127,-1,-1):
        if (x>>i)&1: z^=v
        v=(v>>1)^(0xe1<<120) if v&1 else v>>1
    return z
def _aes_gcm_decrypt(key,nonce,ct_tag):
    w=_expand_key(key); c=ct_tag[:-16]; tag=ct_tag[-16:]
    h=int.from_bytes(_aes_block(b"\0"*16,w),"big")
    def pad(b): return b+b"\0"*((-len(b))%16)
    data=pad(c)+ (0).to_bytes(8,"big")+(len(c)*8).to_bytes(8,"big")
    y=0
    for i in range(0,len(data),16):
        y=_gf128(y^int.from_bytes(data[i:i+16],"big"),h)
    calc=(int.from_bytes(_aes_block(nonce+b"\0\0\0\x01",w),"big")^y).to_bytes(16,"big")
    if not hmac.compare_digest(calc,tag): raise ValueError("kaser gcm tag")
    out=bytearray(); ctr=2
    for i in range(0,len(c),16):
        ks=_aes_block(nonce+ctr.to_bytes(4,"big"),w)
        out+=bytes(a^b for a,b in zip(c[i:i+16],ks)); ctr+=1
    return bytes(out)
def fetch_kaser(timeout: float = 25.0) -> str:
    key=_kaser_key(); ts=str(int(time.time()))
    sig=hmac.new(key,("GET:/sub:"+ts).encode(),hashlib.sha256).hexdigest()
    req=urllib.request.Request(KASER_BASE+"/sub",headers={
        "User-Agent":"okhttp/4.12","Accept":"application/json",
        "X-Kaser-Ts":ts,"X-Kaser-Sig":sig})
    with urllib.request.urlopen(req,timeout=timeout) as resp:
        j=json.loads(resp.read(6*1024*1024).decode("utf-8","replace"))
    if not j.get("ok"): raise ValueError("kaser ok=false")
    raw=base64.b64decode(j["d"])
    return _aes_gcm_decrypt(key,raw[:12],raw[12:]).decode("utf-8","replace")


def load_sources(path: str) -> List[str]:
    urls = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return urls


# --------------------------------------------------------------------------- main


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="KT external prober (GitHub Actions)")
    ap.add_argument("--sources", default="sources.txt")
    ap.add_argument("--xray", default="./xray")
    ap.add_argument("--out-dir", default=".")
    ap.add_argument("--max-candidates", type=int, default=1600)
    ap.add_argument("--concurrency", type=int, default=32)
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--deadline", type=float, default=480.0,
                    help="probing budget in seconds")
    ap.add_argument("--swap-budget", type=float, default=300.0,
                    help="address-swap proof budget in seconds (⚡ phase)")
    ap.add_argument("--total-budget", type=float, default=600.0,
                    help="hard cap for fetch+probe+swap in seconds; the "
                         "swap budget is reserved inside it so the whole "
                         "step stays under the CI job timeout")
    args = ap.parse_args(argv)

    cycle_started = time.time()
    generated_at = datetime.now(timezone.utc).isoformat()
    if not os.path.exists(args.xray):
        print("xray binary not found: %s" % args.xray, file=sys.stderr)
        return 2
    urls = load_sources(args.sources)
    if not urls:
        print("no sources configured", file=sys.stderr)
        return 2

    texts: List[Tuple[int, str]] = []
    fetch_errors = 0
    # Hard cap on the fetch phase: a slow-drip source must never eat
    # the probe/swap budget (2026-12-20 run 50688733938: fetch+select
    # consumed the whole 600s budget, 0 candidates were probed).
    FETCH_CAP_SECONDS = 150.0
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = {pool.submit(fetch_source, u): i for i, u in enumerate(urls)}
        try:
            for fut in concurrent.futures.as_completed(
                    futures, timeout=FETCH_CAP_SECONDS):
                try:
                    texts.append((futures[fut], fut.result()))
                except Exception as exc:
                    fetch_errors += 1
                    print("source %d fetch failed: %s" % (futures[fut], type(exc).__name__))
        except concurrent.futures.TimeoutError:
            pending = [i for f, i in futures.items() if not f.done()]
            fetch_errors += len(pending)
            print("fetch cap %.0fs hit; abandoning %d slow sources: %s"
                  % (FETCH_CAP_SECONDS, len(pending), pending))
    texts.sort(key=lambda t: t[0])
    print("sources fetched: %d/%d" % (len(texts), len(urls)))
    kaser_fetched = 0
    kaser_fetch_error = None
    try:
        kaser_text = fetch_kaser()
        kaser_fetched = len(extract_uris(kaser_text))
        texts.insert(0, (-1, kaser_text))
        print("kaser fetched: %d configs" % kaser_fetched)
    except Exception as exc:
        kaser_fetch_error = type(exc).__name__
        print("kaser fetch failed: %s" % kaser_fetch_error)
    if not texts:
        meta = {"generated_at": generated_at, "version": VERSION,
                "sources_total": len(urls), "sources_fetched": 0,
                "fetch_errors": fetch_errors, "candidates_total": 0,
                "candidates_probed": 0,
                "kaser_fetched": kaser_fetched,
                "kaser_fetch_error": kaser_fetch_error,
                "kaser_stages": build_kaser_stages(
                    {}, [], set(), fetched=kaser_fetched,
                    fetch_error=kaser_fetch_error)}
        write_outputs(args.out_dir, [], meta)
        print("all source fetches failed", file=sys.stderr)
        return 1

    candidates = collect_candidates(texts)
    state_path = os.path.join(args.out_dir, "probe_state.json")
    probe_state = load_probe_state(state_path)
    seeded = seed_kaser_proven_from_subscription(
        probe_state, os.path.join(args.out_dir, "subscription.txt"))
    if seeded:
        print("kaser proven seeded from previous feed: +%d (total %d)"
              % (seeded, len(probe_state.get("kaser_proven") or {})))
    cycle_seed = str(int(time.time() // 21600))
    selected = select_candidates(candidates, args.max_candidates,
                                 state=probe_state, seed=cycle_seed)
    # Kaser is Omar's own source: always probe every Kaser node.
    sel_sigs = {node_signature(n) for n in selected}
    selected = [n for n in candidates if n.get("_kaser")][:100] + \
        [n for n in selected if not n.get("_kaser")]
    selected = selected[:max(args.max_candidates, sum(1 for n in candidates if n.get("_kaser")))]
    print("candidates: %d unique, %d selected" % (len(candidates), len(selected)))

    # One clock for the whole step: the swap (⚡) phase must fit inside
    # the same budget as probing, not start a fresh 300s after it.
    # Fetch + probe + swap <= total_budget (+ one in-flight probe
    # overrun), keeping the step safely under the 15-min job timeout
    # that cancelled the 2026-12-20 16:45Z run before it could commit.
    # Anchor the budget HERE, at probe-phase start: fetch time must
    # not consume the probe budget. Fetch is capped separately above
    # (150s), so fetch(<=150) + probe(<=300) + swap(<=300) stays
    # under the 900s CI job timeout.
    probe_started = time.time()
    select_seconds = round(probe_started - cycle_started, 1)
    overall_deadline_ts = probe_started + args.total_budget
    # Swap reserve: parallel swap attempts + 16 group workers prove
    # ~11-30 groups in well under 150s (2026-12-23: 11 groups);
    # the old 300s reserve starved the probe phase that actually
    # produces ⚡ candidates (146 deadline skips that run).
    swap_reserve = min(args.swap_budget, 150.0)
    deadline_ts = probe_started + max(
        60.0, min(args.deadline, args.total_budget - swap_reserve))
    # Probes are network-bound waits on Xray subprocesses; 48
    # concurrent fits the runner and raises candidates probed
    # inside the same deadline (workflow passes 32).
    probe_concurrency = max(args.concurrency, 48)
    usable: List[dict] = []
    outcomes = []
    baseline = baseline_direct()
    print("baseline_direct:", baseline)
    probed = 0
    stages: Dict[str, int] = {}
    kaser_attempts: dict = {}
    probed_sigs = set()

    def probe_batch(batch: List[dict], batch_deadline_ts=None,
                    sink: Optional[List[dict]] = None) -> int:
        """Probe one batch; append usable entries (to sink when given,
        else the main usable list); return usable count. Post-proof
        rescue passes its own deadline/sink so new entries can be
        swap-proved and merged without disturbing the proven set."""
        nonlocal probed
        got = 0
        batch_deadline = deadline_ts if batch_deadline_ts is None \
            else batch_deadline_ts
        with concurrent.futures.ThreadPoolExecutor(max_workers=probe_concurrency) as pool:
            futures = {pool.submit(probe_node, n, args.xray, args.timeout, batch_deadline): n
                       for n in batch}
            for fut in concurrent.futures.as_completed(futures):
                node = futures[fut]
                probed_sigs.add(node_signature(node))
                try:
                    res = fut.result()
                except Exception:
                    res = {"verdict": "failed", "stage": "probe_error",
                           "latency_ms": None, "setup_ms": None}
                stages[res.get("stage", "?")] = stages.get(res.get("stage", "?"), 0) + 1
                outcomes.append((node, res))
                record_kaser_attempt(kaser_attempts, node, res)
                if res["verdict"] != "skipped":
                    probed += 1
                if res["verdict"] == "usable":
                    entry = dict(res)
                    entry["node"] = node
                    (sink if sink is not None else usable).append(entry)
                    got += 1
        return got

    # Kaser first, retry immediately: Omar's own servers must never
    # lose their retry pass because the general batch consumed the
    # whole probe deadline first (the silent-drop defect class).
    kaser_selected = [n for n in selected if n.get("_kaser")]
    if kaser_selected:
        probe_batch(kaser_selected)
        kaser_ok = {node_signature(u["node"]) for u in usable
                    if u["node"].get("_kaser")}
        kaser_retry = [n for n in kaser_selected
                       if node_signature(n) not in kaser_ok]
        if kaser_retry and time.time() < deadline_ts:
            print("kaser retry: %d nodes" % len(kaser_retry))
            probe_batch(kaser_retry)
    probe_batch([n for n in selected if not n.get("_kaser")])
    # Zap rescue: a single pass can leave ZERO usable tls+CDN nodes
    # (stale public lists) and ⚡ starves no matter how correct the
    # swap criterion is. While usable tls+CDN stays under the floor
    # and budget remains, probe deeper slices of the zap pool.
    rescue_rounds = 0
    rescue_probed = 0
    rescue_usable = 0
    while rescue_rounds < ZAP_RESCUE_ROUNDS and time.time() < deadline_ts:
        tls_cdn_usable = sum(1 for u in usable if is_swap_candidate(u["node"]))
        if tls_cdn_usable >= ZAP_MIN_USABLE:
            break
        batch = zap_rescue_candidates(candidates, probed_sigs, ZAP_RESCUE_CAP,
                                      state=probe_state, seed=cycle_seed)
        if not batch:
            break
        before = sum(1 for u in usable if is_swap_candidate(u["node"]))
        rescue_rounds += 1
        rescue_probed += len(batch)
        rescue_usable += probe_batch(batch)
        gained = sum(1 for u in usable if is_swap_candidate(u["node"])) - before
        if gained <= max(1, len(batch) // 400):
            print("zap rescue low yield %d/%d; reallocating remaining budget" % (gained, len(batch)))
            break
        print("zap rescue round %d: probed +%d, usable tls+CDN now %d"
              % (rescue_rounds, len(batch),
                 sum(1 for u in usable if is_swap_candidate(u["node"]))))
    general_rescue_probed = 0; general_rescue_usable = 0
    while len(usable) < 180 and time.time() < deadline_ts:
        batch = general_rescue_candidates(candidates, probed_sigs, 1200,
                                          state=probe_state, seed=cycle_seed)
        if not batch: break
        general_rescue_probed += len(batch)
        gained = probe_batch(batch); general_rescue_usable += gained
        if gained <= max(1, len(batch) // 400): break
    state_stats = update_probe_state(probe_state, outcomes)
    # Kaser permanence: the full proven \u2620\ufe0f set (bases + published
    # swap variants) is carried every feed; fresh usable dedupes.
    # Zero-fresh and partial-fresh cycles alike must not shrink \u2620\ufe0f
    # (30 Dec \u2620\ufe0f7->0, 31 Dec \u2620\ufe0f7->\u2620\ufe0f3 defects).
    carried = carried_kept_entries(probe_state, probed_sigs,
                                   kaser_failsafe=True)
    have = {node_signature(u["node"]) for u in usable}
    carried = [u for u in carried if node_signature(u["node"]) not in have]
    kaser_failsafe_carried = sum(1 for u in carried
                                 if u["node"].get("_kaser"))
    kaser_failsafe = kaser_failsafe_carried > 0
    if kaser_failsafe:
        print("::warning::kaser permanence carried %d proven \u2620\ufe0f "
              "not fresh-usable this cycle (proven set %d)"
              % (kaser_failsafe_carried,
                 len(probe_state.get("kaser_proven") or {})))
    usable.extend(carried)
    print("state: kept=%d banned=%d tried=%d carried=%d new_ok=%d dropped=%d"
          % (state_stats["kept_total"], state_stats["banned_total"],
             state_stats["tried_total"], len(carried),
             state_stats["new_ok"], state_stats["dropped"]))
    usable.sort(key=lambda u: (u["latency_ms"] is None, u["latency_ms"] or 0))
    print("probed: %d, usable: %d, stages: %s" % (probed, len(usable), stages))

    # ⚡ phase: only swap candidates are re-probed, one representative
    # per swap-identity group, address replaced by a Cloudflare edge IP.
    # ⚡ survives only where the swapped config still returns 204.
    # Swap gets every second left inside the total budget (at least
    # the reserved swap_budget when probing used its full share).
    probe_seconds = round(time.time() - probe_started, 1)
    swap_started = time.time()
    # The first proof may not consume a remainder that could fund a
    # post-proof rescue round (31 Dec: 168 candidates -> 51 proven,
    # rescue 0 rounds, cycle 267s/780s). Groups skipped by the cap
    # are completed below once the proven floor is met or rescue is
    # exhausted.
    rescue_reserve = max(swap_reserve, ZAP_RESCUE_FINAL_RESERVE_S)
    flags, swap_infos, swap_meta = prove_zap(
        usable, xray_bin=args.xray, timeout=args.timeout,
        deadline_ts=first_swap_deadline(swap_started,
                                        overall_deadline_ts,
                                        rescue_reserve),
        concurrency=min(probe_concurrency, 16))
    # Post-proof zap rescue: trigger on PROVEN ⚡, never candidate
    # count. Each round probes a deeper slice inside the remaining
    # total budget (keeping the final-proof reserve), proves only
    # the new entries, and merges proof by swap identity.
    post_rescue_rounds = 0
    outcomes_mark = len(outcomes)
    while zap_rescue_needed(
            publishable_zap_count(usable, flags, swap_infos),
            time.time(), overall_deadline_ts, post_rescue_rounds,
            rescue_reserve):
        batch = zap_rescue_candidates(candidates, probed_sigs,
                                      ZAP_RESCUE_CAP,
                                      state=probe_state, seed=cycle_seed)
        if not batch:
            break
        sink: List[dict] = []
        probe_batch(batch,
                    batch_deadline_ts=overall_deadline_ts - rescue_reserve,
                    sink=sink)
        post_rescue_rounds += 1
        rescue_rounds += 1
        rescue_probed += len(batch)
        rescue_usable += len(sink)
        proven_before = publishable_zap_count(usable, flags, swap_infos)
        if sink:
            nflags, ninfos, nmeta = prove_zap(
                sink, xray_bin=args.xray, timeout=args.timeout,
                deadline_ts=max(time.time(),
                                overall_deadline_ts - 30.0),
                concurrency=min(probe_concurrency, 16))
            usable, flags, swap_infos, _added = merge_swap_proof(
                usable, flags, swap_infos, sink, nflags, ninfos)
            swap_meta["swap_probed_groups"] = \
                swap_meta.get("swap_probed_groups", 0) + \
                nmeta.get("swap_probed_groups", 0)
            swap_meta["swap_skipped_deadline"] = \
                swap_meta.get("swap_skipped_deadline", 0) + \
                nmeta.get("swap_skipped_deadline", 0)
            swap_meta = refresh_swap_meta(swap_meta, usable, flags,
                                          swap_infos)
        print("zap post-proof rescue round %d: probed +%d, usable +%d, "
              "publishable ⚡ %d -> %d (floor %d)"
              % (post_rescue_rounds, len(batch), len(sink),
                 proven_before,
                 publishable_zap_count(usable, flags, swap_infos),
                 ZAP_MIN_PROVEN))
        if (publishable_zap_count(usable, flags, swap_infos)
                <= proven_before
                and len(sink) <= max(1, len(batch) // 400)):
            print("zap post-proof rescue low yield; stopping")
            break
    if len(outcomes) > outcomes_mark:
        # Rescue outcomes join probe-state learning exactly once.
        state_stats = update_probe_state(
            probe_state, outcomes[outcomes_mark:])
    # Complete any candidate groups the first-proof cap skipped,
    # while budget remains; merge ORs proof so a re-probe failure
    # can never strip an already-proven ⚡.
    if swap_meta.get("swap_skipped_deadline") and \
            time.time() < overall_deadline_ts - 30.0:
        cflags, cinfos, cmeta = prove_zap(
            usable, xray_bin=args.xray, timeout=args.timeout,
            deadline_ts=overall_deadline_ts - 30.0,
            concurrency=min(probe_concurrency, 16))
        usable, flags, swap_infos, _added = merge_swap_proof(
            usable, flags, swap_infos, usable, cflags, cinfos)
        swap_meta["swap_probed_groups"] = \
            swap_meta.get("swap_probed_groups", 0) + \
            cmeta.get("swap_probed_groups", 0)
        swap_meta["swap_skipped_deadline"] = \
            cmeta.get("swap_skipped_deadline", 0)
        swap_meta = refresh_swap_meta(swap_meta, usable, flags,
                                      swap_infos)
    swap_seconds = round(time.time() - swap_started, 1)
    # Kaser permanent \u26a1: recorded data-proven swap mark is
    # merge-only like the servers themselves; a runner cycle that
    # cannot re-prove it must not strip the power mark (Omar 2 Jan).
    flags, kaser_zap_restored = apply_permanent_kaser_zap(
        probe_state, usable, flags, swap_infos)
    if kaser_zap_restored:
        print("kaser permanent zap restored: %d" % kaser_zap_restored)
    # Purified order (Omar 29 Dec): proven working only; Kaser
    # ☠️⚡ > ⚡ > Kaser ☠️ > rest, elite/proven history before
    # one-shot fresh, Wilson stability, latency, freshness.
    usable, flags, swap_infos, quality_stats = purify_and_rank(
        usable, flags, swap_infos, state=probe_state)
    proven_usable_sigs = {node_signature(u["node"]) for u in usable}
    usable, flags, swap_infos, variant_added = expand_swap_variants(
        usable, flags, swap_infos)
    # Egypt gate (Omar 2 Jan): every non-Kaser finalist needs a
    # real EG-probe leg; final purify drops the unmeasured instead
    # of falling back to runner latency. If the Egypt provider is
    # wholly down, abort the cycle and keep the previous feed --
    # publishing a runner-judged feed is the defect Omar named.
    egypt_stats = egypt_measure_entries(usable, flags=flags,
                                        swap_infos=swap_infos)
    print("egypt measure: %s" % egypt_stats)
    non_kaser = sum(1 for u in usable if not u["node"].get("_kaser"))
    if non_kaser and not egypt_stats.get("measured"):
        print("::error::Egypt gate measured 0/%d non-Kaser finalists; "
              "aborting cycle, previous feed preserved" % non_kaser)
        return 3
    usable, flags, swap_infos, quality_stats = purify_and_rank(
        usable, flags, swap_infos, state=probe_state,
        require_egypt=True)
    kaser_proven_total = record_kaser_proven(probe_state, usable, flags)
    try:
        save_probe_state(state_path, probed_sigs,
                         proven_usable_sigs,
                         int(probe_state.get("cycle", 0)) + 1,
                         state=probe_state)
    except Exception as exc:
        print("probe state save failed: %s" % type(exc).__name__)
    print("zap: candidates=%d (groups %d), swap-proven=%d (groups %d), "
          "skipped-deadline=%d"
          % (swap_meta["zap_candidates"], swap_meta["zap_candidate_groups"],
             swap_meta["swap_proven"], swap_meta["swap_proven_groups"],
             swap_meta["swap_skipped_deadline"]))

    selected_by_security: Dict[str, int] = {}
    for n in selected:
        k = node_security(n)
        selected_by_security[k] = selected_by_security.get(k, 0) + 1

    def by_transport(nodes_or_entries, is_entry: bool) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for item in nodes_or_entries:
            n = item["node"] if is_entry else item
            k = "%s/%s" % (node_security(n), node_net(n))
            out[k] = out.get(k, 0) + 1
        return out

    meta = {"generated_at": generated_at, "version": VERSION,
            "sources_total": len(urls), "sources_fetched": len(texts),
            "fetch_errors": fetch_errors,
            "kaser_fetched": kaser_fetched,
            "kaser_fetch_error": kaser_fetch_error,
            "kaser_stages": build_kaser_stages(
                kaser_attempts,
                [n for n in candidates if n.get("_kaser")],
                {node_signature(u["node"]) for u in usable
                 if u["node"].get("_kaser")},
                fetched=kaser_fetched, fetch_error=kaser_fetch_error),
            "candidates_total": len(candidates),
            "candidates_selected": len(selected),
            "selected_by_security": selected_by_security,
            "candidates_by_transport": {
                "selected": by_transport(selected, False),
                "usable": by_transport(usable, True)},
            "zap_rescue_rounds": rescue_rounds,
            "zap_rescue_probed": rescue_probed,
            "zap_rescue_usable": rescue_usable,
            "zap_rescue_post_prove_rounds": post_rescue_rounds,
            "zap_min_proven": ZAP_MIN_PROVEN,
            "zap_rescue_final_reserve_seconds": rescue_reserve,
            "general_rescue_probed": general_rescue_probed,
            "general_rescue_usable": general_rescue_usable,
            "variant_added": variant_added,
            "egypt_measurement": egypt_stats, **quality_stats,
            "probe_state_cycle": int(probe_state.get("cycle", 0)) + 1,
            "baseline_direct": baseline,
            "source_stats": source_stats(texts, candidates),
            "state_kept": state_stats["kept_total"],
            "state_banned": state_stats["banned_total"],
            "state_tried": state_stats["tried_total"],
            "state_carried": len(carried),
            "kaser_failsafe_active": bool(kaser_failsafe),
            "kaser_failsafe_carried": kaser_failsafe_carried,
            "kaser_failsafe_max_age_s": CARRY_MAX_AGE_S,
            "kaser_proven_total": kaser_proven_total,
            "state_new_ok": state_stats["new_ok"],
            "state_dropped": state_stats["dropped"],
            "state_tests_total": probe_state.get("tests", 0),
            "state_ok_tests_total": probe_state.get("ok_tests", 0),
            "rotation_seed": cycle_seed,
            "candidates_probed": probed,
            "stages": stages,
            "budget_total_seconds": args.total_budget,
            "budget_swap_reserved_seconds": swap_reserve,
            "phase_seconds": {"fetch_select": select_seconds,
                              "probe": probe_seconds,
                              "swap": swap_seconds},
            "cycle_seconds": int(time.time() - cycle_started)}
    results = write_outputs(args.out_dir, usable, meta, flags=flags,
                            swap_infos=swap_infos, swap_meta=swap_meta)
    if usable and results.get("cdn_count", 0) == 0:
        # Never block publishing data-proven nodes, but make a zero-⚡
        # cycle impossible to miss (2026-12-19 defect class).
        print("::warning::usable=%d but swap_proven=0 (no ⚡ nodes); "
              "reason=%s zap_candidates=%d cf_fronted=%d "
              "selected_by_security=%s usable_by_scheme=%s"
              % (len(usable), swap_meta.get("zap_zero_reason"),
                 swap_meta["zap_candidates"],
                 swap_meta.get("cf_fronted_candidates", 0),
                 selected_by_security, results.get("usable_by_scheme")))
    print("wrote subscription.txt + results.json (usable=%d, swap-proven ⚡=%d)"
          % (len(usable), results.get("swap_proven", 0)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
