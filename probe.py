#!/usr/bin/env python3
"""KT external prober — runs on GitHub Actions, never on Omar's Muse VM.

Fetches public proxy aggregator lists, parses vless/vmess/trojan URIs,
probes each candidate with a real Xray data-plane test (an HTTP
generate_204 request that must traverse the node and come back 204),
ranks the survivors by measured data latency, and writes:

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
import ipaddress
import json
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

VERSION = "1.1.0"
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
# address resolves into these ranges can have its address swapped for any
# other Cloudflare edge IP while SNI/Host stay pinned. The app reads the
# ⚡ name prefix as "address-changeable", so the fallback must mark it the
# same way the primary publisher does.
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


def address_changeable(node: dict, resolve=None) -> bool:
    """⚡ rule, mirroring the primary publisher: TLS + CDN-style transport
    + front host or address resolving into Cloudflare ranges. Resolution
    into published CF ranges is the proof; no proof, no ⚡."""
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


def _identity(node: dict) -> Tuple[str, str]:
    """Server identity for ⚡ propagation: credential + path. Copies of
    one server republished on different addresses share
    address-changeability (primary-publisher parity)."""
    cred = node.get("uuid") or node.get("password") or ""
    params = node.get("params") or {}
    path = params.get("path", "") or node.get("path", "")
    return (cred, path)


def mark_cdn(usable: List[dict], resolve=None) -> List[bool]:
    """Per-entry ⚡ flags with identity propagation: if any copy of a
    server identity is CF-proven, every copy is address-changeable."""
    flags = [address_changeable(u["node"], resolve=resolve) for u in usable]
    proven = {_identity(u["node"]) for u, f in zip(usable, flags) if f}
    return [f or _identity(u["node"]) in proven for u, f in zip(usable, flags)]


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
    if scheme == "vless":
        user = {"id": node.get("uuid", ""),
                "encryption": (node.get("params") or {}).get("encryption") or "none"}
        if node.get("flow"):
            user["flow"] = node["flow"]
        settings = {"vnext": [{"address": host, "port": port, "users": [user]}]}
    elif scheme == "vmess":
        settings = {"vnext": [{"address": host, "port": port, "users": [
            {"id": node.get("uuid", ""), "alterId": node.get("alter_id", 0),
             "security": node.get("scy", "auto")}]}]}
    elif scheme == "trojan":
        settings = {"servers": [{"address": host, "port": port,
                                 "password": node.get("password", "")}]}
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
    by_host: Dict[str, List[dict]] = {}
    host_order: List[str] = []
    for n in ordered:
        h = n.get("host", "")
        if h not in by_host:
            by_host[h] = []
            host_order.append(h)
        by_host[h].append(n)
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


_BUCKET_QUOTAS = (("zap_class", 0.45), ("vmess", 0.15),
                  ("reality", 0.25), ("rest", 0.15))


def select_candidates(nodes: List[dict], cap: int) -> List[dict]:
    """Stratified priority selection with host spread per stratum.
    Each stratum gets its quota of the cap; unused quota (a stratum
    with fewer candidates than its share) flows to the remaining
    strata, then a final global-priority fill tops up to the cap."""
    ordered = sorted(nodes, key=lambda n: probe_priority(n, n.get("_src", 0)))
    if cap <= 0:
        return ordered
    if len(ordered) <= cap:
        return ordered
    buckets: Dict[str, List[dict]] = {}
    for n in ordered:
        buckets.setdefault(_bucket(n), []).append(n)
    picked: List[dict] = []
    picked_ids = set()
    for name, share in _BUCKET_QUOTAS:
        quota = max(1, int(round(cap * share)))
        for n in _host_spread(buckets.get(name, []), quota):
            picked.append(n)
            picked_ids.add(id(n))
    if len(picked) < cap:  # redistribute unused quota, priority order
        rest = [n for n in ordered if id(n) not in picked_ids]
        for n in _host_spread(rest, cap - len(picked)):
            picked.append(n)
            picked_ids.add(id(n))
    picked.sort(key=lambda n: probe_priority(n, n.get("_src", 0)))
    return picked[:cap]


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
                by_sig[sig] = node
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
    if first["verdict"] == "failed" and first["stage"] == "cert" \
            and _wants_insecure(node) and time.time() < deadline_ts:
        pin = fetch_cert_pin(node, timeout=min(10.0, timeout))
        if pin:
            second = probe_once(node, xray_bin, timeout, cert_pin=pin)
            second["cert_pin"] = True
            return second
    return first


# --------------------------------------------------------------------------- output


def display_name(node: dict, rank: int, latency_ms: int, resolve=None,
                 cdn: Optional[bool] = None) -> str:
    """Primary-publisher name shape: [⚡ ]KT {scheme} {rank} {lat:.1f}s.
    ⚡ marks an address-changeable (Cloudflare-fronted) node; the app
    keys its address-change feature off that prefix."""
    if cdn is None:
        cdn = address_changeable(node, resolve=resolve)
    prefix = "\u200e⚡ " if cdn else ""  # LRM first: ⚡ renders left of KT in RTL UIs (Omar 2026-12-19); primary parity
    return "%sKT %s %d %.1fs" % (prefix, node["scheme"], rank, latency_ms / 1000.0)


def rename_uri(node: dict, rank: int, latency_ms: int, resolve=None,
               cdn: Optional[bool] = None) -> str:
    name = display_name(node, rank, latency_ms, resolve=resolve, cdn=cdn)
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


def build_subscription(usable: List[dict], resolve=None,
                       flags: Optional[List[bool]] = None) -> str:
    """Base64 subscription body: renamed URIs, fastest first."""
    if flags is None:
        flags = mark_cdn(usable, resolve=resolve)
    lines = [rename_uri(u["node"], rank, u["latency_ms"], cdn=flags[i])
             for i, (u, rank) in enumerate(_ranked(usable))]
    return base64.b64encode("\n".join(lines).encode("utf-8")).decode("ascii")


def write_outputs(out_dir: str, usable: List[dict], meta: dict, resolve=None) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    sub_path = os.path.join(out_dir, "subscription.txt")
    preserved = False
    if usable:
        body = build_subscription(usable, resolve=resolve,
                                  flags=mark_cdn(usable, resolve=resolve))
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
    flags = mark_cdn(usable, resolve=resolve)
    results = dict(meta)
    results["usable_count"] = len(usable)
    results["cdn_count"] = sum(1 for f in flags if f)
    by_scheme: Dict[str, int] = {}
    for u in usable:
        by_scheme[u["node"]["scheme"]] = by_scheme.get(u["node"]["scheme"], 0) + 1
    results["usable_by_scheme"] = by_scheme
    results["preserved_previous_subscription"] = preserved
    results["nodes"] = [
        {"rank": rank,
         "scheme": u["node"]["scheme"],
         "host": u["node"]["host"],
         "port": u["node"]["port"],
         "latency_ms": u["latency_ms"],
         "setup_ms": u.get("setup_ms"),
         "cert_pin": bool(u.get("cert_pin")),
         "cdn": 1 if flags[i] else 0,
         "fingerprint": fingerprint(u["node"]["uri"]),
         "uri": rename_uri(u["node"], rank, u["latency_ms"], cdn=flags[i])}
        for i, (u, rank) in enumerate(_ranked(usable))]
    with open(os.path.join(out_dir, "results.json"), "w", encoding="utf-8") as fh:
        json.dump(results, fh, ensure_ascii=False, indent=1)
    return results


# --------------------------------------------------------------------------- fetching


def fetch_source(url: str, timeout: float = 25.0) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "kt-probe/%s" % VERSION})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(6 * 1024 * 1024)
    return raw.decode("utf-8", "replace")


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
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = {pool.submit(fetch_source, u): i for i, u in enumerate(urls)}
        for fut in concurrent.futures.as_completed(futures):
            try:
                texts.append((futures[fut], fut.result()))
            except Exception as exc:
                fetch_errors += 1
                print("source %d fetch failed: %s" % (futures[fut], type(exc).__name__))
    texts.sort(key=lambda t: t[0])
    print("sources fetched: %d/%d" % (len(texts), len(urls)))
    if not texts:
        meta = {"generated_at": generated_at, "version": VERSION,
                "sources_total": len(urls), "sources_fetched": 0,
                "fetch_errors": fetch_errors, "candidates_total": 0,
                "candidates_probed": 0}
        write_outputs(args.out_dir, [], meta)
        print("all source fetches failed", file=sys.stderr)
        return 1

    candidates = collect_candidates(texts)
    selected = select_candidates(candidates, args.max_candidates)
    print("candidates: %d unique, %d selected" % (len(candidates), len(selected)))

    deadline_ts = time.time() + args.deadline
    usable: List[dict] = []
    probed = 0
    stages: Dict[str, int] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        futures = {pool.submit(probe_node, n, args.xray, args.timeout, deadline_ts): n
                   for n in selected}
        for fut in concurrent.futures.as_completed(futures):
            node = futures[fut]
            try:
                res = fut.result()
            except Exception:
                res = {"verdict": "failed", "stage": "probe_error",
                       "latency_ms": None, "setup_ms": None}
            stages[res.get("stage", "?")] = stages.get(res.get("stage", "?"), 0) + 1
            if res["verdict"] != "skipped":
                probed += 1
            if res["verdict"] == "usable":
                entry = dict(res)
                entry["node"] = node
                usable.append(entry)
    usable.sort(key=lambda u: (u["latency_ms"] is None, u["latency_ms"] or 0))
    print("probed: %d, usable: %d, stages: %s" % (probed, len(usable), stages))

    selected_by_security: Dict[str, int] = {}
    for n in selected:
        k = node_security(n)
        selected_by_security[k] = selected_by_security.get(k, 0) + 1
    meta = {"generated_at": generated_at, "version": VERSION,
            "sources_total": len(urls), "sources_fetched": len(texts),
            "fetch_errors": fetch_errors,
            "candidates_total": len(candidates),
            "candidates_selected": len(selected),
            "selected_by_security": selected_by_security,
            "candidates_probed": probed,
            "stages": stages,
            "cycle_seconds": int(time.time() - cycle_started)}
    results = write_outputs(args.out_dir, usable, meta)
    if usable and results.get("cdn_count", 0) == 0:
        # Never block publishing data-proven nodes, but make a zero-⚡
        # cycle impossible to miss (2026-12-19 defect class).
        print("::warning::usable=%d but cdn_count=0 (no ⚡ nodes); "
              "selected_by_security=%s usable_by_scheme=%s"
              % (len(usable), selected_by_security,
                 results.get("usable_by_scheme")))
    print("wrote subscription.txt + results.json (usable=%d)" % len(usable))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
