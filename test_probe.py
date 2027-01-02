"""Unit tests for probe.py — parsing, Xray config shape, subscription
formatting, candidate selection, and the ⚡ address-swap proof (swap
outcomes are mocked). No network anywhere: these tests must pass on a
machine with networking disabled."""

import base64
import json
import os
import tempfile
import unittest

import probe

UUID = "11111111-2222-3333-4444-555555555555"

# Shapes mirror the live state sample (xhttp+tls dominant, ws, reality),
# with sanitized hosts/credentials.
VLESS_XHTTP = (
    "vless://%s@node1.example.net:443?encryption=none&security=tls"
    "&sni=cdn.example.net&host=cdn.example.net&path=/xhttp&mode=auto"
    "&fp=chrome&alpn=h2,http/1.1&insecure=1&type=xhttp#sample-xhttp" % UUID)
VLESS_REALITY = (
    "vless://%s@203.0.113.10:443?encryption=none&security=reality"
    "&sni=www.example.com&fp=chrome&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=abcd&type=tcp"
    "&flow=xtls-rprx-vision#sample-reality" % UUID)
TROJAN_WS = (
    "trojan://test-password@node2.example.net:443?security=tls"
    "&sni=node2.example.net&host=node2.example.net&path=/ws&type=ws#sample-ws")


def vmess_uri() -> str:
    j = {"v": "2", "ps": "sample-vmess", "add": "node3.example.net",
         "port": "443", "id": UUID, "aid": "0", "scy": "auto",
         "net": "ws", "type": "none", "host": "node3.example.net",
         "path": "/vmess", "tls": "tls", "sni": "node3.example.net"}
    return "vmess://" + base64.b64encode(json.dumps(j).encode()).decode()


class ParseTests(unittest.TestCase):
    def test_vless_xhttp(self):
        n = probe.parse_uri(VLESS_XHTTP)
        self.assertIsNotNone(n)
        self.assertEqual(n["scheme"], "vless")
        self.assertEqual(n["host"], "node1.example.net")
        self.assertEqual(n["port"], 443)
        self.assertEqual(n["uuid"], UUID)
        self.assertEqual(probe.node_net(n), "xhttp")
        self.assertEqual(probe.node_security(n), "tls")
        self.assertEqual(probe._tls_server_name(n), "cdn.example.net")
        self.assertTrue(probe._wants_insecure(n))

    def test_vless_reality(self):
        n = probe.parse_uri(VLESS_REALITY)
        self.assertIsNotNone(n)
        self.assertEqual(probe.node_security(n), "reality")
        self.assertEqual(n["flow"], "xtls-rprx-vision")

    def test_trojan_ws(self):
        n = probe.parse_uri(TROJAN_WS)
        self.assertIsNotNone(n)
        self.assertEqual(n["password"], "test-password")
        self.assertEqual(probe.node_net(n), "ws")

    def test_vmess(self):
        n = probe.parse_uri(vmess_uri())
        self.assertIsNotNone(n)
        self.assertEqual(n["scheme"], "vmess")
        self.assertEqual(n["host"], "node3.example.net")
        self.assertEqual(n["net"], "ws")
        self.assertEqual(probe.node_security(n), "tls")

    def test_ss_rejected(self):
        self.assertIsNone(probe.parse_uri("ss://YWVzLTI1Ni1nY206cGFzcw@host.example:8388#x"))

    def test_garbage_rejected(self):
        self.assertIsNone(probe.parse_uri("not a uri"))
        self.assertIsNone(probe.parse_uri("vless://no-at-sign:443"))
        self.assertIsNone(probe.parse_uri("vless://%s@host.example:99999" % UUID))


class ExtractTests(unittest.TestCase):
    def test_plain_lines(self):
        text = VLESS_XHTTP + "\n" + TROJAN_WS + "\nss://ignored@h:1\n"
        got = probe.extract_uris(text)
        self.assertEqual(got, [VLESS_XHTTP, TROJAN_WS])

    def test_whole_body_base64(self):
        body = base64.b64encode((VLESS_REALITY + "\n" + vmess_uri()).encode()).decode()
        got = probe.extract_uris(body)
        self.assertEqual(len(got), 2)
        self.assertTrue(got[0].startswith("vless://"))
        self.assertTrue(got[1].startswith("vmess://"))

    def test_mixed_json_line(self):
        text = json.dumps({"links": [TROJAN_WS]})
        self.assertEqual(probe.extract_uris(text), [TROJAN_WS])

    def test_dedupe(self):
        text = VLESS_XHTTP + "\n" + VLESS_XHTTP
        self.assertEqual(len(probe.extract_uris(text)), 1)


class XrayConfigTests(unittest.TestCase):
    def _cfg(self, uri, pin=""):
        return probe.build_xray_config(probe.parse_uri(uri), 10808, cert_pin=pin)

    def test_direct_only_no_dialer_proxy(self):
        for uri in (VLESS_XHTTP, VLESS_REALITY, TROJAN_WS, vmess_uri()):
            cfg = self._cfg(uri)
            self.assertNotIn("dialerProxy", json.dumps(cfg))
            self.assertEqual(len(cfg["outbounds"]), 1)
            self.assertEqual(cfg["inbounds"][0]["protocol"], "socks")
            self.assertEqual(cfg["inbounds"][0]["listen"], "127.0.0.1")

    def test_xhttp_settings(self):
        out = self._cfg(VLESS_XHTTP)["outbounds"][0]
        self.assertEqual(out["protocol"], "vless")
        ss = out["streamSettings"]
        self.assertEqual(ss["network"], "xhttp")
        self.assertEqual(ss["xhttpSettings"]["host"], "cdn.example.net")
        self.assertEqual(ss["xhttpSettings"]["mode"], "auto")
        self.assertEqual(ss["tlsSettings"]["serverName"], "cdn.example.net")
        self.assertEqual(out["settings"]["address"], "node1.example.net")

    def test_reality_settings(self):
        out = self._cfg(VLESS_REALITY)["outbounds"][0]
        ss = out["streamSettings"]
        self.assertEqual(ss["security"], "reality")
        self.assertEqual(ss["realitySettings"]["publicKey"], "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
        self.assertEqual(ss["realitySettings"]["shortId"], "abcd")
        user = out["settings"]
        self.assertEqual(user["flow"], "xtls-rprx-vision")

    def test_trojan_ws_settings(self):
        out = self._cfg(TROJAN_WS)["outbounds"][0]
        self.assertEqual(out["protocol"], "trojan")
        self.assertEqual(out["settings"]["password"], "test-password")
        self.assertEqual(out["streamSettings"]["wsSettings"]["path"], "/ws")
        # WS needs HTTP/1.1 in ALPN even when the URI lists only h2.
        self.assertIn("http/1.1", out["streamSettings"]["tlsSettings"].get("alpn", ["http/1.1"]))

    def test_vmess_settings(self):
        out = self._cfg(vmess_uri())["outbounds"][0]
        self.assertEqual(out["protocol"], "vmess")
        user = out["settings"]
        self.assertEqual(user["id"], UUID)
        self.assertEqual(out["streamSettings"]["wsSettings"]["host"], "node3.example.net")

    def test_cert_pin(self):
        pin = "ab" * 32
        out = self._cfg(VLESS_XHTTP, pin=pin)["outbounds"][0]
        tls = out["streamSettings"]["tlsSettings"]
        self.assertEqual(tls["pinnedPeerCertSha256"], pin)
        self.assertEqual(tls["verifyPeerCertByName"], "cdn.example.net")


class CandidateTests(unittest.TestCase):
    def test_signature_dedupe_across_sources(self):
        texts = [(0, VLESS_XHTTP), (1, VLESS_XHTTP.replace("#sample-xhttp", "#other-name"))]
        cands = probe.collect_candidates(texts)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0]["_src"], 0)

    def test_priority_order(self):
        nodes = [probe.parse_uri(u) for u in (TROJAN_WS, VLESS_REALITY, VLESS_XHTTP)]
        for n in nodes:
            n["_src"] = 0
        picked = probe.select_candidates(nodes, 3)
        # Reality first, then tls; ws before xhttp within tls.
        self.assertEqual([p["scheme"] for p in picked], ["vless", "trojan", "vless"])
        self.assertEqual(probe.node_security(picked[0]), "reality")

    def test_host_spread(self):
        nodes = []
        for i in range(6):
            n = probe.parse_uri(VLESS_XHTTP.replace("node1", "samehost"))
            n["uuid"] = "uuid-%d" % i
            n["_src"] = 0
            nodes.append(n)
        other = probe.parse_uri(TROJAN_WS)
        other["_src"] = 5
        nodes.append(other)
        picked = probe.select_candidates(nodes, 3)
        hosts = [p["host"] for p in picked]
        self.assertIn("node2.example.net", hosts)


class SubscriptionTests(unittest.TestCase):
    def _usable(self):
        out = []
        for uri, lat in ((VLESS_XHTTP, 320), (TROJAN_WS, 180), (VLESS_REALITY, 95)):
            out.append({"node": probe.parse_uri(uri), "latency_ms": lat,
                        "setup_ms": lat + 50, "verdict": "usable", "stage": "data"})
        out.sort(key=lambda u: u["latency_ms"])
        return out

    def test_subscription_roundtrip(self):
        usable = self._usable()
        body = probe.build_subscription(usable, [False, False, False])
        decoded = base64.b64decode(body).decode("utf-8")
        lines = decoded.splitlines()
        self.assertEqual(len(lines), 3)
        for line in lines:
            self.assertIsNotNone(probe.parse_uri(line), line)
        # Fastest first, primary name shape, per-scheme rank, latency in s.
        self.assertIn("KT%20vless%201%200.1s", lines[0])
        self.assertIn("KT%20trojan%201%200.2s", lines[1])
        self.assertIn("KT%20vless%202%200.3s", lines[2])

    def test_rename_preserves_credentials(self):
        node = probe.parse_uri(TROJAN_WS)
        renamed = probe.rename_uri(node, 1, 180)
        n = probe.parse_uri(renamed)
        self.assertEqual(n["password"], "test-password")
        self.assertEqual(n["host"], "node2.example.net")

    def test_zap_candidacy_cloudflare_fronted(self):
        # CF-fronting makes a node a swap CANDIDATE; the ⚡ mark itself
        # requires the swap proof (SwapProbeTests below).
        cf = lambda h: ["104.20.41.120"]          # inside 104.16.0.0/13
        plain = lambda h: ["203.0.113.10"]        # TEST-NET, never CF
        xhttp = probe.parse_uri(VLESS_XHTTP)      # tls + xhttp
        self.assertTrue(probe.address_changeable(xhttp, resolve=cf))
        self.assertFalse(probe.address_changeable(xhttp, resolve=plain))
        self.assertFalse(probe.address_changeable(xhttp, resolve=lambda h: []))
        reality = probe.parse_uri(VLESS_REALITY)  # reality + tcp: never candidate
        self.assertFalse(probe.address_changeable(reality, resolve=cf))
        # Naming renders the proven flag; it never grants it.
        self.assertEqual(probe.display_name(xhttp, 7, 1400, cdn=True),
                         "\u200e⚡ KT vless 7 1.4s")
        self.assertEqual(probe.display_name(xhttp, 7, 1400, cdn=False),
                         "KT vless 7 1.4s")
        self.assertEqual(probe.display_name(xhttp, 7, 1400),
                         "KT vless 7 1.4s")

    def test_vmess_name_goes_in_ps(self):
        node = probe.parse_uri(vmess_uri())       # ws + tls
        renamed = probe.rename_uri(node, 3, 900, cdn=True)
        obj = json.loads(base64.b64decode(renamed[len("vmess://"):]).decode())
        self.assertEqual(obj["ps"], "\u200e⚡ KT vmess 3 0.9s")
        self.assertEqual(obj["id"], UUID)
        self.assertIsNotNone(probe.parse_uri(renamed))

    def test_write_outputs_and_preserve(self):
        with tempfile.TemporaryDirectory() as d:
            usable = self._usable()
            meta = {"generated_at": "2026-12-17T00:00:00+00:00", "version": probe.VERSION,
                    "sources_total": 20, "sources_fetched": 20, "fetch_errors": 0,
                    "candidates_total": 100, "candidates_selected": 50,
                    "candidates_probed": 50, "stages": {"data": 3}, "cycle_seconds": 42}
            res = probe.write_outputs(d, usable, meta, flags=[False, False, False])
            self.assertEqual(res["usable_count"], 3)
            self.assertFalse(res["preserved_previous_subscription"])
            with open(os.path.join(d, "subscription.txt")) as fh:
                body = fh.read().strip()
            self.assertEqual(len(base64.b64decode(body).decode().splitlines()), 3)
            # A later zero-usable cycle must not wipe the working list.
            res2 = probe.write_outputs(d, [], meta)
            self.assertTrue(res2["preserved_previous_subscription"])
            with open(os.path.join(d, "subscription.txt")) as fh:
                self.assertEqual(fh.read().strip(), body)


class FallbackZapRegressionTests(unittest.TestCase):
    """2026-12-19 defect: fallback published 242 usable with zero ⚡ and
    zero vmess because selection filled the whole cap with reality
    nodes, so TLS/vmess candidates were never probed."""

    def _node(self, uri, src=0):
        n = probe.parse_uri(uri)
        n["_src"] = src
        return n

    def test_selection_never_starves_tls_or_vmess(self):
        nodes = []
        for i in range(300):  # reality flood across many hosts
            nodes.append(self._node(VLESS_REALITY.replace("node1", "r%d" % i)))
        for i in range(60):   # tls + xhttp (⚡-eligible class)
            nodes.append(self._node(VLESS_XHTTP.replace("node1", "x%d" % i)))
        for i in range(40):   # vmess ws + tls
            j = {"v": "2", "ps": "v%d" % i, "add": "v%d.example.net" % i,
                 "port": "443", "id": UUID, "aid": "0", "net": "ws",
                 "type": "none", "host": "v%d.example.net" % i,
                 "path": "/vmess", "tls": "tls", "sni": "v%d.example.net" % i}
            nodes.append(self._node(
                "vmess://" + base64.b64encode(json.dumps(j).encode()).decode()))
        picked = probe.select_candidates(nodes, 100)
        self.assertEqual(len(picked), 100)
        zap_class = [n for n in picked
                     if probe.node_security(n) == "tls"
                     and probe.node_net(n) in probe._CDN_TRANSPORTS]
        vmess = [n for n in picked if n["scheme"] == "vmess"]
        reality = [n for n in picked if probe.node_security(n) == "reality"]
        self.assertGreaterEqual(len(zap_class), 40)
        self.assertGreaterEqual(len(vmess), 10)
        self.assertLessEqual(len(reality), 40)

    def test_zap_is_literal_in_fragment(self):
        node = probe.parse_uri(VLESS_XHTTP)
        renamed = probe.rename_uri(node, 1, 500, cdn=True)
        self.assertIn("⚡", renamed)
        self.assertNotIn("%E2%9A%A1", renamed.upper().replace("⚡", ""))

    def test_zap_via_front_host_param(self):
        # Address is a non-CF domain; the WS Host is CF-fronted.
        uri = ("vless://%s@clean.example.net:443?security=tls&type=ws"
               "&host=front.example.net&path=%%2Fws&sni=front.example.net#n" % UUID)
        node = probe.parse_uri(uri)
        resolve = lambda h: ["104.20.41.120"] if h == "front.example.net" else ["203.0.113.10"]
        self.assertTrue(probe.address_changeable(node, resolve=resolve))

    def test_identity_propagation(self):
        a = probe.parse_uri(VLESS_XHTTP)
        b = probe.parse_uri(VLESS_XHTTP.replace("node1", "mirror9"))
        usable = [{"node": a, "latency_ms": 100}, {"node": b, "latency_ms": 200}]
        resolve = lambda h: ["104.20.41.120"] if "node1" in h else ["203.0.113.10"]
        flags = probe.mark_cdn(usable, resolve=resolve)
        self.assertEqual(flags, [True, True])

    def test_results_carry_cdn_count(self):
        with tempfile.TemporaryDirectory() as d:
            usable = [{"node": probe.parse_uri(VLESS_XHTTP), "latency_ms": 100,
                       "setup_ms": 150, "verdict": "usable", "stage": "data"},
                      {"node": probe.parse_uri(VLESS_REALITY), "latency_ms": 90,
                       "setup_ms": 120, "verdict": "usable", "stage": "data"}]
            swap_meta = {"zap_candidates": 1, "zap_candidate_groups": 1,
                         "swap_proven": 1, "swap_proven_groups": 1,
                         "swap_skipped_deadline": 0}
            infos = [{"zap_candidate": True, "swap_proven": True,
                      "swap_ip": "104.16.132.229"},
                     {"zap_candidate": False, "swap_proven": False,
                      "swap_ip": None}]
            res = probe.write_outputs(d, usable, {}, flags=[True, False],
                                      swap_infos=infos, swap_meta=swap_meta)
            self.assertEqual(res["cdn_count"], 1)
            self.assertEqual(res["swap_proven"], 1)
            self.assertEqual(res["zap_candidates"], 1)
            self.assertEqual(res["usable_by_scheme"], {"vless": 2})
            node0 = res["nodes"][0]
            self.assertEqual(node0["swap_proven"], 1)
            self.assertEqual(node0["swap_ip"], "104.16.132.229")
            body = open(os.path.join(d, "subscription.txt")).read().strip()
            plain = base64.b64decode(body).decode("utf-8")
            self.assertIn("⚡", plain)


class SwapProbeTests(unittest.TestCase):
    """⚡ = data-proven address swap (2026-12-19 tightening). The app
    re-tests the swap live and rejected 28 of our 70 CF-fronted marks
    (vmess 29→4, trojan →0), so CF-fronting alone no longer earns ⚡.
    All swap outcomes here are mocked — no network, no Xray."""

    CF = staticmethod(lambda h: ["104.20.41.120"])

    def _entry(self, uri, lat=100):
        return {"node": probe.parse_uri(uri), "latency_ms": lat,
                "setup_ms": lat + 50, "verdict": "usable", "stage": "data"}

    def _recorder(self, verdict):
        calls = []
        def fn(swapped, ip):
            calls.append((swapped["host"], ip))
            return {"verdict": verdict, "stage": "data",
                    "latency_ms": 120 if verdict == "usable" else None,
                    "setup_ms": 200}
        return fn, calls

    def test_swap_pass_keeps_zap(self):
        usable = [self._entry(VLESS_XHTTP)]
        fn, calls = self._recorder("usable")
        flags, infos, meta = probe.prove_zap(usable, resolve=self.CF, probe_fn=fn)
        self.assertEqual(flags, [True])
        self.assertEqual(meta["swap_proven"], 1)
        self.assertEqual(meta["zap_candidates"], 1)
        self.assertEqual(infos[0]["swap_ip"], probe.SWAP_IPS[0])
        self.assertEqual(infos[0]["swap_latency_ms"], 120)
        # Attempts run in parallel (bounded): all swap IPs probed,
        # fastest proving latency recorded for strength ranking.
        self.assertEqual(sorted(calls),
                         [(ip, ip) for ip in
                          probe.SWAP_IPS[:probe.MAX_SWAP_ATTEMPTS]])
        body = probe.build_subscription(usable, flags)
        self.assertIn("⚡", base64.b64decode(body).decode("utf-8"))

    def test_swap_fail_drops_zap_but_keeps_node(self):
        usable = [self._entry(VLESS_XHTTP), self._entry(TROJAN_WS, lat=200)]
        fn, calls = self._recorder("failed")
        flags, infos, meta = probe.prove_zap(usable, resolve=self.CF, probe_fn=fn)
        self.assertEqual(flags, [False, False])
        self.assertEqual(meta["swap_proven"], 0)
        self.assertEqual(meta["zap_candidates"], 2)
        # Both candidates were swap-probed (bounded attempts each)…
        self.assertEqual(len(calls), 2 * probe.MAX_SWAP_ATTEMPTS)
        # …and both stay published, unmarked.
        body = probe.build_subscription(usable, flags)
        plain = base64.b64decode(body).decode("utf-8")
        self.assertEqual(len(plain.splitlines()), 2)
        self.assertNotIn("⚡", plain)

    def test_non_candidate_never_swap_probed(self):
        usable = [self._entry(VLESS_REALITY)]  # reality: never a candidate
        fn, calls = self._recorder("usable")
        flags, infos, meta = probe.prove_zap(usable, resolve=self.CF, probe_fn=fn)
        self.assertEqual(flags, [False])
        self.assertEqual(calls, [])
        self.assertEqual(meta["zap_candidates"], 0)
        self.assertFalse(infos[0]["zap_candidate"])

    def test_swap_identity_propagation_single_probe(self):
        # Two copies differing ONLY by dial address share one swapped
        # config, so one proof covers both — probed once.
        a = self._entry(VLESS_XHTTP)
        b = self._entry(VLESS_XHTTP.replace("node1", "mirror9"), lat=200)
        fn, calls = self._recorder("usable")
        flags, infos, meta = probe.prove_zap([a, b], resolve=self.CF, probe_fn=fn)
        self.assertEqual(flags, [True, True])
        self.assertEqual(len(calls), probe.MAX_SWAP_ATTEMPTS)
        self.assertEqual(meta["zap_candidate_groups"], 1)
        self.assertEqual(meta["swap_proven_groups"], 1)

    def test_distinct_identities_probed_separately(self):
        # Same credential+path but different SNI → different swapped
        # config → separate proof required (no loose propagation).
        a = self._entry(VLESS_XHTTP)
        b = self._entry(VLESS_XHTTP.replace("cdn.example.net", "other.example.net"),
                        lat=200)
        fn, calls = self._recorder("usable")
        flags, infos, meta = probe.prove_zap([a, b], resolve=self.CF, probe_fn=fn)
        self.assertEqual(flags, [True, True])
        self.assertEqual(len(calls), 2 * probe.MAX_SWAP_ATTEMPTS)
        self.assertEqual(meta["zap_candidate_groups"], 2)

    def test_swap_skips_own_address(self):
        uri = ("vless://%s@%s:443?security=tls&type=xhttp&sni=cdn.example.net"
               "&host=cdn.example.net&path=/xhttp#n" % (UUID, probe.SWAP_IPS[0]))
        usable = [self._entry(uri)]
        fn, calls = self._recorder("usable")
        flags, infos, meta = probe.prove_zap(usable, resolve=self.CF, probe_fn=fn)
        self.assertEqual(flags, [True])
        self.assertNotIn(probe.SWAP_IPS[0], [c[1] for c in calls])

    def test_swapped_node_changes_only_address(self):
        node = probe.parse_uri(VLESS_XHTTP)  # explicit sni/host present
        swapped = probe.swapped_node(node, "104.16.132.229")
        self.assertEqual(swapped["host"], "104.16.132.229")
        orig = probe.build_outbound(node)
        new = probe.build_outbound(swapped)
        self.assertEqual(new["settings"]["address"], "104.16.132.229")
        self.assertEqual(new["streamSettings"], orig["streamSettings"])
        self.assertEqual({k: v for k, v in new["settings"].items() if k != "address"},
                         {k: v for k, v in orig["settings"].items() if k != "address"})

    def test_swapped_node_pins_sni_from_domain(self):
        # No sni/host params: the domain address IS the server name.
        # After the swap it must stay pinned, or TLS behavior changes.
        uri = ("vless://%s@edge.example.org:443?security=tls&type=ws"
               "&path=%%2Fws#n" % UUID)
        node = probe.parse_uri(uri)
        self.assertEqual(probe._tls_server_name(node), "edge.example.org")
        swapped = probe.swapped_node(node, "104.16.132.229")
        self.assertEqual(swapped["params"]["sni"], "edge.example.org")
        out = probe.build_outbound(swapped)
        self.assertEqual(out["settings"]["address"], "104.16.132.229")
        self.assertEqual(out["streamSettings"]["tlsSettings"]["serverName"],
                         "edge.example.org")

    def test_swapped_vmess_pins_sni(self):
        j = {"v": "2", "ps": "v", "add": "node3.example.net", "port": "443",
             "id": UUID, "aid": "0", "net": "ws", "type": "none",
             "host": "", "path": "/vmess", "tls": "tls", "sni": ""}
        node = probe.parse_uri(
            "vmess://" + base64.b64encode(json.dumps(j).encode()).decode())
        swapped = probe.swapped_node(node, "172.66.40.1")
        self.assertEqual(swapped["host"], "172.66.40.1")
        self.assertEqual(swapped["sni"], "node3.example.net")
        out = probe.build_outbound(swapped)
        self.assertEqual(out["settings"]["address"], "172.66.40.1")
        self.assertEqual(out["streamSettings"]["tlsSettings"]["serverName"],
                         "node3.example.net")

    def test_swap_deadline_skips_without_zap(self):
        usable = [self._entry(VLESS_XHTTP)]
        fn, calls = self._recorder("usable")
        flags, infos, meta = probe.prove_zap(
            usable, resolve=self.CF, probe_fn=fn, deadline_ts=0.0)
        self.assertEqual(flags, [False])
        self.assertEqual(calls, [])
        self.assertEqual(meta["swap_skipped_deadline"], 1)

    def test_no_proof_means_no_zap(self):
        # prove_zap without any probe path (no xray, no mock) must
        # grant nothing: no proof, no ⚡.
        usable = [self._entry(VLESS_XHTTP)]
        flags, infos, meta = probe.prove_zap(usable, resolve=self.CF)
        self.assertEqual(flags, [False])
        self.assertEqual(meta["swap_proven"], 0)


class ZapSelectionFixTests(unittest.TestCase):
    """2026-12-19 ⚡ starvation (first swap-only Actions publish, 86
    usable, ⚡=0): selection DID include 972 tls nodes, but usable
    tls+CDN came out 0 — stale public tls+CDN lists pass at ~0-2%
    from the runner while reality passes at ~18%, 238 cert-stage
    failures killed zap candidates, and the CF-DNS candidacy
    pre-filter could zero the swap phase. Fixes: zap quota 50% with
    CF-fronted-first ordering, bucket-aware redistribution (reality
    last), zap rescue passes, cert-pin retry for zap_class, and
    candidacy = every usable tls+CDN node (swap probe is the proof)."""

    def _node(self, uri, src=0):
        n = probe.parse_uri(uri)
        n["_src"] = src
        return n

    def _entry(self, uri, lat=100):
        return {"node": probe.parse_uri(uri), "latency_ms": lat,
                "setup_ms": lat + 50, "verdict": "usable", "stage": "data"}

    def test_zap_slots_guaranteed_under_reality_flood(self):
        nodes = []
        for i in range(2000):  # reality flood
            nodes.append(self._node(VLESS_REALITY.replace("203.0.113.10",
                                                          "203.0.113.%d" % (i % 250 + 1))
                                    .replace("abcd", "s%04d" % i)))
        for i in range(300):   # tls+ws, CF-fronted (front host resolves CF)
            nodes.append(self._node(
                "vless://%s@cf%d.example.net:443?security=tls&type=ws"
                "&host=front%d.example.net&path=/ws&sni=front%d.example.net#n"
                % (UUID, i, i, i)))
        for i in range(300):   # tls+ws, not CF-fronted
            nodes.append(self._node(
                "vless://%s@plain%d.example.net:443?security=tls&type=ws"
                "&host=plain%d.example.net&path=/ws&sni=plain%d.example.net#n"
                % (UUID, i, i, i)))
        resolve = lambda h: ["104.20.41.120"] if h.startswith("front") \
            else ["203.0.113.10"]
        picked = probe.select_candidates(nodes, 200, resolve=resolve)
        self.assertEqual(len(picked), 200)
        zap = [n for n in picked if probe.is_swap_candidate(n)]
        reality = [n for n in picked if probe.node_security(n) == "reality"]
        fronted = [n for n in zap if probe.address_changeable(n, resolve=resolve)]
        self.assertGreaterEqual(len(zap), 125)       # 65% quota = 130
        self.assertLessEqual(len(reality), 35)       # 15% quota, fill-last
        self.assertGreaterEqual(len(fronted), 125)   # CF-fronted first

    def test_swap_probe_runs_on_non_fronted_tls_ws(self):
        # Candidacy widened: a usable tls+ws node whose front host does
        # NOT resolve into CF ranges is still swap-probed; the swap
        # proof alone decides ⚡.
        usable = [self._entry(TROJAN_WS)]
        calls = []
        def fn(swapped, ip):
            calls.append(ip)
            return {"verdict": "usable", "stage": "data",
                    "latency_ms": 100, "setup_ms": 200}
        resolve = lambda h: ["203.0.113.10"]  # nothing CF-fronted
        flags, infos, meta = probe.prove_zap(usable, resolve=resolve, probe_fn=fn)
        self.assertEqual(flags, [True])
        self.assertEqual(meta["zap_candidates"], 1)
        self.assertEqual(meta["cf_fronted_candidates"], 0)
        self.assertIsNone(meta["zap_zero_reason"])
        self.assertTrue(calls)

    def test_zero_zap_reason_no_tls_cdn_usable(self):
        usable = [self._entry(VLESS_REALITY)]
        flags, infos, meta = probe.prove_zap(
            usable, resolve=lambda h: ["104.20.41.120"],
            probe_fn=lambda s, ip: {"verdict": "usable", "stage": "data",
                                    "latency_ms": 1, "setup_ms": 1})
        self.assertEqual(flags, [False])
        self.assertEqual(meta["zap_zero_reason"], "no_tls_cdn_usable")

    def test_zero_zap_reason_all_swap_probes_failed(self):
        usable = [self._entry(VLESS_XHTTP)]
        flags, infos, meta = probe.prove_zap(
            usable, resolve=lambda h: ["104.20.41.120"],
            probe_fn=lambda s, ip: {"verdict": "failed", "stage": "data",
                                    "latency_ms": None, "setup_ms": None})
        self.assertEqual(flags, [False])
        self.assertEqual(meta["swap_probed_groups"], 1)
        self.assertEqual(meta["zap_zero_reason"], "all_swap_probes_failed")

    def test_zero_zap_reason_budget_exhausted(self):
        usable = [self._entry(VLESS_XHTTP)]
        flags, infos, meta = probe.prove_zap(
            usable, resolve=lambda h: ["104.20.41.120"],
            probe_fn=lambda s, ip: {"verdict": "usable", "stage": "data",
                                    "latency_ms": 1, "setup_ms": 1},
            deadline_ts=0.0)
        self.assertEqual(flags, [False])
        self.assertEqual(meta["zap_zero_reason"], "swap_budget_exhausted")

    def test_rescue_candidates_exclude_probed_fronted_first(self):
        nodes = []
        for i in range(10):
            nodes.append(self._node(
                "vless://%s@cf%d.example.net:443?security=tls&type=ws"
                "&host=front%d.example.net&path=/ws&sni=front%d.example.net#n"
                % (UUID, i, i, i)))
        for i in range(10):
            nodes.append(self._node(
                "vless://%s@plain%d.example.net:443?security=tls&type=ws"
                "&host=plain%d.example.net&path=/ws&sni=plain%d.example.net#n"
                % (UUID, i, i, i)))
        nodes.append(self._node(VLESS_REALITY))
        resolve = lambda h: ["104.20.41.120"] if h.startswith("front") \
            else ["203.0.113.10"]
        probed = {probe.node_signature(n) for n in nodes[:5]}  # 5 fronted done
        batch = probe.zap_rescue_candidates(nodes, probed, 8, resolve=resolve)
        self.assertEqual(len(batch), 8)
        self.assertTrue(all(probe.is_swap_candidate(n) for n in batch))
        self.assertTrue(all(probe.node_signature(n) not in probed for n in batch))
        fronted = [n for n in batch if probe.address_changeable(n, resolve=resolve)]
        self.assertGreaterEqual(len(fronted), 5)  # remaining fronted lead
        all_sigs = {probe.node_signature(n) for n in nodes}
        self.assertEqual(probe.zap_rescue_candidates(nodes, all_sigs, 8,
                                                     resolve=resolve), [])

    def test_post_prove_rescue_trigger_counts_proven_not_candidates(self):
        # 31 Dec defect: 168 zap candidates -> 51 proven pre-purify,
        # rescue 0 rounds, cycle 267s/780s. Candidate count must not
        # suppress rescue; proven under the floor with budget left
        # must fire.
        self.assertTrue(probe.zap_rescue_needed(51, 267.0, 780.0, 0))
        self.assertFalse(probe.zap_rescue_needed(60, 267.0, 780.0, 0))
        self.assertFalse(probe.zap_rescue_needed(123, 267.0, 780.0, 0))
        # Rounds exhausted or no room for slice + final-proof reserve.
        self.assertFalse(probe.zap_rescue_needed(
            51, 267.0, 780.0, probe.ZAP_RESCUE_ROUNDS))
        self.assertFalse(probe.zap_rescue_needed(51, 700.0, 780.0, 0))
        self.assertEqual(probe.ZAP_MIN_PROVEN, 60)

    def test_rescue_floor_counts_publishable_not_pre_purification(self):
        # 1 Jan defect: 60 swap-proven pre-purification met the floor,
        # rescue ran 0 rounds, purification published only 12 ⚡.
        usable, flags, infos = [], [], []
        for i in range(60):
            lat = 100 if i < 12 else 900
            usable.append({"node": {}, "latency_ms": lat})
            flags.append(True)
            infos.append({"swap_latency_ms": lat})
        self.assertEqual(
            probe.publishable_zap_count(usable, flags, infos), 12)
        self.assertTrue(probe.zap_rescue_needed(
            probe.publishable_zap_count(usable, flags, infos),
            267.0, 780.0, 0))
        # Fast swapped config counts; Kaser is speed-exempt.
        usable.append({"node": {}, "latency_ms": 900})
        flags.append(True)
        infos.append({"swap_latency_ms": 200})
        usable.append({"node": {"_kaser": True}, "latency_ms": 5000})
        flags.append(True)
        infos.append({"swap_latency_ms": None})
        self.assertEqual(
            probe.publishable_zap_count(usable, flags, infos), 14)

    def test_first_swap_deadline_preserves_rescue_budget(self):
        # Ample remainder: first proof capped, rescue window survives.
        d = probe.first_swap_deadline(267.0, 780.0)
        self.assertLess(d, 780.0 - probe.ZAP_RESCUE_FINAL_RESERVE_S)
        self.assertGreater(d, 267.0)
        # Tight remainder: full budget to the proof, no fake rescue.
        self.assertEqual(probe.first_swap_deadline(700.0, 780.0), 780.0)

    def test_merge_swap_proof_ors_by_identity_and_dedupes(self):
        def entry(host, sni):
            return self._entry(
                "vless://%s@%s:443?security=tls&type=ws&host=%s"
                "&path=/ws&sni=%s#n" % (UUID, host, sni, sni))
        a1 = entry("a1.example.net", "front.example.net")
        a2 = entry("a2.example.net", "front.example.net")  # same identity
        b = entry("b.example.net", "other.example.net")
        info = lambda proven, ip=None: {
            "zap_candidate": True, "cf_fronted": True,
            "swap_proven": proven, "swap_ip": ip,
            "swap_latency_ms": 90 if proven else None,
            "swap_ips": [(ip, 90)] if proven else []}
        usable, flags, infos, added = probe.merge_swap_proof(
            [a1, b], [False, True], [info(False), info(True, "104.16.132.229")],
            [a2, b], [True, False],
            [info(True, "172.66.40.1"), info(False)])
        # a2 appended, duplicate b not; a-group proof upgrades a1;
        # b keeps ⚡ despite the later failed re-probe.
        self.assertEqual(added, 1)
        self.assertEqual(len(usable), 3)
        self.assertEqual(flags, [True, True, True])
        self.assertEqual(infos[0]["swap_ip"], "172.66.40.1")
        meta = probe.refresh_swap_meta(
            {"swap_probed_groups": 3, "swap_skipped_deadline": 0},
            usable, flags, infos)
        self.assertEqual(meta["zap_candidates"], 3)
        self.assertEqual(meta["swap_proven"], 3)
        self.assertEqual(meta["swap_proven_groups"], 2)
        self.assertIsNone(meta["zap_zero_reason"])

    def test_no_cert_retry_for_zap_class_without_insecure_flag(self):
        # Retired 2026-12-23 on measured evidence: cert_pin usable
        # was 0 in 11 sampled publishes while cert retries burned
        # probe time. Only explicit allowInsecure URIs retry.
        node = probe.parse_uri(TROJAN_WS)  # tls+ws, no allowInsecure
        self.assertFalse(probe._wants_insecure(node))
        calls = []
        orig_once, orig_pin = probe.probe_once, probe.fetch_cert_pin
        def fake_once(n, xray_bin, timeout, cert_pin=""):
            calls.append(cert_pin)
            return {"verdict": "failed", "stage": "cert",
                    "latency_ms": None, "setup_ms": None}
        probe.probe_once = fake_once
        probe.fetch_cert_pin = lambda n, timeout=10.0: "ab" * 32
        try:
            res = probe.probe_node(node, "xray", 5.0, 9999999999.0)
        finally:
            probe.probe_once, probe.fetch_cert_pin = orig_once, orig_pin
        self.assertEqual(res["verdict"], "failed")
        self.assertEqual(len(calls), 1)

    def test_cert_retry_kept_for_allow_insecure(self):
        node = probe.parse_uri(TROJAN_WS.replace("#sample-ws", "&allowInsecure=1#sample-ws"))
        self.assertTrue(probe._wants_insecure(node))
        calls = []
        orig_once, orig_pin = probe.probe_once, probe.fetch_cert_pin
        def fake_once(n, xray_bin, timeout, cert_pin=""):
            calls.append(cert_pin)
            if not cert_pin:
                return {"verdict": "failed", "stage": "cert",
                        "latency_ms": None, "setup_ms": None}
            return {"verdict": "usable", "stage": "data",
                    "latency_ms": 90, "setup_ms": 150}
        probe.probe_once = fake_once
        probe.fetch_cert_pin = lambda n, timeout=10.0: "ab" * 32
        try:
            res = probe.probe_node(node, "xray", 5.0, 9999999999.0)
        finally:
            probe.probe_once, probe.fetch_cert_pin = orig_once, orig_pin
        self.assertEqual(res["verdict"], "usable")
        self.assertTrue(res.get("cert_pin"))
        self.assertEqual(len(calls), 2)

    def test_zap_selection_scheme_mix_and_zap_first(self):
        # 2026-12-23 measured: vmess produced 17 of 22 proven ⚡,
        # but priority order filled zap quota with zero vmess.
        # Scheme-weighted pick must include vmess heavily, and zap
        # nodes must lead probe order (deadline cuts reality first).
        import base64 as b64, json as js
        nodes = []
        for i in range(400):
            nodes.append(self._node(
                "trojan://pw@tj%d.example.net:443?security=tls&type=ws"
                "&host=tj%d.example.net&sni=tj%d.example.net&path=/ws#n"
                % (i, i, i), src=0))
        for i in range(400):
            obj = {"v": "2", "ps": "n", "add": "vm%d.example.net" % i,
                   "port": "443", "id": UUID, "aid": "0", "scy": "auto",
                   "net": "ws", "type": "none",
                   "host": "vm%d.example.net" % i, "path": "/ws",
                   "tls": "tls", "sni": "vm%d.example.net" % i}
            uri = "vmess://" + b64.b64encode(
                js.dumps(obj).encode()).decode()
            nodes.append(self._node(uri, src=5))
        for i in range(400):
            nodes.append(self._node(VLESS_REALITY.replace(
                "203.0.113.10", "203.0.113.%d" % (i % 250 + 1)).replace(
                "abcd", "s%04d" % i), src=1))
        picked = probe.select_candidates(
            nodes, 200, resolve=lambda h: ["104.20.41.120"])
        zap = [n for n in picked if probe.is_swap_candidate(n)]
        vmess_zap = [n for n in zap if n["scheme"] == "vmess"]
        self.assertGreaterEqual(len(zap), 125)
        self.assertGreaterEqual(len(vmess_zap), 50)
        self.assertTrue(all(probe.is_swap_candidate(n)
                            for n in picked[:len(zap)]))

    def test_results_carry_reason_and_transport(self):
        with tempfile.TemporaryDirectory() as d:
            usable = [self._entry(VLESS_REALITY)]
            meta = {"candidates_by_transport": {
                        "selected": {"reality/tcp": 1},
                        "usable": {"reality/tcp": 1}},
                    "zap_rescue_rounds": 2, "zap_rescue_probed": 10,
                    "zap_rescue_usable": 0}
            swap_meta = {"zap_candidates": 0, "zap_candidate_groups": 0,
                         "cf_fronted_candidates": 0, "swap_probed_groups": 0,
                         "swap_proven": 0, "swap_proven_groups": 0,
                         "swap_skipped_deadline": 0,
                         "zap_zero_reason": "no_tls_cdn_usable"}
            infos = [{"zap_candidate": False, "cf_fronted": False,
                      "swap_proven": False, "swap_ip": None}]
            res = probe.write_outputs(d, usable, meta, flags=[False],
                                      swap_infos=infos, swap_meta=swap_meta)
            self.assertEqual(res["zap_zero_reason"], "no_tls_cdn_usable")
            self.assertEqual(res["candidates_by_transport"]["usable"],
                             {"reality/tcp": 1})
            self.assertEqual(res["zap_rescue_rounds"], 2)
            self.assertEqual(res["nodes"][0]["cf_fronted"], 0)


class SourcesFileTests(unittest.TestCase):
    def test_sources_txt(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sources.txt")
        urls = probe.load_sources(path)
        self.assertEqual(len(urls), 30)
        self.assertTrue(all(u.startswith("https://") for u in urls))



class YieldRestoreTests(unittest.TestCase):
    def _node(self, host, src=0):
        uri = f"vless://11111111-1111-1111-1111-111111111111@{host}:443?security=tls&type=ws&sni={host}&host={host}&path=%2F"
        n = probe.parse_uri(uri); n["_src"] = src; return n
    def test_state_deprioritizes_failed_and_rotation_changes_slice(self):
        nodes=[self._node(f"h{i}.example.com", i%3) for i in range(60)]
        state={"usable_sigs":set(),"failed_sigs":{probe.node_signature(n) for n in nodes[:30]}}
        picked=probe.select_candidates(nodes,10,resolve=lambda h:[],state=state,seed="a")
        self.assertTrue(all(probe.node_signature(n) not in state["failed_sigs"] for n in picked))
        a={probe.node_signature(n) for n in probe.select_candidates(nodes,10,resolve=lambda h:[],seed="a")}
        b={probe.node_signature(n) for n in probe.select_candidates(nodes,10,resolve=lambda h:[],seed="b")}
        self.assertNotEqual(a,b)
    def test_source_spread(self):
        nodes=[self._node(f"a{i}.example.com",0) for i in range(20)]+[self._node(f"b{i}.example.com",1) for i in range(20)]
        picked=probe._host_spread(nodes,4)
        self.assertEqual({n["_src"] for n in picked},{0,1})
    def test_variant_expansion_only_proven_ips(self):
        n=self._node("front.example.com")
        usable=[{"node":n,"latency_ms":100}]
        infos=[{"zap_candidate":True,"swap_proven":True,"swap_ip":"104.20.41.120","swap_latency_ms":90,"swap_ips":[("104.20.41.120",90),("172.66.40.1",95)]}]
        u,f,i,added=probe.expand_swap_variants(usable,[True],infos)
        self.assertEqual((len(u),added),(3,2));self.assertTrue(all(f))
        self.assertIn("104.20.41.120",u[1]["node"]["uri"])
    def test_probe_state_roundtrip(self):
        import tempfile,os
        with tempfile.TemporaryDirectory() as d:
            path=os.path.join(d,"probe_state.json")
            probe.save_probe_state(path,{"a","b"},{"a"},3)
            st=probe.load_probe_state(path)
            self.assertEqual(st["usable_sigs"],{"a"});self.assertEqual(st["failed_sigs"],{"b"});self.assertEqual(st["cycle"],3)

class C10MemoryTests(unittest.TestCase):
    def _n(self,host="a.example.com",kaser=False):
        n=probe.parse_uri("vless://11111111-1111-1111-1111-111111111111@%s:443?security=tls&type=ws&host=%s&path=%%2F#x"%(host,host))
        n["_kaser"]=kaser; return n
    def test_kept_accumulates_and_carries(self):
        st=probe.load_probe_state("/nonexistent/x.json"); n=self._n()
        probe.update_probe_state(st,[(n,{"verdict":"usable","latency_ms":120})],now=1000)
        self.assertEqual(len(st["kept"]),1)
        carried=probe.carried_kept_entries(st,set(),now=2000)
        self.assertEqual(len(carried),1); self.assertEqual(carried[0]["ok_rate"],1.0)
        self.assertEqual(probe.carried_kept_entries(st,set(),now=1000+21601),[])
    def test_kaser_failsafe_carries_probed_failed_within_freshness(self):
        # 30 Dec defect: Kaser probed+failed all cycle -> carried skip
        # zeroed kaser despite proof 2.7h old. Fail-safe must carry.
        st=probe.load_probe_state("/nonexistent/x.json"); k=self._n("k.example.com",True)
        probe.update_probe_state(st,[(k,{"verdict":"usable","latency_ms":900})],now=1000)
        probe.update_probe_state(st,[(k,{"verdict":"failed","stage":"data"})],now=1000+9700)
        sig=probe.node_signature(k)
        # Permanence (31 Dec): proven Kaser carries every feed even
        # without the old zero-only fail-safe flag.
        self.assertEqual(len(probe.carried_kept_entries(st,{sig},now=1000+9700)),1)
        carried=probe.carried_kept_entries(st,{sig},now=1000+9700,kaser_failsafe=True)
        self.assertEqual(len(carried),1)
        self.assertTrue(carried[0]["kaser_failsafe"]); self.assertTrue(carried[0]["node"]["_kaser"])
        # No expiry for Kaser (Omar: every feed, never zero): proof
        # far older than CARRY_MAX_AGE_S still carries.
        old=probe.carried_kept_entries(
            st,{sig},now=1000+probe.CARRY_MAX_AGE_S*100,kaser_failsafe=True)
        self.assertEqual(len(old),1); self.assertTrue(old[0]["kaser_failsafe"])
    def test_kaser_permanence_variants_and_partial_fresh(self):
        # 31 Dec defect: feed \u2620\ufe0f7 = 3 bases + 4 swap variants, but
        # only bases were in kept-state; next all-fail cycle carried
        # \u2620\ufe0f3. The published set itself must be recorded merge-only
        # and carried whole, variants included, partial-fresh too.
        st=probe.load_probe_state("/nonexistent/x.json")
        bases=[self._n("k%d.example.com"%i,True) for i in range(3)]
        for b in bases:
            probe.update_probe_state(st,[(b,{"verdict":"usable","latency_ms":900})],now=1000)
        entries=[{"node":b,"latency_ms":900} for b in bases]
        for b,ip in [(bases[0],"104.16.132.229"),(bases[0],"104.20.41.120"),
                     (bases[1],"172.66.40.1"),(bases[2],"162.159.140.10")]:
            v=probe.swapped_node(b,ip); v["uri"]=probe.swapped_uri(b,ip); v["_kaser"]=True
            entries.append({"node":v,"latency_ms":800,"swap_latency_ms":800})
        self.assertEqual(probe.record_kaser_proven(st,entries,[True]*7,now=1000),7)
        # Next cycle: every Kaser probed and failed -> carry all 7.
        probed={probe.node_signature(b) for b in bases}
        carried=[u for u in probe.carried_kept_entries(st,probed,now=2000)
                 if u["node"].get("_kaser")]
        self.assertEqual(len(carried),7)
        # Partial-fresh: 1 base fresh-usable, caller dedupes it; the
        # other 6 proven entries must still carry (no shrink).
        have={probe.node_signature(bases[0])}
        rest=[u for u in carried if probe.node_signature(u["node"]) not in have]
        self.assertEqual(len(rest),6)
        # Merge-only: recording a smaller later set never deletes.
        self.assertEqual(probe.record_kaser_proven(st,entries[:1],[False],now=3000),7)
    def test_kaser_proven_seed_from_previous_feed(self):
        import tempfile,os,base64
        st=probe.load_probe_state("/nonexistent/x.json")
        k=self._n("k.example.com",True); plain=self._n("a.example.com")
        lines=[probe.rename_uri(k,1,900,cdn=True),probe.rename_uri(plain,2,100)]
        with tempfile.TemporaryDirectory() as d:
            path=os.path.join(d,"subscription.txt")
            open(path,"w").write(base64.b64encode("\n".join(lines).encode()).decode())
            self.assertEqual(probe.seed_kaser_proven_from_subscription(st,path),1)
            self.assertEqual(probe.seed_kaser_proven_from_subscription(st,path),0)
        carried=[u for u in probe.carried_kept_entries(st,set(),now=2000)
                 if u["node"].get("_kaser")]
        self.assertEqual(len(carried),1)

    def test_kaser_permanent_zap_restored_not_stripped(self):
        # Omar 2 Jan: kaser_proven zap=True x8 but feed showed
        # only 4 zap: naming used this-cycle flags only.
        st=probe.load_probe_state("/nonexistent/x.json")
        k=self._n("k.example.com",True); plain=self._n("a.example.com")
        probe.record_kaser_proven(st,[{"node":k,"latency_ms":900}],[True],now=1000)
        usable=[{"node":k},{"node":plain}]
        flags,restored=probe.apply_permanent_kaser_zap(
            st,usable,[False,False],[{},{}])
        self.assertEqual(flags,[True,False]); self.assertEqual(restored,1)
        # Swap variant of same identity also restored.
        v=probe.swapped_node(k,"104.16.132.229"); v["_kaser"]=True
        flags2,restored2=probe.apply_permanent_kaser_zap(
            st,[{"node":v}],[False],[{}])
        self.assertEqual(flags2,[True]); self.assertEqual(restored2,1)
    def test_kaser_proven_state_roundtrip(self):
        import tempfile,os
        st=probe.load_probe_state("/nonexistent/x.json"); k=self._n("k.example.com",True)
        probe.record_kaser_proven(st,[{"node":k,"latency_ms":900}],[True],now=1000)
        with tempfile.TemporaryDirectory() as d:
            p=os.path.join(d,"s.json"); probe.save_probe_state(p,set(),set(),5,state=st)
            st2=probe.load_probe_state(p)
            self.assertEqual(len(st2["kaser_proven"]),1)
    def test_kaser_failsafe_never_carries_non_kaser_probed(self):
        st=probe.load_probe_state("/nonexistent/x.json"); n=self._n()
        probe.update_probe_state(st,[(n,{"verdict":"usable","latency_ms":100})],now=1000)
        sig=probe.node_signature(n)
        self.assertEqual(probe.carried_kept_entries(
            st,{sig},now=2000,kaser_failsafe=True),[])
    def test_drop_after_two_fails_bans(self):
        st=probe.load_probe_state("/nonexistent/x.json"); n=self._n()
        probe.update_probe_state(st,[(n,{"verdict":"usable","latency_ms":1})],now=1000)
        probe.update_probe_state(st,[(n,{"verdict":"failed","stage":"data"})],now=2000)
        self.assertEqual(len(st["kept"]),1)
        probe.update_probe_state(st,[(n,{"verdict":"failed","stage":"data"})],now=3000)
        self.assertEqual(len(st["kept"]),0); self.assertEqual(len(st["banned"]),1)
        self.assertEqual(probe._state_rank(n,st),4)
        self.assertEqual(probe.select_candidates([n],10,state=st),[])
    def test_fresh_fail_tried_ttl_and_kaser_exempt(self):
        st=probe.load_probe_state("/nonexistent/x.json"); n=self._n(); k=self._n("k.example.com",True)
        probe.update_probe_state(st,[(n,{"verdict":"failed","stage":"tcp"}),(k,{"verdict":"failed","stage":"tcp"})],now=1000)
        self.assertEqual(len(st["tried"]),1)
    def test_state_v2_roundtrip(self):
        import tempfile,os
        st=probe.load_probe_state("/nonexistent/x.json"); n=self._n()
        probe.update_probe_state(st,[(n,{"verdict":"usable","latency_ms":50})],now=1000)
        with tempfile.TemporaryDirectory() as d:
            p=os.path.join(d,"s.json"); probe.save_probe_state(p,set(),set(),5,state=st)
            st2=probe.load_probe_state(p)
            self.assertEqual(len(st2["kept"]),1); self.assertEqual(st2["tests"],1)
    def test_source_stats(self):
        uri="vless://11111111-1111-1111-1111-111111111111@a.example.com:443?security=tls#x"
        stats=probe.source_stats([(0,uri),(1,uri)],[])
        self.assertEqual(stats[0]["unique_new"],1); self.assertEqual(stats[1]["unique_new"],0)

if __name__ == "__main__":
    unittest.main()

class KaserSourceTests(unittest.TestCase):
    def test_kaser_mark_and_zap_only_when_proven(self):
        uri = "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=ws&host=example.com&path=%2F#x"
        nodes = probe.collect_candidates([(-1, uri), (0, uri)])
        self.assertEqual(len(nodes), 1)
        self.assertTrue(nodes[0]["_kaser"])
        self.assertIn("☠️", probe.display_name(nodes[0], 1, 100, cdn=False))
        self.assertNotIn("⚡", probe.display_name(nodes[0], 1, 100, cdn=False))
        self.assertIn("☠️⚡", probe.display_name(nodes[0], 1, 100, cdn=True))
    def test_aes_known_vector(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(probe._aes_block(pt, probe._expand_key(key)).hex(),
                         "8ea2b7ca516745bfeafc49904b496089")
class KaserFailSafeTests(unittest.TestCase):
    def test_last_good_preserved_when_no_usable(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d,"subscription.txt"),"w").write("LASTGOOD\n")
            r=probe.write_outputs(d,[],{"generated_at":"x"},flags=[])
            self.assertTrue(r["preserved_previous_subscription"])
            self.assertEqual(open(os.path.join(d,"subscription.txt")).read().strip(),"LASTGOOD")

class KaserStagesTests(unittest.TestCase):
    def _nodes(self):
        uris = [
            "vless://11111111-1111-1111-1111-111111111111@a.example.com:443?security=tls&type=ws&host=a.example.com&path=%2F#k1",
            "trojan://secret-pass@b.example.com:443?security=tls&type=tcp&sni=b.example.com#k2",
            "vless://22222222-2222-2222-2222-222222222222@c.example.com:443?security=reality&type=tcp&sni=www.example.com&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=abcd#k3",
        ]
        return probe.collect_candidates([(-1, "\n".join(uris))])

    def test_failure_classification_and_retry_recovery(self):
        nodes = self._nodes()
        store = {}
        # node0 fails cert then recovers on retry; node1 tcp twice;
        # node2 never probed.
        probe.record_kaser_attempt(store, nodes[0], {"verdict": "failed", "stage": "cert"})
        probe.record_kaser_attempt(store, nodes[0], {"verdict": "usable", "stage": "data"})
        probe.record_kaser_attempt(store, nodes[1], {"verdict": "failed", "stage": "tcp"})
        probe.record_kaser_attempt(store, nodes[1], {"verdict": "failed", "stage": "tcp"})
        # Non-kaser attempts are ignored.
        other = dict(nodes[1]); other["_kaser"] = False
        probe.record_kaser_attempt(store, other, {"verdict": "failed", "stage": "data"})
        ks = probe.build_kaser_stages(
            store, nodes, {probe.node_signature(nodes[0])}, fetched=3)
        self.assertEqual(ks["fetched"], 3)
        self.assertEqual(ks["candidates"], 3)
        self.assertEqual(ks["probed"], 2)
        self.assertEqual(ks["usable"], 1)
        self.assertEqual(ks["failed"], 2)
        self.assertEqual(ks["retry_attempted"], 2)
        self.assertEqual(ks["retry_recovered"], 1)
        self.assertEqual(ks["final_stage_counts"], {"tcp": 1, "not_probed": 1})
        self.assertEqual(ks["attempt_stage_counts"],
                         {"cert": 1, "data": 1, "tcp": 2})
        self.assertTrue(ks["nodes"][0]["retry_recovered"])
        self.assertEqual(ks["nodes"][1]["attempts"], ["tcp", "tcp"])
        self.assertEqual(ks["nodes"][2]["final_stage"], "not_probed")

    def test_kaser_stages_carry_no_secrets(self):
        nodes = self._nodes()
        store = {}
        for n in nodes:
            probe.record_kaser_attempt(store, n, {"verdict": "failed", "stage": "data"})
        blob = json.dumps(probe.build_kaser_stages(store, nodes, set(), fetched=3))
        for leak in ("secret-pass", "a.example.com", "b.example.com",
                     "11111111-1111", "vless://", "trojan://"):
            self.assertNotIn(leak, blob)

    def test_fetch_error_classified(self):
        ks = probe.build_kaser_stages({}, [], set(), fetched=0,
                                      fetch_error="URLError")
        self.assertEqual(ks["fetch_error"], "URLError")
        self.assertEqual(ks["failed"], 0)

    def test_write_outputs_always_has_kaser_stages(self):
        with tempfile.TemporaryDirectory() as d:
            r = probe.write_outputs(d, [], {"generated_at": "x"}, flags=[])
            self.assertIn("kaser_stages", r)
            self.assertEqual(r["kaser_stages"]["candidates"], 0)
            ks = probe.build_kaser_stages({}, [], set(), fetched=14)
            r2 = probe.write_outputs(d, [], {"kaser_stages": ks}, flags=[])
            self.assertEqual(r2["kaser_stages"]["fetched"], 14)

class QualityPurificationTests(unittest.TestCase):
    def _e(self, host, lat=200, n=0, ok=0, kaser=False, stage="data", lastok=0):
        node = probe.parse_uri(
            "vless://%s@%s:443?security=tls&type=ws&host=%s&path=%%2F#x"
            % (UUID, host, host))
        node["_kaser"] = kaser
        return {"node": node, "latency_ms": lat, "stage": stage,
                "history_n": n, "history_ok": ok, "lastok": lastok}

    def test_wilson_one_shot_below_veteran(self):
        self.assertLess(probe._wilson_lower(1, 1), probe._wilson_lower(9, 10))

    def test_kaser_zap_first_and_veteran_before_one_shot(self):
        one = self._e("one.example.com", lat=50, n=1, ok=1)
        vet = self._e("vet.example.com", lat=600, n=10, ok=9)
        kas = self._e("kas.example.com", lat=900, n=1, ok=1, kaser=True)
        rest = self._e("rest.example.com", lat=10, n=10, ok=10)
        usable = [one, vet, kas, rest]
        flags = [True, True, True, False]
        infos = [{"swap_latency_ms": u["latency_ms"]} for u in usable]
        out, _f, _i, stats = probe.purify_and_rank(usable, flags, infos, now=10000)
        hosts = [u["node"]["host"] for u in out]
        self.assertEqual(hosts, ["kas.example.com", "vet.example.com",
                                 "one.example.com", "rest.example.com"])
        self.assertEqual(out[1]["quality_tier"], "elite")
        self.assertIn("quality_criteria", stats)

    def test_carried_low_rate_and_slow_dropped_kaser_kept(self):
        st = probe.load_probe_state("/nonexistent/x.json")
        def keep(host, n, ok, lat, kaser=False):
            e = self._e(host, kaser=kaser)
            st["kept"][probe.node_signature(e["node"])] = {
                "uri": e["node"]["uri"], "scheme": "vless", "n": n, "ok": ok,
                "cf": 0, "lat": lat, "lastok": 9000, "kaser": 1 if kaser else 0}
        keep("good.example.com", 10, 9, 300)
        keep("low.example.com", 10, 3, 300)
        keep("slow.example.com", 10, 10, 9000)
        keep("kas.example.com", 10, 3, 9000, kaser=True)
        carried = probe.carried_kept_entries(st, set(), now=10000)
        hosts = {u["node"]["host"] for u in carried}
        self.assertEqual(hosts, {"good.example.com", "kas.example.com"})

    def test_cap_cuts_weakest_kaser_exempt(self):
        usable = [self._e("h%d.example.com" % i, lat=100 + i, n=10, ok=10)
                  for i in range(5)]
        usable.append(self._e("kas.example.com", lat=9999, kaser=True))
        flags = [False] * len(usable)
        infos = [{} for _ in usable]
        old = probe.MAX_PUBLISHED_PER_PROTOCOL
        probe.MAX_PUBLISHED_PER_PROTOCOL = 3
        try:
            out, _f, _i, stats = probe.purify_and_rank(
                usable, flags, infos, now=10000)
        finally:
            probe.MAX_PUBLISHED_PER_PROTOCOL = old
        hosts = [u["node"]["host"] for u in out]
        self.assertIn("kas.example.com", hosts)
        self.assertNotIn("h4.example.com", hosts)
        self.assertEqual(stats["quality_dropped_cap"], 2)

    def test_non_kaser_speed_over_0_7s_dropped_kaser_exempt(self):
        usable = [self._e("edge.example.com", lat=700),
                  self._e("over.example.com", lat=701),
                  self._e("slow.example.com", lat=11300),
                  self._e("kas.example.com", lat=5000, kaser=True)]
        flags = [True, True, False, True]
        infos = [{"swap_latency_ms": u["latency_ms"]} for u in usable]
        out, out_f, _i, stats = probe.purify_and_rank(
            usable, flags, infos, now=10000)
        hosts = [u["node"]["host"] for u in out]
        self.assertEqual(set(hosts), {"edge.example.com", "kas.example.com"})
        self.assertEqual(stats["quality_dropped_speed"], 2)
        self.assertEqual(
            stats["quality_criteria"]["max_published_latency_ms_non_kaser"],
            700)

class EgyptMeasureTest(unittest.TestCase):
    def _e(self, host, lat=300, kaser=False, port=443):
        node = {"scheme": "vless", "host": host, "port": port,
                "uri": "vless://u@%s:%d?security=tls&type=ws#x" % (host, port)}
        if kaser:
            node["_kaser"] = True
        return {"node": node, "latency_ms": lat}

    def test_egypt_estimate_and_kaser_never_sent(self):
        usable = [self._e("a.example.com", 300), self._e("a.example.com", 350),
                  self._e("kas.example.com", 1000, kaser=True)]
        seen = []
        def fake(host, port):
            seen.append(host)
            return 45
        stats = probe.egypt_measure_entries(
            usable, flags=[True, True, True],
            swap_infos=[{"swap_ip": "104.20.41.120",
                         "swap_latency_ms": 200}] * 3,
            measure_fn=fake)
        # Original + swapped configs measured; Kaser never sent.
        self.assertEqual(sorted(seen), ["104.20.41.120", "a.example.com"])
        self.assertNotIn("kas.example.com", seen)
        self.assertEqual(usable[0]["egypt_est_ms"], 245)
        self.assertEqual(probe.display_latency_ms(usable[0]), 245)
        self.assertEqual(usable[0]["latency_source"],
                         "egypt_tcp+runner_data_estimate")
        self.assertNotIn("egypt_est_ms", usable[2])
        self.assertEqual(stats["measured"], 2)

    def test_egypt_failure_no_fallback_gate_drops(self):
        usable = [self._e("a.example.com", 300)]
        stats = probe.egypt_measure_entries(
            usable, flags=[True], swap_infos=[{}],
            measure_fn=lambda h, p: None)
        self.assertNotIn("egypt_est_ms", usable[0])
        self.assertEqual(usable[0]["latency_source"], "egypt_unmeasured")
        self.assertEqual(stats["failed"], 1)
        out, _f, _i, pstats = probe.purify_and_rank(
            usable, [True], [{}], now=10000, require_egypt=True)
        self.assertEqual(out, [])
        self.assertEqual(pstats["quality_dropped_egypt_unmeasured"], 1)
        self.assertEqual(pstats["quality_dropped_egypt_unmeasured_zap"], 1)

    def test_purify_filters_on_egypt_estimate(self):
        e = self._e("a.example.com", 680)
        e["egypt_tcp_ms"] = 45
        e["egypt_est_ms"] = 725  # runner 0.68s but Egypt est over cap
        out, _f, _i, stats = probe.purify_and_rank(
            [e], [False], [{}], now=10000)
        self.assertEqual(out, [])
        self.assertEqual(stats["quality_dropped_speed"], 1)

    def test_zap_slow_original_fast_swap_survives(self):
        # 107->40 collapse: original-address latency 3s, swapped
        # config data-proven at 200ms -> must publish, name on swap.
        e = self._e("a.example.com", 3000)
        out, _f, _i, stats = probe.purify_and_rank(
            [e], [True], [{"swap_latency_ms": 200, "swap_ip": "104.20.41.120"}],
            now=10000)
        self.assertEqual(len(out), 1)
        self.assertEqual(probe.display_latency_ms(out[0]), 200)
        # Egypt estimate bases on swap latency, not original.
        probe.egypt_measure_entries(
            out, flags=[True],
            swap_infos=[{"swap_ip": "104.20.41.120", "swap_latency_ms": 200}],
            measure_fn=lambda h, p: 50)
        self.assertEqual(out[0]["egypt_est_ms"], 250)

    def test_zap_fast_original_slow_group_swap_survives(self):
        # 101->27 collapse: group representative swap RTT 2.5s, but
        # each member's published original config is fast and proven.
        # Whole proven group must not drop on the representative.
        entries = [self._e("a.example.com", 200),
                   self._e("b.example.com", 650)]
        infos = [{"swap_latency_ms": 2500, "swap_ip": "104.20.41.120"}] * 2
        out, out_f, _i, stats = probe.purify_and_rank(
            entries, [True, True], infos, now=10000)
        self.assertEqual(len(out), 2)
        self.assertEqual(stats["quality_dropped_speed_zap"], 0)
        self.assertEqual(probe.display_latency_ms(out[0]), 200)
        # Egypt estimate bases on fastest proven config, not swap-only.
        probe.egypt_measure_entries(
            out, flags=out_f, swap_infos=infos,
            measure_fn=lambda h, p: 45)
        self.assertEqual(sorted(e["egypt_est_ms"] for e in out), [245, 695])
        out2, _f2, _i2, _s2 = probe.purify_and_rank(
            out, out_f, infos, now=10000)
        self.assertEqual(len(out2), 2)

    def test_write_outputs_swap_proven_is_published(self):
        import tempfile
        e = self._e("a.example.com", 200)
        with tempfile.TemporaryDirectory() as d:
            r = probe.write_outputs(
                d, [e], {"generated_at": "x"}, flags=[True],
                swap_infos=[{"zap_candidate": True, "swap_proven": True,
                             "swap_ip": "104.20.41.120"}],
                swap_meta={"swap_proven": 101, "swap_proven_groups": 27})
        self.assertEqual(r["swap_proven"], 1)
        self.assertEqual(r["swap_proven_published"], 1)
        self.assertEqual(r["swap_proven_before_purification"], 101)


class EgyptGateAllTest(unittest.TestCase):
    def _e(self, host, lat=300, kaser=False):
        node = {"scheme": "vless", "host": host, "port": 443,
                "uri": "vless://u@%s:443?security=tls#x" % host}
        if kaser:
            node["_kaser"] = True
        return {"node": node, "latency_ms": lat}

    def test_non_zap_measured_from_egypt(self):
        usable = [self._e("a.example.com")]
        seen = []
        stats = probe.egypt_measure_entries(
            usable, flags=[False], swap_infos=[{}],
            measure_fn=lambda h, p: seen.append(h) or 40)
        self.assertEqual(seen, ["a.example.com"])
        self.assertEqual(usable[0]["egypt_est_ms"], 340)
        self.assertEqual(stats["non_zap_measured"], 1)
        out, _f, _i, _s = probe.purify_and_rank(
            usable, [False], [{}], now=10000, require_egypt=True)
        self.assertEqual(len(out), 1)

    def test_kaser_exempt_from_gate_and_never_sent(self):
        usable = [self._e("kas.example.com", 5000, kaser=True)]
        seen = []
        probe.egypt_measure_entries(
            usable, flags=[True], swap_infos=[{}],
            measure_fn=lambda h, p: seen.append(h) or 40)
        self.assertEqual(seen, [])
        out, _f, _i, _s = probe.purify_and_rank(
            usable, [True], [{}], now=10000, require_egypt=True)
        self.assertEqual(len(out), 1)

    def test_cap_measures_zap_first(self):
        usable = [self._e("fast.example.com", 100),
                  self._e("zap.example.com", 400)]
        seen = []
        stats = probe.egypt_measure_entries(
            usable, flags=[False, True], swap_infos=[{}, {}], cap=1,
            measure_fn=lambda h, p: seen.append(h) or 40)
        self.assertEqual(seen, ["zap.example.com"])
        self.assertEqual(stats["zap_measured"], 1)
        self.assertEqual(stats["skipped_cap"], 1)
