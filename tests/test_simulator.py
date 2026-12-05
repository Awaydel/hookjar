from __future__ import annotations

import contextlib
import io
import json
import random
import threading
import time
import unittest
from unittest.mock import patch

from hookjar.rules import detect_provider, verify_hmac_signature
from hookjar.security import REDACTED
from hookjar.server import EventBroker, HookjarHTTPServer, ServerConfig
from hookjar.simulator import TrafficSimulator, build_sim_event, dispatch_once, run_simulation
from hookjar.storage import RequestStore


class TestSimulatorEvents(unittest.TestCase):
    def test_build_sim_event_varied_providers_and_valid_signatures(self) -> None:
        rng = random.Random(42)
        secret = "whsec_sim_test_secret"
        events = [build_sim_event(rng, secret=secret, chaos=False) for _ in range(100)]

        providers_seen: set[str] = set()
        stripe_types: set[str] = set()
        github_events: set[str] = set()
        slack_types: set[str] = set()
        telegram_cmds: set[str] = set()
        api_routes: set[str] = set()
        stripe_ids: set[str] = set()

        for ev in events:
            self.assertIn(ev["method"], ("GET", "POST", "PUT", "DELETE"))
            self.assertTrue(ev["path"].startswith("/"))
            self.assertIsInstance(ev["headers"], list)
            self.assertIsInstance(ev["body"], bytes)

            path_only = ev["path"].split("?", 1)[0]
            if path_only.startswith("/webhooks/"):
                provider = detect_provider(ev["headers"])
                providers_seen.add(provider)
                self.assertEqual(
                    verify_hmac_signature(ev["body"], ev["headers"], secret)[0],
                    "verified",
                )
                payload = json.loads(ev["body"].decode("utf-8"))
                if provider == "stripe":
                    stripe_types.add(payload["type"])
                    stripe_ids.add(payload["id"])
                    self.assertIn(payload["data"]["object"]["currency"], ("usd", "eur"))
                elif provider == "github":
                    hdrs = {k.lower(): v for k, v in ev["headers"]}
                    github_events.add(hdrs["x-github-event"])
                elif provider == "slack":
                    slack_types.add(payload["event"]["type"])
                elif provider == "telegram":
                    telegram_cmds.add(payload["message"]["text"].split()[0])
                elif provider == "glorp":
                    hdrs = {k.lower(): v for k, v in ev["headers"]}
                    self.assertEqual(hdrs.get("x-alien-cat"), "glorp")
            else:
                if ev["method"] == "GET":
                    api_routes.add(ev["path"])
                elif ev["method"] == "PUT":
                    api_routes.add(f"PUT {path_only}")
                    self.assertIsInstance(json.loads(ev["body"].decode("utf-8")), dict)
                elif ev["method"] == "DELETE":
                    self.assertTrue(path_only.startswith("/v1/sessions/sess_"))
                    api_routes.add("DELETE /v1/sessions")

        self.assertEqual(providers_seen, {"stripe", "github", "slack", "telegram", "glorp"})
        self.assertGreaterEqual(len(stripe_types), 3)
        self.assertGreater(len(stripe_ids), 5)
        self.assertEqual(github_events, {"push", "pull_request", "workflow_run"})
        self.assertEqual(slack_types, {"app_mention", "reaction_added"})
        self.assertEqual(telegram_cmds, {"/start", "/deploy", "/status"})
        self.assertEqual(
            api_routes,
            {"/health?source=probe", "PUT /v1/flags/checkout-v2", "DELETE /v1/sessions"},
        )

    def test_build_sim_event_chaos_deterministic(self) -> None:
        secret = "whsec_chaos_secret"
        rng_a = random.Random(42)
        rng_b = random.Random(42)
        events_a = [build_sim_event(rng_a, secret=secret, chaos=True) for _ in range(80)]
        events_b = [build_sim_event(rng_b, secret=secret, chaos=True) for _ in range(80)]

        self.assertEqual(
            [(e["method"], e["path"]) for e in events_a],
            [(e["method"], e["path"]) for e in events_b],
        )

        mismatch_count = 0
        malformed_count = 0
        bearer_leak_count = 0
        query_leak_count = 0
        verified_count = 0

        for ev in events_a:
            hdrs = {k.lower(): v for k, v in ev["headers"]}
            if ev["body"] == b"{broken":
                malformed_count += 1
            if hdrs.get("authorization", "").startswith("Bearer tok_test_"):
                bearer_leak_count += 1
            if "api_key=sk_test_" in ev["path"]:
                query_leak_count += 1

            path_only = ev["path"].split("?", 1)[0]
            if path_only.startswith("/webhooks/"):
                sig_status, _ = verify_hmac_signature(ev["body"], ev["headers"], secret)
                if sig_status == "mismatch":
                    mismatch_count += 1
                elif sig_status == "verified":
                    verified_count += 1

        self.assertGreater(mismatch_count, 0)
        self.assertGreater(malformed_count, 0)
        self.assertGreater(bearer_leak_count, 0)
        self.assertGreater(query_leak_count, 0)
        self.assertGreater(verified_count, 0)


class TestSimulatorServerIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = "sim-server-secret"
        self.store = RequestStore(":memory:")
        self.config = ServerConfig(host="127.0.0.1", port=0, secret=self.secret)
        self.server = HookjarHTTPServer(
            ("127.0.0.1", 0),
            self.store,
            self.config,
            EventBroker(),
        )
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.server_thread.join(timeout=2.0)
        self.store.close()

    def test_dispatch_once_live_closed_and_blocked(self) -> None:
        ev = build_sim_event(random.Random(42), secret=self.secret, chaos=False)
        code = dispatch_once(self.base_url, ev)
        self.assertEqual(code, 200)
        self.assertEqual(self.store.count(), 1)

        with self.assertRaises(ValueError):
            dispatch_once("http://169.254.169.254/latest/meta-data", ev)

        # Pick an ephemeral port that is not listening by binding and closing a server.
        tmp_store = RequestStore(":memory:")
        tmp = HookjarHTTPServer(("127.0.0.1", 0), tmp_store, ServerConfig(), EventBroker())
        closed_port = tmp.server_port
        tmp.server_close()
        tmp_store.close()
        self.assertEqual(dispatch_once(f"http://127.0.0.1:{closed_port}", ev, timeout=1.0), 0)

    def test_traffic_simulator_background_lifecycle_and_restart(self) -> None:
        sim = TrafficSimulator(
            self.base_url,
            rate_per_sec=40.0,
            max_events=0,
            secret=self.secret,
            chaos=True,
            seed=42,
        )
        self.assertFalse(sim.is_running)
        sim.start()
        # Repeated start while already active must not spawn a second thread.
        sim.start()
        self.assertTrue(sim.is_running)

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            snap = sim.status()
            if snap["sent_count"] >= 3 and self.store.count() >= 3:
                break
            time.sleep(0.02)

        snap = sim.status()
        self.assertTrue(snap["running"])
        self.assertGreaterEqual(snap["sent_count"], 3)
        self.assertEqual(snap["rate_per_sec"], 40.0)
        self.assertTrue(snap["chaos"])
        self.assertIsNone(snap["last_error"])
        self.assertGreaterEqual(self.store.count(), 3)

        sim.stop(timeout=2.0)
        self.assertFalse(sim.is_running)
        after_stop = sim.status()
        self.assertFalse(after_stop["running"])
        count_at_stop = self.store.count()
        time.sleep(0.08)
        self.assertEqual(self.store.count(), count_at_stop)

        # Restarting the same controller with bounded max_events works cleanly.
        sim.max_events = 2
        sim.start()
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and sim.is_running:
            time.sleep(0.02)
        sim.stop(timeout=2.0)
        self.assertFalse(sim.is_running)
        self.assertEqual(sim.status()["sent_count"], 2)
        self.assertEqual(self.store.count(), count_at_stop + 2)
        self.assertFalse(
            any(t.name == "hookjar-traffic-simulator" and t.is_alive() for t in threading.enumerate())
        )

    def test_traffic_simulator_validation_and_unreachable_error(self) -> None:
        with self.assertRaises(ValueError):
            TrafficSimulator(self.base_url, rate_per_sec=0)
        with self.assertRaises(ValueError):
            TrafficSimulator(self.base_url, max_events=-1)
        with self.assertRaises(ValueError):
            TrafficSimulator("http://169.254.169.254/latest/meta-data")

        tmp_store = RequestStore(":memory:")
        tmp = HookjarHTTPServer(("127.0.0.1", 0), tmp_store, ServerConfig(), EventBroker())
        closed_port = tmp.server_port
        tmp.server_close()
        tmp_store.close()

        sim = TrafficSimulator(f"http://127.0.0.1:{closed_port}", rate_per_sec=100.0, max_events=1, seed=42)
        sim.start()
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and sim.is_running:
            time.sleep(0.02)
        sim.stop(timeout=2.0)
        self.assertEqual(sim.sent_count, 0)
        self.assertIsNotNone(sim.last_error)

    def test_run_simulation_exact_max_events(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            sent = run_simulation(
                self.base_url,
                rate_per_sec=50.0,
                max_events=5,
                secret=self.secret,
                chaos=False,
                seed=42,
                quiet=False,
            )
        self.assertEqual(sent, 5)
        self.assertEqual(self.store.count(), 5)
        out = buf.getvalue()
        self.assertIn("simulating traffic ->", out)
        self.assertIn("[5] ", out)

        records = self.store.list(limit=10)
        for rec in records:
            if rec.path.startswith("/webhooks/"):
                self.assertEqual(rec.signature_status, "verified")

    def test_run_simulation_chaos_triggers_shield_redaction_and_sig_mismatch(self) -> None:
        sent = run_simulation(
            self.base_url,
            rate_per_sec=500.0,
            max_events=80,
            secret=self.secret,
            chaos=True,
            seed=42,
            quiet=True,
        )
        self.assertEqual(sent, 80)
        self.assertEqual(self.store.count(), 80)

        records = self.store.list(limit=100)
        redacted_bearer = any(
            dict((k.lower(), v) for k, v in rec.to_detail_dict(redact=True)["headers"]).get("authorization")
            == REDACTED
            for rec in records
        )
        redacted_query = any(
            f"api_key={REDACTED.replace('[', '%5B').replace(']', '%5D')}"
            in rec.to_detail_dict(redact=True)["query_string"]
            or REDACTED in rec.to_detail_dict(redact=True)["query_string"]
            for rec in records
        )
        sig_mismatch = any(rec.signature_status == "mismatch" for rec in records)
        self.assertTrue(redacted_bearer)
        self.assertTrue(redacted_query)
        self.assertTrue(sig_mismatch)

    def test_run_simulation_keyboard_interrupt(self) -> None:
        with patch("hookjar.simulator.time.sleep", side_effect=KeyboardInterrupt):
            sent = run_simulation(
                self.base_url,
                rate_per_sec=10.0,
                max_events=0,
                secret=self.secret,
                seed=42,
                quiet=True,
            )
        self.assertEqual(sent, 1)
        self.assertEqual(self.store.count(), 1)


if __name__ == "__main__":
    unittest.main()
