"""Framework-free tests for the Gemini chat mode of agents/gemini_client.py. No network, no API key, no Django."""
import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from agents.gemini_client import GeminiConfig, GeminiExplainer, GeminiError, redact_secrets

KEY = "AIzaSyDUMMYDUMMYDUMMYDUMMYDUMMYDUMMY123"


def make(env=None, reply="ok answer", fn=None):
    e = {"GEMINI_API_KEY": KEY, "GEMINI_CHAT_MAX_CALLS_PER_MINUTE": "3"}
    e.update(env or {})
    calls = []
    def chat_fn(contents, system):
        calls.append((contents, system))
        if fn:
            return fn(contents, system)
        return reply
    return GeminiExplainer(GeminiConfig(e), chat_fn=chat_fn), calls


class ChatClientTests(unittest.TestCase):
    def test_not_configured(self):
        g = GeminiExplainer(GeminiConfig({}), chat_fn=lambda c, s: self.fail("must not call"))
        r = g.chat([], "hi")
        self.assertFalse(r["ok"]); self.assertEqual(r["error_code"], "not_configured"); self.assertIn("GEMINI_API_KEY", r["message"])

    def test_success_and_prompt_structure(self):
        g, calls = make(reply="**Hello**")
        r = g.chat([{"role": "user", "content": "q1"}, {"role": "assistant", "content": "a1"}], "q2", app_data='{"alerts": 3}')
        self.assertTrue(r["ok"]); self.assertEqual(r["text"], "**Hello**")
        contents, system = calls[0]
        self.assertEqual([c["role"] for c in contents], ["user", "model", "user"])
        self.assertIn("APPLICATION DATA", contents[-1]["text"]); self.assertIn('"alerts": 3', contents[-1]["text"])
        self.assertIn("Never fabricate", system)
        self.assertNotIn(KEY, repr(r))

    def test_secrets_never_leave_the_machine(self):
        g, calls = make()
        g.chat([], f"my key is {KEY} and password=hunter2 and Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123", app_data="token: abc123secret")
        sent = calls[0][0][-1]["text"]
        for bad in (KEY, "hunter2", "abcdefghijklmnopqrstuvwxyz0123", "abc123secret"):
            self.assertNotIn(bad, sent)
        self.assertIn("[REDACTED", sent)

    def test_ip_redaction_roundtrip(self):
        g, calls = make(env={"GEMINI_REDACT_IPS": "1"}, fn=lambda c, s: "Look at IP_1 first")
        r = g.chat([], "what about 10.1.2.3?", app_data="src 10.1.2.3")
        self.assertNotIn("10.1.2.3", calls[0][0][-1]["text"]); self.assertIn("10.1.2.3", r["text"])
        self.assertEqual(r["notes"], [])          # IP is evidence, so no warning

    def test_rate_limit_per_user(self):
        g, _ = make()
        for _ in range(3):
            self.assertTrue(g.chat([], "x", user_key="u1")["ok"])
        r = g.chat([], "x", user_key="u1")
        self.assertEqual(r["error_code"], "local_rate_limit")
        self.assertTrue(g.chat([], "x", user_key="u2")["ok"])        # other users unaffected

    def test_api_failures_are_classified_and_key_scrubbed(self):
        for exc, code in ((Exception(f"API key not valid {KEY}"), "invalid_api_key"), (Exception("429 RESOURCE_EXHAUSTED"), "quota_exceeded"),
                          (TimeoutError("timed out"), "timeout"), (Exception("503 UNAVAILABLE"), "service_unavailable"), (ValueError("boom"), "request_failed")):
            def boom(c, s, exc=exc): raise exc
            g, _ = make(fn=boom)
            r = g.chat([], "x")
            self.assertFalse(r["ok"]); self.assertEqual(r["error_code"], code); self.assertNotIn(KEY, repr(r))

    def test_sdk_missing_is_reported(self):
        def boom(c, s): raise GeminiError("sdk_not_installed", "google-genai is not installed")
        g, _ = make(fn=boom)
        self.assertEqual(g.chat([], "x")["error_code"], "sdk_not_installed")

    def test_empty_response(self):
        g, _ = make(reply="   ")
        self.assertEqual(g.chat([], "x")["error_code"], "empty_response")

    def test_verification_notes_flag_unverified_claims(self):
        g, _ = make(reply="This is CVE-2021-44228 from 8.8.8.8 and it is a confirmed attack; the blacklisted host...")
        r = g.chat([], "explain", app_data="src 10.0.0.1")
        joined = " ".join(r["notes"])
        self.assertIn("CVE-2021-44228", joined); self.assertIn("8.8.8.8", joined)
        self.assertIn("confirmed attack", joined.lower()); self.assertIn("reputation", joined.lower())

    def test_cve_in_user_data_is_not_flagged(self):
        g, _ = make(reply="You mentioned CVE-2023-1234.")
        self.assertEqual(g.chat([], "what is CVE-2023-1234?")["notes"], [])

    def test_response_secret_scrubbed(self):
        g, _ = make(reply=f"use key {KEY}")
        self.assertNotIn(KEY, g.chat([], "x")["text"])

    def test_leading_model_turn_dropped(self):
        g, calls = make()
        g.chat([{"role": "assistant", "content": "orphan"}], "q")
        self.assertEqual(calls[0][0][0]["role"], "user")

    def test_status_never_exposes_key(self):
        g, _ = make()
        self.assertNotIn(KEY, repr(g.status())); self.assertTrue(g.status()["configured"])

    def test_redact_secrets_private_key_block(self):
        t = "a -----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY----- b"
        self.assertNotIn("MIIE", redact_secrets(t))


if __name__ == "__main__":
    unittest.main()
