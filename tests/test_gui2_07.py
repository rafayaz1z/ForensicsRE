"""GUI v2 step 7 (branch gui2-07): the Assistant panel. The rule-made answers come from helper/chat.ask(), the same
function as run.py ask (same text, same ask_answered custody entry); the selection in the workbench is the context;
suggestions become links to Choose analyses (asking never runs anything). The optional local AI (run.py ask --ai-chat)
is off by default, refused plainly when it is off or LM Studio is not running, and otherwise runs as a job.
The "LM Studio" here is our own small fake server on 127.0.0.1 (no model, no other computer)."""
import json
import socket
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from builders import build_pe  # noqa: E402
from gui2test import V2Case, demo_image, run_cli  # noqa: E402
from forensicsre.core.case import Case  # noqa: E402
from forensicsre.helper import chat  # noqa: E402


def custody(root, cid):
    return [json.loads(x) for x in (Path(root) / "cases" / cid / "custody.jsonl").read_text(encoding="utf-8").splitlines() if x]


class FakeModel:
    """Answers /v1/chat/completions like LM Studio would, after `delay` seconds."""

    def __init__(self, reply, delay=0.0):
        outer = self
        self.calls = 0

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                outer.calls += 1
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                import time
                time.sleep(delay)
                body = json.dumps({"choices": [{"message": {"content": reply}, "finish_reason": "stop"}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Base(V2Case):
    def setUp(self):
        super().setUp()
        img = self.tmp / "laptop.001"
        img.write_bytes(demo_image())
        pe = self.tmp / "tool.exe"
        pe.write_bytes(build_pe(imports=[("ws2_32.dll", ["connect", "send"])]))
        for cid in ("AS-1", "AS-2"):
            run_cli(self.root, "init", "--case-id", cid, "--examiner", "T", "--authorized")
            run_cli(self.root, "evidence", "add", str(img), "--case", cid)
            run_cli(self.root, "evidence", "add", str(pe), "--case", cid)
            self.assertEqual(run_cli(self.root, "analyze", "--case", cid, "--evidence", "E001", "--addon", "disk")[0], 0)

    def ask(self, fields, cid="AS-1"):
        return self.v2_post_json(f"c/{cid}/assist/ask", dict(fields, fmt="json"))

    def config(self, **kw):
        cfg = {"enabled": True, "base_url": "http://127.0.0.1:1234/v1", "model": "fake-model", "timeout_seconds": 300}
        cfg.update(kw)
        (self.root / "ai_config.json").write_text(json.dumps(cfg), encoding="utf-8")


class ChatIntents(Base):
    def test_explain_and_addon_fit_in_run_py_ask(self):
        case = Case(self.root, "AS-1")
        a = chat.build_answer(case, "explain F0002", self.root)
        self.assertEqual((a["intent"], a["finding_ids"]), ("why", ["F0002"]))
        a = chat.build_answer(case, "Which add-on fits E002?", self.root)
        self.assertEqual(a["intent"], "addon_fit")
        self.assertIn("E002", a["text"])
        self.assertNotIn("E001 ", a["text"])
        self.assertIn("chooses programs_malware", a["text"])
        self.assertEqual([(s["addon"], s["evidence_id"]) for s in a["suggestions"]][:1], [("programs_malware", "E002")])
        a = chat.build_answer(case, "which add-on fits this file", self.root)
        self.assertIn("E001", a["text"])
        self.assertIn("Already run on it: disk.", a["text"])
        self.assertEqual(chat.build_answer(case, "blah blah", self.root)["intent"], "unknown")
        self.assertIn("Which add-on fits this file", chat.build_answer(case, "blah", self.root)["text"])


class Panel(Base):
    def test_panel_markup_and_ai_toggle_off(self):
        status, text = self.v2("c/AS-1/")
        self.assertEqual(status, 200)
        for want in ('id="assist-btn"', 'id="assist"', 'id="ai-toggle"', "EXPERIMENTAL", "What should I do next?",
                     "Explain this finding", "What was not checked?", "Which add-on fits this file?",
                     "can have a wrong meaning"):
            self.assertTrue(want in text, want)
        tag = text[text.index('id="ai-toggle"') - 80:text.index('id="ai-toggle"') + 80]
        self.assertNotIn("checked", tag.replace("unchecked", ""))

    def test_rule_answer_equals_run_py_ask_and_custody(self):
        for quick, q in (("next", "What should I do next?"), ("notchecked", "What was not checked?")):
            before = len(custody(self.root, "AS-1"))
            status, d = self.ask({"quick": quick})
            self.assertEqual(status, 200, d)
            code, out = run_cli(self.root, "ask", "--case", "AS-1", "--", q)
            self.assertEqual(code, 0)
            self.assertEqual("\n".join(d["lines"]), out.rstrip("\n"))
            entries = custody(self.root, "AS-1")[before:]
            self.assertEqual([e["action"] for e in entries], ["ask_answered", "ask_answered"])
            self.assertEqual(entries[0]["detail"], entries[1]["detail"])
            self.assertEqual(d["answer_sha256"], entries[0]["detail"]["answer_sha256"])
            self.assertEqual(d["custody_seq"], entries[0]["seq"])
        self.assertEqual(self.c.gui.jobs.items, {})                      # asking started no job

    def test_selection_is_the_context(self):
        status, d = self.ask({"quick": "explain", "context": "f:F0002"})
        self.assertEqual(status, 200, d)
        self.assertEqual(d["intent"], "why")
        self.assertEqual(d["asked_with"], ["F0002"])
        self.assertEqual([f["id"] for f in d["findings"]], ["F0002"])
        self.assertTrue(d["findings"][0]["href"].endswith("row=f%3AF0002&tab=finding"))
        code, out = run_cli(self.root, "ask", "--case", "AS-1", "--", "Explain this finding F0002")
        self.assertEqual("\n".join(d["lines"]), out.rstrip("\n"))
        status, d = self.ask({"q": "explain this", "context": "f:F0002"})
        self.assertEqual(d["finding_ids"], ["F0002"])
        status, d = self.ask({"quick": "explain"})
        self.assertEqual(status, 400)
        self.assertIn("Select a finding", d["error"])
        for bad in ("f:F9999", "f:../x", "x" * 400):
            status, d = self.ask({"quick": "explain", "context": bad})
            self.assertEqual(status, 400, bad)

    def test_suggestions_become_links_that_run_nothing(self):
        n_find = len(run_cli(self.root, "finding", "list", "--case", "AS-1")[1])
        status, d = self.ask({"quick": "fit", "context": "ev:E002"})
        self.assertEqual(status, 200, d)
        self.assertEqual(d["intent"], "addon_fit")
        act = next(a for a in d["actions"] if a["addon"] == "programs_malware")
        self.assertEqual(act["label"], "Run Programs and Malware on E002")
        self.assertIn("analyses?tick=E002%3Aprograms_malware", act["href"])
        self.assertEqual(self.c.gui.jobs.items, {})
        self.assertEqual(len(run_cli(self.root, "finding", "list", "--case", "AS-1")[1]), n_find)
        rest = unquote(act["href"].split("/v2/", 1)[1])
        status, page = self.v2(rest)
        self.assertEqual(status, 200)
        self.assertIn('value="E002:programs_malware" checked', page)
        self.assertNotIn('value="E001:disk" checked', page)
        self.assertIn("Ticked by the assistant", page)
        self.assertEqual(self.v2("c/AS-1/analyses?tick=E999:disk")[0], 400)
        self.assertEqual(self.v2("c/AS-1/analyses?tick=E002:memory")[0], 400)

    def test_refusals(self):
        self.assertEqual(self.v2_post("c/AS-1/assist/ask", {"quick": "next"}, csrf=False)[0], 403)
        self.assertEqual(self.v2_post("c/AS-1/assist/ask", {"quick": "next"}, origin="http://evil.example")[0], 403)
        self.assertEqual(self.v2_post("c/AS-1/assist/ai", {"q": "x"}, csrf=False)[0], 403)
        self.assertEqual(self.ask({"q": ""})[0], 400)
        self.assertEqual(self.ask({"q": "x" * 3000})[0], 400)
        self.assertEqual(self.ask({"quick": "nope"})[0], 400)
        self.assertEqual(self.v2_post_json("c/NOPE-1/assist/ask", {"quick": "next", "fmt": "json"})[0], 404)


class LocalAI(Base):
    def test_off_by_default_and_refused_cleanly(self):
        status, d = self.v2_json("c/AS-1/api/assist/ai")
        self.assertEqual(status, 200)
        self.assertFalse(d["ready"])
        self.assertIn("AI is off", d["reason"])
        before = custody(self.root, "AS-1")
        status, d = self.v2_post_json("c/AS-1/assist/ai", {"q": "What happened?", "fmt": "json"})
        self.assertEqual(status, 400)
        self.assertIn("AI is off", d["error"])
        self.assertEqual(custody(self.root, "AS-1"), before)          # nothing sent, nothing written

    def test_lm_studio_not_running(self):
        self.config(base_url=f"http://127.0.0.1:{free_port()}/v1")
        status, d = self.v2_json("c/AS-1/api/assist/ai")
        self.assertFalse(d["ready"])
        self.assertIn("LM Studio is not running", d["reason"])
        before = custody(self.root, "AS-1")
        status, d = self.v2_post_json("c/AS-1/assist/ai", {"q": "What happened?", "fmt": "json"})
        self.assertEqual(status, 400)
        self.assertIn("LM Studio is not running", d["error"])
        self.assertIn("Nothing was sent", d["error"])
        self.assertEqual(custody(self.root, "AS-1"), before)
        self.assertEqual(self.c.gui.jobs.items, {})

    def test_short_timeout_is_warned(self):
        fake = FakeModel("x")
        self.addCleanup(fake.close)
        self.config(base_url=f"http://127.0.0.1:{fake.port}/v1", timeout_seconds=30)
        d = self.v2_json("c/AS-1/api/assist/ai")[1]
        self.assertTrue(d["ready"])
        self.assertIn("timeout_seconds", d["warning"])

    def test_ai_job_with_the_finding_ids_it_used(self):
        fake = FakeModel("The image has deleted directory entries (F0002).", delay=0.5)
        self.addCleanup(fake.close)
        self.config(base_url=f"http://127.0.0.1:{fake.port}/v1")
        status, d = self.v2_post_json("c/AS-1/assist/ai", {"q": "What was deleted?", "context": "f:F0002", "fmt": "json"})
        self.assertEqual(status, 200, d)
        b = self.c.gui.v2_batches[d["batch"]]
        self.assertTrue(b.wait(120))
        job = self.c.gui.jobs.get(b.jobs[0])
        self.assertNotIn("What was deleted", job.command_line())         # the question stays off the job page
        self.assertIn("--ai-chat", job.command_line())
        status, r = self.v2_json(f"c/AS-1/api/assist/ai/{d['batch']}")
        self.assertEqual(status, 200)
        self.assertTrue(r["finished"])
        self.assertEqual(r["status"], "done", r)
        self.assertIn("Written by AI, must be checked", r["output"])
        self.assertEqual(r["finding_ids"], ["F0002"])
        self.assertTrue(r["result"].startswith("passed"), r["result"])
        acts = [e["action"] for e in custody(self.root, "AS-1")]
        self.assertEqual(acts[-3:], ["ask_answered", "ai_chat_question", "ai_chat_answer"])
        self.assertEqual(fake.calls, 1)
        q = next(e for e in reversed(custody(self.root, "AS-1")) if e["action"] == "ai_chat_question")
        self.assertEqual(q["detail"]["question"], "What was deleted? F0002")
        self.assertEqual(self.v2_json("c/AS-1/api/assist/ai/B9999")[0], 404)

    def test_cancel_while_the_model_thinks(self):
        fake = FakeModel("Deleted entries (F0002).", delay=3)
        self.addCleanup(fake.close)
        self.config(base_url=f"http://127.0.0.1:{fake.port}/v1")
        d = self.v2_post_json("c/AS-1/assist/ai", {"q": "What was deleted?", "fmt": "json"})[1]
        b = self.c.gui.v2_batches[d["batch"]]
        import time
        for _ in range(100):
            if b.jobs:
                break
            time.sleep(0.05)
        self.assertEqual(self.v2_post_json(f"batches/{d['batch']}/cancel", {"fmt": "json"})[1]["cancelled"], True)
        self.assertTrue(b.wait(60))
        r = self.v2_json(f"c/AS-1/api/assist/ai/{d['batch']}")[1]
        self.assertEqual(r["status"], "cancelled")
        self.assertIn("still written to the custody log", r["note"])


if __name__ == "__main__":
    unittest.main()
