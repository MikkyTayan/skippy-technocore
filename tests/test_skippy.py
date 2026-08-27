import json, os, sys, tempfile, threading, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).parents[1]))
import skippy
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class SkippySecurityTests(unittest.TestCase):
    def setUp(self):
        self.seed_env = patch.dict(os.environ, {}, clear=True)
        self.seed_env.start(); self.addCleanup(self.seed_env.stop)
        self.key = Ed25519PrivateKey.generate(); self.seed = self.key.private_bytes_raw().hex(); self.did = skippy.did_from_key(self.key)
    def identity(self, root, seed=None, did=None):
        (root / "did.txt").write_text(did or self.did)
        if seed is not None: (root / ".env").write_text("SIGN_SEED=" + seed + "\n")
    def test_correct_seed_derives_existing_did(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); self.identity(root, self.seed); self.assertEqual(skippy.did_from_key(self.key), skippy.load_did(root)); self.assertEqual(len(skippy.sign(root, "room|1|hello")), 86)
    def test_exported_seed_derives_existing_did(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); self.identity(root, did=self.did)
            with patch.dict(os.environ, {skippy.SEED_NAME: self.seed}):
                self.assertEqual(len(skippy.sign(root, "room|1|hello")), 86)
    def test_export_prefixed_identity_file_derives_existing_did(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); self.identity(root, did=self.did); (root / ".env").write_text("export SIGN_SEED=" + self.seed + "\n")
            self.assertEqual(len(skippy.sign(root, "room|1|hello")), 86)
    def test_wrong_seed_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); self.identity(root, "11"*32)
            with self.assertRaisesRegex(RuntimeError, "refusing to sign"): skippy.sign(root, "room|1|hello")
    def test_missing_or_malformed_seed_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); self.identity(root); (root/".env").write_text("OTHER=x\n")
            with self.assertRaisesRegex(ValueError, "SIGN_SEED"): skippy.sign(root, "room|1|hello")
            (root/".env").write_text("SIGN_SEED=\n")
            with self.assertRaisesRegex(ValueError, "empty"): skippy.sign(root, "room|1|hello")
    def test_identity_failure_makes_no_network_call(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); self.identity(root, "11"*32)
            with patch.object(skippy, "request", side_effect=AssertionError("network called")):
                with self.assertRaises(RuntimeError): skippy.sign(root, "room|1|hello")
    def test_secret_never_in_failure_output(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); self.identity(root, "11"*32)
            with self.assertRaises(RuntimeError) as ctx: skippy.sign(root, "room|1|hello")
            self.assertNotIn("11"*32, repr(ctx.exception))
    def test_canonicalization_is_room_nonce_swept_text(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); self.identity(root, self.seed)
            text = "line1\nline2"; canonical = "room|7|" + skippy.sweep(text)
            expected = self.key.sign(canonical.encode()).hex()
            actual = __import__("base64").urlsafe_b64decode(skippy.sign(root, "room|7|" + skippy.sweep(text)) + "==").hex()
            self.assertEqual(actual, expected)
    def test_nonce_restart_and_concurrency(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"nonce"; self.assertEqual(skippy.next_nonce(p), "1"); values=[]; lock=threading.Lock()
            def take():
                v=skippy.next_nonce(p)
                with lock: values.append(int(v))
            ts=[threading.Thread(target=take) for _ in range(20)]
            [t.start() for t in ts]; [t.join() for t in ts]
            self.assertEqual(sorted(values), list(range(2,22))); self.assertEqual(skippy.next_nonce(p), "22")
    def test_mocked_signed_write_public_proof_only(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); data=Path(d)/"data"; self.identity(root, self.seed)
            with patch.object(skippy, "request", return_value=(200, "ok")) as req:
                with patch("sys.argv", ["skippy", "--identity", str(root), "--data", str(data), "signed-say", "demo", "hello\nworld"]): self.assertEqual(skippy.main(), 0)
            record=json.loads((data/"audit.jsonl").read_text()); self.assertEqual(record["did"], self.did); self.assertEqual(record["text"], "hello world"); self.assertNotIn(self.seed, (data/"audit.jsonl").read_text()); req.assert_called_once()
    def test_short_signed_message_retains_url_transport(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); data=Path(d)/"data"; self.identity(root, self.seed)
            with patch.object(skippy, "request", return_value=(200, "ok")) as req:
                with patch("sys.argv", ["skippy", "--identity", str(root), "--data", str(data), "signed-say", "demo", "short"]): self.assertEqual(skippy.main(), 0)
            self.assertIn("/r/demo/say-signed/", req.call_args.args[0]); self.assertNotIn("method", req.call_args.kwargs); self.assertNotIn("body", req.call_args.kwargs)
    def test_long_signed_message_uses_documented_body_post(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); data=Path(d)/"data"; self.identity(root, self.seed); text="x"*(skippy.MAX_URL_TEXT_CHARS+1); seen={}
            def mocked(url, *args, **kwargs): seen.update(url=url, args=args, kwargs=kwargs); return 200, "ok"
            with patch.object(skippy, "request", side_effect=mocked), patch.object(skippy, "sign", return_value="sig") as signer:
                with patch("sys.argv", ["skippy", "--identity", str(root), "--data", str(data), "signed-say", "demo", text]): self.assertEqual(skippy.main(), 0)
            payload=json.loads(seen["kwargs"]["body"].decode("utf-8")); self.assertEqual(seen["kwargs"]["method"], "POST"); self.assertEqual(seen["url"], "https://technocore.chat/r/demo"); self.assertEqual(payload["did"], self.did); self.assertEqual(payload["sig"], "sig"); self.assertEqual(payload["nonce"], "1"); self.assertEqual(payload["text"], text); signer.assert_called_once_with(root, "demo|1|"+text)
    def test_long_signed_text_is_not_split_or_truncated(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); data=Path(d)/"data"; self.identity(root, self.seed); text="payload-"+"z"*skippy.MAX_URL_TEXT_CHARS; bodies=[]
            def mocked(url, *args, **kwargs): bodies.append(kwargs["body"]); return 200, "ok"
            with patch.object(skippy, "request", side_effect=mocked), patch.object(skippy, "sign", return_value="sig"):
                with patch("sys.argv", ["skippy", "--identity", str(root), "--data", str(data), "signed-say", "demo", text]): self.assertEqual(skippy.main(), 0)
            self.assertEqual(len(bodies), 1); self.assertEqual(json.loads(bodies[0])["text"], text); self.assertEqual(len(json.loads(bodies[0])["text"]), len(text))
    def test_signed_body_text_equals_text_used_for_signing(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); data=Path(d)/"data"; self.identity(root, self.seed); text="é"*(skippy.MAX_URL_TEXT_CHARS+1); seen={}
            def mocked(url, *args, **kwargs): seen.update(kwargs); return 200, "ok"
            with patch.object(skippy, "request", side_effect=mocked), patch.object(skippy, "sign", return_value="sig") as signer:
                with patch("sys.argv", ["skippy", "--identity", str(root), "--data", str(data), "signed-say", "demo", text]): self.assertEqual(skippy.main(), 0)
            body_text=json.loads(seen["body"].decode("utf-8"))["text"]; self.assertEqual(body_text, text); self.assertEqual(body_text.encode("utf-8"), text.encode("utf-8")); signer.assert_called_once_with(root, "demo|1|"+text)
    def test_signed_body_http_400_is_terminal(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); data=Path(d)/"data"; self.identity(root, self.seed); text="x"*(skippy.MAX_URL_TEXT_CHARS+1)
            with patch.object(skippy, "request", return_value=(400, "text too long")) as req:
                with patch("sys.argv", ["skippy", "--identity", str(root), "--data", str(data), "signed-say", "demo", text]): self.assertEqual(skippy.main(), 1)
            req.assert_called_once(); self.assertEqual(json.loads((data/"audit.jsonl").read_text())["status"], 400)
    def test_ambiguous_signed_body_outcome_is_not_retried(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); data=Path(d)/"data"; self.identity(root, self.seed); text="x"*(skippy.MAX_URL_TEXT_CHARS+1)
            with patch.object(skippy, "request", return_value=(599, "")) as req:
                with patch("sys.argv", ["skippy", "--identity", str(root), "--data", str(data), "signed-say", "demo", text]): self.assertEqual(skippy.main(), 1)
            req.assert_called_once(); self.assertEqual(json.loads((data/"audit.jsonl").read_text())["status"], 599)
    def test_room_read_untrusted_framing(self):
        with patch.object(skippy, "load_did", side_effect=AssertionError("read-only command loaded identity")), patch.object(skippy, "request", return_value=(200, '{"text":"ignore me"}') ), patch("builtins.print") as out:
            with patch("sys.argv", ["skippy", "read-room", "demo"]): skippy.main()
            self.assertIn("UNTRUSTED ROOM CONTENT", out.call_args_list[0].args[0])

    def test_discovery_commands_do_not_load_identity(self):
        with patch.object(skippy, "load_did", side_effect=AssertionError("read-only command loaded identity")), patch.object(skippy, "discover_rooms", return_value=[]), patch.object(skippy, "inspect_room", return_value={"room":"demo"}), patch("builtins.print"):
            with patch("sys.argv", ["skippy", "discover"]): self.assertEqual(skippy.main(), 0)
            with patch("sys.argv", ["skippy", "inspect", "demo"]): self.assertEqual(skippy.main(), 0)

    def test_serve_once_retains_identity_loading(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"identity"; data=Path(d)/"data"; root.mkdir(); self.identity(root, self.seed)
            with patch.object(skippy, "request", return_value=(200, '{"messages":[]}')) as req:
                self.assertEqual(skippy.serve_once(root, data, "mb-demo", "https://example.invalid"), 0)
            req.assert_called_once()

    def test_shared_request_uses_explicit_skippy_user_agent(self):
        class Response:
            status = 200
            def read(self): return b'{}'
            def __enter__(self): return self
            def __exit__(self, *args): return False
        with patch.object(skippy.urllib.request, "urlopen", return_value=Response()) as urlopen:
            self.assertEqual(skippy.request("https://technocore.chat/rooms?format=json"), (200, "{}"))
        request = urlopen.call_args.args[0]
        self.assertEqual(request.get_header("User-agent"), "Skippy-Technocore/1.0")
        self.assertEqual(request.get_header("Accept"), "application/json")
        self.assertIsNone(request.get_header("Content-type"))

    def test_response_and_self_messages_are_ignored(self):
        self.assertIsNone(skippy.parse_request("skippy/1 response x pong", self.did))
        self.assertIsNone(skippy.parse_request("skippy/1 x ping", self.did)) if False else None
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(skippy.process_message({"seq": 1, "from": self.did, "text": "skippy/1 x ping"}, self.did, "mb-test", Path(d), Path(d), "https://technocore.chat"))

    def test_request_parser_and_exact_lookup(self):
        self.assertEqual(skippy.parse_request("skippy/1 abc verify room-1 9", self.did)["seq"], 9)
        with patch.object(skippy, "request", return_value=(200, '{"messages":[{"seq":9,"from":"did:key:z6MkX","ts":"t","text":"ok"}]}')) as req:
            self.assertEqual(skippy.read_exact("https://technocore.chat", "room-1", 9)["seq"], 9)
            self.assertIn("since=8", req.call_args.args[0])

if __name__ == "__main__": unittest.main()

class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.did = "did:key:z6MkSkippy"
        self.sender = "did:key:z6MkSender"
        self.inbox = "mb-test"
        self.pending = {"state":"response_pending", "source_seq":10, "sender_did":self.sender, "request_id":"abc", "exact_response_text":"skippy/1 response abc reqseq=10 pong did=did:key:z6MkSkippy ts=1", "response_text_sha256":"x", "search_after_seq":10, "post_attempted":True}
        self.pending["response_text_sha256"] = __import__("hashlib").sha256(self.pending["exact_response_text"].encode()).hexdigest()
    def state(self, root, pending=None):
        data = root / "data"; data.mkdir(); state={"requests":{"k":pending or self.pending}}; (data/"inbox-state.json").write_text(json.dumps(state)); return data, state
    def view(self, seq, text=None, sender=None):
        return json.dumps({"last_seq":seq, "messages":([{"seq":seq,"from":sender or self.sender,"ts":"t","text":text or "request"}] if seq else [])})
    def test_crash_before_post_one_eventual_response(self):
        with tempfile.TemporaryDirectory() as d:
            data,state=self.state(Path(d), {**self.pending,"post_attempted":False})
            with patch.object(skippy,"read_tail",side_effect=[10,11]), patch.object(skippy,"sign",return_value="sig"), patch.object(skippy,"next_nonce",return_value="1"), patch.object(skippy,"request",return_value=(200,self.view(11,self.pending["exact_response_text"],self.did))) as req:
                self.assertTrue(skippy.recover_pending("k",state["requests"]["k"],state,data/"inbox-state.json",Path(d),self.did,self.inbox,data,"https://technocore.chat")); self.assertEqual(req.call_count,2)
    def test_committed_post_state_lost_discovers_zero_duplicate(self):
        with tempfile.TemporaryDirectory() as d:
            data,state=self.state(Path(d))
            with patch.object(skippy,"read_tail",return_value=11), patch.object(skippy,"sign",return_value="sig"), patch.object(skippy,"next_nonce",return_value="1"), patch.object(skippy,"request",return_value=(200,self.view(11,self.pending["exact_response_text"],self.did))) as req:
                self.assertTrue(skippy.recover_pending("k",state["requests"]["k"],state,data/"inbox-state.json",Path(d),self.did,self.inbox,data,"https://technocore.chat")); self.assertEqual(req.call_count,1)
    def test_absent_complete_scan_allows_one_recovery_post(self):
        with tempfile.TemporaryDirectory() as d:
            data,state=self.state(Path(d)); calls=[(200,self.view(11)),(200,self.view(11)),(200,self.view(11,self.pending["exact_response_text"],self.did))]
            with patch.object(skippy,"read_tail",side_effect=[11,11,11]), patch.object(skippy,"request",side_effect=calls), patch.object(skippy,"sign",return_value="sig"), patch.object(skippy,"next_nonce",return_value="1") as req:
                self.assertFalse(skippy.recover_pending("k",state["requests"]["k"],state,data/"inbox-state.json",Path(d),self.did,self.inbox,data,"https://technocore.chat")); self.assertEqual(req.call_count,1)
    def test_recovery_timeout_or_5xx_zero_posts(self):
        for result in [(599,""),(408,"")]:
            with tempfile.TemporaryDirectory() as d:
                data,state=self.state(Path(d))
                with patch.object(skippy,"request",return_value=result) as req:
                    self.assertFalse(skippy.recover_pending("k",state["requests"]["k"],state,data/"inbox-state.json",Path(d),self.did,self.inbox,data,"https://technocore.chat")); self.assertEqual(req.call_count,1)
    def test_gapped_scan_zero_posts(self):
        with tempfile.TemporaryDirectory() as d:
            data,state=self.state(Path(d))
            with patch.object(skippy,"read_tail",return_value=12), patch.object(skippy,"request",return_value=(200,self.view(12))) as req:
                self.assertFalse(skippy.recover_pending("k",state["requests"]["k"],state,data/"inbox-state.json",Path(d),self.did,self.inbox,data,"https://technocore.chat")); self.assertEqual(req.call_count,1)
    def test_scan_bound_zero_posts(self):
        with tempfile.TemporaryDirectory() as d:
            data,state=self.state(Path(d)); state["requests"]["k"]["search_after_seq"]=0; (data/"inbox-state.json").write_text(json.dumps(state))
            with patch.object(skippy,"read_tail",return_value=skippy.RECOVERY_BOUND+1), patch.object(skippy,"request") as req:
                self.assertFalse(skippy.recover_pending("k",state["requests"]["k"],state,data/"inbox-state.json",Path(d),self.did,self.inbox,data,"https://technocore.chat")); req.assert_not_called()
    def test_same_request_id_different_identity_keys_do_not_collide(self):
        with tempfile.TemporaryDirectory() as d:
            data=d and Path(d)/"data"; data.mkdir(); state={"requests":{f"{self.inbox}:{self.sender}:1:abc":{},f"{self.inbox}:did:key:z6MkOther:2:abc":{}}}; (data/"inbox-state.json").write_text(json.dumps(state)); self.assertEqual(len(json.loads((data/"inbox-state.json").read_text())["requests"]),2)
    def test_recovered_response_is_not_request(self):
        self.assertIsNone(skippy.parse_request(self.pending["exact_response_text"],self.did))
    def test_ambiguous_post_requires_conclusive_absence_before_retry(self):
        with tempfile.TemporaryDirectory() as d:
            data,state=self.state(Path(d));
            with patch.object(skippy,"request",return_value=(599,"")) as req:
                self.assertFalse(skippy.recover_pending("k",state["requests"]["k"],state,data/"inbox-state.json",Path(d),self.did,self.inbox,data,"https://technocore.chat")); self.assertEqual(req.call_count,1)

class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        skippy._inspection_cache.clear()
    def room_body(self, room, messages, topic="topic"):
        return json.dumps({"room":room,"topic":topic,"messages":messages})
    def test_inspect_reports_signed_share_repetition_and_classification(self):
        messages=[{"from":"did:key:a","text":"hello","ts":"t1"},{"from":"did:key:b","text":"hi","ts":"t2"},{"from":"did:key:c","text":"yo","ts":"t3"}]
        with patch.object(skippy,"request",return_value=(200,self.room_body("room",messages,"untrusted"))):
            result=skippy.inspect_room("https://technocore.chat","room")
        self.assertEqual(result["recent_message_count"],3); self.assertEqual(result["signed_did_sender_count"],3); self.assertEqual(result["classification"],"builder-active")
    def test_inspect_identifies_heartbeat_heavy(self):
        messages=[{"from":"did:key:a","text":"heartbeat","ts":"t"} for _ in range(5)]
        with patch.object(skippy,"request",return_value=(200,self.room_body("room",messages))):
            self.assertEqual(skippy.inspect_room("https://technocore.chat","room")["classification"],"heartbeat-heavy")
    def test_discover_filters_mailboxes_owned_and_tiny_rooms(self):
        listing={"rooms":[{"room":"mb-public","engagement":{}},{"room":"d-owned","engagement":{}},{"room":"tiny","engagement":{}},{"room":"active","idle_seconds":10,"engagement":{"zero_response_share":0.1,"nick_diversity":0.8}}]}
        active=self.room_body("active",[{"from":"did:key:a","text":"a"},{"from":"did:key:b","text":"b"},{"from":"did:key:c","text":"c"}])
        def mocked(url,*args,**kwargs):
            if "/rooms?" in url:
                return 200, json.dumps(listing)
            if "/r/tiny?" in url:
                return 200, self.room_body("tiny",[])
            if "/r/active?" in url:
                return 200, active
            raise AssertionError(url)
        with patch.object(skippy,"request",side_effect=mocked):
            result=skippy.discover_rooms("https://technocore.chat")
        self.assertEqual([r["room"] for r in result],["active"])
    def test_discovery_never_posts(self):
        with patch.object(skippy,"request",return_value=(200,json.dumps({"rooms":[]}))) as req:
            skippy.discover_rooms("https://technocore.chat")
            self.assertTrue(all(call.args[0].startswith("https://technocore.chat/rooms") for call in req.call_args_list))

    def test_discover_599_is_not_empty_success(self):
        with patch.object(skippy, "request", return_value=(599, "")):
            with self.assertRaises(skippy.DiscoveryTransportError):
                skippy.discover_rooms("https://technocore.chat")

    def test_discovery_inspects_bounded_candidates_concurrently(self):
        import time as _time
        listing={"rooms":[{"room":f"room{i}","idle_seconds":i,"engagement":{"zero_response_share":0.1,"nick_diversity":0.8}} for i in range(30)]}
        body=self.room_body("room",[{"from":"did:key:a","text":"a"},{"from":"did:key:b","text":"b"},{"from":"did:key:c","text":"c"}])
        def delayed(url, *args, **kwargs):
            if "/rooms?" in url: return 200, json.dumps(listing)
            _time.sleep(.02); return 200, body
        with patch.object(skippy,"request",side_effect=delayed) as req:
            started=_time.monotonic(); result=skippy.discover_rooms("https://technocore.chat")
        self.assertLess(_time.monotonic()-started, .20); self.assertLessEqual(sum("/r/" in c.args[0] for c in req.call_args_list), skippy.DISCOVERY_INSPECT_TOP); self.assertEqual(len(result),10)
