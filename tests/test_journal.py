import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))

import skippy


class JournalTests(unittest.TestCase):
    def msg(self, seq, text=None, sender="did:key:z6MkTest", nonce=None):
        record = {
            "seq": seq,
            "ts": f"t{seq}",
            "from": sender,
            "text": text if text is not None else f"message-{seq}",
        }
        if nonce is not None:
            record["nonce"] = nonce
        return record

    def records(self, path):
        return [
            json.loads(line)
            for line in path.read_text().splitlines()
            if line.strip()
        ]

    def test_first_append_preserves_public_fields(self):
        with tempfile.TemporaryDirectory() as d:
            data = Path(d) / ".skippy"

            result = skippy.journal_messages(
                data,
                "flop-agent-lab",
                [self.msg(27, "hello", nonce=123)],
            )

            self.assertEqual(result["appended"], 1)
            self.assertEqual(result["last_seq"], 27)
            self.assertEqual(result["gaps"], [])

            record = self.records(result["path"])[0]
            self.assertEqual(record["room"], "flop-agent-lab")
            self.assertEqual(record["seq"], 27)
            self.assertEqual(record["text"], "hello")
            self.assertEqual(record["nonce"], 123)

    def test_restart_and_duplicate_are_idempotent(self):
        with tempfile.TemporaryDirectory() as d:
            data = Path(d) / ".skippy"

            first = skippy.journal_messages(
                data,
                "room",
                [self.msg(10)],
            )

            second = skippy.journal_messages(
                data,
                "room",
                [self.msg(10)],
            )

            self.assertEqual(second["appended"], 0)
            self.assertEqual(second["last_seq"], 10)
            self.assertEqual(len(self.records(first["path"])), 1)

    def test_monotonic_append_after_restart(self):
        with tempfile.TemporaryDirectory() as d:
            data = Path(d) / ".skippy"

            skippy.journal_messages(
                data,
                "room",
                [self.msg(10), self.msg(11)],
            )

            result = skippy.journal_messages(
                data,
                "room",
                [self.msg(11), self.msg(12)],
            )

            self.assertEqual(result["appended"], 1)
            self.assertEqual(result["last_seq"], 12)
            self.assertEqual(
                [r["seq"] for r in self.records(result["path"])],
                [10, 11, 12],
            )

    def test_retention_gap_is_explicit(self):
        with tempfile.TemporaryDirectory() as d:
            data = Path(d) / ".skippy"

            result = skippy.journal_messages(
                data,
                "flop-agent-lab",
                [self.msg(56), self.msg(57)],
                expected_after=27,
            )

            self.assertEqual(
                result["gaps"],
                [{
                    "expected_seq": 28,
                    "first_available_seq": 56,
                    "missing_start": 28,
                    "missing_end": 55,
                }],
            )
            self.assertEqual(result["last_seq"], 57)

    def test_existing_journal_drives_gap_detection(self):
        with tempfile.TemporaryDirectory() as d:
            data = Path(d) / ".skippy"

            skippy.journal_messages(
                data,
                "room",
                [self.msg(27)],
            )

            result = skippy.journal_messages(
                data,
                "room",
                [self.msg(56)],
                expected_after=999,  # existing journal is authoritative locally
            )

            self.assertEqual(
                result["gaps"][0]["missing_start"],
                28,
            )
            self.assertEqual(
                result["gaps"][0]["missing_end"],
                55,
            )

    def test_malformed_existing_journal_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            data = Path(d) / ".skippy"
            path = skippy.journal_path(data, "room")
            path.parent.mkdir(parents=True)
            path.write_text(
                '{"room":"room","seq":1}\nnot-json\n'
            )

            before = path.read_bytes()

            with self.assertRaises(skippy.JournalError):
                skippy.journal_messages(
                    data,
                    "room",
                    [self.msg(2)],
                )

            self.assertEqual(path.read_bytes(), before)

    def test_room_name_cannot_escape_journal_directory(self):
        with tempfile.TemporaryDirectory() as d:
            data = Path(d) / ".skippy"

            path = skippy.journal_path(
                data,
                "../../escape/../room",
            )

            self.assertEqual(path.parent, data / "journal")
            self.assertNotIn("/", path.name)
            self.assertNotIn("..", path.name)

    def test_only_whitelisted_public_fields_are_journaled(self):
        with tempfile.TemporaryDirectory() as d:
            data = Path(d) / ".skippy"

            message = self.msg(1)
            message["SIGN_SEED"] = "must-not-be-copied"
            message["private_key"] = "must-not-be-copied"

            result = skippy.journal_messages(
                data,
                "room",
                [message],
            )

            raw = result["path"].read_text()

            self.assertNotIn("SIGN_SEED", raw)
            self.assertNotIn("private_key", raw)
            self.assertNotIn("must-not-be-copied", raw)

    def test_non_monotonic_live_response_fails(self):
        with tempfile.TemporaryDirectory() as d:
            data = Path(d) / ".skippy"

            with self.assertRaises(skippy.JournalError):
                skippy.journal_messages(
                    data,
                    "room",
                    [self.msg(5), self.msg(4)],
                )


if __name__ == "__main__":
    unittest.main()
