import concurrent.futures
import unittest

from fixture import DeterministicAuthority, HandoffClient, RollbackableLocalState, make_identity


class HandoffFixtureTests(unittest.TestCase):
    def setUp(self):
        self.authority = DeterministicAuthority()
        self.response = "fixture response"
        self.identity = make_identity(81234, "did:key:fixture-sender", "abc123", self.response)

    def test_first_valid_claim_is_accepted(self):
        outcome = HandoffClient(self.authority).claim(self.identity, self.response)
        self.assertEqual(outcome.status, "ACCEPTED")
        self.assertEqual(self.authority.accepted_writes, 1)

    def test_clean_restart_same_authority_is_duplicate(self):
        HandoffClient(self.authority).claim(self.identity, self.response)
        outcome = HandoffClient(self.authority).claim(self.identity, self.response)
        self.assertEqual(outcome.status, "DUPLICATE_CLAIM")
        self.assertEqual(outcome.duplicate_posts, 0)
        self.assertEqual(self.authority.accepted_writes, 1)

    def test_concurrent_identical_claims_have_one_acceptance(self):
        def claim():
            return HandoffClient(self.authority).claim(self.identity, self.response).status

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            statuses = list(pool.map(lambda _: claim(), range(2)))
        self.assertEqual(statuses.count("ACCEPTED"), 1)
        self.assertEqual(statuses.count("DUPLICATE_CLAIM"), 1)
        self.assertEqual(self.authority.accepted_writes, 1)

    def test_restored_snapshot_reconciles_before_any_write(self):
        state = RollbackableLocalState()
        snapshot = state.snapshot()
        HandoffClient(self.authority, state).claim(self.identity, self.response)
        self.assertEqual(self.authority.accepted_writes, 1)
        state.restore(snapshot)
        outcome = HandoffClient(self.authority, state).claim(self.identity, self.response)
        self.assertEqual(outcome.status, "DUPLICATE_CLAIM")
        self.assertEqual(outcome.duplicate_posts, 0)
        self.assertEqual(self.authority.accepted_writes, 1)

    def test_authority_unavailable_is_inconclusive_and_write_free(self):
        for mode in ("unavailable", "malformed", "attribution_inconclusive", "tamper_inconclusive"):
            with self.subTest(mode=mode):
                authority = DeterministicAuthority()
                authority.mode = mode
                outcome = HandoffClient(authority).claim(self.identity, self.response)
                self.assertEqual(outcome.status, "RECOVERY_INCONCLUSIVE")
                self.assertEqual(outcome.writes, 0)
                self.assertEqual(authority.accepted_writes, 0)

    def test_tampered_existing_authority_is_inconclusive(self):
        HandoffClient(self.authority).claim(self.identity, self.response)
        self.authority.tamper_for_test()
        outcome = HandoffClient(self.authority).claim(self.identity, self.response)
        self.assertEqual(outcome.status, "RECOVERY_INCONCLUSIVE")
        self.assertEqual(outcome.writes, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
