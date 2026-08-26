#!/usr/bin/env python3
"""Deterministic test entry point for flop-handoff-fixture-v3."""
import unittest

from test_fixture import HandoffFixtureTests


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(HandoffFixtureTests))
    raise SystemExit(0 if result.wasSuccessful() else 1)
