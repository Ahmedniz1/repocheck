import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import evasion  # noqa: E402


class EvasionTest(unittest.TestCase):
    def test_known_spellings_stay_blocked(self):
        res = evasion.run(evasion.SINKS + evasion.HELDOUT)
        missed = sorted({k for k, (v, _) in res.items() if v != "block"})
        self.assertEqual(missed, [], f"loader spellings no longer blocked: {missed}")


if __name__ == "__main__":
    unittest.main()
