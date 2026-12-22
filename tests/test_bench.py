import contextlib
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import bench  # noqa: E402


class FixtureBenchmark(unittest.TestCase):
    def test_every_fixture_gets_expected_verdict(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            mismatches = bench.run(verbose=True)
        self.assertEqual(mismatches, 0, out.getvalue())


if __name__ == "__main__":
    unittest.main()
