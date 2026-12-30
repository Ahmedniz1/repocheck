"""The history search, on small local git repos with harmless text. No network."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "..", "eval"))
import history_eval as H  # noqa: E402

MARK = [b"INERT%MARK"]
BAD = b"module.exports = {}" + b" " * 200 + b"var x='INERT%MARK';\n"


def make_repo(versions: list[tuple[str, dict]]) -> str:
    """versions: (branch, {path: bytes or None to delete}), oldest first. Written straight to git's store."""
    d = tempfile.mkdtemp(prefix="histtest-")
    subprocess.run(["git", "init", "--bare", "--quiet", "--initial-branch=main", d], check=True)
    out, seen = b"", set()
    for n, (branch, files) in enumerate(versions):
        out += b"commit refs/heads/%s\ncommitter t <t@example.invalid> %d +0000\ndata 1\nx\n" % (branch.encode(), 1_700_000_000 + n)
        if branch not in seen and seen:
            out += b"from refs/heads/main\n"
        seen.add(branch)
        for path, data in files.items():
            out += (b"D %s\n" % path.encode() if data is None else
                    b"M 100644 inline %s\ndata %d\n%s\n" % (path.encode(), len(data), data))
        out += b"\n"
    subprocess.run(["git", "fast-import", "--quiet"], cwd=d, input=out, check=True)
    return d


class HistoryEval(unittest.TestCase):
    def find(self, versions, hit="a b/x.config.js", group="config"):
        d = make_repo(versions)
        self.addCleanup(shutil.rmtree, d, True)
        return H.find_version(d, hit, group, MARK), d

    def test_cleaned_file_is_found_in_history(self):
        p = "a b/x.config.js"
        (commit, data, n, ev), d = self.find([("main", {p: b"ok\n"}), ("main", {p: BAD}), ("main", {p: b"ok 2\n"})])
        self.assertEqual((data, n, ev), (BAD, 2, "confirmed"))
        self.assertFalse(H._same_file(d, commit, "main", p))

    def test_deleted_file_and_other_branch(self):
        p = "a b/x.config.js"
        (commit, _, _, _), _ = self.find([("main", {p: BAD}), ("main", {p: None})])
        self.assertTrue(commit)
        (commit, _, _, _), _ = self.find([("main", {p: b"ok\n"}), ("dev", {p: BAD}), ("main", {"z": b"1"})])
        self.assertTrue(commit)

    def test_never_infected(self):
        (commit, _, n, _), _ = self.find([("main", {"a b/x.config.js": b"ok\n"})])
        self.assertEqual((commit, n), (None, 1))
        (commit, _, n, _), _ = self.find([("main", {"other": b"ok\n"})])
        self.assertEqual((commit, n), (None, 0))

    def test_long_line_is_only_probable_and_a_marker_wins(self):
        p, long = "a b/x.config.js", b"a=1;" * 300 + b"\n"
        (commit, data, _, ev), _ = self.find([("main", {p: b"ok\n"}), ("main", {p: long}), ("main", {p: b"ok 2\n"})])
        self.assertEqual((data, ev), (long, "probable"))
        (_, data, _, ev), _ = self.find([("main", {p: BAD}), ("main", {p: long})])
        self.assertEqual((data, ev), (BAD, "confirmed"))

    def test_still_infected_at_head(self):
        p = "a b/x.config.js"
        (commit, _, _, _), d = self.find([("main", {p: BAD}), ("main", {"z": b"1"})])
        self.assertTrue(H._same_file(d, commit, "main", p))

    def test_fonts(self):
        self.assertTrue(H.infected(b"x" * 300, "fake_font", []))
        for real in (b"wOF2" + b"\0" * 300, b"", b"version https://git-lfs.github.com/spec/v1\n" + b"x" * 300):
            self.assertFalse(H.infected(real, "fake_font", []))

    def test_payload_ids(self):
        a = H.payload_ids(b"module.exports={}" + b" " * 99 + b"var q1='abc'; f(12, \"z\");" + b"/*" + b"-" * 40 + b"*/")
        b = H.payload_ids(b"export default 1" + b" " * 99 + b"var q1='abc'; f(12, \"z\");" + b"/*" + b"-" * 40 + b"*/")
        c = H.payload_ids(b"var zz='other'; g(9, \"y\");" + b"/*" + b"-" * 40 + b"*/")
        self.assertEqual(a, b)
        self.assertNotEqual(a[0], c[0])
        self.assertEqual(a[1], c[1])

    def test_scan_crash_counts_as_missed(self):
        d = make_repo([("main", {"x.config.js": BAD})])
        self.addCleanup(shutil.rmtree, d, True)
        item = {"url": "local", "repo": "o/r", "hit": "x.config.js", "group": "config", "tuned": False}
        real = H._git

        def git(args, cwd=None, input_bytes=None):  # stand in for the network: clone copies, fetch does nothing
            if args[0] == "clone":
                return shutil.copytree(d, args[-1], dirs_exist_ok=True)
            return b"" if args[0] == "fetch" else real(args, cwd, input_bytes)
        with mock.patch.object(H, "_git", git), mock.patch.object(H, "read_tree", side_effect=ValueError("boom")):
            row = H.check_repo(item, ["INERT%MARK"])
        self.assertEqual((row["label"], row["status"], row["verdict"]), ("malicious", "confirmed", "error"))

    def test_despace(self):
        from repocheck.fetch import Repo, RepoFile
        repo = Repo("r", {"a.js": RepoFile("a.js", b"  " * 30 + b"x = 1;" + b" " * 300 + b"f()\n", 340)})
        self.assertEqual(H.despace(repo).files["a.js"].data, b"  " * 30 + b"x = 1; f()\n")  # indentation stays
        self.assertIsNone(H.despace(Repo("r", {"a.js": RepoFile("a.js", b"x = 1\n", 6)})))

    def test_test_half_keeps_no_details(self):
        row = {"owner": "someone", "pkg": "someone/x", "hit": "a.js", "rules": ["R"], "paths": ["a.js"], "profile": {},
               "label": "malicious", "verdict": "safe", "despaced": {"verdict": "safe", "rules": ["R"]}}
        out = str(H._totals_only(row))
        for leak in ("someone", "a.js", "'R'"):
            self.assertNotIn(leak, out)

    def test_markers_are_read_from_the_write_up(self):
        text = "- Variant: signature marker `Ab%1c=dEf`, injection marker `glob['_X']='1-ABC'`, seed `123456`\nother `No%tused=1`"
        self.assertEqual(H.markers_from(text), ["Ab%1c=dEf", "glob['_X']"])


if __name__ == "__main__":
    unittest.main()
