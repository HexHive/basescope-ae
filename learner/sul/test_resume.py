#!/usr/bin/env python3
"""Regression tests for the resume conflict-heal in qemu_sul_server.

Covers the 'if there was a conflict, remove the last N queries and resume from there' recovery:
a crashed run's cache.jsonl holds a prefix disagreement (some later record contradicts an
earlier record's output on a shared prefix); heal_conflicts() drops the poisoned tail so the
learner can replay a clean cache.
"""
import json
import os
import tempfile
import unittest

import qemu_sul_server as q


def _write(path, recs):
    with open(path, "w") as fh:
        for r in recs:
            fh.write(json.dumps(r) + "\n")


def _count(path):
    with open(path) as fh:
        return sum(1 for ln in fh if ln.strip())


class HealTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.p = os.path.join(self.d, "cache.jsonl")

    def test_no_conflict_is_untouched(self):
        recs = [{"w": ["A", "B%d" % i], "o": ["x", "y%d" % i]} for i in range(20)]
        _write(self.p, recs)
        q.heal_conflicts(self.p, drop=5)
        self.assertIsNone(q._first_conflict_index(self.p))
        self.assertEqual(_count(self.p), 20)   # nothing dropped when clean

    def test_recent_poison_dropped_in_one_window(self):
        recs = [{"w": ["A", "B%d" % i], "o": ["x", "y%d" % i]} for i in range(10)]
        recs.append({"w": ["A", "Bp"], "o": ["z", "yp"]})       # prefix [A]: z != x  -> conflict
        recs += [{"w": ["A", "C%d" % i], "o": ["x", "c%d" % i]} for i in range(3)]
        _write(self.p, recs)
        self.assertEqual(q._first_conflict_index(self.p), 10)
        q.heal_conflicts(self.p, drop=4)                        # drops poison + the 3 after it
        self.assertIsNone(q._first_conflict_index(self.p))
        self.assertEqual(_count(self.p), 10)

    def test_deep_poison_loops_until_clean(self):
        recs = [{"w": ["A", "B%d" % i], "o": ["x", "y%d" % i]} for i in range(5)]
        recs.append({"w": ["A", "Bp"], "o": ["z", "yp"]})       # poison at idx 5
        recs += [{"w": ["A", "C%d" % i], "o": ["x", "c%d" % i]} for i in range(20)]
        _write(self.p, recs)
        q.heal_conflicts(self.p, drop=3)                        # 3 < distance -> must loop
        self.assertIsNone(q._first_conflict_index(self.p))

    def test_drop_zero_disables_heal(self):
        recs = [{"w": ["A"], "o": ["x"]}, {"w": ["A"], "o": ["z"]}]  # conflict
        _write(self.p, recs)
        q.heal_conflicts(self.p, drop=0)                        # disabled -> left as-is
        self.assertEqual(_count(self.p), 2)

    def test_malformed_lines_survive_scan(self):
        _write(self.p, [{"w": ["A"], "o": ["x"]}])
        with open(self.p, "a") as fh:
            fh.write("not json\n")
            fh.write(json.dumps({"w": ["A"], "o": ["x"]}) + "\n")
        self.assertIsNone(q._first_conflict_index(self.p))      # bad line skipped, no crash


class ResolveRunDirTest(unittest.TestCase):
    def test_missing_resume_dir_exits(self):
        d = tempfile.mkdtemp()
        os.environ["LEARN_RESUME_DIR"] = "does_not_exist"
        try:
            with self.assertRaises(SystemExit):
                q.resolve_run_dir(d)
        finally:
            del os.environ["LEARN_RESUME_DIR"]

    def test_fresh_run_mints_timestamped_dir(self):
        d = tempfile.mkdtemp()
        os.environ.pop("LEARN_RESUME_DIR", None)
        rd, resuming = q.resolve_run_dir(d)
        self.assertFalse(resuming)
        self.assertTrue(os.path.isdir(rd))
        self.assertTrue(os.path.basename(rd).startswith("run-"))


if __name__ == "__main__":
    unittest.main()
