#!/usr/bin/env python3
"""Regression test for the prefix_output-splice fix in SnapshotTree.query().

Boots no QEMU: constructs a SnapshotTree without running __init__ (which forks the
milestone), wires up a fake root node + one minted node by hand, and drives query()
through Node.lock / _tree_lock exactly as the real code does.  Proves the bug this
fixes: a dead grandchild (empty out.txt) used to STOP-pad the WHOLE word, silently
overwriting the manager's own already-verified prefix_output -- which is exactly
what produced the spurious ConflictException on shared prefixes like ['RRC-Paging'].
"""
import collections
import threading
import unittest
from unittest import mock

from snapshot_manager import SnapshotTree, Node, STOP_PAD


def _bare_tree():
    """A SnapshotTree with just enough state for query()/_pick_mint() to run,
    skipping __init__ (which boots a real QEMU forkserver)."""
    t = object.__new__(SnapshotTree)
    t.K = 2
    t.depth_cap = None
    t.max_nodes = 4096
    t.nodes = {}
    t.fanout = collections.Counter()
    t._seen_at = collections.defaultdict(set)
    t._minting = set()
    t._clock = 0
    t._sock_seq = 0
    t._tree_lock = threading.RLock()
    t.stats = collections.Counter()
    t._active = 0
    t._peak = 0
    t._trace = False
    t._t0 = 0.0
    t._logf = mock.Mock()
    t.nodes[()] = Node((), None, True, [], "/tmp")
    return t


class SpliceTest(unittest.TestCase):
    def test_dead_grandchild_does_not_clobber_cached_prefix(self):
        t = _bare_tree()
        # A node minted at ('RRC-Paging',) whose prefix output was HONESTLY observed
        # once (this is what an earlier, successful query already returned to and got
        # cached by the learner).
        node = Node(("RRC-Paging",), mock.Mock(), False, ["SecurityModeFailure"], "/tmp/node")
        t.nodes[node.key] = node

        # Simulate a leaf query for a longer word sharing that prefix, where the
        # grandchild forked off `node` dies before writing anything (out.txt empty) --
        # _drive_on legitimately returns [] in that case (no exception raised at the
        # forkserver-protocol level, so it is NOT the dead_node_evicts path).
        with mock.patch.object(SnapshotTree, "_drive_on", return_value=[]), \
             mock.patch.object(SnapshotTree, "_pick_mint", return_value=None):
            out = t.query(["RRC-Paging", "AuthResult2", "AuthReject0"])

        # Before the fix: out == ["STOP", "STOP", "STOP"], clobbering the known-good
        # 'SecurityModeFailure' -- exactly the spurious conflict from the bug report.
        self.assertEqual(out[0], "SecurityModeFailure")
        self.assertEqual(out[1:], [STOP_PAD, STOP_PAD])
        self.assertEqual(t.stats["prefix_output_spliced"], 1)

    def test_healthy_grandchild_is_not_touched(self):
        t = _bare_tree()
        node = Node(("RRC-Paging",), mock.Mock(), False, ["SecurityModeFailure"], "/tmp/node")
        t.nodes[node.key] = node

        full_out = ["SecurityModeFailure", "EPSILON", "RegistrationReject"]
        with mock.patch.object(SnapshotTree, "_drive_on", return_value=full_out), \
             mock.patch.object(SnapshotTree, "_pick_mint", return_value=None):
            out = t.query(["RRC-Paging", "AuthResult2", "AuthReject0"])

        self.assertEqual(out, full_out)
        self.assertEqual(t.stats["prefix_output_spliced"], 0)

    def test_root_query_is_never_spliced(self):
        t = _bare_tree()
        with mock.patch.object(SnapshotTree, "_drive_on", return_value=[]), \
             mock.patch.object(SnapshotTree, "_pick_mint", return_value=None):
            out = t.query(["RRC-SIB1"])
        self.assertEqual(out, [STOP_PAD])
        self.assertEqual(t.stats["prefix_output_spliced"], 0)


if __name__ == "__main__":
    unittest.main()
