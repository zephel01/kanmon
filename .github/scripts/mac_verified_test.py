#!/usr/bin/env python3
"""mac_verified.py の判定のテスト（API・git は呼ばない）。PR #43 のマージ（実物）を見本にする"""
import copy
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import mac_verified as m  # noqa: E402

FIX = pathlib.Path(__file__).parents[2] / "tests/fixtures/ci-merge-pr43.json"
BASE = "dc458d84c1288bff7c2221fbce17f0dc68406f9b"
HEAD = "2e222bd471c54e616684fc85c30c61ab198a35c6"
TREE = "a5498cd93c3feb59b1fd31a2ab223863e282caab"


class Decide(unittest.TestCase):
    def setUp(self):
        fx = json.load(open(FIX, encoding="utf-8"))
        self.sha, self.prs, self.runs = fx["sha"], fx["pulls"], fx["check_runs"]

    def d(self, parents=None, tree=TREE, head_tree=TREE, prs=None, runs=None):
        return m.decide(self.sha, parents or [BASE, HEAD], tree, head_tree,
                        self.prs if prs is None else prs, self.runs if runs is None else runs)

    def test_pr43_merge_skips(self):
        ok, why = self.d()
        self.assertTrue(ok, why)
        self.assertIn("#43", why)

    def test_main_moved_after_pr_runs(self):
        # PR の後に main が進んでいて、マージの中身が PR の先頭と違う
        self.assertFalse(self.d(head_tree="0" * 40)[0])

    def test_not_a_merge_commit_runs(self):
        self.assertFalse(self.d(parents=[BASE])[0])

    def test_no_pr_found_runs(self):
        self.assertFalse(self.d(prs=[])[0])

    def test_pr_head_mismatch_runs(self):
        prs = copy.deepcopy(self.prs)
        prs[0]["head"]["sha"] = "f" * 40
        self.assertFalse(self.d(prs=prs)[0])

    def test_macos_failed_runs(self):
        runs = [dict(self.runs[0], conclusion="failure")]
        self.assertFalse(self.d(runs=runs)[0])

    def test_macos_skipped_runs(self):
        # 文書だけの PR で macos が飛ばされていた（skipped）なら、main では動かす側に倒す
        runs = [dict(self.runs[0], conclusion="skipped")]
        self.assertFalse(self.d(runs=runs)[0])

    def test_no_macos_check_run_runs(self):
        self.assertFalse(self.d(runs=[])[0])

    def test_latest_attempt_wins(self):
        # 再実行で check-run が増える。最新（id が最大）で判定する
        old = dict(self.runs[0], id=1, conclusion="cancelled")
        self.assertTrue(self.d(runs=[old, self.runs[0]])[0])
        newer_fail = dict(self.runs[0], id=self.runs[0]["id"] + 1, conclusion="failure")
        self.assertFalse(self.d(runs=[self.runs[0], newer_fail])[0])

    def test_still_running_runs(self):
        runs = [dict(self.runs[0], status="in_progress", conclusion=None)]
        self.assertFalse(self.d(runs=runs)[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
