#!/usr/bin/env python3
"""ci_retry.py の判定のテスト（API は呼ばない）。実機で取り消された実行のジョブ一覧を見本にする"""
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import ci_retry as r  # noqa: E402

FIX = pathlib.Path(__file__).parents[2] / "tests/fixtures/ci-run-not-acquired.json"


def job(i, name, concl, labels, steps=3):
    return {"id": i, "name": name, "conclusion": concl, "labels": labels, "steps": [{"name": "s"}] * steps}


class Decide(unittest.TestCase):
    def setUp(self):
        self.real = json.load(open(FIX, encoding="utf-8"))["jobs"]

    def test_real_run_reruns_only_stuck_job(self):
        acts = r.decide(self.real, 1, "push")
        self.assertEqual([a[0] for a in acts], ["rerun"])
        self.assertEqual(acts[0][2], "test (macos-latest)")

    def test_after_limit_switches_to_intel_once(self):
        self.assertEqual(r.decide(self.real, r.MAX_ATTEMPT, "push"), [("dispatch_intel",)])
        self.assertEqual(r.decide(self.real, r.MAX_ATTEMPT, "workflow_dispatch")[0][0], "none")

    def test_real_failure_is_not_retried(self):
        jobs = [job(1, "test (macos-latest)", "failure", ["macos-latest"]), job(2, "x", "success", ["ubuntu-latest"])]
        self.assertEqual(r.decide(jobs, 1, "pull_request")[0][0], "none")

    def test_cancelled_after_running_is_not_stuck(self):
        jobs = [job(1, "test (macos-latest)", "cancelled", ["macos-latest"], steps=4)]
        self.assertEqual(r.decide(jobs, 1, "push")[0][0], "none")

    def test_mixed_reruns_only_stuck(self):
        jobs = [job(1, "a", "failure", ["ubuntu-latest"]), job(2, "b", "cancelled", ["macos-latest"], steps=0)]
        self.assertEqual(r.decide(jobs, 2, "push"), [("rerun", 2, "b")])

    def test_no_intel_switch_for_linux_or_intel_runs(self):
        lin = [job(1, "a", "cancelled", ["ubuntu-latest"], steps=0)]
        self.assertEqual(r.decide(lin, r.MAX_ATTEMPT, "push")[0][0], "none")
        intel = [job(1, "a", "cancelled", [r.INTEL], steps=0)]
        self.assertEqual(r.decide(intel, r.MAX_ATTEMPT, "push")[0][0], "none")


if __name__ == "__main__":
    unittest.main()
