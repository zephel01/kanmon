#!/usr/bin/env python3
"""ci_retry.py の判定のテスト（API は呼ばない）。実機で取り消された実行のジョブ一覧を見本にする"""
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import ci_retry as r  # noqa: E402

FIX = pathlib.Path(__file__).parents[2] / "tests/fixtures/ci-run-not-acquired.json"


def job(i, name, concl, steps=3):
    return {"id": i, "name": name, "conclusion": concl, "labels": [], "steps": [{"name": "s"}] * steps}


class Decide(unittest.TestCase):
    def setUp(self):
        self.real = json.load(open(FIX, encoding="utf-8"))["jobs"]
        self.ids = {j["id"] for j in self.real if r.stuck(j)}

    def test_real_run_reruns_failed_jobs_at_once(self):
        act = r.decide(self.real, 1, self.ids)
        self.assertEqual(act, ("rerun_failed", ["test (macos-latest)"]))

    def test_two_macos_jobs_stuck_is_one_request(self):
        # 落ちた 12 回のうち 4 回は macOS のジョブが 2 つとも落ちていた。頼むのは 1 回（rerun-failed-jobs）
        jobs = [job(1, "macos", "cancelled", 0), job(2, "macos-app", "cancelled", 0), job(3, "linux", "success")]
        act = r.decide(jobs, 1, {1, 2})
        self.assertEqual(act[0], "rerun_failed")
        self.assertEqual(sorted(act[1]), ["macos", "macos-app"])

    def test_limit(self):
        self.assertEqual(r.decide(self.real, r.MAX_ATTEMPT, self.ids)[0], "none")
        self.assertEqual(r.decide(self.real, r.MAX_ATTEMPT - 1, self.ids)[0], "rerun_failed")

    def test_real_failure_blocks_retry(self):
        jobs = [job(1, "macos", "cancelled", 0), job(2, "linux", "failure")]
        act = r.decide(jobs, 1, {1})
        self.assertEqual(act[0], "none")
        self.assertIn("linux", act[1])

    def test_cancelled_by_new_push_is_not_retried(self):
        jobs = [job(1, "macos", "cancelled", 0), job(2, "linux", "success")]
        self.assertEqual(r.decide(jobs, 1, set())[0], "none")

    def test_cancelled_after_running_is_not_stuck(self):
        jobs = [job(1, "macos", "cancelled", 4)]
        self.assertEqual(r.decide(jobs, 1, {1})[0], "none")


if __name__ == "__main__":
    unittest.main()
