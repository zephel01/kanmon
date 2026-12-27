#!/usr/bin/env python3
"""ci が「ランナーが付かずに取り消された」ジョブで終わったとき、失敗したジョブをまとめて再実行する。

GitHub の macOS（arm64）のランナーが混んでいると、ジョブがランナーに受け取られないまま
約 15 分で取り消される（ステップが 0 のまま cancelled。注記に "not acquired by Runner"）。

- 再実行は `rerun-failed-jobs` でまとめて 1 回だけ頼む。ジョブごとに頼むと、1 つ目で実行全体が
  「動いている」に戻り、2 つ目は GitHub に断られる（403）
- 本物の失敗（動いた後の failure）が 1 つでもあれば再実行しない（再実行で消してはいけない）
- 新しい push で取り消された実行（concurrency）は、注記に "not acquired" が無いので再実行しない
- 実行の試行回数（run_attempt）が上限に達したら、それ以上は頼まない。Intel への切り替えは手で行う
  （急ぐときだけ。Intel で通っても arm64 で動く証明にはならない）

使い方（GitHub Actions の ci-retry.yml から）：
  python3 .github/scripts/ci_retry.py            # 環境変数 RUN_ID・RUN_ATTEMPT・REPO・GH_TOKEN
  python3 .github/scripts/ci_retry.py --fixture tests/fixtures/ci-run-not-acquired.json --attempt 1   # 判定だけ
"""
import argparse
import json
import os
import subprocess
import sys

MAX_ATTEMPT = 3  # 最初の実行＋再実行 2 回
NOT_ACQUIRED = "not acquired by Runner"


def stuck(job: dict) -> bool:
    """ランナーに受け取られないまま取り消された候補（ステップが 0）"""
    return job.get("conclusion") == "cancelled" and not job.get("steps")


def real_failure(job: dict) -> bool:
    """動いた後に失敗したジョブ"""
    return job.get("conclusion") in ("failure", "timed_out") and bool(job.get("steps"))


def decide(jobs: list, attempt: int, acquired_failed_ids: set) -> tuple:
    """("rerun_failed", [名前…]) か ("none", 理由)。acquired_failed_ids は注記で「付かなかった」と確かめたジョブの id"""
    cand = [j for j in jobs if stuck(j)]
    if not cand:
        return ("none", "ランナーが付かなかったジョブは無い")
    real = [j["name"] for j in jobs if real_failure(j)]
    if real:
        return ("none", f"本物の失敗があるので再実行しない：{', '.join(real)}")
    confirmed = [j for j in cand if j["id"] in acquired_failed_ids]
    if not confirmed:
        return ("none", "取り消しの理由が「ランナーが付かない」ではない（新しい push による取り消し等）")
    if attempt >= MAX_ATTEMPT:
        return ("none", f"再実行の上限（{MAX_ATTEMPT} 回目）に達した。急ぐなら Intel で手動起動（-f macos=macos-15-intel）")
    return ("rerun_failed", [j["name"] for j in confirmed])


def gh(*args: str) -> str:
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True).stdout


def annotated_not_acquired(repo: str, job_id: int) -> bool:
    try:
        notes = json.loads(gh("api", f"repos/{repo}/check-runs/{job_id}/annotations"))
    except subprocess.CalledProcessError:
        return False
    return any(NOT_ACQUIRED in (n.get("message") or "") for n in notes)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixture", help="ジョブ一覧の JSON（判定だけを試す。候補はすべて「付かなかった」とみなす）")
    ap.add_argument("--attempt", type=int, default=1)
    a = ap.parse_args()

    if a.fixture:
        jobs = json.load(open(a.fixture, encoding="utf-8"))["jobs"]
        attempt = a.attempt
        ids = {j["id"] for j in jobs if stuck(j)}
    else:
        repo, run_id, attempt = os.environ["REPO"], os.environ["RUN_ID"], int(os.environ["RUN_ATTEMPT"])
        jobs = json.loads(gh("api", f"repos/{repo}/actions/runs/{run_id}/jobs?filter=latest&per_page=100"))["jobs"]
        ids = {j["id"] for j in jobs if stuck(j) and annotated_not_acquired(repo, j["id"])}

    act = decide(jobs, attempt, ids)
    print("判定:", act)
    if act[0] == "rerun_failed" and not a.fixture:
        gh("api", "-X", "POST", f"repos/{repo}/actions/runs/{run_id}/rerun-failed-jobs")
        print("失敗したジョブをまとめて再実行しました：", ", ".join(act[1]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
