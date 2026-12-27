#!/usr/bin/env python3
"""ci が「ランナーが付かずに取り消された」ジョブで終わったとき、そのジョブだけを再実行する。

GitHub の macOS（arm64）のランナーが混んでいると、ジョブがランナーに受け取られないまま
約 15 分で取り消される（ステップが 0 のまま cancelled）。本物のテストの失敗とは区別して扱う。

- 再実行は、ランナーが付かなかったジョブだけ（1 つずつ）。本物の失敗は再実行しない
- 実行の試行回数（run_attempt）が上限に達したら、同じブランチで ci を手動起動し、
  macOS を Intel（macos-15-intel）に替えて macOS のジョブだけを走らせる
- 手動起動した Intel の実行がさらに付かなかったときは、再実行だけ（切り替えの繰り返しはしない）

外部入力（ブランチ名等）はシェルを通さず、gh の引数として渡す。
使い方（GitHub Actions の ci-retry.yml から）：
  python3 .github/scripts/ci_retry.py            # 環境変数 RUN_ID・RUN_ATTEMPT・EVENT・HEAD_BRANCH・REPO・GH_TOKEN
  python3 .github/scripts/ci_retry.py --fixture tests/fixtures/ci-run-not-acquired.json --attempt 1   # 判定だけ（API を呼ばない）
"""
import argparse
import json
import os
import subprocess
import sys

MAX_ATTEMPT = 3  # 最初の実行＋再実行 2 回
INTEL = "macos-15-intel"


def not_acquired(job: dict) -> bool:
    """ランナーに受け取られないまま取り消されたジョブ（ステップが 0）"""
    return job.get("conclusion") == "cancelled" and not job.get("steps")


def is_macos(job: dict) -> bool:
    return any(str(lab).startswith("macos") for lab in job.get("labels", []))


def decide(jobs: list, attempt: int, event: str) -> list:
    """取る行動の一覧。("rerun", job_id, name) / ("dispatch_intel",) / ("none", 理由)"""
    stuck = [j for j in jobs if not_acquired(j)]
    if not stuck:
        return [("none", "ランナーが付かなかったジョブは無い（本物の失敗は再実行しない）")]
    if attempt < MAX_ATTEMPT:
        return [("rerun", j["id"], j["name"]) for j in stuck]
    already_intel = any(INTEL in j.get("labels", []) for j in jobs)
    if event != "workflow_dispatch" and not already_intel and all(is_macos(j) for j in stuck):
        return [("dispatch_intel",)]
    return [("none", f"再実行の上限（{MAX_ATTEMPT} 回目）に達した。手で再実行してください")]


def gh(*args: str) -> str:
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True).stdout


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixture", help="ジョブ一覧の JSON（判定だけを試す）")
    ap.add_argument("--attempt", type=int)
    ap.add_argument("--event", default="push")
    a = ap.parse_args()

    if a.fixture:
        jobs = json.load(open(a.fixture, encoding="utf-8"))["jobs"]
        attempt, event = a.attempt or 1, a.event
    else:
        repo, run_id = os.environ["REPO"], os.environ["RUN_ID"]
        attempt, event = int(os.environ["RUN_ATTEMPT"]), os.environ["EVENT"]
        jobs = json.loads(gh("api", f"repos/{repo}/actions/runs/{run_id}/jobs?filter=latest&per_page=100"))["jobs"]

    actions = decide(jobs, attempt, event)
    for act in actions:
        print("判定:", act)
        if a.fixture:
            continue
        if act[0] == "rerun":
            gh("api", "-X", "POST", f"repos/{repo}/actions/jobs/{act[1]}/rerun")
            print(f"再実行しました：{act[2]}")
        elif act[0] == "dispatch_intel":
            branch = os.environ["HEAD_BRANCH"]
            try:
                gh("workflow", "run", "ci.yml", "-R", repo, "--ref", branch, "-f", f"macos={INTEL}", "-f", "only_macos=true")
                print(f"Intel の macOS で ci を起動しました（{branch}）")
            except subprocess.CalledProcessError as e:
                # フォークからの PR 等、このリポジトリに無いブランチでは起動できない
                print(f"::warning::Intel の macOS で起動できませんでした：{e.stderr.strip()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
