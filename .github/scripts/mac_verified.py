#!/usr/bin/env python3
"""main への push（PR のマージ）で、macOS のジョブを飛ばしてよいかを判定する。

PR の CI で macOS のジョブが通っていて、マージしたコミットの中身（tree）が PR の先頭と同じなら、
main で同じものをもう一度 Mac で確かめる意味は無い（Mac のランナーを取りに行く回数だけが増える）。

飛ばしてよい（mac_verified=true）のは、次をすべて満たすときだけ。1 つでも欠けたら、今までどおり動かす。
- マージコミット（親が 2 つ）で、2 つ目の親が PR の先頭
- マージコミットの tree と、PR の先頭の tree が同じ（PR が main の最新から分かれていた）
- そのコミットを merge_commit_sha に持つ PR が API で見つかり、head.sha が 2 つ目の親と一致する
- PR の先頭のコミットの check-run「macos」の最新が success
API が失敗したとき・判定に要るものが取れないときは false（動かす側に倒す）。

使い方（ci.yml の changes ジョブ。main への push のときだけ）：
  python3 .github/scripts/mac_verified.py   # 環境変数 REPO・SHA・GH_TOKEN。結果は $GITHUB_OUTPUT の mac_verified
"""
import json
import os
import subprocess
import sys

JOB = "macos"


def latest_success(check_runs: list) -> bool:
    """名前が macos の check-run のうち最新（id が最大。再実行で増える）が success か"""
    runs = [c for c in check_runs if c.get("name") == JOB]
    if not runs:
        return False
    last = max(runs, key=lambda c: c.get("id", 0))
    return last.get("status") == "completed" and last.get("conclusion") == "success"


def decide(sha: str, parents: list, tree: str, head_tree: str, prs: list, check_runs: list) -> tuple:
    """(True/False, 理由)。parents は sha の親、tree・head_tree は sha と 2 つ目の親の tree"""
    if len(parents) != 2:
        return (False, "マージコミットではない（直接の push・squash 等）")
    head = parents[1]
    if not tree or tree != head_tree:
        return (False, "マージした中身が PR の先頭と違う（PR の後に main が進んでいた）")
    pr = next((p for p in prs if p.get("merge_commit_sha") == sha), None)
    if pr is None:
        return (False, "このコミットをマージした PR が見つからない")
    if (pr.get("head") or {}).get("sha") != head:
        return (False, f"PR #{pr.get('number')} の先頭が 2 つ目の親と一致しない")
    if not latest_success(check_runs):
        return (False, f"PR #{pr.get('number')} の先頭で macos が通っていない")
    return (True, f"PR #{pr.get('number')}（{head[:7]}）で macos が通っていて、中身が同じ")


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout.strip()


def gh_json(path: str):
    out = subprocess.run(["gh", "api", path], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def main() -> int:
    repo, sha = os.environ.get("REPO", ""), os.environ.get("SHA", "")
    ok, why = False, "REPO・SHA が無い"
    if repo and sha:
        try:
            parents = git("rev-list", "--parents", "-n", "1", sha).split()[1:]
            tree = git("rev-parse", f"{sha}^{{tree}}")
            head_tree = git("rev-parse", f"{parents[1]}^{{tree}}") if len(parents) == 2 else ""
            prs, runs = [], []
            if len(parents) == 2 and tree == head_tree:
                prs = gh_json(f"repos/{repo}/commits/{sha}/pulls")
                runs = gh_json(f"repos/{repo}/commits/{parents[1]}/check-runs?check_name={JOB}&per_page=100").get("check_runs", [])
            ok, why = decide(sha, parents, tree, head_tree, prs, runs)
        except (subprocess.CalledProcessError, json.JSONDecodeError, IndexError, AttributeError) as e:
            ok, why = False, f"判定に要るものが取れない（{type(e).__name__}）ので動かす"
    print(("macOS のジョブを飛ばす：" if ok else "macOS のジョブを動かす：") + why)
    with open(os.environ.get("GITHUB_OUTPUT", os.devnull), "a", encoding="utf-8") as f:
        f.write(f"mac_verified={'true' if ok else 'false'}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
