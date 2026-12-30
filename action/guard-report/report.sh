#!/bin/bash
# kanmon guard の Action の後片付け（CI 用、v0.5.20）：止めたもの・通したものをジョブの Summary と注記に出し、guard を止める。
# 判定は kanmon-guard が --decisions-log に 1 行 1 件の JSON で書いたもの（外から来る名前・理由を含むので、
# Summary では表の区切りを外し、注記では GitHub の書式の文字を逃がす）
set -uo pipefail

D="${KANMON_GUARD_DIR:-}"
if [ -z "$D" ] || [ ! -d "$D" ]; then
  echo "::warning title=kanmon guard::guard が立ち上がっていません（zephel01/kanmon/action/guard を先に置いてください）"
  exit 0
fi

python3 - "$D/decisions.jsonl" "${GITHUB_STEP_SUMMARY:-/dev/null}" "${KG_FAIL_ON_BLOCK:-true}" <<'PY'
import json, sys

log, summary, fail = sys.argv[1], sys.argv[2], sys.argv[3] == "true"
blocked, removed, passed = [], [], 0
try:
    lines = open(log, encoding="utf-8", errors="replace").read().splitlines()
except OSError:
    lines = []
for l in lines:
    try:
        d = json.loads(l)
    except ValueError:
        continue
    if d.get("type") != "decision":
        continue
    if d.get("block"):
        blocked.append(d)
    elif d.get("what") == "meta" and d.get("reason") == "malicious":
        # パッケージ情報は同じものを何度も取るので、名前と版で 1 件にまとめる
        if all((r.get("eco"), r.get("name"), r.get("version")) != (d.get("eco"), d.get("name"), d.get("version")) for r in removed):
            removed.append(d)
    else:
        passed += 1

REASON = {
    "malicious": "既知の悪性", "cooldown": "公開から日が浅い", "no_time": "公開日時が分からない",
    "unverifiable": "確かめられない", "unreachable": "レジストリに届かない", "hash_mismatch": "ハッシュが合わない", "malformed": "形が読めない",
    "all_removed": "全部の版を外した",
}

def cell(s):
    s = str(s or "")
    return s.replace("|", "／").replace("\r", " ").replace("\n", " ").replace("`", "'")[:200]

def anno(s):
    return str(s or "").replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")[:400]

out = ["## kanmon guard", ""]
out.append(f"止めた {len(blocked)} 件・通した {passed} 件・パッケージ情報から悪性の版を外した {len(removed)} 件")
out.append("")
if blocked:
    out += ["### 止めたもの", "", "| エコシステム | 名前 | 版 | 理由 | 一覧の id | 詳細 |", "|---|---|---|---|---|---|"]
    for d in blocked[:100]:
        out.append(
            f"| {cell(d.get('eco'))} | {cell(d.get('name'))} | {cell(d.get('version'))} | "
            f"{cell(REASON.get(d.get('reason'), d.get('reason')))} | {cell(d.get('id'))} | {cell(d.get('detail'))} |"
        )
    out.append("")
    out.append("公開から日が浅い版（クールダウン）は、日がたてば通ります。既知の悪性の版は、依存を見直してください。")
    out.append("")
if removed:
    out += ["### パッケージ情報から外した悪性の版（ほかの版は入れられる）", ""]
    for d in removed[:20]:
        out.append(f"- {cell(d.get('eco'))} {cell(d.get('name'))} {cell(d.get('version'))}（{cell(d.get('id'))}）")
    out.append("")
with open(summary, "a", encoding="utf-8") as f:
    f.write("\n".join(out) + "\n")
for d in blocked[:50]:
    msg = (f"止めました {d.get('eco')} {d.get('name')} {d.get('version') or ''}："
           f"{REASON.get(d.get('reason'), d.get('reason'))} {d.get('id') or ''} {d.get('detail') or ''}")
    print(f"::error title=kanmon guard::{anno(msg)}")
print(f"kanmon guard: 止めた {len(blocked)} 件・通した {passed} 件")
sys.exit(1 if (blocked and fail) else 0)
PY
rc=$?
if [ -f "$D/pid" ]; then
  kill "$(cat "$D/pid")" 2>/dev/null || true
fi
exit $rc
