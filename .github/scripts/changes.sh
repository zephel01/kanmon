#!/bin/bash
# 文書だけの変更か。.md と docs/ の下以外が 1 つでも変わっていれば code=true（macOS のジョブを動かす）。
# 差分が取れないとき（初回の push・手動起動・履歴が無い等）は code=true に倒す。
# 環境変数：EVENT・BASE_SHA（PR の base）・BEFORE（push の前のコミット）。出力は $GITHUB_OUTPUT
set -u
code=true
range=""
case "${EVENT:-}" in
  pull_request) [ -n "${BASE_SHA:-}" ] && range="${BASE_SHA}...HEAD" ;;
  push) [ -n "${BEFORE:-}" ] && [ "${BEFORE}" != "0000000000000000000000000000000000000000" ] && range="${BEFORE}..HEAD" ;;
esac
if [ -n "$range" ] && files=$(git diff --name-only "$range" 2>/dev/null); then
  code=false
  while IFS= read -r f; do
    [ -z "$f" ] && continue
    case "$f" in
      *.md|docs/*) ;;
      *) code=true; echo "コードの変更: $f"; break ;;
    esac
  done <<< "$files"
  [ -z "$files" ] && code=true
else
  echo "差分を取れないので macOS のジョブを動かす（${EVENT:-?}）"
fi
echo "code=$code"
echo "code=$code" >> "${GITHUB_OUTPUT:-/dev/null}"
