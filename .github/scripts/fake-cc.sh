#!/bin/sh
# Linux で macOS 向けの clippy を走らせるための、何もしない C コンパイラ・アーカイバ。
# ring 等の C を含むクレートのビルドスクリプトを通すだけで、出力（-o の先・ar の書庫）は空のファイルにする。
# できたものは動かない。cargo clippy（型と書き方の検査。リンクしない）専用
out=""
prev=""
for a in "$@"; do
  [ "$prev" = "-o" ] && out="$a"
  prev="$a"
done
[ -n "$out" ] && : > "$out"
case "${1:-}" in
  *c*r*|*r*c*|*q*) [ -n "${2:-}" ] && : > "$2" ;;
esac
exit 0
