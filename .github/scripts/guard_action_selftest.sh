#!/bin/bash
# CI の Action（action/guard・action/guard-report）を kanmon 自身の CI で確かめる（v0.5.20）。
#   prep：テスト用の鍵で署名した悪性の一覧（is-number 7.0.0・six 1.17.0・rack 3.1.8 を「悪性」と書いたもの）を作る
#   run ：guard を通して、通すべき版が入り、止めるべき版が止まることを確かめる
# 実在のパッケージを「悪性」と書くのはこのテストの中だけ（一覧はテスト用の鍵で署名し、外へ出さない）
set -euo pipefail
T="${RUNNER_TEMP:-/tmp}/kg-selftest"

case "${1:-}" in
  prep)
    mkdir -p "$T"
    minisign -G -W -f -p "$T/test.pub" -s "$T/test.key" >/dev/null
    printf 'KMAL1\t%s\t3\nnpm\tis-number\tMAL-TEST-0001\tv=7.0.0\npypi\tsix\tMAL-TEST-0003\tv=1.17.0\nrubygems\track\tMAL-TEST-0103\tv=3.1.8\n' \
      "$(date +%s)" | gzip -n > "$T/mal.kmal.gz"
    minisign -S -s "$T/test.key" -m "$T/mal.kmal.gz" -x "$T/mal.kmal.gz.minisig" >/dev/null
    { echo "mal-file=$T/mal.kmal.gz"; echo "mal-pubkey=$(tail -n1 "$T/test.pub")"; } >> "$GITHUB_OUTPUT"
    ;;
  run)
    ng=0
    ok() { echo "OK  $*"; }
    bad() { echo "::error::NG  $*"; ng=1; }
    [ "${npm_config_registry:-}" = "${KANMON_GUARD_URL}/npm/" ] && ok "npm_config_registry" || bad "npm_config_registry が guard を向いていない"
    mkdir -p "$T/p" && cd "$T/p"
    echo '{"name":"p","version":"1.0.0"}' > package.json
    npm install is-number@6.0.0 --no-audit --no-fund >/dev/null 2>&1 && ok "npm is-number 6.0.0 は入る" || bad "npm is-number 6.0.0 が入らない"
    npm install is-number@7.0.0 --no-audit --no-fund >/dev/null 2>&1 && bad "npm is-number 7.0.0 が入った" || ok "npm is-number 7.0.0 は止まる"
    grep -q 'registry.npmjs.org' package-lock.json && ok "package-lock.json は registry.npmjs.org のまま" || bad "package-lock.json に guard の URL が入った"
    # ロックファイルで悪性の版を固定した場合（パッケージ情報を見ずに tarball を取りに来る。guard は止めて判定を残す）
    sed -i 's/6\.0\.0/7.0.0/g' package.json package-lock.json
    rm -r node_modules
    npm ci --no-audit --no-fund >/dev/null 2>&1 && bad "npm ci で固定した is-number 7.0.0 が入った" || ok "npm ci で固定した is-number 7.0.0 は止まる"
    python3 -m venv "$T/venv"
    "$T/venv/bin/pip" install -q six==1.16.0 >/dev/null 2>&1 && ok "pip six 1.16.0 は入る" || bad "pip six 1.16.0 が入らない"
    "$T/venv/bin/pip" install -q six==1.17.0 >/dev/null 2>&1 && bad "pip six 1.17.0 が入った" || ok "pip six 1.17.0 は止まる"
    if command -v gem >/dev/null; then
      gem install rack -v 3.1.7 --install-dir "$T/gems" --no-document >/dev/null 2>&1 && ok "gem rack 3.1.7 は入る" || bad "gem rack 3.1.7 が入らない"
      gem install rack -v 3.1.8 --install-dir "$T/gems" --no-document >/dev/null 2>&1 && bad "gem rack 3.1.8 が入った" || ok "gem rack 3.1.8 は止まる"
    fi
    exit $ng
    ;;
  *) echo "使い方: $0 prep|run" >&2; exit 2 ;;
esac
