#!/bin/bash
# kanmon guard の Action（CI 用、v0.5.20）：kanmon-guard を取って確かめ、悪性パッケージの一覧を取り、
# 127.0.0.1 で立ち上げ、このジョブの取得先を guard に向ける。
# - kanmon-guard はリリースの tar.gz を取り、GitHub の成果物の証明（attestation）で、kanmon の release.yml が
#   作ったものかを確かめてから使う（同じリリースの SHA256SUMS だけでは偽物と見分けられないため）
# - 悪性の一覧は kanmon-data から取る。署名は kanmon-guard が埋め込みの公開鍵で確かめる（合わなければ止める側に倒れる）
# - 取得先の切り替えは、このジョブの中だけ（$GITHUB_ENV と、ランナーのホームの設定ファイル）
# 入力は環境変数（action.yml の inputs）。外から来る値は引数として渡し、シェルの式に埋め込まない
set -euo pipefail

say() { echo "kanmon guard: $*"; }
die() { echo "::error title=kanmon guard::$*"; exit 1; }

[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || die "今は Linux（x86_64）のランナーだけに対応しています"
case "${KG_PORT}" in ''|*[!0-9]*) die "port は数字で指定してください" ;; esac
case "${KG_COOLDOWN}" in ''|*[!0-9.]*) die "cooldown-days は数で指定してください" ;; esac

D="${RUNNER_TEMP:-/tmp}/kanmon-guard"
mkdir -p "$D/work" "$D/mal"
chmod 700 "$D"
U="http://127.0.0.1:${KG_PORT}"

# ---- kanmon-guard の取得と確かめ
if [ -n "${KG_BINARY}" ]; then
  BIN="$(cd "$(dirname "$KG_BINARY")" && pwd)/$(basename "$KG_BINARY")"
  [ -x "$BIN" ] || die "binary が実行できません: ${KG_BINARY}"
  say "手元の kanmon-guard を使います（証明は確かめません）: $BIN"
else
  REPO=zephel01/kanmon
  VER="${KG_VERSION#v}"
  if [ "$VER" = latest ]; then
    VER=$(gh api "repos/${REPO}/releases/latest" -q .tag_name)
    VER="${VER#v}"
  fi
  case "$VER" in ''|*[!0-9A-Za-z.-]*) die "版の形が正しくありません: ${VER}" ;; esac
  ASSET="kanmon-guard-${VER}-x86_64-linux.tar.gz"
  # REST で取る（gh release download より環境に左右されにくい）
  aurl=$(gh api "repos/${REPO}/releases/tags/v${VER}" --jq ".assets[] | select(.name == \"${ASSET}\") | .url" 2>/dev/null || true)
  [ -n "$aurl" ] || die "リリース v${VER} に ${ASSET} がありません（v0.5.20 以降で配っています）"
  gh api -H "Accept: application/octet-stream" "$aurl" > "$D/$ASSET" || die "${ASSET} を取れません"
  gh attestation verify "$D/$ASSET" --repo "$REPO" \
    --signer-workflow "${REPO}/.github/workflows/release.yml" >/dev/null \
    || die "${ASSET} の証明（attestation）を確かめられません。使いません"
  say "${ASSET} は ${REPO} の release.yml が作ったものです（attestation を確認）"
  tar -xzf "$D/$ASSET" -C "$D" kanmon-guard
  BIN="$D/kanmon-guard"
fi
"$BIN" --version 2>/dev/null || true

# ---- 悪性パッケージの一覧
if [ -n "${KG_MAL_FILE}" ]; then
  MAL="${KG_MAL_FILE}"
else
  MAL="$D/mal/mal.kmal.gz"
  base=https://github.com/zephel01/kanmon-data/releases/download/mal-data
  for f in mal2.kmal.gz mal2.kmal.gz.minisig; do
    out="$D/mal/${f/mal2/mal}"
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$out" "$base/$f" || die "悪性パッケージの一覧を取れません（$f）"
  done
fi

# ---- 起動
args=(--listen "127.0.0.1:${KG_PORT}" --cooldown-days "${KG_COOLDOWN}" --mal-file "$MAL"
      --events-socket "" --pause-file "$D/pause" --work-dir "$D/work" --decisions-log "$D/decisions.jsonl")
[ -n "${KG_MAL_PUBKEY}" ] && args+=(--mal-pubkey "${KG_MAL_PUBKEY}")
: > "$D/decisions.jsonl"
nohup "$BIN" "${args[@]}" > "$D/guard.log" 2>&1 &
echo $! > "$D/pid"
st=""
for _ in $(seq 1 30); do
  st=$(curl -s -m 2 "$U/_kanmon/status" || true)
  [ -n "$st" ] && break
  sleep 0.5
done
[ -n "$st" ] || { tail -5 "$D/guard.log"; die "kanmon-guard が起動しません"; }
python3 - "$st" <<'PY' || { tail -5 "$D/guard.log"; die "悪性パッケージの一覧を読めません（署名・期限を確かめてください）"; }
import json, sys
s = json.loads(sys.argv[1])
m = s.get("mal", {})
print(f"kanmon guard: {s.get('version')} を起動しました（一覧 {m.get('count')} 件、クールダウン {s.get('cooldown_s', 0) // 86400} 日）")
sys.exit(0 if m.get("count") and m.get("fresh") else 1)
PY
echo "KANMON_GUARD_DIR=$D" >> "$GITHUB_ENV"
echo "KANMON_GUARD_URL=$U" >> "$GITHUB_ENV"
echo "url=$U/npm/" >> "$GITHUB_OUTPUT"

# ---- このジョブの取得先を guard に向ける
IFS=',' read -r -a ecos <<< "${KG_ECOS// /}"
for e in "${ecos[@]}"; do
  case "$e" in
    npm)
      # npm・pnpm（npx・npm ci を含む）。yarn 1・bun もパッケージ情報はここから取る
      echo "npm_config_registry=$U/npm/" >> "$GITHUB_ENV"
      say "npm・pnpm → $U/npm/" ;;
    yarn)
      # yarn 2 以降。http の取得先は unsafeHttpWhitelist に載った名前にしか許されない
      { echo "YARN_NPM_REGISTRY_SERVER=$U/npm/"; echo "YARN_UNSAFE_HTTP_WHITELIST=127.0.0.1"; } >> "$GITHUB_ENV"
      say "yarn 2 以降 → $U/npm/" ;;
    pip)
      echo "PIP_INDEX_URL=$U/pypi/simple/" >> "$GITHUB_ENV"
      say "pip → $U/pypi/simple/" ;;
    uv)
      # 試験的（uv 0.14 以降の proxy-index）。uv.lock には元の URL が残る
      printf 'preview-features = ["proxy-index"]\n\n[[proxy-index]]\nname = "kanmon-guard"\nurl = "%s/uv/simple/"\nartifact-base-url = "%s/uv/packages/"\nproxy-for = "https://pypi.org/simple/"\n' "$U" "$U" > "$D/uv.toml"
      echo "UV_CONFIG_FILE=$D/uv.toml" >> "$GITHUB_ENV"
      say "uv（試験的）→ $U/uv/simple/" ;;
    bundler)
      # bundler の mirror は環境変数の名前にできない（:// を含む）ので、ランナーのホームの設定に書く
      bc="${BUNDLE_USER_CONFIG:-$HOME/.bundle/config}"
      mkdir -p "$(dirname "$bc")"
      { grep -v '^BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/:' "$bc" 2>/dev/null | grep -v '^---$' || true; } > "$D/bundle.config.rest"
      { echo "---"; echo "BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: \"$U/rubygems/\""; cat "$D/bundle.config.rest"; } > "$bc"
      say "bundler → $U/rubygems/（$bc）" ;;
    gem)
      gr="$HOME/.gemrc"
      if [ -f "$gr" ] && grep -q '^:sources:' "$gr"; then
        say "注意：$gr に :sources: があるので書き換えません（gem は guard を通りません）"
      else
        printf -- ':sources:\n- %s/rubygems/\n' "$U" >> "$gr"
        say "gem → $U/rubygems/（$gr）"
      fi ;;
    '') ;;
    *) die "ecosystems に知らないものがあります: $e" ;;
  esac
done
say "最後に zephel01/kanmon/action/guard-report を if: always() で置くと、止めたものを Summary に出します"
