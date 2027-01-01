# AI エージェントのハーネスを見る（v0.5.22）

Claude Code・Codex・Grok Build・Gemini CLI と、その派生版（opencode・claude-code-router 等）が、**どこへつなぎ、どれだけ送ったか**をプロセスごとに見ます。ハーネスの設定（テレメトリのオフ等）が効いているかを、通信のほうで確かめるためのものです。

きっかけは、Grok Build 0.2.93 の件です（2026-07、cereblab の調査）。作業に関係ないリポジトリ全体が、履歴ごと Google Cloud Storage へ送られていました。「Improve the model」をオフにしても止まりませんでした（7 月 13 日にサーバー側の切り替えで止まった）。設定の表示を信じず、通信を見る必要があります。

## 見えるもの・見えないもの
- 見える：宛先の名前（DNS・SNI）、接続の回数、送った量（10 分ごとに 1MB 以上送ったとき）、どのハーネスか（ハーネスが起動した子プロセスを含む）
- 見えない：通信の中身、URL の道筋（`/v1/events` 等）。TLS で暗号化されているため
- 分けられない：モデルの推論とテレメトリが同じ名前の宛先を使うもの。量で見るしかありません

## ハーネスの識別（`kanmon.agent`）
プロセスの名前・実体のパス・スクリプトのパス（node 等で動くもの）で決めます。

| ハーネス | 目印 |
|---|---|
| claude | 実体 `claude`、`@anthropic-ai/claude-code`、`~/.local/share/claude/versions/`、デスクトップアプリが入れたもの（`~/Library/Application Support/Claude/claude-code…`） |
| codex | 実体 `codex`、`@openai/codex` |
| grok | 実体 `grok`、`@xai-official/grok`、`~/.grok/bin/` |
| gemini | 実体 `gemini`、`@google/gemini-cli` |
| opencode・ccr・qwen・copilot・amp・crush・cursor-agent・aider・kimi・goose・droid | 実体の名前、またはパッケージのパス |

親プロセスの列にハーネスがいるもの（ハーネスが起動した curl・MCP サーバー等）は `kanmon.agent_via = parent` になります。名前は大文字小文字まで比べるので、デスクトップアプリ本体（`Claude`・`Claude Helper`・`Codex` 等）とその子プロセスは対象外です。

## 宛先の分類（`kanmon.agent_dest`）
`detections/42-agent.yaml` の lists で分けます（上ほど優先）。自分の環境に合わせて足せます。行は、`=` で始まればその名前だけ、`*` を含めば名前全体との glob、それ以外は同じ名前かその下の名前に当たります。

| 分類 | lists | 例 |
|---|---|---|
| storage | `cloud_storage` | storage.googleapis.com、S3、Azure Blob、R2 |
| telemetry | `agent_telemetry` | statsig、sentry.io、datadoghq.com、mixpanel、play.googleapis.com |
| model | `agent_model` | api.anthropic.com、api.openai.com、chatgpt.com、cli-chat-proxy.grok.com、generativelanguage.googleapis.com |
| auth | `agent_auth` | claude.ai、auth.openai.com、auth.x.ai、accounts.google.com |
| sync | `agent_sync` | code.grok.com（セッションの同期・共有） |
| update | `agent_update` | registry.npmjs.org、downloads.claude.ai |
| other | （どれにも当たらない） | |

名前の分からない宛先（DNS を見られなかった接続）は、提供元が公開しているアドレス範囲（`agent_model_cidrs`。今は Anthropic の 160.79.104.0/23・2607:6bc0::/48）に入れば model、それ以外は other になります。

各ハーネスが実際につなぐ宛先は版ごとに変わります。分類の一覧は公開資料と実測から作っていて、漏れがあり得ます（要検証）。`other` に出た宛先を見て、必要なら lists に足してください。

## 検知ルール（H1〜H3）

| ID | 内容 | 点 |
|---|---|---|
| H1 / H1p | ハーネス / ハーネスが起動したプロセスが、クラウドのストレージへ送った | +60 / +30 |
| H2 | ハーネスがテレメトリの送り先へつないだ（記録だけ。知らせない） | +5 |
| H3 | ハーネスが、モデル以外の宛先（テレメトリ・同期・分類にない宛先）へ 10 分で 5MB 以上を送った | +30 |

H1 はダウンロード（Claude Code・Grok の更新の取得等）では当たりません。送信量の報告（bytes_report）でだけ見ます。既存の D11（公式以外の宛先）と V2（50MB 以上）も、node で動くハーネスを `kanmon.agent` で見るようにしました。

## kanmonctl agents
ハーネスごとに、宛先を分類別に並べ、接続の回数と送った量を出します。導入前のログ（`kanmon.agent` が無いもの）も、その場で識別して数えます。

```bash
sudo kanmonctl agents                      # 直近 7 日
sudo kanmonctl agents --agent grok --hours 24
# テレメトリをオフにした前と後を比べる
sudo kanmonctl agents --until 2026-12-31T16:00:00+09:00 --hours 72
sudo kanmonctl agents --since 2026-12-31T16:00:00+09:00
```

出力の例：

```
━━ claude（接続 412 回・送信 38.2 MB）
  △ テレメトリ
        statsig.anthropic.com  接続 37・送信 0 B・最後 12-31 15:58
        o1234.ingest.sentry.io  接続 4・送信 0 B・最後 12-31 11:02
    モデル
        api.anthropic.com  接続 351・送信 38.2 MB・最後 12-31 15:59
```

`⚠` はストレージ、`△` はテレメトリ・同期・分類にない宛先です。

## デスクトップアプリと CNAME（v0.5.24）
`sudo kanmonctl agents --apps` で、AI のデスクトップアプリ（Claude.app・ChatGPT.app・Codex.app・Cursor 等）の本体の通信も数えます。宛先が CNAME で別の名前へ向いていれば、`s-cdn.anthropic.com → CNAME b-0.hexagon-cdn.com` のように並べて出します。名前は自社のものでも、実際の向き先は第三者、という宛先を見つけるためです（検知は K1。[detections.md](detections.md)）。

## 利用者が設定でできること（参考）
kanmon は設定を書き換えません。オフにしたら、上の `kanmonctl agents` で前後を比べてください。

- Claude Code（公式の文書）
  - テレメトリ（Statsig）は `DISABLE_TELEMETRY=1`、エラー報告（Sentry）は `DISABLE_ERROR_REPORTING=1`。まとめて止めるなら `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`。`~/.claude/settings.json` の `env` にも書けます
  - 秘密のファイルは `permissions.deny` に `Read(./.env)`・`Read(~/.ssh/**)` 等を入れて読ませない。ホームディレクトリで起動しない
- Codex（公式の文書）：`~/.codex/config.toml` の `analytics.enabled = false`
- Grok Build（第三者の報告。要検証）：`[telemetry] trace_upload = false`、`GROK_TELEMETRY_ENABLED=false`、`[harness] disable_codebase_upload = true`。過去に使っていたリポジトリの秘密（鍵・トークン）は作り直すのが確実です
- Gemini CLI（公式の文書）：OpenTelemetry のテレメトリは既定でオフ（`telemetry.enabled`）

## 既知の限界
- 宛先の名前が分からない接続（DNS を見られなかったもの）は、`agent_model_cidrs` に入るもの以外は `other`（IP）になります
- 送信量は 10 分ごとに 1MB 以上のものだけです。少しずつ送るものは量に出ません（接続の回数には出ます）
- ハーネスがプロキシ（claude-code-router 等）を通すと、ハーネス自身の宛先は 127.0.0.1 になり、外への通信はプロキシ（`ccr`）のものとして見えます
