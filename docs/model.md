# ローカル LLM のモデルの検査（v0.5.11）

kanmond は、ローカル LLM のモデルの置き場を見張ります。新しい GGUF や Ollama のモデルが増えたら、[hf-model-audit](https://github.com/zephel01/hf-model-audit)（別のツール）で調べ、危険なら知らせます。

- 末尾に隠された実行ファイル・圧縮データ（`gguf.trailing.payload` 等）
- チャットテンプレートに仕込まれた指示（`curl … | sh`、PowerShell の隠し実行、ツールを呼ばせる構造 等）
- 既知の悪性モデル

検査の中身は hf-model-audit が担い、kanmon は「来たことに気づく・呼ぶ・結果を記録する・通信と結び付ける」だけを受け持ちます。hf-model-audit に新しい検査が入れば、kanmon からもそのまま使えます。

## 使い方

```bash
# 1. hf-model-audit を入れる（Python の標準ライブラリだけで動く）
pipx install git+https://github.com/zephel01/hf-model-audit
#    または：pip install --user git+https://github.com/zephel01/hf-model-audit

# 2. kanmond は既定で見張っている（[model] enabled = true）。調べた結果
#    （検査した後に消したファイルは「（削除済み）」と付けて残す）
sudo kanmonctl model list

# 手で調べる（自分のユーザーで hf-model-audit を呼ぶ）
kanmonctl model check ~/models/foo.gguf          # 手元のファイル
kanmonctl model check bartowski/Qwen3-8B-GGUF    # 入れる前に、Hugging Face のリポジトリを調べる
```

hf-model-audit が見つからないときは、新しいモデルを「未検査」（M3、info）として記録します。

## 仕組み

```mermaid
flowchart LR
  DL["ダウンロード<br/>hf・Ollama・LM Studio"] --> P[("モデルの置き場")]
  K["kanmond（root）<br/>名前・大きさ・時刻だけを見る"] -. 5 分ごと .-> P
  K -->|"書き込みが落ち着いたら<br/>持ち主のユーザーで"| A["hf-model-audit<br/>gguf --json"]
  A -->|"判定（CRITICAL・WARN・OK）"| K
  K --> N["通知・履歴<br/>M1〜M3"]
  K -. "危険なモデルがある間<br/>実行環境・エージェントの配下の通信" .-> M45["M4・M5"]
```

### 見張る場所
各ユーザーのホーム（居座りの走査と同じく、ログイン中のユーザー）の次の場所と、設定の `[model] roots` です。

| 置き場 | 場所 |
|---|---|
| Hugging Face のキャッシュ | `~/.cache/huggingface/hub/models--owner--name/snapshots/*/…/*.gguf`（実体は `blobs/`。リポジトリ名を `models--owner--name` から取る） |
| Ollama | `~/.ollama/models` のマニフェストから、モデル本体の層（`application/vnd.ollama.image.model`）の blob。Linux は `/usr/share/ollama`・`/var/lib/ollama` も |
| Ollama のテンプレート | マニフェストが増えたら `hf-model-audit host --no-walk` を動かし、`host.ollama_*` の所見だけを使う |
| LM Studio | `~/.lmstudio/models`、`~/.cache/lm-studio/models` |
| llama.cpp のキャッシュ | macOS `~/Library/Caches/llama.cpp`、Linux `~/.cache/llama.cpp` |
| Jan・GPT4All | 既定の場所 |

- kanmond はモデルの中身を読みません。見るのは名前・大きさ・更新時刻だけです（Ollama のマニフェストだけは、64 KiB 未満の小さな JSON として読みます）。
- ダウンロード中の名前（`.incomplete`・`-partial`・`.downloading`・`.part` 等）は飛ばします。2 回続けて大きさと時刻が変わらず、最後の更新から `settle_s` 秒（既定 120 秒）たったら調べます。
- 見張る場所の外を指すリンクはたどりません。

### 検査を動かすユーザー
- **ファイルの持ち主のユーザー**で動かします。root では動かしません（外から来たファイルを root で読ませないため。kanmon guard と同じ考え方）。
- 持ち主が root のファイルは、置き場の持ち主（例：`ollama` ユーザー）で動かします。それも root なら `nobody` で動かし、読めなければ「検査できなかった」（M3）にします。
- 環境変数は消し、`PATH`・`HOME`・`NO_COLOR` だけを渡します。シェルは通さず、パスは引数として渡します。優先度を下げ（nice 10）、1 件 15 分（`timeout_s`）で止めます。出力は 1 MiB までで、JSON は形を確かめてから使います。
- hf-model-audit の場所：設定の `[model] auditor` → 持ち主の `~/.local/bin` → `/opt/homebrew/bin`・`/usr/local/bin`・`/usr/bin` の順に探します。

### 調べ直すとき
結果は kanmond のデータの場所の `model-state.json` に残し、同じもの（パス・大きさ・時刻が同じ）は調べ直しません。調べ直すのは次のときです。
- hf-model-audit の版が上がったとき（新しい IOC やパターンが入るため）
- `rescan_days`（既定 7 日）ごと
- 「未検査」だったものに対して、hf-model-audit が入ったとき

## 検知ルール（`80-model.yaml`）
| ID | 内容 | 点 |
|---|---|---|
| M1 | モデルの検査が CRITICAL | +100 |
| M2 | モデルの検査が WARN | +60 |
| M3 | 新しいモデルを検査できなかった（hf-model-audit が無い・失敗・読めない） | +10 |
| M4 | 危険と判定したモデルがある間に、モデルの実行環境（Ollama・llama-server・LM Studio 等）の配下から、シェル・ダウンロードのコマンドが外へつないだ | +40 |
| M5 | 同じ間に、AI エージェント（claude・codex 等）の配下から、ダウンロードのコマンドが外へつないだ（テンプレートがツールを呼ばせる手口。ローカルモデルをエージェントにつないでいる場合） | +30 |

- 「危険と判定したモデルがある間」は、判定から `alert_days`（既定 7 日）です（`kanmon.model_alert_active`）。kanmond を再起動しても、`model-state.json` から引き継ぎます。M4・M5 の点数と期間は、使いながら見直します【推測】。
- 検査の結果のイベントには、直前 30 分に huggingface.co・hf.co・ollama.com 等へつないだプロセスを、「落としたとみられるプロセス」として付けます（`kanmon.model.downloaded_by`。最善の努力）。

## 設定 `[model]`
| キー | 既定 | 意味 |
|---|---|---|
| `enabled` | true | 見張る |
| `auditor` | 自動 | hf-model-audit の場所 |
| `roots` | [] | 追加で見張る場所（`~/` は各ユーザーのホーム） |
| `interval_s` / `settle_s` | 300 / 120 | 置き場を見る間隔 / 書き込みが落ち着いたとみなす時間 |
| `tail_limit` | "512M" | hf-model-audit の `--tail-limit` |
| `timeout_s` | 900 | 1 件の上限（秒） |
| `rescan_days` | 7 | 調べ直す間隔（0 で、版が上がったときだけ） |
| `alert_days` | 7 | M4・M5 の前提（危険なモデルがある間）の長さ |

## 対象外（v0.5.11）
- **ダウンロードの前に止めること：** Hugging Face・Ollama の取得の代理は作っていません。入れる前に調べるときは `kanmonctl model check owner/name` を使ってください。
- **GGUF 以外の形式**（safetensors・pickle）
- **ファイルを動かすこと：** 隔離・削除はしません。危険と判定したら、そのモデルを読み込まず、ファイルとログを残して、hf-model-audit の [インシデント対応](https://github.com/zephel01/hf-model-audit/blob/main/docs/ja/incident-response.md) に従ってください。
