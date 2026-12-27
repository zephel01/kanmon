# ロックファイルの照合（v0.5.12）

作業フォルダのロックファイルに固定された版を、既知の悪性パッケージの一覧（v0.5.9、OpenSSF Malicious Packages）と手元で照合します。

- kanmon guard（v0.5.10）は、入れる前に止める仕組みです。
- ロックファイルの照合は、すでに入れたもの・固定してあるものを見直す仕組みです。一覧は毎日更新されるので、入れた時点では無害だった版が後から悪性と分かったときも知らせます。
- ロックファイルは読むだけです。npm・uv 等は呼ばず、ネットワークにも出ず、パッケージの名前を外に送りません。

## 使い方

```bash
# 手で照合する（sudo 不要。フォルダなら下をたどる）
kanmonctl lock check ~/works
kanmonctl lock check app/package-lock.json --json

# kanmond が照合したロックファイルと結果（ファイルごとに最新。消したものは「（削除済み）」）
sudo kanmonctl lock list
```

`lock check` の終了コード：

| コード | 意味 |
|---|---|
| 0 | 問題なし |
| 3 | 悪性の版がある |
| 2 | 通常のレジストリ以外の取得元がある |
| 1 | エラー（読めない等） |

悪性の一覧は、kanmond が取得したものを、署名を確かめてから読みます。読めないときは注意を出し、取得元だけを見ます。

## 対象の形式

| ファイル | 生態系 | 読むもの |
|---|---|---|
| `package-lock.json`・`npm-shrinkwrap.json`（lockfileVersion 1〜3） | npm | 各パッケージの名前（別名のインストールは本当の名前）・版・`resolved`。ワークスペース（`link: true`）は照合しない |
| `pnpm-lock.yaml`（v5〜v9） | npm | `packages` のキーの名前と版、`resolution`（tarball・git・directory） |
| `yarn.lock`（v1 と v2 以降の Berry） | npm | 項目の `version`・`resolved`／`resolution`。`workspace:`・`link:`・`patch:` 等は照合しない |
| `uv.lock` | PyPI | `[[package]]` の名前・版・`source`（registry・git・url・editable 等） |
| `poetry.lock` | PyPI | `[[package]]` の名前・版・`source`（git・url・legacy 等） |
| `requirements*.txt` | PyPI | `名前==版` の行だけ。範囲指定の行は「版を固定していない行」として数えるだけ。`名前 @ URL` は取得元として見る |
| `Gemfile.lock`・`gems.locked` | RubyGems | `GEM`・`GIT`・`PATH` の節の `specs`（名前と版。`-x86_64-linux` 等のプラットフォームは外す）と `remote` |
| `go.sum` | Go | モジュールパスと版（`/go.mod` だけの行は数えない）。パスは大文字小文字を区別する。取得元は記録されないので L2 は出ない |
| `Cargo.lock` | crates.io | `[[package]]` の名前・版・`source`（`registry+`・`sparse+` はそのホスト、`git+` は git、無しは手元のパス） |
| `composer.lock` | Packagist | `packages`・`packages-dev` の名前・版（先頭の `v` は外す）・`dist`（path は手元）・`source`（git） |

RubyGems・Go・crates.io・Packagist の照合には v0.5.14 以降の一覧（`mal2.kmal.gz`）が要ります。古い一覧（`mal.kmal.gz`、npm・PyPI だけ）のままなら、これらは取得元だけを見ます。`vendor` フォルダの下は見ません（Go・Composer の取り込み先）。

## 見るもの

| ID | 内容 | 点 |
|---|---|---|
| L1 | 悪性の一覧に当たる版が固定されている。全版が悪性として載っている名前は、版を問わず当てる | +100（critical） |
| L2 | 通常のレジストリ以外の取得元がある（下の一覧を参照） | +30（notice） |
| L3 | 手元の代理（kanmon guard の `127.0.0.1:18873` 等）の URL が残っている。uv で guard を使ったときに起こり、CI やほかの環境では取れない | +5 |
| L4 | 読めなかった（壊れている・64 MiB を超える・通常のファイルでない） | +5 |

L2 になる取得元：

- git の取得元
- 別のホストの tarball・配布ファイル
- PyPI 以外の索引

通常のレジストリとして扱うのは、npm は `registry.npmjs.org`・`registry.yarnpkg.com`、PyPI は `pypi.org`・`files.pythonhosted.org` です。社内のレジストリは `[lock] extra_registries` に書くと L2 から外れます。git は外れません。

## kanmond での見張り

```toml
[lock]
enabled = true
roots = []                 # 空なら [persistence] roots（既定は ~/kanmon-work）
interval_s = 600           # 場所をたどる間隔
settle_s = 30              # 最後の更新から読むまでの時間（書き込み途中を読まない）
max_depth = 6
extra_registries = []
```

**たどり方**
- `roots` の下を深さ `max_depth` までたどります。
- 入らないもの：隠しフォルダ、`node_modules`、`.git`、仮想環境（`.venv`・`venv`）、`target`・`dist`・`build` 等
- シンボリックリンクはたどりません。
- 見る項目は 1 回あたり 20 万件までです。

**照合し直すとき**
- **ロックファイルが変わったとき**（新しく見つけたときも含む）：落ち着いてから読み、結果を必ず記録します（`reason = changed`。問題が無ければ info）。
- **悪性の一覧が更新されたとき**：kanmond は一覧を毎日取り直し、その本体と署名の時刻を 30 秒ごとに確かめます。変わっていれば全部を照合し直し、当たりが変わったロックファイルだけを記録・通知します（`reason = mal_updated`）。同じ当たりを毎日知らせることはありません。

**状態**
- `data_dir/lock-state.json` に、パス・大きさ・時刻・前回の当たりを残します。
- ロックファイルが消えたら忘れます。

## L1 が出たら

1. **入ったかを確かめる：** ロックファイルを消す・直す前に、通知とログ（`kanmonctl lock list`、`events.jsonl`）を残します。その版が実際に入ったか（`node_modules`・仮想環境）を確かめます。
2. **入っていた場合：** インストール時のスクリプトが動いた可能性があります。その端末の認証情報（npm・PyPI・GitHub・クラウドのトークン、SSH の鍵）の入れ替えを検討します。
3. **版を外す：** ロックファイルからその版を外します（版を上げる・パッケージを外す）。そのあと `node_modules`・仮想環境を作り直します。
4. **入れる前に止める：** 同じことを繰り返さないよう、kanmon guard（`kanmonctl guard setup`）を使うと、悪性の版を入れる前に止められます。

## 限界

- 照合できるのは、悪性の一覧に載ったものだけです。まだ見つかっていない悪性パッケージや、公開直後の版（クールダウン）は照合しません。ロックファイルのクールダウンには公開日時が要り、ネットワークが要るので、今回は入れていません。
- `node_modules` の中身（実際に入っているもの）ではなく、ロックファイルの記述を見ます。
- 大きなホームフォルダを `roots` にすると、たどるのに時間がかかります。作業フォルダに絞ってください。
