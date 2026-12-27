# 試してから入れる（kanmonctl try、v0.5.13）

パッケージの導入を、ネットワークを切ったコンテナの中で一度試し、何をしようとしたかを見てから入れるための仕組みです。コンテナは OrbStack・Docker・Podman のどれでも動きます。

データが抜かれるタイミングのうち、いちばん多い「入れたその場」（npm の `postinstall`・Python のビルドの処理）と、「初めて require・import したとき」の一部を、手元に入れる前に見ます。

## 使い方

```bash
kanmonctl try npm install left-pad            # 使い捨てのフォルダで 1 つ試す（今のフォルダの package.json があれば、それに足した形で）
kanmonctl try npm ci                          # 今のフォルダの package-lock.json をそのまま試す
kanmonctl try pip install -r requirements.txt
kanmonctl try uv sync                         # 今のフォルダの uv.lock を試す
kanmonctl try --then-install npm install x    # OK・要確認なら、確認してから手元で本当に入れる（危険なら入れない）
kanmonctl try --json npm ci                   # 結果を JSON で
```

| 終了コード | 判定 |
|---|---|
| 0 | OK |
| 2 | 要確認 |
| 3 | 危険 |
| 1 | エラー |

初回は、試すためのイメージ（`kanmon-try:<版>`）を手元で作ります。元のイメージ（`node:22-slim`・`python:3.12-slim-bookworm`）を digest で固定して取得し、strace を足します。作り方は `packaging/try/Dockerfile` で、kanmonctl に埋め込まれています。

コンテナの実行環境は `--runtime auto`（既定）なら `docker`、無ければ `podman` を探します。OrbStack・Docker Desktop・colima は `docker` の CLI を出します。どれも無い・動いていないときは止めます。閉じ込めずに動かすことはしません。

## 仕組み

1. **取得（手元）**
   - コードは動かさずに、パッケージを使い捨てのキャッシュ（`~/.cache/kanmon/try/<時刻>`）に落とします。
   - 手元の設定（kanmon guard 等）を通るので、既知の悪性・公開直後の版はここで止まります。
   - npm：`npm install --package-lock-only --ignore-scripts` でロックファイルを作り、`npm ci --ignore-scripts --os=linux` でコンテナ向け（Linux）に展開します。
   - pip・uv：`pip download --only-binary=:all:` で、コンテナ向け（Linux・python 3.12）の wheel だけを落とします。uv は `uv export --frozen` の結果を使います（ハッシュを照合）。
2. **導入（コンテナ）**
   - コンテナの設定：ネットワーク無し（`--network none`）、ルートは読み取り専用、権限なし（`--cap-drop ALL`・`no-new-privileges`）、自分の uid、CPU・メモリ・時間の上限（既定 300 秒）
   - 入れ方：npm は、手元で展開した `node_modules`（スクリプトは動かしていない）をそのまま渡し、コンテナの中では `npm rebuild` で導入時のスクリプト（preinstall・install・postinstall）だけを動かします。pip・uv は、落とした wheel だけで入れます（`pip install --no-index`）。そのあと、直接の依存を一度 require・import します。
   - 記録：`strace -ff` で、プロセスの起動・接続・ファイルを開く・作業フォルダの移動を記録します。
   - 仮のホームには、偽の認証情報（おとり）を置きます。`~/.ssh/id_ed25519`・`~/.aws/credentials`・`~/.config/gh/hosts.yml`・`~/.git-credentials`・`~/.docker/config.json`・`~/.kube/config` です。
3. **判定**（下の表）
4. **本番**
   - 本番は自動では入れません。`--then-install` を付けたときだけ、確認を取ってから手元で入れます。
   - npm：試したものと同じ package-lock.json で `npm ci`。`npm install <名前>` を試した場合は、試した package.json・package-lock.json を今のフォルダへ写してから入れます。
   - uv：`uv sync --frozen`
   - pip：同じ引数で `pip install`

## 判定

| 判定 | 内容 |
|---|---|
| 危険 | 外への接続・名前解決を試みた（ネットワークが無いので失敗するが、記録に残る）。おとり・認証情報の置き場（`~/.ssh`・`~/.aws`・`~/.config/gh`・`~/.docker`・`~/.kube`・`.git-credentials`・`.netrc`・`.pypirc`）を開いた。導入時のスクリプトの中から `~/.npmrc` を読んだ。curl・wget・nc 等を起動した。シェルの設定・自動起動の場所（`.bashrc`・`.zshrc`・`.profile`・`.ssh/authorized_keys` 等）に書こうとした |
| 要確認 | 導入時のスクリプトが動いた（パッケージ名とコマンドを出す）。作業フォルダの外に書こうとした。スクリプト以外からシェルを起動した。コンテナの中の導入が失敗した |
| OK | 上のどれも無い |

- 所見には、親をたどったプロセスの並び（例：`node ← sh ← node ← npm`）を付けます。
- 所見は種類ごとに 10 件まで出します。

## 限界

- **見えるもの・見えないもの：** 見えるのは、入れたとき・一度 require・import したときに動くものだけです。Python の `.pth`（起動のたびに動く）、日時や環境の条件で後から動くもの、コンテナ・解析の環境を見抜いて何もしないものは見逃します。それらは kanmond の常時の監視（居座りの P3・初めての宛先の C1・通信の点数）と、ロックファイルの照合（[lockfile.md](lockfile.md)）が受け持ちます。
- **sdist：** pip・uv は wheel だけを扱います。sdist しか無いパッケージは、落とすだけでもビルドの処理が動くため、今は試せません。
- **コンテナの中は Linux：** macOS でだけ動く処理（ネイティブのビルド等）は、同じには再現しません。
- **kanmond の記録：** 試した結果は、kanmond のイベントにはしていません。kanmond の状態ソケットは読み取り専用で、利用者のプロセスからイベントを足す口を作らないためです。結果は画面か `--json` で受け取ってください。
- **対象：** 今は npm・pip・uv です。pnpm・yarn、仮想環境をまるごと作ること、任意のコマンドは次以降にします。
