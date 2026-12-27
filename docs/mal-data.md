# 既知の悪性パッケージの一覧（mal-data）

kanmon が照合に使う「既知の悪性パッケージの一覧」の作り方・配り方・確かめ方です（v0.5.9）。

## 流れ
1. kanmon-data の CI（`.github/workflows/mal-data.yml`、控えは `tools/mal-data/mal-data.yml`）が毎日、[OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages)（OSV 形式、Apache-2.0）の `osv/malicious` を取る
2. `tools/mal-data/build_mal.py` が KMAL1（タブ区切りのテキストを gzip）に縮める
   - エコシステムは各報告の `affected.package.ecosystem` で決める。取り下げ（`osv/withdrawn`）は読まない
   - `mal.kmal.gz` は npm・PyPI だけ（`--ecosystems npm,pypi`、既定）。v0.5.13 以前の kanmon は知らないエコシステムの行があると一覧全体を拒むため、これを残す
   - `mal2.kmal.gz` は npm・PyPI・RubyGems・Go・crates.io・Packagist（`--ecosystems all`）。v0.5.14 以降の kanmon の既定。知らないエコシステムの行は飛ばして読む
   - 範囲が「最初から・上限なし」のものは全版（`*`）。それ以外は列挙された版と範囲を持つ
   - 名前は正規化する（npm・RubyGems・Packagist は小文字、PyPI は PEP 503、crates.io は小文字で `_` を `-` に。Go のモジュールパスは大文字小文字を区別するのでそのまま）
   - 作成時刻は報告の `modified` の最大。同じ入力なら同じ出力になる
3. CI が minisign で署名し、Release「mal-data」の `mal.kmal.gz`・`mal2.kmal.gz` と、それぞれの `.minisig`・`.sha256` を差し替える（本体 → 署名 → `.sha256` の順）
4. kanmond が毎日（端末ごとに最大 6 時間ずらす）`.sha256` を取り、変わっていれば本体と署名を取る
   - 既定は `mal2.kmal.gz`。取れないとき（kanmon-data がまだ配っていない等）は `mal.kmal.gz` を取る
   - 設定ファイルに v0.5.13 以前の既定の URL（`mal.kmal.gz`）が書いてあれば、`mal2.kmal.gz` に読み替える
   - https のみ・TLS の検証は外さない・大きさの上限（本体 64MiB、展開後 128MiB）
   - SHA-256 と署名を確かめ、形式を検査する。作成時刻が手元より古いもの（巻き戻し）は使わない
   - どれかに通らなければ前回分を使い続ける
5. `kanmonctl inspect`・`kanmonctl mal`・`kanmon guard`・ロックファイルの照合が、置き場所の一覧を**署名を確かめてから**読む

2026-12 の実データ：npm 約 22.6 万件・PyPI 約 1.2 万件、gzip で約 2.3MB。読み込みは 0.3 秒ほど（リリースビルド）。

## 署名の鍵の準備（一度だけ）
鍵は minisign 2 の SLH-DSA（耐量子）です（Homebrew の minisign 2.x の既定）。Ubuntu の apt の minisign 0.11 では扱えないので、CI は minisign 2.0.1 を元のソースから作って署名します（コミットを固定して確かめる）。kanmon 側の検証（minisign-verify）は SLH-DSA と Ed25519 の両方を受けます。

秘密鍵は kanmon-data の GitHub Secrets にだけ置きます。手元にも残す場合は、パスワード付きで別に保管してください。

```bash
brew install minisign                     # 2.x（Linux の apt の 0.11 は SLH-DSA を扱えない）
minisign -G -W -p kanmon-mal.pub -s kanmon-mal.key   # -W はパスワードなし（CI で使うため）
gh secret set MINISIGN_SECRET_KEY -R zephel01/kanmon-data < kanmon-mal.key
gh variable set MINISIGN_PUBLIC_KEY -R zephel01/kanmon-data --body "$(tail -1 kanmon-mal.pub)"
tail -1 kanmon-mal.pub                    # この 1 行を kanmon の DEFAULT_PUBKEY に入れる
rm -P kanmon-mal.key                      # 手元に残さない場合
```

- 公開鍵は `crates/kanmon-core/src/mal.rs` の `DEFAULT_PUBKEY` に埋め込みます。社内ミラーなどで自分の鍵を使う場合は、kanmond の `[mal] pubkey` と kanmonctl の `--pubkey`・`--mal-pubkey` で差し替えます
- 鍵を替えるときは、新しい公開鍵を入れた kanmon を先に配り、その後で CI の秘密鍵を替えます（逆にすると、古い kanmon が新しい一覧を使えなくなります）

## 確かめ方
```bash
kanmonctl mal status                       # 件数・作成日時・署名の確認
kanmonctl mal check npm:名前@版 pypi:名前==版
```

## 限界
- 一覧に載るのは報告された後です。公開された直後の悪性パッケージには効きません
- 誤検知の報告は元データで取り下げ（`osv/withdrawn`）に移されます。一部の版だけの誤検知の印（`database_specific`）は、2026-12 時点の実データに見当たらないため、まだ読んでいません【要検証】
- 範囲の比較は、npm は SemVer、PyPI は PEP 440 の主な形です。比べられない版は「当たり」とみなします（悪性側に倒す）
