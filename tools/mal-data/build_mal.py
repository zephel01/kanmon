#!/usr/bin/env python3
"""OpenSSF Malicious Packages（OSV 形式）を kanmon の KMAL1 に縮める。

使い方:
  python3 build_mal.py --osv <malicious-packages の osv ディレクトリ> --out mal.kmal.gz
  python3 build_mal.py --osv <…> --out mal2.kmal.gz --ecosystems all   # v0.5.14：RubyGems・Go・crates.io・Packagist も

- 既定で読むのは npm と PyPI だけ（v0.5.13 以前の kanmon は、知らないエコシステムの行があると一覧全体を拒むため、
  mal.kmal.gz は npm・PyPI だけのまま配る）。`--ecosystems all` は mal2.kmal.gz 用。osv/withdrawn（取り下げ）は読まない。
  JSON に withdrawn があるものも除く
- 範囲で「最初から・上限なし」のものは全版（*）。それ以外は列挙した版と範囲をそのまま持つ
- 名前は正規化する（npm は小文字、PyPI は PEP 503）。形の崩れた名前・版（制御文字・長すぎる）は捨てる
- 作成時刻は報告の modified の最大（同じ入力なら同じ出力になり、kanmond は古いデータへの巻き戻しを拒める）
- 出力は gzip（mtime 0）と、`<out>.sha256`
"""
import argparse, gzip, hashlib, io, json, os, re, sys
from datetime import datetime

MAX_FIELD = 512


# OSV の ecosystem → KMAL1 の eco（kanmon-core の mal::Eco と同じ）
ECOS = {"npm": "npm", "pypi": "pypi", "rubygems": "rubygems", "go": "go", "crates.io": "crates", "packagist": "packagist"}


def norm(eco, name):
    if eco == "go":
        return name.strip()
    n = name.strip().lower()
    if eco == "pypi":
        n = re.sub(r"[-_.]+", "-", n).strip("-")
    elif eco == "crates":
        n = n.replace("_", "-")
    return n


def ok(s):
    return isinstance(s, str) and 0 < len(s) <= MAX_FIELD and not any(ord(c) < 32 or ord(c) == 127 for c in s) and ";" not in s and "," not in s and ":" not in s


def ok_name(s):
    return isinstance(s, str) and 0 < len(s) <= MAX_FIELD and not any(ord(c) < 32 or ord(c) == 127 for c in s)


def ts(s):
    try:
        return int(datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp())
    except Exception:
        return 0


def spec_of(aff):
    """affected 1 件 → 版の指定（None は使えない）"""
    parts, versions = [], []
    for v in aff.get("versions") or []:
        if ok(v):
            versions.append(v)
    for r in aff.get("ranges") or []:
        typ = r.get("type")
        if typ not in ("SEMVER", "ECOSYSTEM"):
            continue
        intro, end = None, ("-", "")
        for e in r.get("events") or []:
            if "introduced" in e:
                intro = e["introduced"]
            elif "fixed" in e:
                end = ("f", e["fixed"])
            elif "last_affected" in e:
                end = ("l", e["last_affected"])
        if intro is None:
            continue
        if intro == "0" and end[0] == "-":
            return "*"
        if (intro != "0" and not ok(intro)) or (end[0] != "-" and not ok(end[1])):
            continue
        parts.append(f"r={typ}:{intro}:{end[0]}:{end[1]}")
    if versions:
        parts.insert(0, "v=" + ",".join(sorted(set(versions))))
    return ";".join(parts) if parts else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--osv", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--ecosystems", default="npm,pypi", help="npm,pypi（既定）か all")
    a = ap.parse_args()
    want = set(ECOS.values()) if a.ecosystems == "all" else set(x.strip() for x in a.ecosystems.split(","))
    unknown = want - set(ECOS.values())
    if unknown:
        sys.exit(f"知らないエコシステム: {sorted(unknown)}")
    # osv/malicious の下のフォルダは、名前ではなく報告の中の ecosystem で振り分ける
    root_all = os.path.join(a.osv, "malicious")
    dirs = sorted(d for d in os.listdir(root_all) if os.path.isdir(os.path.join(root_all, d))) if os.path.isdir(root_all) else []
    print("folders " + " ".join(dirs), file=sys.stderr)
    lines, newest, skipped, seen = set(), 0, 0, 0
    for eco_dir in dirs:
        root = os.path.join(root_all, eco_dir)
        for dp, _, fs in os.walk(root):
            for f in fs:
                if not f.endswith(".json"):
                    continue
                seen += 1
                try:
                    d = json.load(open(os.path.join(dp, f), encoding="utf-8"))
                except Exception:
                    skipped += 1
                    continue
                if d.get("withdrawn"):
                    continue
                oid = d.get("id", "")
                if not ok(oid) or not oid.startswith("MAL-"):
                    skipped += 1
                    continue
                newest = max(newest, ts(d.get("modified", "")))
                for aff in d.get("affected") or []:
                    pk = aff.get("package") or {}
                    eco = ECOS.get((pk.get("ecosystem") or "").lower())
                    if eco is None or eco not in want:
                        continue
                    name = pk.get("name", "")
                    sp = spec_of(aff)
                    if not ok_name(name) or "\t" in name or sp is None:
                        skipped += 1
                        continue
                    lines.add(f"{eco}\t{norm(eco, name)}\t{oid}\t{sp}")
    body = f"KMAL1\t{newest}\t{len(lines)}\n" + "".join(l + "\n" for l in sorted(lines))
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0, compresslevel=9) as g:
        g.write(body.encode("utf-8"))
    data = buf.getvalue()
    open(a.out, "wb").write(data)
    sha = hashlib.sha256(data).hexdigest()
    open(a.out + ".sha256", "w").write(f"{sha}  {os.path.basename(a.out)}\n")
    by = {}
    for l in lines:
        by[l.split("\t", 1)[0]] = by.get(l.split("\t", 1)[0], 0) + 1
    per = " ".join(f"{e} {by.get(e, 0)}" for e in ECOS.values())
    print(f"reports {seen} lines {len(lines)} {per} skipped {skipped} newest {newest} bytes {len(data)} sha256 {sha}")


if __name__ == "__main__":
    sys.exit(main())
