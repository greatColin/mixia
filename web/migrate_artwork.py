# -*- coding: utf-8 -*-
"""migrate_artwork.py — 老库迁移: 把 preview 里的 poster 行搬到 artwork, 搬完删旧行。

只搬 poster, 别的 preview 行不动。新库直接建 artwork 表, 不用跑这个。
用法: python migrate_artwork.py --db <主索引> [--dry]
"""
import argparse, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vault_lib as V
import artwork as AW


def main():
    ap = argparse.ArgumentParser(description="preview.poster -> artwork")
    ap.add_argument("--db", default=None)
    ap.add_argument("--dry", action="store_true", help="只报要搬几行, 不落盘")
    a = ap.parse_args()
    V.configure(db=a.db)
    V.require_db()
    con = V.conn(V.DBF, timeout=60)
    AW.ensure_table(con)
    try:
        rows = con.execute(
            "SELECT id,resource_id,blob_id,vault_path,vault_rel,enc_algo,blob_key_id,nonce,"
            "content_sha256,orig_size,orig_note FROM preview WHERE kind='poster'").fetchall()
    except Exception as e:
        print("preview 表读不到: %s" % e)
        return 0
    print("要搬的 poster 行: %d" % len(rows))
    moved = skipped = 0
    for r in rows:
        rid = r[1]
        have = con.execute(
            "SELECT id FROM artwork WHERE resource_id=? AND kind='poster'", (rid,)).fetchone()
        if have:
            print("  跳过 #%d: artwork 里已有这条的 poster" % rid)
            skipped += 1
            continue
        if a.dry:
            print("  搬 resource #%d blob=%s" % (rid, str(r[2])[:12]))
            moved += 1
            continue
        con.execute(
            "INSERT INTO artwork(resource_id,series_id,kind,source,width,height,blob_id,vault_path,"
            "vault_rel,enc_algo,blob_key_id,nonce,content_sha256,orig_size,orig_note,created_at,updated_at) "
            "VALUES(?,NULL,'poster','local',NULL,NULL,?,?,?,?,?,?,?,?,?,?,?)",
            (rid, r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10],
             time.strftime("%Y-%m-%d %H:%M:%S"), time.strftime("%Y-%m-%d %H:%M:%S")))
        con.execute("DELETE FROM preview WHERE id=?", (r[0],))
        moved += 1
    if not a.dry:
        con.commit()
    print("搬了 %d 行, 跳过 %d 行%s" % (moved, skipped, " (dry-run, 没落盘)" if a.dry else ""))
    con.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
