# -*- coding: utf-8 -*-
"""artwork.py — 海报与展示图: 上传/覆盖 + 集中兜底。

兜底顺序(2026-12 对齐):
  海报 -> 自动截图 -> 纯色背景(从截图取主色加暗色) -> 默认深灰加图标
全局开关 kv_state.artwork_priority: "poster"(默认) 或 "screenshot"。
清晰度下限: poster 500x750, backdrop 1280x720, thumb 640x360, 太小就提示并退回截图。
每个归属每种图只留一张, 传新的覆盖旧的(先删旧密文文件, 再写新行)。
"""
import hashlib, os, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vault_lib as V
from ddl_artwork import ARTWORK_KINDS, ARTWORK_KIND_INFO

DEFAULT_COLOR = "#2a2f3a"   # 连截图都没有时的默认深灰


def ensure_table(con):
    """新库建表 / 老库补表(只建表, 不动既有数据)。DDL 里没有 IF NOT EXISTS, 这里补上。"""
    import ddl_artwork as DA
    for s in DA.ARTWORK_DDL:
        s = (s.replace("CREATE TABLE artwork", "CREATE TABLE IF NOT EXISTS artwork")
              .replace("CREATE UNIQUE INDEX", "CREATE UNIQUE INDEX IF NOT EXISTS")
              .replace("CREATE INDEX", "CREATE INDEX IF NOT EXISTS"))
        con.execute(s)
    con.commit()


def image_size(path):
    """读图宽高(PIL 在就用它, 没有就回 (0,0), 不拦路)。"""
    try:
        from PIL import Image
        with Image.open(str(path)) as im:
            return int(im.size[0]), int(im.size[1])
    except Exception:
        return 0, 0


def check_size(kind, w, h):
    """清晰度够不够: (够, 提示)。宽高读不到时不拦路, 只提示。"""
    info = ARTWORK_KIND_INFO.get(kind) or {}
    mw, mh = int(info.get("min_w") or 0), int(info.get("min_h") or 0)
    if not mw or not mh:
        return True, ""
    if w and h and (w < mw or h < mh):
        return False, "图太小(%dx%d, 至少 %dx%d), 先用自动截图顶着, 建议换一张" % (w, h, mw, mh)
    return True, ""


def _owner_where(resource_id=None, series_id=None):
    if resource_id is not None and series_id is not None:
        raise ValueError("resource 和 series 只能选一个归属")
    if resource_id is not None:
        return "resource_id=? AND series_id IS NULL", (resource_id,)
    if series_id is not None:
        return "series_id=? AND resource_id IS NULL", (series_id,)
    raise ValueError("要给 resource_id 或 series_id")


def get_artwork(con, resource_id=None, series_id=None):
    """一个归属的全部展示图: {kind: 行}。没有表就当空。"""
    try:
        where, args = _owner_where(resource_id, series_id)
        rows = con.execute("SELECT id,kind,width,height,blob_id,vault_rel,nonce,content_sha256,orig_size "
                           "FROM artwork WHERE " + where, args).fetchall()
    except Exception:
        return {}
    out = {}
    for r in rows:
        out[str(r[1])] = {"id": r[0], "kind": r[1], "width": r[2], "height": r[3],
                          "blob_id": r[4], "vault_rel": r[5], "nonce": r[6],
                          "content_sha256": r[7], "orig_size": r[8]}
    return out


def upload_artwork(con, src_path, kind, resource_id=None, series_id=None, mk=None, source="manual"):
    """上传一张展示图, 覆盖同归属同种的旧图。返回 (行id, 提示)。
       提示不为空时说明图太小, 没入库, 调用方把提示给用户看就行。"""
    if kind not in ARTWORK_KINDS:
        raise ValueError("kind 只能是 %s" % ",".join(ARTWORK_KINDS))
    src = Path(str(src_path))
    if not src.is_file():
        raise FileNotFoundError("图不在: %s" % src)
    w, h = image_size(src)
    ok, msg = check_size(kind, w, h)
    if not ok:
        return None, msg
    ensure_table(con)
    where, args = _owner_where(resource_id, series_id)
    old = con.execute("SELECT id,blob_id,vault_rel FROM artwork WHERE " + where + " AND kind=?", args + (kind,)).fetchone()
    data = src.read_bytes()
    bid = V.blob_id()
    nonce = os.urandom(12)
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    ct = ChaCha20Poly1305(V.blob_key(bid, mk)).encrypt(nonce, data, None)
    tgt = V.target("a", bid)
    tgt.write_bytes(ct)
    # 回解对 sha 才算入账, 不对就删密文、不记账
    if hashlib.sha256(V.dec_whole(tgt, bid, nonce, mk)).hexdigest() != hashlib.sha256(data).hexdigest():
        tgt.unlink(missing_ok=True)
        raise ValueError("回解 sha 不符, 没入库")
    rel = V.vrel(tgt)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    if old:
        con.execute("DELETE FROM artwork WHERE id=?", (old[0],))
        # 旧密文文件删掉, 只留新的一张
        try:
            _s, p = V.locate(old[2])
            if p is not None:
                Path(str(p)).unlink(missing_ok=True)
        except Exception:
            pass
    try:
        cur = con.execute(
            "INSERT INTO artwork(resource_id,series_id,kind,source,width,height,blob_id,vault_path,vault_rel,"
            "enc_algo,blob_key_id,nonce,content_sha256,orig_size,orig_note,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (resource_id, series_id, kind, source, w or None, h or None, bid, str(tgt), rel,
             "chacha20poly1305", "hkdf:v1", nonce.hex(), hashlib.sha256(data).hexdigest(), len(data),
             "artwork:人工上传", now, now))
    except Exception:
        tgt.unlink(missing_ok=True)
        raise
    con.commit()
    try:
        import vault_sync as VS
        VS.new_blob(con, bid, rel, "artwork", ct_bytes=len(ct), ct_sha=hashlib.sha256(ct).hexdigest(),
                    src_note="artwork kind=%s" % kind)
    except Exception:
        pass
    return cur.lastrowid, ""


def _preview_row(con, rid, kind):
    try:
        return con.execute("SELECT blob_id,vault_rel,nonce FROM preview WHERE resource_id=? AND kind=? "
                           "AND blob_id IS NOT NULL AND vault_rel IS NOT NULL AND nonce IS NOT NULL "
                           "ORDER BY id DESC LIMIT 1", (rid, kind)).fetchone()
    except Exception:
        return None


def _series_of(con, rid):
    try:
        r = con.execute("SELECT series_id FROM series_item WHERE resource_id=?", (rid,)).fetchone()
        return int(r[0]) if r else None
    except Exception:
        return None


def dominant_color(con, rid, mk=None):
    """纯色兜底用的主色: 从 cover 截图里取平均色, 取不到就回默认深灰。"""
    row = _preview_row(con, rid, "cover") or _preview_row(con, rid, "filmstrip")
    if row:
        try:
            s, p = V.locate(row[1])
            if p is not None:
                data = V.dec_whole(str(p), row[0], bytes.fromhex(row[2]), mk)
                from PIL import Image
                import io
                im = Image.open(io.BytesIO(data)).convert("RGB").resize((8, 8))
                px = list(im.getdata())
                r = sum(x[0] for x in px) // len(px)
                g = sum(x[1] for x in px) // len(px)
                b = sum(x[2] for x in px) // len(px)
                return "#%02x%02x%02x" % (r, g, b)
        except Exception:
            pass
    return DEFAULT_COLOR


def resolve_artwork(con, resource_id=None, series_id=None, shape="portrait", mk=None):
    """集中兜底, 列表和详情都走它, 别各自写一份。
       shape: "portrait"(竖卡, 要 poster) 或 "landscape"(横卡, 要 backdrop)。
       返回 {"source": "artwork"|"preview"|"color"|"icon", "kind": ..., "url": ..., "color": ...}。
       url 是 /img/<rid>/<kind> 或 /simg/<sid>/<kind>, 调用方直接当 img src 用。"""
    if resource_id is not None and series_id is None:
        series_id = _series_of(con, resource_id)
    priority = "poster"
    try:
        v = con.execute("SELECT kval FROM kv_state WHERE kkey='artwork_priority'").fetchone()
        if v and str(v[0]).strip() in ("poster", "screenshot"):
            priority = str(v[0]).strip()
    except Exception:
        pass
    want = "poster" if shape == "portrait" else "backdrop"
    arts = {}
    if resource_id is not None:
        arts.update(get_artwork(con, resource_id=resource_id))
    if series_id is not None:
        for k, v in get_artwork(con, series_id=series_id).items():
            arts.setdefault(k, v)
    # 剧集/合集自己没贴图时, 用第一个成员的图顶一下(合集海报墙常用这招)
    if series_id is not None:
        try:
            first = con.execute("SELECT resource_id FROM series_item WHERE series_id=? ORDER BY episode, resource_id LIMIT 1",
                                (series_id,)).fetchone()
            if first:
                for k, v in get_artwork(con, resource_id=int(first[0])).items():
                    arts.setdefault(k, v)
        except Exception:
            pass

    def art_url(kind, owner_rid, owner_sid):
        if owner_rid is not None:
            return "/img/%d/%s" % (owner_rid, kind)
        return "/simg/%d/%s" % (owner_sid, kind)

    # 优先顺序: 按开关, 海报和截图谁在前
    order = []
    if priority == "poster":
        order = [("art", want), ("art", "thumb" if shape == "portrait" else "thumb"),
                 ("art", "backdrop" if shape == "portrait" else "poster"),
                 ("preview", "cover"), ("preview", "filmstrip")]
    else:
        order = [("preview", "cover"), ("preview", "filmstrip"),
                 ("art", want), ("art", "thumb"),
                 ("art", "backdrop" if shape == "portrait" else "poster")]
    for src, kind in order:
        if src == "art":
            a = arts.get(kind)
            if a:
                # 找到这张图属于谁, 才能拼对 url
                owner_rid, owner_sid = None, None
                try:
                    row = con.execute("SELECT resource_id,series_id FROM artwork WHERE id=?", (a["id"],)).fetchone()
                    if row:
                        owner_rid, owner_sid = row[0], row[1]
                except Exception:
                    pass
                return {"source": "artwork", "kind": kind,
                        "url": art_url(kind, owner_rid, owner_sid), "color": None}
        else:
            if resource_id is not None and _preview_row(con, resource_id, kind):
                return {"source": "preview", "kind": kind,
                        "url": "/img/%d/%s" % (resource_id, kind), "color": None}
    color = dominant_color(con, resource_id, mk) if resource_id is not None else DEFAULT_COLOR
    return {"source": "color", "kind": None, "url": None, "color": color}


def serve_bytes(con, resource_id=None, series_id=None, kind=None, mk=None):
    """解密一张展示图, 返回明文字节(没有就 None)。"""
    arts = get_artwork(con, resource_id=resource_id, series_id=series_id)
    a = arts.get(kind or "")
    if not a:
        return None
    try:
        s, p = V.locate(a["vault_rel"])
        if p is None:
            return None
        return V.dec_whole(str(p), a["blob_id"], bytes.fromhex(a["nonce"]), mk)
    except Exception:
        return None


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="artwork 上传/查看")
    ap.add_argument("--db", default=None)
    ap.add_argument("--resource", type=int, default=None)
    ap.add_argument("--series", type=int, default=None)
    ap.add_argument("--kind", default="poster")
    ap.add_argument("--file", default=None)
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    V.configure(db=a.db)
    V.require_db()
    c = V.conn(V.DBF, timeout=60)
    ensure_table(c)
    if a.list:
        print(get_artwork(c, resource_id=a.resource, series_id=a.series))
    elif a.file:
        rid, msg = upload_artwork(c, a.file, a.kind, resource_id=a.resource, series_id=a.series)
        print("入库 id=%s %s" % (rid, msg))
    c.close()
