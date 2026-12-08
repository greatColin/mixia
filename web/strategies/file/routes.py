# -*- coding: utf-8 -*-
"""strategies/file/routes.py — 兜底文件那一套的内容路由。

动作名固定 serve(rid, sub, ctx) -> bytes | dict(error) | None。
下载就是这一套的事: 整份密文解出来当附件给出去(浏览器不预览, 明文不落地)。
"""
import mimetypes
import urllib.parse


def serve(rid, sub, ctx):
    V = ctx["V"]; MK = ctx["MK"]; vp_of = ctx["vp_of"]
    cur = ctx["cur"]; lock = ctx["lock"]
    with lock:
        row = cur.execute("SELECT title_raw,container,blob_id,vault_rel,nonce,vault_status FROM resource WHERE id=?", (rid,)).fetchone()
    if not row: return None
    title, ext, bid, vrel, nonce, vstat = row[0], row[1], row[2], row[3], row[4], row[5]
    if not bid or not vrel: return None
    ct = vp_of(vrel, None)
    if ct is None: return {"error": "库里这条没有可用密文"}
    try:
        data = V.dec_whole(ct, bid, bytes.fromhex(nonce), MK)
    except Exception as e:
        return {"error": "解不开: %s: %s" % (type(e).__name__, e)}
    name = (title or "").strip() or f"file{('.' + str(ext or '').lower()) if ext else ''}"
    ext = (ext or "").lower().lstrip(".")
    if ext and not name.lower().endswith("." + ext): name = name + "." + ext
    return {"bytes": data, "name": name, "mime": mimetypes.guess_type(name)[0] or "application/octet-stream"}
