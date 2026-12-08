# -*- coding: utf-8 -*-
"""strategies/image/routes.py — 图片那一套的内容路由。

动作名固定 serve(rid, sub, ctx) -> bytes | None | dict(error)。
sub: 'orig'(整份原件) / 'cover' / 'filmstrip' —— 图片自己就是图, 后两个与 orig 同货。
"""


def serve(rid, sub, ctx):
    V = ctx["V"]; MK = ctx["MK"]; vp_of = ctx["vp_of"]
    cur = ctx["cur"]; lock = ctx["lock"]
    kind = (sub or "orig")
    with lock:
        row = cur.execute("SELECT blob_id,vault_rel,nonce,vault_status FROM resource WHERE id=?", (rid,)).fetchone()
    if not row: return None
    bid, vrel, nonce, vstat = row[0], row[1], row[2], row[3]
    if not bid or not vrel: return None
    ct = vp_of(vrel, None)
    if ct is None: return None
    if (vstat or "").startswith("enc"):
        try: return V.dec_whole(ct, bid, bytes.fromhex(nonce), MK)
        except Exception as e: return {"error": "解不开: %s: %s" % (type(e).__name__, e)}
    return None
