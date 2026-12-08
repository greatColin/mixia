# -*- coding: utf-8 -*-
"""strategies/video/routes.py — 视频那一套的内容路由。

动作名固定 serve(rid, sub, ctx) -> bytes | None | dict(error)。
ctx 由主体给: V / MK / vp_of / make_grid / dec_whole 这些原语 —— 这一套不 import 主库。
sub 是 /vid/<id>/<sub> 里那一段(没有就 None)。
"""


def serve(rid, sub, ctx):
    V = ctx["V"]; MK = ctx["MK"]; vp_of = ctx["vp_of"]; make_grid = ctx.get("make_grid")
    cur = ctx["cur"]; lock = ctx["lock"]
    with lock:
        row = cur.execute("SELECT blob_id,vault_rel,nonce,vault_status FROM resource WHERE id=?", (rid,)).fetchone()
    if not row: return None
    bid, vrel, nonce, vstat = row[0], row[1], row[2], row[3]
    if not bid or not vrel: return {"error": "库里这条没有可用密文"}
    ct = vp_of(vrel, None)
    if ct is None: return {"error": "启用的库里都没有这份(主备都缺)"}
    if (vstat or "").startswith("enc"):
        # 分块流: 交给主体的 /vid 那条 Range 边解边播(这一套只声明它归视频)
        return {"stream": True, "rid": rid}
    return None
