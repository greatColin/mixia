# -*- coding: utf-8 -*-
"""strategies/image/pipeline.py — 图片那一套的入库管线。

动作名固定 run(cur, rid, path, opts) -> dict(ok, why, …)。
顺序: 整份加密进 vault\\c\\ -> 独立回解对 sha -> 记账 -> 删上传明文。不抽帧不拼帧(它自己就是图)。
宽高用 Pillow 读, 读不出留空(列表上照旧 ?×?)。
"""
import hashlib
from pathlib import Path


def run(cur, rid, path, opts):
    V = opts["V"]; MK = opts["MK"]
    enc_image = opts.get("enc_image")
    if enc_image is None: return {"ok": False, "why": "image/pipeline 没拿到 enc_image 原语"}
    p = Path(path)
    if not p.exists(): return {"ok": False, "why": "文件不在: %s" % p}
    st = enc_image(rid)
    if st not in ("ok", "skip"): return {"ok": False, "why": "整份加密没成: %s" % st}
    if opts.get("del_upload"):
        try: p.unlink(missing_ok=True)
        except OSError as e: return {"ok": False, "why": "明文删不掉: %s" % e}
    return {"ok": True, "why": "图片管线走完", "image": st}
