# -*- coding: utf-8 -*-
"""strategies/file/pipeline.py — 兜底文件那一套的入库管线。

动作名固定 run(cur, rid, path, opts) -> dict(ok, why, …)。
顺序: 整份加密进 vault\\c\\ -> 独立回解对 sha -> 记账 -> 删上传明文。不探测、不抽帧。
"""
from pathlib import Path


def run(cur, rid, path, opts):
    V = opts["V"]; MK = opts["MK"]
    enc_image = opts.get("enc_whole") or opts.get("enc_image")   # 兜底与图片同一条原语(整份加密 + 回解对 sha)
    if enc_image is None: return {"ok": False, "why": "file/pipeline 没拿到整份加密原语"}
    p = Path(path)
    if not p.exists(): return {"ok": False, "why": "文件不在: %s" % p}
    st = enc_image(rid)
    if st not in ("ok", "skip"): return {"ok": False, "why": "整份加密没成: %s" % st}
    if opts.get("del_upload"):
        try: p.unlink(missing_ok=True)
        except OSError as e: return {"ok": False, "why": "明文删不掉: %s" % e}
    return {"ok": True, "why": "兜底文件管线走完"}
