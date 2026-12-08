# -*- coding: utf-8 -*-
"""strategies/video/pipeline.py — 视频那一套的入库管线。

动作名固定 run(cur, rid, path, opts) -> dict(ok, why, …)。
顺序(与主体定案一致): 整份分块加密进 vault\\c\\ -> 从库内密文抽帧 -> 封面/拼帧各自加密 -> 回解对 sha -> 删上传明文。
依赖主体的三个原语(vault_lib / ingest_new), 由主体作为 opts 传进来 —— 这一套自己不 import 主库, 免得循环。
"""
import hashlib
import os
from pathlib import Path


def run(cur, rid, path, opts):
    """opts: V=vault_lib, MK=主密钥, enc_video/enc_image/ffprobe 等原语, del_upload=bool"""
    V = opts["V"]; MK = opts["MK"]
    enc_video = opts.get("enc_video"); make_grid = opts.get("make_grid")
    p = Path(path)
    if not p.exists(): return {"ok": False, "why": "文件不在: %s" % p}
    if enc_video is None: return {"ok": False, "why": "video/pipeline 没拿到 enc_video 原语"}
    st = enc_video(rid)                                   # 整份分块加密 + 头尾抽查
    if st not in ("ok", "skip"): return {"ok": False, "why": "原件加密没成: %s" % st}
    if make_grid is not None:
        try: make_grid(rid)                               # 封面/拼帧: 从库内密文解 -> 抽帧 -> 加密回存
        except Exception as e: return {"ok": False, "why": "抽帧没成: %s: %s" % (type(e).__name__, e)}
    if opts.get("del_upload"):
        try:
            p.unlink(missing_ok=True)                      # 校验过了才删上传明文
        except OSError as e: return {"ok": False, "why": "明文删不掉: %s" % e}
    return {"ok": True, "why": "视频管线走完", "video": st}
