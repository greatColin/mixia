# -*- coding: utf-8 -*-
"""facts: 基本信息。时长、尺寸、大小从主表里取; 年份/类型在 JSON 里给了就显示。"""
import html as _H
def render(ctx):
    item = ctx.get("item") or {}
    data = item.get("data") or {}
    bits = []
    if ctx.get("duration_s"):
        bits.append("%.1f 分钟" % (float(ctx["duration_s"]) / 60))
    if ctx.get("width") and ctx.get("height"):
        bits.append("%sx%s" % (ctx["width"], ctx["height"]))
    if ctx.get("size_bytes"):
        bits.append("%.1f MB" % (float(ctx["size_bytes"]) / 2**20))
    for k in ("year", "genre"):
        if data.get(k):
            bits.append(str(data[k]))
    if not bits:
        return None
    from components import fill
    return fill(ctx.get("template",""), {"facts": _H.escape(" · ".join(bits))})
