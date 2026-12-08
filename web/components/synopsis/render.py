# -*- coding: utf-8 -*-
"""synopsis: 简介。item.text 是简介文字; 没写就回 None, 不留空框。"""
import html as _H
def render(ctx):
    item = ctx.get("item") or {}
    text = str(item.get("text") or "").strip()
    if not text:
        return None
    from components import fill
    return fill(ctx.get("template",""), {"text": _H.escape(text),
        "inherited_note": " (剧集简介)" if item.get("inherited") else ""})
