# -*- coding: utf-8 -*-
"""tags: 标签。从标签表里取, 没有就不显示。"""
import html as _H
def render(ctx):
    tags = ctx.get("tags") or []
    if not tags:
        return None
    from components import fill
    return fill(ctx.get("template",""), {"tags": _H.escape(" · ".join(tags))})
