# -*- coding: utf-8 -*-
"""hero: 头图、标题、播放按钮。数据从标题、海报、时长里取, 不用在 JSON 里重复写。"""
import html as _H
def render(ctx):
    if not ctx.get("title"):
        return None
    from components import fill
    return fill(ctx.get("template",""), {"hero_color": ctx.get("hero_color","#2a2f3a"),
        "hero_img": _H.escape(str(ctx.get("hero_img") or "")),
        "title": _H.escape(str(ctx.get("title"))),
        "play_url": _H.escape(str(ctx.get("play_url") or ""))})
