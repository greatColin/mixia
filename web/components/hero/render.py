# -*- coding: utf-8 -*-
"""hero: 头图、标题、播放按钮。数据从标题、海报、时长里取, 不用在 JSON 里重复写。"""
import html as _H
def render(ctx):
    if not ctx.get("title"):
        return None
    from components import fill
    pu = str(ctx.get("play_url") or "")            # 没得播(比如合集页)就不摆播放圆钮/播放钮, 别留两颗空链
    playball = ('<a class="playball" href="%s">▶</a>' % _H.escape(pu)) if pu else ""
    playlink = ('<a href="%s">播放</a>' % _H.escape(pu)) if pu else ""
    return fill(ctx.get("template",""), {"hero_color": ctx.get("hero_color","#2a2f3a"),
        "hero_img": _H.escape(str(ctx.get("hero_img") or "")),
        "title": _H.escape(str(ctx.get("title"))),
        "playball": playball, "playlink": playlink})
