# -*- coding: utf-8 -*-
"""members: 合集成员。只给电影合集用, 里面是电影海报墙(链接列表)。"""
import html as _H
def render(ctx):
    ms = ctx.get("members") or []
    if not ms:
        return None
    items = "".join('<li><a href="/r/%d">%s</a></li>' % (m["id"], _H.escape(m["title"][:30])) for m in ms)
    from components import fill
    return fill(ctx.get("template",""), {"members": items})
