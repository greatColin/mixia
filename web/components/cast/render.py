# -*- coding: utf-8 -*-
"""cast: 演员。item.people 是 [{name, role}]。"""
import html as _H
def render(ctx):
    item = ctx.get("item") or {}
    people = item.get("people") or []
    if not people:
        return None
    items = "".join("<li>%s%s</li>" % (_H.escape(str(p.get("name",""))),
        (" · " + _H.escape(str(p.get("role","")))) if p.get("role") else "") for p in people if isinstance(p, dict))
    if not items:
        return None
    from components import fill
    return fill(ctx.get("template",""), {"people": items,
        "inherited_note": " (剧集演员)" if item.get("inherited") else ""})
