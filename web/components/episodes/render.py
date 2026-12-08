# -*- coding: utf-8 -*-
"""episodes: 分集列表。只给剧集用, 按集号排。没有集就不显示。"""
import html as _H
def render(ctx):
    eps = ctx.get("episodes") or []
    if not eps:
        return None
    def _ep(v):
        if v is None:
            return ""
        try:
            f = float(v)
            return str(int(f)) if f == int(f) else str(v)
        except Exception:
            return str(v)
    def _line(e):
        ep = _ep(e["episode"])
        head = ("第%s集 " % ep) if ep else ""          # 没集号的就不编「第几集」, 别摆一个 None 上去
        return '<li><a href="/r/%d">%s%s</a></li>' % (e["id"], head, _H.escape(e["title"][:30]))
    items = "".join(_line(e) for e in eps)
    from components import fill
    return fill(ctx.get("template",""), {"episodes": items})
