# -*- coding: utf-8 -*-
"""components.py — 详情页组件(积木): 注册与渲染。

一个组件一个文件夹 components/<name>/, 里面三份东西:
  meta.json    说明书(叫什么、能用在哪、参数是什么意思、是不是必填、默认值)
  template.html 只管长什么样, 用 {{占位}} 填数据
  render.py    只管数据, render(ctx) -> html 片段, 没数据就回 None(不显示)
一个组件坏了就跳过它, 别的照常显示。加新组件就新建一个文件夹, 不用改主代码。

详情配置是一份 JSON 列表, 归属 resource 或 series 二选一, 存在 detail_config 表:
  [{"type": "hero"}, {"type": "synopsis", "text": "..."}, {"type": "cast", "people": [...]}]
合集放整体的简介和演员, 单集/单部放自己的; 单集没简介时用合集的顶一下, 并标出来。
"""
import html as _H
import importlib.util
import json
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE / "components"

DETAIL_CONFIG_DDL = [
    """CREATE TABLE detail_config (
  id INTEGER PRIMARY KEY,
  resource_id INTEGER REFERENCES resource(id) ON DELETE CASCADE,
  series_id INTEGER REFERENCES series(id) ON DELETE CASCADE,
  config_json TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT DEFAULT (datetime('now','localtime')),
  CHECK((resource_id IS NULL) <> (series_id IS NULL))
)""",
    "CREATE UNIQUE INDEX ux_detail_config_owner "
    "ON detail_config(COALESCE(resource_id,-1), COALESCE(series_id,-1))",
]

DEFAULT_CONFIG = {
    # 2026-12-09 主人: 详情里初始化识别出来的明文信息块(facts)先撤掉, 要再加回来往 detail_config 里登记即可
    "movie": ["hero", "synopsis", "cast"],
    "series": ["hero", "synopsis", "cast", "episodes"],
    "collection": ["hero", "synopsis", "cast", "members"],
    "other": ["hero", "synopsis"],
}


def ensure_table(con):
    for s in DETAIL_CONFIG_DDL:
        s = (s.replace("CREATE TABLE detail_config", "CREATE TABLE IF NOT EXISTS detail_config")
              .replace("CREATE UNIQUE INDEX", "CREATE UNIQUE INDEX IF NOT EXISTS")
              .replace("CREATE INDEX", "CREATE INDEX IF NOT EXISTS"))
        con.execute(s)
    con.commit()


def _owner_where(resource_id=None, series_id=None):
    if resource_id is not None:
        return "resource_id=? AND series_id IS NULL", (resource_id,)
    if series_id is not None:
        return "series_id=? AND resource_id IS NULL", (series_id,)
    raise ValueError("要给 resource_id 或 series_id")


def get_config(con, resource_id=None, series_id=None):
    """一份配置的 JSON 列表, 没有就回 None(用默认清单)。坏 JSON 也回 None, 不报错。"""
    try:
        where, args = _owner_where(resource_id, series_id)
        row = con.execute("SELECT config_json FROM detail_config WHERE " + where, args).fetchone()
        if not row:
            return None
        data = json.loads(row[0] or "[]")
        return data if isinstance(data, list) else None
    except Exception:
        return None


def set_config(con, resource_id=None, series_id=None, config=None):
    ensure_table(con)
    where, args = _owner_where(resource_id, series_id)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    row = con.execute("SELECT id FROM detail_config WHERE " + where, args).fetchone()
    payload = json.dumps(config or [], ensure_ascii=False)
    if row:
        con.execute("UPDATE detail_config SET config_json=?, updated_at=? WHERE id=?", (payload, now, row[0]))
    else:
        con.execute("INSERT INTO detail_config(resource_id,series_id,config_json,updated_at) VALUES(?,?,?,?)",
                    (resource_id, series_id, payload, now))
    con.commit()


def _find_item(config, ctype):
    for it in config or []:
        if isinstance(it, dict) and it.get("type") == ctype:
            return it
    return None


def _load_render(name):
    p = ROOT / name / "render.py"
    if not p.is_file():
        return None
    spec = importlib.util.spec_from_file_location("comp_" + name, str(p))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return getattr(mod, "render", None)


def _template(name):
    try:
        return (ROOT / name / "template.html").read_text("utf-8")
    except Exception:
        return ""


def fill(template, data):
    out = str(template)
    for k, v in (data or {}).items():
        out = out.replace("{{" + str(k) + "}}", "" if v is None else str(v))
    return out


def build_ctx(con, resource_id=None, series_id=None, mk=None):
    """详情页要用的数据, 一次取齐。series_id 没给就从 resource 的 series_item 里找。"""
    ctx = {"resource_id": resource_id, "series_id": series_id, "title": "", "mk": mk}
    if resource_id is not None:
        try:
            r = con.execute("SELECT id,COALESCE(NULLIF(title_clean,''),title_raw,path),duration_s,width,height,"
                            "size_bytes,kind,container FROM resource WHERE id=?", (resource_id,)).fetchone()
            if r:
                ctx.update({"title": str(r[1]), "duration_s": r[2], "width": r[3], "height": r[4],
                            "size_bytes": r[5], "kind": r[6], "container": r[7]})
        except Exception:
            pass
        if series_id is None:
            try:
                s = con.execute("SELECT series_id FROM series_item WHERE resource_id=?", (resource_id,)).fetchone()
                if s:
                    series_id = int(s[0])
                    ctx["series_id"] = series_id
            except Exception:
                pass
    if series_id is not None:
        try:
            s = con.execute("SELECT id,name,COALESCE(series_type,'series') FROM series WHERE id=?", (series_id,)).fetchone()
            if s:
                ctx.update({"series_name": str(s[1]), "series_type": str(s[2])})
                if not ctx.get("title"):
                    ctx["title"] = str(s[1])
        except Exception:
            pass
    # 标签
    try:
        ctx["tags"] = [str(x[0]) for x in con.execute(
            "SELECT t.name FROM resource_tag rt JOIN tag t ON t.id=rt.tag_id "
            "WHERE rt.resource_id=? ORDER BY t.name", (resource_id,)).fetchall()] if resource_id else []
    except Exception:
        ctx["tags"] = []
    # 分集列表(按集号排)
    ctx["episodes"] = []
    if series_id is not None:
        try:
            ctx["episodes"] = [{"id": int(x[0]), "title": str(x[1]), "episode": x[2], "duration_s": x[3]}
                               for x in con.execute(
                "SELECT r.id,COALESCE(NULLIF(r.title_clean,''),r.title_raw,r.path),si.episode,r.duration_s "
                "FROM series_item si JOIN resource r ON r.id=si.resource_id "
                "WHERE si.series_id=? ORDER BY si.episode, r.id", (series_id,)).fetchall()]
        except Exception:
            pass
    # 合集成员
    ctx["members"] = ctx["episodes"]
    # 海报: 详情页 hero 用
    try:
        import artwork as AW
        res = AW.resolve_artwork(con, resource_id=resource_id, series_id=series_id, shape="portrait", mk=mk)
        ctx["hero_img"] = res.get("url") or ""
        ctx["hero_color"] = res.get("color") or "#2a2f3a"
    except Exception:
        ctx["hero_img"] = ""
        ctx["hero_color"] = "#2a2f3a"
    ctx["play_url"] = ("/vid/%d" % resource_id) if resource_id else ""
    return ctx


def render_detail(con, resource_id=None, series_id=None, mk=None, only=None, skip=None):
    """按配置清单一块一块画, 返回整段 HTML。没有配置就用默认清单。"""
    ctx = build_ctx(con, resource_id, series_id, mk)
    own_cfg = get_config(con, resource_id=resource_id, series_id=series_id)
    # 合集/剧集的配置: 单集没写简介/演员时, 用整体的顶一下并标出来
    series_cfg = None
    if resource_id is not None and ctx.get("series_id"):
        series_cfg = get_config(con, series_id=ctx["series_id"])
    if own_cfg is None:
        kind = "other"
        if ctx.get("series_type") == "collection":
            kind = "collection"
        elif ctx.get("series_id"):
            kind = "series"
        elif ctx.get("kind") == "video":
            kind = "movie"
        own_cfg = [{"type": t} for t in DEFAULT_CONFIG[kind]]
    parts = []
    for item in own_cfg:
        if not isinstance(item, dict):
            continue
        name = str(item.get("type") or "")
        if not name:
            continue
        if only and name not in only:
            continue
        if skip and name in skip:
            continue
        # 继承: 自己的简介/演员空着, 就拿合集/剧集的, 标出来
        use_item = dict(item)
        if name in ("synopsis", "cast") and series_cfg and not item.get("text") and not item.get("people"):
            parent = _find_item(series_cfg, name)
            if parent:
                use_item = dict(parent)
                use_item["inherited"] = True
        ctx["item"] = use_item
        ctx["template"] = _template(name)
        try:
            fn = _load_render(name)
            if fn is None:
                continue
            out = fn(ctx)
        except Exception:
            continue  # 一个组件坏了就跳过它, 别的照常显示
        if out:
            parts.append(out)
    return "".join(parts)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="详情组件渲染")
    ap.add_argument("--db", default=None)
    ap.add_argument("--resource", type=int, default=None)
    ap.add_argument("--series", type=int, default=None)
    a = ap.parse_args()
    import vault_lib as V
    V.configure(db=a.db)
    V.require_db()
    c = V.conn(V.DBF, timeout=60)
    print(render_detail(c, resource_id=a.resource, series_id=a.series, mk=V.master_key()))
    c.close()
