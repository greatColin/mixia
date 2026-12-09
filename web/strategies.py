# -*- coding: utf-8 -*-
"""strategies.py — 类型策略层(插件位): 主体 + 每种类型自己的一套。

主体只做三件事: 认后缀、按后缀挑一套策略、把那一套的五个动作调出来。
每种类型 = 一个目录, 里面五份东西, 统一格式:

    strategies/video/
        meta.json     这一套的说明书(谁看它都知道有什么)
        card.html     列表显示组件(在瀑布流里那一个格子怎么画)
        view.html     点击后的页面(新页面/弹窗的骨架, 用 {{占位}} 由主体填)
        pipeline.py   上传后管线(整份加密 -> 回解对 sha -> 记账 -> 删明文, 各自不同)
        routes.py     取内容的路由(播放器流 / 图标 / 附件下载)

统一契约(五个动作, 名字固定, 谁都能自己写):
    match_ext(ext)            -> bool      后缀归不归这套
    card(item)                -> str       列表上那一个格子的 HTML
    view(row, ctx)            -> str       点开之后那一整页的 HTML
    pipeline(cur, rid, path, opts) -> str  入库管线, 回话 "ok"/"skip"/原因
    route(rid, sub)           -> bytes|None 内容字节(不认就 None, 主体接着找下一套)

规矩(2026-12 主人令):
  · 一个类型一套文件, 相互独立 —— 某一套坏了只砸它自己(主体逐套接住异常, 别的照旧)
  · 后缀表是唯一分派依据: 认得出就归那一套, 全都认不出归兜底(file), 兜底永远存在
  · 后续新增一种格式 = 新建一个目录 + 把后缀写进 meta.json, 主体和别的类型一个字都不改
  · 具体实现哪些(哪几套在跑、哪几套只是占位)以目录里实际存在的文件为准 —— 缺哪个动作就报话, 不瞎补
"""
import html as _H
import json
import re
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent          # 代码目录
ROOT = HERE/"strategies"                        # 每个类型 = ROOT/<name>/ 一个目录

FALLBACK = "file"                               # 兜底类型名(全都认不出时归它)
ST_ICON_FALLBACK = "📦"                          # 谁都不认时的通用图标
ORDER_FILE = "_order.json"                      # 哪几套在跑、什么顺序(手写在目录里)

_META_CACHE = {}


def _read_meta(name):
    if name in _META_CACHE: return _META_CACHE[name]
    p = ROOT/name/"meta.json"
    m = {"name": name, "ext": [], "icon": "📦", "label": name, "note": "", "open": "new_page", "icons": {}}
    try:
        raw = json.loads(p.read_text("utf-8"))
        if isinstance(raw, dict):
            m.update({k: raw.get(k, m[k]) for k in ("ext", "icon", "label", "note")})
            if isinstance(raw.get("ext"), list): m["ext"] = [str(x).lower().lstrip(".") for x in raw["ext"]]
            if isinstance(raw.get("icons"), dict): m["icons"] = {str(k).lower(): str(v) for k, v in raw["icons"].items()}
            if raw.get("open"): m["open"] = str(raw["open"])
    except Exception:
        pass
    m["dir"] = ROOT/name
    m["present"] = {f: (ROOT/name/f).is_file() for f in ("card.html", "view.html", "pipeline.py", "routes.py")}
    _META_CACHE[name] = m
    return m


def reload():
    """重读所有 meta.json(改了后缀表/说明就调这个, 不用重启)"""
    _META_CACHE.clear()
    return list()


def kinds():
    """在跑的每一套: [meta...] —— 顺序按 _order.json, 没有就按目录名"""
    names = []
    try:
        o = json.loads((ROOT/ORDER_FILE).read_text("utf-8"))
        if isinstance(o, list): names = [str(x) for x in o]
    except Exception:
        pass
    if not names:
        names = sorted(p.name for p in ROOT.iterdir() if p.is_dir() and (p/"meta.json").is_file())
    out = []
    for n in names:
        m = _read_meta(n)
        if m["present"]["pipeline.py"] or m["present"]["card.html"] or m["present"]["view.html"]:
            out.append(m)
    return out


def _ext_index():
    """后缀 -> 那一套。多套抢同一后缀时按 _order.json 先后, 先到先得"""
    ix = {}
    for m in kinds():
        for e in m["ext"]:
            ix.setdefault(e, m["name"])
    return ix


EXT_INDEX = None


def ext_table(kind=None):
    """后缀 -> 类型 的全表(ext_table()); 给 kind 只回那一套自己的后缀表 —— 勾一套类型就代表勾中它列的那些后缀"""
    global EXT_INDEX
    if EXT_INDEX is None: EXT_INDEX = _ext_index()
    if kind:
        return [e for e, k in EXT_INDEX.items() if k == kind]
    return dict(EXT_INDEX)


def kind_of(path_or_ext):
    """认后缀: 给文件路径(/a/b.mp4)、给 .ext、给纯后缀('mp4')都行 -> 该归哪一套; 全都认不出 -> 兜底 'file'"""
    global EXT_INDEX
    if EXT_INDEX is None:
        EXT_INDEX = _ext_index(); _load_icons()
    s = str(path_or_ext).lower()
    base = s.rsplit("/", 1)[-1]
    ext = base.rsplit(".", 1)[1].lstrip(".") if "." in base else ""   # 'b.mp4'->mp4; '.mp4'->mp4; 'noext'->''
    return EXT_INDEX.get(ext, FALLBACK), ext


def icon_for(ext, kind=None):
    """卡上那个图标: 先问这一套 meta.json 的 icons, 没有再问兜底那套, 都没有 -> 通用 📦
       (图标是数据不是代码 —— 加一个后缀只改 json, 不碰代码)"""
    e = str(ext or "").lower().lstrip(".")
    if kind:
        ic = _ICONS.get(kind) or {}
        if e in ic: return ic[e]
    ic = _ICONS.get(FALLBACK) or {}
    if e in ic: return ic[e]
    return (ST_ICON_FALLBACK if not kind else _read_meta(kind).get("icon")) or "📦"


_ICONS = {}


def _load_icons():
    """把兜底那套 meta.json 里的 icons 读出来(图标是数据, 不是代码 —— 加一个后缀只改这个 json)"""
    if _ICONS: return
    for m in kinds():
        p = m["dir"]/"meta.json"
        try:
            raw = json.loads(p.read_text("utf-8"))
            ic = raw.get("icons") if isinstance(raw, dict) else None
            if isinstance(ic, dict):
                _ICONS[m["name"]] = {str(k).lower(): str(v) for k, v in ic.items()}
        except Exception:
            pass


def meta(name):
    return _read_meta(name)


def _load_module(m, fname, attr):
    """把一套里的某个 .py 当模块读进来, 取 attr 那个函数; 缺文件/缺函数/语法错都报话(不瞎补)"""
    p = m["dir"]/fname
    if not p.is_file(): raise LookupError(f"{m['name']}/{fname} 不在({attr} 没有实现)")
    import importlib.util
    spec = importlib.util.spec_from_file_location(f"mixia_strategy_{m['name']}_{fname.replace('.','_')}", str(p))
    if spec is None or spec.loader is None: raise LookupError(f"{m['name']}/{fname} 读不成模块")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, attr, None)
    if fn is None: raise LookupError(f"{m['name']}/{fname} 里没有 {attr}")
    return fn


def card(item):
    """列表上那一个格子: 主体传一条列表项(dict), 拿回一段 HTML。这一套坏了 -> 回一张通用卡, 别的照旧画"""
    name = item.get("kind") or kind_of(item.get("ext") or "")[0]
    # 这一条没图(库里没那条密文) -> 摆兜底那套的图标卡, 不去请求一张必然 404 的图
    if not item.get("thumb"):
        return _safe_card(item, "")
    m = _read_meta(name)
    p = m["dir"]/"card.html"
    if not p.is_file():
        return _safe_card(item, "列表组件缺失")
    try:
        raw = p.read_text("utf-8")
    except OSError as e:
        return _safe_card(item, f"读不到组件: {e}")
    return _render(raw, item, m)


def _safe_card(item, why):
    """某一套坏了的兜底卡: 图上写原因, 角标写后缀 —— 主体不跟着一起坏"""
    e = item.get("ext") or "无后缀"
    return ('<div class="media"><div class="fileface">'
            f'<span class="fileicon">{_H.escape(icon_for(e))}</span>'
            f'<span class="fileext">{_H.escape(e)}</span></div><div class="veil"></div></div>'
            f'<span class="c-note">{_H.escape(why)}</span>')


def view(name, row, ctx):
    """点开之后的页面: 主体把行数据 + ctx 交给这一套, 拿回一整页 HTML。坏了 -> 报话页, 别的页照旧"""
    m = _read_meta(name)
    p = m["dir"]/"view.html"
    if not p.is_file(): return _safe_page(f"{name} 没有 view.html", row, ctx)
    try: raw = p.read_text("utf-8")
    except OSError as e: return _safe_page(f"读不到 view.html: {e}", row, ctx)
    return _render(raw, dict(row, ctx=ctx), m)


def _safe_page(why, row, ctx):
    return ('<div class="card"><h1>%s</h1><p class="orig">%s</p>'
            '<p class="orig">这一套坏了不影响别的类型 —— 主体继续认后缀、继续画卡。</p></div>'
            % (_H.escape(str(row.get("t") or "#?")), _H.escape(why)))


def pipeline(name, *args, **kw):
    """上传后管线: 交给这一套的 pipeline.py(动作名固定), 出错照接住回话, 不让它砸主体"""
    m = _read_meta(name)
    fn = _load_module(m, "pipeline.py", "run")
    try:
        return fn(*args, **kw)
    except Exception as e:
        return {"ok": False, "why": "%s: %s" % (type(e).__name__, e)}


def route(name, rid, sub=None, ctx=None):
    """取内容的路由: 交给这一套的 routes.py, 拿回 bytes(或 None = 这一套不管这条)"""
    m = _read_meta(name)
    fn = _load_module(m, "routes.py", "serve")
    try:
        return fn(rid, sub, ctx)
    except Exception as e:
        return {"error": "%s: %s" % (type(e).__name__, e)}


ICONS = {"play": "▶", "zoom": "⊕", "down": "⬇"}      # 卡片右下角那颗圆钮: 播放/放大/下载(主体统一给, 各套只声明用哪颗)


def _render(raw, item, m):
    """统一占位: {{…}} 一律从 item 里取(取不到留空); {{CSS}}/{{JS}} 是这一套自己的样式与脚本"""
    def sub(mm):
        k = mm.group(1).strip()
        if k == "CSS": return (m["dir"]/"card.css").read_text("utf-8") if (m["dir"]/"card.css").is_file() else ""
        if k == "JS":  return (m["dir"]/"card.js").read_text("utf-8") if (m["dir"]/"card.js").is_file() else ""
        if k == "META": return _H.escape(str(m.get("label") or m["name"]))
        if k in ("play_icon","zoom_icon","down_icon"): return ICONS[k.replace("_icon","")]
        v = item.get(k, "")
        if isinstance(v, str):
            s = v.strip()
            if s.startswith("<") and s.endswith(">"):
                return v                        # 已是 HTML 片段(封面/拼帧那类): 原样放进去, 别逃一遍成明文
        return _H.escape(str(v)) if not isinstance(v, (dict, list)) else _H.escape(json.dumps(v, ensure_ascii=False))
    raw = re.sub(r"\{\{\s*([A-Za-z0-9_]+)\s*\}\}", sub, raw)
    return re.sub(r"\{\{#([A-Za-z0-9_]+)\}\}(.*?)\{\{/\1\}\}",
                  lambda mm: mm.group(2) if item.get(mm.group(1)) else "", raw, flags=re.S)


def pipeline(kind):
    """取这一套的入库管线模块对象(strategies/<kind>/pipeline.py); 缺文件/语法错 -> LookupError 报话, 不瞎补"""
    import importlib.util
    m = meta(kind)
    p = m["dir"]/"pipeline.py"
    if not p.is_file(): raise LookupError("%s/pipeline.py 不在(pipeline 没有实现)" % m["name"])
    spec = importlib.util.spec_from_file_location("mixia_pipeline_%s" % m["name"], str(p))
    if spec is None or spec.loader is None: raise LookupError("%s/pipeline.py 读不成模块" % m["name"])
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def routes(kind):
    """取这一套的内容路由模块对象(routes.py)"""
    import importlib.util
    m = meta(kind)
    p = m["dir"]/"routes.py"
    if not p.is_file(): raise LookupError("%s/routes.py 不在(routes 没有实现)" % m["name"])
    spec = importlib.util.spec_from_file_location("mixia_routes_%s" % m["name"], str(p))
    if spec is None or spec.loader is None: raise LookupError("%s/routes.py 读不成模块" % m["name"])
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run(cur, rid, path, opts=None, kind=None):
    """跑这一套的入库管线: pipeline.run(cur, rid, path, opts) -> dict(ok, why, …)
       动作名是固定的(定案): 名字对不上/少文件 -> LookupError, 主体自己兜住"""
    k = kind or FALLBACK
    fn = getattr(pipeline(k), "run", None)
    if fn is None: raise LookupError("%s/pipeline.py 里没有 run" % meta(k)["name"])
    return fn(cur, rid, path, opts or {})


def serve(kind, rid, sub, ctx):
    """把内容请求交给这一套: routes.serve(rid, sub, ctx); 它没实现 -> LookupError(主体回 500 说清楚, 不猜)"""
    fn = getattr(routes(kind), "serve", None)
    if fn is None: raise LookupError("%s/routes.py 里没有 serve" % meta(kind)["name"])
    return fn(rid, sub, ctx)
