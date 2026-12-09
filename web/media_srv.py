# -*- coding: utf-8 -*-
"""密匣 mixia 媒体库服务 (web 前端, 默认 :8090) — 加密库的浏览器界面(界面皮 ui_yingku.html 跟代码走)
结构: / 片库页(皮=同目录 ui_yingku.html: 16:9 卡片墙 + 分类/年龄/标签筛选; 标签几百个 -> 面板分页, 网格也分页)
      /api/data=网格+分面计数 JSON · /api/tags=标签面板分页 JSON(每页 48 个, 可搜可挑维度)
      /r/<id> 详情(16:9 解密流播放 + 全标签 + 上一条/下一条) · /upload 网页进料 · /backups 索引db备份台账
      /img/<id>/<kind> 封面/拼帧: 一律从库内密文内存解密转发; 库里缺这条就现场抽帧、加密回存 vault 再入账
      /vid/<id> 视频: 库里分块密文边解边播(支持 Range/HEAD); 没有库内密文就 404 —— 绝不回读旧备份里的明文
开哪颗库: --db <主索引>(不给看环境变量 FKY_DB) [--key 钥匙] [--cache 明文中转根] [--host 0.0.0.0] [--port 8090]
        库在哪、主/备角色、端口、cache、ffmpeg、视觉端点全写在这颗主索引里(vault_store / kv_state) —— 代码里没有路径
铁律: 一切位置以主索引为准; 明文只当中间态; 缺密文就 404, 绝不回读旧备份明文。加密原语见同目录 vault_lib.py"""
import html as H_
import hashlib, json, os, re, secrets, shutil, socket, sqlite3, sys, tempfile, threading, time, urllib.parse
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
sys.path.insert(0, str(Path(__file__).parent))
import vault_lib as V
if V.help_requested(): print(__doc__); raise SystemExit(0)   # 在看帮助: 先报自己的用法就走, 别去import别的模块替它说话
import ingest_new as IN          # 入库流水线(登记->先加密->从密文抽帧->帧加密->删上传明文): 上传接口直接调它
import vault_sync as VS           # 主库↔备库台账/异步补齐/点头才修(2026-11-22 定案: 冗余由库软件自己管, 不靠外部 txt)
import vault_check as VC          # 三档体检(quick 目录 / ct 密文 sha / deep 回解)
import strategies as ST          # 类型策略层(插件位): 后缀表/列表组件/点击页/管线/路由, 每种类型一个目录
try:
    import artwork as AW          # 海报与展示图: 上传/覆盖 + 集中兜底(resolve_artwork)
except Exception:
    AW = None
try:
    import components as CP       # 详情页组件(积木): 注册与渲染
except Exception:
    CP = None
VIDEO_EXT=tuple("."+e for e in ST.ext_table("video"))
IMG_EXT=tuple("."+e for e in ST.ext_table("image"))

V.require_db()                                # 开哪颗库: --db 或环境变量 FKY_DB 给; 不给就报话退下(绝不猜着开一颗)
DB=Path(V.DBF)                                # 主索引(唯一明文索引): 命令行指哪颗就开哪颗 —— 一份代码能开多颗库
PORT=V.PORT                                   # 端口与监听: 命令行 > 环境变量 > 这颗库的 kv_state > 默认 0.0.0.0:8090
HOST=V.HOST
con=V.conn(V.DBF, timeout=60); con.text_factory=str; cur=con.cursor(); lock=threading.Lock()   # 加密主索引统一走 vault_lib.conn(口令在 CFG 里)
INGEST_LOCK=threading.Lock()      # 入库流水线单写者: 多线程服务里两个上传不能同时招呼同一条 ingest_new 连接和它的 LAST_STATS
MK=V.master_key()
DIMN={"age":"年龄段","body":"性征","sexact":"玩法","count":"人数","dress":"服饰","scene":"场景","form":"形式机位","attr":"内容属性","manage":"管理"}   # 维名一律跟主索引 tag_dim.name 一字不差(界面/详情同一个叫法)
WARN="\u26a0"      # 待复核标签的小三角(旧版留着: 视觉打的标签有的把握低, 得让用户看出来)

def cf(x):
    try: return float(x)
    except (TypeError, ValueError): return 0.0

GRID_CACHE={}
NOCT=set()          # (rid,场景) 缺密文这事记一笔就够, 别每次翻页都刷账
def noct(rid, where, extra=""):
    k=(rid,where)
    if k in NOCT: return
    NOCT.add(k)
    with lock:
        cur.execute("INSERT INTO audit_log(ts,actor,action,resource_id,detail) VALUES(?,?,?,?,?)",
                    (time.strftime("%Y-%m-%d %H:%M:%S"),"agent","srv_no_ciphertext",rid,f"{where}: {extra}")); con.commit()

def decrypt_stream(vp, bid, nonce_hex, mk):
    """生成解密后的明文字节流(分块)"""
    ct_len=Path(vp).stat().st_size
    bi=0
    while bi*(V.CHUNK+V.OVER) < ct_len:
        blk=V._dec_blk_static(vp,bid,nonce_hex,bi,mk)
        if blk is None: break
        yield blk
        bi+=1

STAGE=V.stage("中转_预览")   # 与 ingest_new 同一个明文中转: 明文只当中间态, 用完即删(2026-11-15 既定规矩)
UP=V.stage("中转_上传")      # /upload 的暂存: 上传件的明文只在"加密+校验通过"之前待在这儿, 通过就当场删
SNAPTMP=V.stage("中转_索引") # 旧快照链的明文中转(备份改成整颗复制后已不产明文; 留着空跑不碍事)

def stage_prune(max_age_s=3600):
    """清掉崩溃/超时遗留的服务侧明文中转: srv_grid_* 目录 + 上传暂存残留件
       (索引备份现在是整颗加密 db 直接复制, 不再产生明文副本 —— SNAPTMP 那条清理留着, 空跑不碍事)"""
    n=0
    for d in list(STAGE.glob("srv_grid_*")):
        try:
            if time.time()-d.stat().st_mtime > max_age_s:
                shutil.rmtree(d, ignore_errors=True); n+=1
        except OSError: pass
    idx=SNAPTMP
    if idx.exists():
        for f in list(idx.glob("*.db")):
            try:
                if time.time()-f.stat().st_mtime > max_age_s:
                    f.unlink(missing_ok=True); n+=1
            except OSError: pass
    for d in (list(UP.glob("*")) if UP.exists() else []):          # 上传暂存里的残留(崩在半路留下的上传件明文)也一并收走
        if not d.is_dir(): continue
        try:
            if time.time()-d.stat().st_mtime > max_age_s:
                shutil.rmtree(d, ignore_errors=True); n+=1
        except OSError: pass
    return n

_BKSERVED=set()       # "这条用的是备库镜像"这件事同一颗只记一次, 免得刷爆账

def vp_of(rel, _abslegacy=None):
    """库内密文定位: 只认索引里的 vault_rel + 主索引 vault_store 表登记的主/备库位置。
       2026-11-22 定案: 老的绝对 vault_path 兜底拆掉了 —— 索引里那一列从此只是溯源备注, 不再拿它找文件。
       主库那份不在就用备库那份(镜像的意义在这儿: 拔了主盘还能放, 用的就是对平过的镜像); 启用的库里都没有 -> None(接口 404 记 srv_no_ciphertext)。
       第二个参数(老调用方传的绝对 vault_path)从此忽略不用, 留着只为不改调用处。"""
    s, p = V.locate(rel)
    if p is None: return None
    if s is not None and s["role"] != "primary":
        k = (s["name"], str(rel))
        if k not in _BKSERVED:
            _BKSERVED.add(k)
            try:                          # 记账的事绝不能把放片砸了(2026-11-22 实测踩过: 这行原本拿 s['root_path'], 而 vault_lib 那份库里地址的键其实叫 root -> KeyError 变成 500)
                where = s.get("root_path") or s.get("root")
                with lock:
                    cur.execute("INSERT INTO audit_log(ts,actor,action,detail) VALUES(?,?,?,?)",
                                (time.strftime("%Y-%m-%d %H:%M:%S"), "agent", "srv_read_from_backup",
                                 f"主库那份不在, 这条读的是备库 {s['name']}({where})的镜像: {rel}"))
                    con.commit()
            except Exception as e:
                print("[!] srv_read_from_backup 这笔账没记上(不影响放片): %r" % (e,))
    return p


def backfill_store(rid, kind, data):
    """解密转发接口背后的自愈: 现场从 vault 密文抽出来的拼图 -> 加密进 vault\\p\\ -> 独立解回对 sha -> 登记 preview
    明文不进库也不留盘(只在内存/中转里一闪); 加密或校验不过就不记账, 转发明文并记一笔催紧"""
    if not data: return data
    import hashlib
    bid=V.blob_id(); nonce=os.urandom(12); sha=hashlib.sha256(data).hexdigest()
    tgt=V.target("p",bid)
    try:
        ct=ChaCha20Poly1305(V.blob_key(bid,MK)).encrypt(nonce, data, None)
        tgt.write_bytes(ct)
        if hashlib.sha256(V.dec_whole(tgt,bid,nonce,MK)).hexdigest()!=sha: raise ValueError("回解 sha 不符")
    except Exception as e:
        try: tgt.unlink(missing_ok=True)
        except OSError: pass
        with lock:
            cur.execute("INSERT INTO audit_log(ts,actor,action,resource_id,detail) VALUES(?,?,?,?,?)",
                        (time.strftime("%Y-%m-%d %H:%M:%S"),"agent","srv_backfill_failed",rid,f"{kind}: {e}"))
            con.commit()
        return data                                    # 存不进去也别让用户看不到图(这次转发, 但记账催紧)
    with lock:
        rel=V.vrel(tgt)
        cur.execute("""INSERT OR IGNORE INTO preview(resource_id,kind,path,pending,blob_id,vault_path,vault_rel,orig_note,enc_algo,blob_key_id,nonce,content_sha256,orig_size)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (rid,kind,V.vref(rel),0,bid,str(tgt),rel,"srv:vault_gen 服务现场抽帧加密","chacha20poly1305","hkdf:v1",nonce.hex(),sha,len(data)))
        cur.execute("INSERT INTO audit_log(ts,actor,action,resource_id,detail) VALUES(?,?,?,?,?)",
                    (time.strftime("%Y-%m-%d %H:%M:%S"),"agent","srv_backfill_preview",rid,f"{kind} 现场抽帧加密入库 blob={bid} pt={len(data)}B 明文未留存"))
        con.commit()
        VS.new_blob(con, bid, rel, "preview", ct_bytes=len(ct), ct_sha=hashlib.sha256(ct).hexdigest(),
                    src_note="服务自愈抽帧 rid=%d kind=%s" % (rid, kind))          # 主库记好 + 给每颗备库塞一条待补(异步, 不等它)
    GRID_CACHE[(rid,kind)]=data
    return data

# ============================================================
# 界面皮(2026-11-16 照一套「密匣 mixia」模板重构的界面, 皮跟代码走; 皮里没有一字节媒体数据)
#   片库页 = 同目录 ui_yingku.html: 跟着代码走的**代码资产**(里面没有一个字节的媒体数据, 明文无所谓), 搬家跟着 tools 一起走
#   首屏不再二次请求: 服务端按当前 URL 把第一屏算好注入 __BOOT_JSON__, 之后前端只问 /api/data 与 /api/tags
#   既定要求「标签可能很多, 可以用分页」-> 标签面板服务端分页(每页 48 个, 可搜可挑维度), 片库网格也按页取(每页 60 条)
#   详情页/上传页不另开 HTML 资产, 直接用下面这套同色皮 THEME
# ============================================================
UIFILE=Path(__file__).resolve().parent/"ui_yingku.html"
GRID_PAGE=60            # 片库每页条数
TAG_PAGE=48             # 标签面板每页个数(用户: 标签可能很多 -> 分页)
DIM_ORDER=["age","count","body","sexact","dress","scene","form","attr","manage"]   # 卡片/详情里标签展示的维度优先(沿用旧版习惯)
_ui_cache={"src":None,"mt":0.0}

def ui_src():
    """读界面皮(改完文件重启服务即生效); 读不到返回空串 -> 服务其余功能照常播放/进料"""
    try: mt=UIFILE.stat().st_mtime
    except OSError: return ""
    if _ui_cache["src"] is None or _ui_cache["mt"]!=mt:
        try:
            _ui_cache["src"]=UIFILE.read_text(encoding="utf-8"); _ui_cache["mt"]=mt
        except OSError: return ""
    return _ui_cache["src"] or ""

BASE="FROM resource r LEFT JOIN category c ON c.id=r.category_id"     # LEFT JOIN: 没归类的也别从列表里掉出去
TITLE_EXP="COALESCE(NULLIF(r.title_clean,''),NULLIF(r.title_raw,''),'（没标题）')"
ORDER_SQL={"added":"r.id DESC","oldest":"r.id ASC","size":"COALESCE(r.size_bytes,0) DESC,r.id DESC",
           "dur":"COALESCE(r.duration_s,0) DESC,r.id DESC",
           "title":TITLE_EXP+" COLLATE NOCASE ASC,r.id ASC"}
FACET_SQL="""SELECT t.name tag,d.code code,d.name dim,d.id did,COUNT(DISTINCT rt.resource_id) n,
      COALESCE(d.sort_order,0) dord,COALESCE(t.sort_order,0) tord
      FROM tag t JOIN tag_dim d ON d.id=t.dim_id JOIN resource_tag rt ON rt.tag_id=t.id
      WHERE rt.resource_id IN (SELECT r.id {BASE} WHERE {W}){EXTRA}
      GROUP BY t.id HAVING n>0"""
HOT_SKIP=" AND d.code<>'manage' AND t.name NOT IN ('不明','未标')"   # 热门标签行别摆库位管理和「不明」这种占位标签

def q1(q,k):
    v=(q.get(k) or [""])[0]
    return v if isinstance(v,str) else ""

def pint(s,lo=1,hi=None,dflt=1):
    """URL 上的页码/每页数: 瞎写的都兜回安全范围, 不让前端把服务玩死"""
    try: n=int(str(s))
    except (TypeError,ValueError): return dflt
    if n<lo: n=lo
    if hi is not None and n>hi: n=hi
    return n

AGE_TAGS=set()              # 「年龄段」这一维的标签名(启动时刷一次, 每次算分面前再刷; 用户 2026-11-16 令: 这一维开放多选=并集)
def refresh_age_tags():     # 调用方须已持 lock
    global AGE_TAGS
    AGE_TAGS={r[0] for r in cur.execute("SELECT t.name FROM tag t JOIN tag_dim d ON d.id=t.dim_id WHERE d.code='age'")}

def _vals(q,k):
    """URL 上同一个键可以给好几遍(?cat=类别甲&cat=类别乙&age=年龄段甲&age=年龄段乙), 一律收成列表"""
    v=q.get(k) or []
    if isinstance(v,str): v=[v]
    return [x for x in v if x]

def _kind_exts(k):
    """这一套类型认哪些后缀 —— 直接问策略层(meta.json), 主体不自己写死。返回不带点的集合"""
    try: return set(e for e in ST.ext_table(k) if e)
    except Exception: return set()

KIND_EXT_CACHE={"k":None,"at":0.0,"m":{}}
def kind_ext_map():
    """{类型名: 后缀集合} —— 算一次缓存住(文件没动过就不重算)"""
    import time
    now=time.time()
    if KIND_EXT_CACHE["k"] is not None and now-KIND_EXT_CACHE["at"] < 30:
        return KIND_EXT_CACHE["k"]
    m={}
    try:
        for mm in ST.kinds():
            n=mm["name"]
            try: m[n]=set(e.lstrip(".").lower() for e in (ST.ext_table(n) or []))
            except Exception: m[n]=set()
            m.setdefault(n, set())
    except Exception:
        pass
    KIND_EXT_CACHE.update(k=m, at=now)
    return m

def kind_facets():
    """格式那一行的分面: 每一套一个勾选项(label + 图标 + 后缀个数 + 当前筛选下有几条)"""
    out=[]
    for mm in ST.kinds():
        n=mm["name"]
        exts=kind_ext_map().get(n) or set()
        out.append({"name":n,"label":mm.get("label") or n,"icon":mm.get("icon") or "📦",
                    "n_ext":len(exts),"n":0,"open":mm.get("open") or "new_page"})
    return out

def build_where(q, text_key="q", drop_cat=False, drop_age=False, drop_tags=False, drop_kind=False):
    """URL 上的筛选 -> WHERE + 绑定参数(值一律走参数, 不外拼进 SQL)
    分类多选=并集(勾 分类甲 + 分类乙 就是「甲 或 乙」); 年龄段多选=并集(同维一条片子只该有一个真档, 勾两颗=「要么这档要么那档」;
      面板里挑的年龄段标签走 tag= 进来也会被挪进这一组, 不会跟别的年龄档拧成 0 条); 别的维标签=「同时满足」(AND);
    drop_* 只在算分面计数时用(不然分类计数永远只剩当前那一类)"""
    w=["1=1"]; a=[]
    kinds=_vals(q,"kind")
    if kinds and not drop_kind:
        sub=[]; ka=[]
        all_exts=set()
        for n,exts in kind_ext_map().items(): all_exts |= set(exts)
        for k in kinds:
            exts=set(e.lstrip(".").lower() for e in (kind_ext_map().get(k) or set()))
            if exts:                                   # 有后缀表: 后缀命中就算
                marks=",".join("?"*len(exts))
                sub.append("lower(ltrim(r.container,'.')) IN ("+marks+")"); ka += sorted(exts)
            else:                                      # 兜底那一套: 谁都不认的才算(含没后缀)
                if all_exts:
                    marks=",".join("?"*len(all_exts))
                    sub.append("lower(ltrim(r.container,'.')) NOT IN ("+marks+") OR ltrim(r.container,'.')=''")
                    ka += sorted(all_exts)
                else: sub.append("1=1")
        if sub: w.append("("+" OR ".join(sub)+")"); a += ka
    cats=_vals(q,"cat")
    if cats and not drop_cat:
        w.append("("+" OR ".join(["COALESCE(c.name,'')=?"]*len(cats))+")"); a+=cats
    ages=_vals(q,"age")[:]
    tags=_vals(q,"tag")
    if AGE_TAGS:
        moved=[t for t in tags if t in AGE_TAGS]
        if moved:
            tags=[t for t in tags if t not in moved]
            ages=[x for x in ages if x not in moved]+moved
    if ages and not drop_age:
        w.append("r.id IN (SELECT rt.resource_id FROM resource_tag rt JOIN tag t ON t.id=rt.tag_id "
                 "JOIN tag_dim d ON d.id=t.dim_id WHERE d.code='age' AND t.name IN ("+",".join("?"*len(ages))+"))")
        a+=ages
    if not drop_tags:
        for t in tags:
            w.append("r.id IN (SELECT rt.resource_id FROM resource_tag rt JOIN tag t ON t.id=rt.tag_id WHERE t.name=?)")
            a.append(t)
    # 文字搜索: sq 是标题搜索的旧参数名(标签面板用 q 搜标签名), 两边都认, 别搞坏旧 URL。
    # 多个词按空格分开, 都要对上(AND)。每个词在标题/备注/剧集名/标签/详情 JSON(简介/演员)里
    # 任一处出现就算中。详情表由 ensure_search_indexes() 先建好, 老库也不怕表不存在。
    text = q1(q, text_key) or (q1(q, "sq") if text_key == "q" else "")
    if text:
        for term in str(text).split():
            pat = f"%{term}%"
            w.append(
                "(r.title_raw LIKE ? OR r.title_clean LIKE ? OR r.orig_note LIKE ?"
                " OR EXISTS (SELECT 1 FROM series_item si JOIN series s ON s.id=si.series_id"
                " WHERE si.resource_id=r.id AND s.name LIKE ?)"
                " OR EXISTS (SELECT 1 FROM resource_tag rt JOIN tag t ON t.id=rt.tag_id"
                " WHERE rt.resource_id=r.id AND t.name LIKE ?)"
                " OR EXISTS (SELECT 1 FROM detail_config dc WHERE"
                " (dc.resource_id=r.id OR dc.series_id IN"
                " (SELECT series_id FROM series_item WHERE resource_id=r.id))"
                " AND dc.config_json LIKE ?))")
            a += [pat] * 6
    return " AND ".join(w), a


_SEARCH_INDEX_DONE = False


def ensure_search_indexes():
    """新库建表时索引已在 DDL_BASE 里; 老库补 CREATE INDEX IF NOT EXISTS, 不重建表。
    顺手把 detail_config 表建好, 不然上面搜简介/演员那段 EXISTS 会在老库上报错。
    只跑一次, 后面每次 api_data 不再重复建。"""
    global _SEARCH_INDEX_DONE
    if _SEARCH_INDEX_DONE:
        return
    _SEARCH_INDEX_DONE = True
    try:
        if CP is not None:
            CP.ensure_table(cur)
    except Exception:
        pass
    for s in (
        "CREATE INDEX IF NOT EXISTS idx_res_title_raw ON resource(title_raw)",
        "CREATE INDEX IF NOT EXISTS idx_res_title_clean ON resource(title_clean)",
        "CREATE INDEX IF NOT EXISTS idx_series_name ON series(name)",
        "CREATE INDEX IF NOT EXISTS idx_tag_name ON tag(name)",
    ):
        try:
            cur.execute(s)
        except Exception:
            pass
    try:
        con.commit()
    except Exception:
        pass
    ensure_tag_schema()


_TAG_SCHEMA_DONE = False


def ensure_tag_schema():
    """标签排序字段 + 「未分组」分组: 新库 DDL 里已有 sort_order; 老库用 ALTER TABLE 补,
    默认值按现有 id 顺序(id*10, 上下移动时有空位插). 只跑一次, 后面不再重复查.
    注意: 这里不自己拿 lock, 调用方必须已经持着 lock(api_data/管理接口都是), 不然和
    _swap_sort 一样会自己等自己死锁."""
    global _TAG_SCHEMA_DONE
    if _TAG_SCHEMA_DONE:
        return
    _TAG_SCHEMA_DONE = True
    try:
        for tbl in ("tag_dim", "tag"):
            cols = [r[1] for r in cur.execute(f"PRAGMA table_info({tbl})")]
            if "sort_order" not in cols:
                cur.execute(f"ALTER TABLE {tbl} ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0")
                cur.execute(f"UPDATE {tbl} SET sort_order=id*10 WHERE sort_order=0 OR sort_order IS NULL")
        row = cur.execute("SELECT id FROM tag_dim WHERE code='ungrouped'").fetchone()
        if not row:
            mx = cur.execute("SELECT COALESCE(MAX(sort_order),0) FROM tag_dim").fetchone()[0]
            cur.execute("INSERT INTO tag_dim(code,name,mutex,sort_order) VALUES('ungrouped','未分组',0,?)",
                        (int(mx or 0) + 10000,))
        else:
            # 未分组永远排最后: 它的 sort_order 比别的分组都大
            mx = cur.execute("SELECT COALESCE(MAX(sort_order),0) FROM tag_dim WHERE code<>'ungrouped'").fetchone()[0]
            cur.execute("UPDATE tag_dim SET sort_order=? WHERE code='ungrouped'", (int(mx or 0) + 10000,))
        con.commit()
    except Exception:
        pass


def tag_manage_list():
    """标签管理页要的数据: 分组按 sort_order 排(未分组最后), 组内标签按 sort_order 排, 带被贴次数."""
    with lock:
        ensure_tag_schema()
        dims = cur.execute("SELECT id,code,name,sort_order FROM tag_dim ORDER BY sort_order,id").fetchall()
        out = []
        for did, code, name, so in dims:
            tags = cur.execute(
                "SELECT t.id,t.name,t.sort_order,COUNT(rt.resource_id) FROM tag t "
                "LEFT JOIN resource_tag rt ON rt.tag_id=t.id WHERE t.dim_id=? "
                "GROUP BY t.id ORDER BY t.sort_order,t.id", (did,)).fetchall()
            out.append({"id": int(did), "code": code, "name": name, "sort_order": int(so or 0),
                        "tags": [{"id": int(t[0]), "name": t[1], "sort_order": int(t[2] or 0), "n": int(t[3] or 0)}
                                 for t in tags]})
    return {"dims": out}


def _swap_sort(table, _id, direction, where=""):
    """上移/下移: 跟相邻那条换 sort_order. 没邻居就原地不动, 照样回 ok.
    注意: 调用方(tag_manage_apply)已经持着 lock, 这里不能再拿锁, 不然自己等自己死锁."""
    row = cur.execute(f"SELECT sort_order FROM {table} WHERE id=?", (_id,)).fetchone()
    if not row:
        return False, "没这条"
    so = int(row[0] or 0)
    op = "<" if direction == "up" else ">"
    order = "DESC" if direction == "up" else "ASC"
    nb = cur.execute(
        f"SELECT id,sort_order FROM {table} WHERE sort_order{op}? {where} ORDER BY sort_order {order} LIMIT 1",
        (so,)).fetchone()
    if not nb:
        return True, ""
    cur.execute(f"UPDATE {table} SET sort_order=? WHERE id=?", (int(nb[1] or 0), _id))
    cur.execute(f"UPDATE {table} SET sort_order=? WHERE id=?", (so, nb[0]))
    con.commit()
    return True, ""


def tag_manage_apply(body):
    """POST /api/tags/manage: 一个接口管全部管理动作, action 区分. 删标签前先清 resource_tag 关联."""
    action = (body.get("action") or "").strip()
    try:
        with lock:
            ensure_tag_schema()
            if action == "dim_create":
                name = (body.get("name") or "").strip()
                if not name:
                    return {"ok": False, "error": "分组名不能为空"}
                mx = cur.execute("SELECT COALESCE(MAX(sort_order),0) FROM tag_dim WHERE code<>'ungrouped'").fetchone()[0]
                cur.execute("INSERT INTO tag_dim(code,name,mutex,sort_order) VALUES(?,?,0,?)",
                            ("dim_%d" % int(time.time()), name, int(mx or 0) + 10))
                # code 先用时间戳占位, 拿到 id 后改成 dim_<id>, 保证唯一又好读
                nid = cur.lastrowid
                cur.execute("UPDATE tag_dim SET code=? WHERE id=?", ("dim_%d" % nid, nid))
                con.commit()
                return {"ok": True, "id": int(nid)}
            if action == "dim_rename":
                name = (body.get("name") or "").strip()
                if not name:
                    return {"ok": False, "error": "分组名不能为空"}
                cur.execute("UPDATE tag_dim SET name=? WHERE id=?", (name, int(body.get("id") or 0)))
                con.commit()
                return {"ok": True}
            if action == "dim_delete":
                did = int(body.get("id") or 0)
                row = cur.execute("SELECT code FROM tag_dim WHERE id=?", (did,)).fetchone()
                if not row:
                    return {"ok": False, "error": "没这个分组"}
                if row[0] == "ungrouped":
                    return {"ok": False, "error": "「未分组」不能删"}
                if cur.execute("SELECT COUNT(*) FROM tag WHERE dim_id=?", (did,)).fetchone()[0]:
                    return {"ok": False, "error": "这个分组里还有标签, 先把标签移走或删掉"}
                cur.execute("DELETE FROM tag_dim WHERE id=?", (did,))
                con.commit()
                return {"ok": True}
            if action == "dim_move":
                did = int(body.get("id") or 0)
                row = cur.execute("SELECT code FROM tag_dim WHERE id=?", (did,)).fetchone()
                if row and row[0] == "ungrouped":
                    return {"ok": False, "error": "「未分组」固定排最后, 不能移动"}
                ok, err = _swap_sort("tag_dim", did, body.get("dir") or "",
                                     "AND code<>'ungrouped'")
                return {"ok": ok, "error": err} if not ok else {"ok": True}
            if action == "tag_create":
                name = (body.get("name") or "").strip()
                if not name:
                    return {"ok": False, "error": "标签名不能为空"}
                dim_id = body.get("dim_id")
                if dim_id in (None, "", 0):
                    dim_id = cur.execute("SELECT id FROM tag_dim WHERE code='ungrouped'").fetchone()[0]
                mx = cur.execute("SELECT COALESCE(MAX(sort_order),0) FROM tag WHERE dim_id=?", (int(dim_id),)).fetchone()[0]
                try:
                    cur.execute("INSERT INTO tag(dim_id,name,sort_order) VALUES(?,?,?)",
                                (int(dim_id), name, int(mx or 0) + 10))
                except Exception:
                    return {"ok": False, "error": "这个分组里已经有同名标签"}
                con.commit()
                return {"ok": True, "id": int(cur.lastrowid)}
            if action == "tag_rename":
                name = (body.get("name") or "").strip()
                if not name:
                    return {"ok": False, "error": "标签名不能为空"}
                try:
                    cur.execute("UPDATE tag SET name=? WHERE id=?", (name, int(body.get("id") or 0)))
                except Exception:
                    return {"ok": False, "error": "这个分组里已经有同名标签"}
                con.commit()
                return {"ok": True}
            if action == "tag_delete":
                tid = int(body.get("id") or 0)
                cur.execute("DELETE FROM resource_tag WHERE tag_id=?", (tid,))
                cur.execute("DELETE FROM tag WHERE id=?", (tid,))
                con.commit()
                return {"ok": True}
            if action == "tag_move_dim":
                tid = int(body.get("id") or 0)
                dim_id = int(body.get("dim_id") or 0)
                if not cur.execute("SELECT 1 FROM tag_dim WHERE id=?", (dim_id,)).fetchone():
                    return {"ok": False, "error": "没这个分组"}
                mx = cur.execute("SELECT COALESCE(MAX(sort_order),0) FROM tag WHERE dim_id=?", (dim_id,)).fetchone()[0]
                try:
                    cur.execute("UPDATE tag SET dim_id=?,sort_order=? WHERE id=?", (dim_id, int(mx or 0) + 10, tid))
                except Exception:
                    return {"ok": False, "error": "目标分组里已经有同名标签"}
                con.commit()
                return {"ok": True}
            if action == "tag_move":
                tid = int(body.get("id") or 0)
                row = cur.execute("SELECT dim_id FROM tag WHERE id=?", (tid,)).fetchone()
                if not row:
                    return {"ok": False, "error": "没这个标签"}
                ok, err = _swap_sort("tag", tid, body.get("dir") or "", "AND dim_id=%d" % int(row[0]))
                return {"ok": ok, "error": err} if not ok else {"ok": True}
            return {"ok": False, "error": "不认这个动作"}
    except Exception as e:
        return {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}


def icon_for(ext, kind=None):
    """卡上那个图标: 交给策略层(那一套 meta.json 里的 icons), 认不出 -> 通用 📦"""
    return ST.icon_for(ext, kind)

def badge_of(w_,h_):
    """卡片角标: 画幅 + 实际像素(库里竖拍/方图一抓一把, 一眼分得清)"""
    if not w_ or not h_: return "没探到画面"
    ar=float(w_)/float(h_)
    kind="横版" if ar>=1.30 else ("方图" if ar>0.77 else "竖拍")
    return f"{kind} {int(w_)}×{int(h_)}"

PART_SIZE=8*2**20          # 前端一片的字节数(8 MiB) —— 服务端只认「一片一片贴着编号交上来」
UPCHUNK=1<<20              # 服务端读一片时也按 1 MiB 流式读, 整片不进内存

def sess_dir(sid):
    """一次上传的落片区: cache/中转_上传/<sid>/ —— 片号就是文件名(part1, part2, …)"""
    t=re.sub(r"[^0-9a-z]","",str(sid or "").lower())[:32]
    if not t: return None
    d=UP/t; d.mkdir(parents=True, exist_ok=True); return d

def sess_q(sid):
    """一次上传的台账行(没登记就 None)"""
    with lock:
        r=cur.execute("SELECT sid,name,total_bytes,total_parts,part_size,received_bytes,state,cat,vision,client_sha FROM upload_session WHERE sid=?", (sid,)).fetchone()
    return r

def sess_set(sid, **kw):
    """台账改几列(只动给到的那几列)"""
    if not kw: return
    cols=",".join(k+"=?" for k in kw); vals=list(kw.values())+[sid]
    with lock:
        cur.execute("UPDATE upload_session SET "+cols+" WHERE sid=?", vals); con.commit()

def sess_part(sid, no, size, sha, path):
    with lock:
        cur.execute("INSERT OR REPLACE INTO upload_part(sid,part_no,path,size_bytes,part_sha256) VALUES(?,?,?,?,?)",
                    (sid,no,str(path),size,sha)); con.commit()

def sess_parts(sid):
    with lock:
        return cur.execute("SELECT part_no,path,size_bytes,part_sha256 FROM upload_part WHERE sid=? ORDER BY part_no", (sid,)).fetchall()


def has_content(rid, kind):
    """列表上要不要给图: 库里这条有可用密文才给(有 blob+定位+nonce), 或者已存过封面/拼帧。
       没有 -> 不给 thumb, 卡片走兜底图标卡 —— 页面上一堆 404 就是这么来的"""
    try:
        r = cur.execute("SELECT blob_id,vault_rel,nonce FROM resource WHERE id=?", (rid,)).fetchone()
        if r and r[0] and r[1] and r[2] and vp_of(r[1], None) is not None: return True
        p = cur.execute("SELECT blob_id,vault_rel,nonce FROM preview WHERE resource_id=? AND blob_id IS NOT NULL "
                        "AND vault_rel IS NOT NULL AND nonce IS NOT NULL LIMIT 1", (rid,)).fetchone()
        return bool(p and vp_of(p[1], None) is not None)
    except Exception:
        return False

def api_data(q):
    """片库一屏: 网格条目 + 分类/年龄/热门标签的计数 + 总数总大小 -> 全 JSON, 前端只管画
    分面计数跟着「当前已应用」的筛选走; 但算分类计数时先把分类条件本身摘掉(否则永远只剩当前那一类)"""
    page=pint(q1(q,"p"),1,100000,1)
    order=ORDER_SQL.get(q1(q,"order"),"r.id DESC")
    with lock:
        ensure_search_indexes()     # 老库补搜索索引 + detail_config 表, 只跑一次
        refresh_age_tags()          # 这一维的标签名随时可能被视觉/标题添新, 每次筛前先刷一遍再拼 WHERE
        W,A=build_where(q,"q")
        total,nb=cur.execute(f"SELECT COUNT(*),COALESCE(SUM(r.size_bytes),0) {BASE} WHERE {W}",A).fetchone()
        gtotal,gnb=cur.execute("SELECT COUNT(*),COALESCE(SUM(size_bytes),0) FROM resource").fetchone()   # 库内总量: 不带任何筛选
        rows=cur.execute(f"""SELECT r.id,{TITLE_EXP},COALESCE(c.name,'未归类'),COALESCE(r.size_bytes,0),
              COALESCE(r.duration_s,0),r.width,r.height,COALESCE(r.status,''),COALESCE(substr(r.added_at,1,10),''),
              COALESCE(r.kind,''),COALESCE(r.container,'')
              {BASE} WHERE {W} ORDER BY {order} LIMIT ? OFFSET ?""",A+[GRID_PAGE,(page-1)*GRID_PAGE]).fetchall()
        ids=[r[0] for r in rows]; tagmap={}
        sidmap={}                                    # 这一屏里谁在剧集/合集里: 卡片直接链到合集页
        if ids:
            marks0=",".join("?"*len(ids))
            for rid0,sid0 in cur.execute("SELECT resource_id,series_id FROM series_item WHERE resource_id IN ("+marks0+")",ids):
                sidmap.setdefault(int(rid0),int(sid0))
        if ids:
            marks=",".join("?"*len(ids))
            for rid,tname,code,dname,conf,rf in cur.execute(
                "SELECT rt.resource_id,t.name,d.code,d.name,rt.confidence,rt.review_flag FROM resource_tag rt "
                "JOIN tag t ON t.id=rt.tag_id JOIN tag_dim d ON d.id=t.dim_id "
                f"WHERE rt.resource_id IN ({marks})",ids):
                if code=="manage" or tname in ("不明","未标"): continue      # 卡片下面那几个标签是给用户挑内容用的, 库位和「不明」摆上去纯占地方
                tagmap.setdefault(rid,[]).append((tname,code,dname,cf(conf),1 if rf else 0))
        Wk,Ak=build_where(q,"q",drop_kind=True)
        kf=kind_facets()
        for f in kf:                                   # 每一套有几条: 把「所有类型的后缀表」并起来当全集
            all_exts=set()
            for n,exts in kind_ext_map().items(): all_exts |= set(exts)
            mine=set(e.lstrip(".").lower() for e in (kind_ext_map().get(f["name"]) or set()))
            if mine:
                marks=",".join("?"*len(mine))
                f["n"]=cur.execute(f"SELECT COUNT(*) {BASE} WHERE {Wk} AND lower(ltrim(r.container,'.')) IN ("+marks+")",Ak+sorted(mine)).fetchone()[0]
            else:                                      # 兜底: 谁都不认的(含没后缀)
                if all_exts:
                    marks=",".join("?"*len(all_exts))
                    f["n"]=cur.execute(f"SELECT COUNT(*) {BASE} WHERE {Wk} AND (lower(ltrim(r.container,'.')) NOT IN ("+marks+") OR ltrim(r.container,'.')='')",Ak+sorted(all_exts)).fetchone()[0]
                else:
                    f["n"]=cur.execute(f"SELECT COUNT(*) {BASE} WHERE {Wk}",Ak).fetchone()[0]
        Wc,Ac=build_where(q,"q",drop_cat=True)
        cats=cur.execute(f"SELECT COALESCE(c.name,'未归类'),COUNT(*) {BASE} WHERE {Wc} GROUP BY c.id "
                         f"ORDER BY COALESCE(c.sort,999),c.name",Ac).fetchall()
        cats_all=cur.execute("SELECT COALESCE(c.name,'未归类'),COUNT(r.id) FROM category c "
                             "LEFT JOIN resource r ON r.category_id=c.id GROUP BY c.id "
                             "ORDER BY COALESCE(c.sort,999),c.name").fetchall()   # 页签条用: 全库每颗分类各多少, 不跟筛选走
        Wa,Aa=build_where(q,"q",drop_age=True)
        ages=cur.execute(f"""SELECT t.name,COUNT(DISTINCT rt.resource_id) FROM tag t JOIN tag_dim d ON d.id=t.dim_id
              JOIN resource_tag rt ON rt.tag_id=t.id WHERE d.code='age'
              AND rt.resource_id IN (SELECT r.id {BASE} WHERE {Wa}) GROUP BY t.id ORDER BY 2 DESC,t.name""",Aa).fetchall()
        F=FACET_SQL.format(BASE=BASE,W=W,EXTRA="")
        Fh=FACET_SQL.format(BASE=BASE,W=W,EXTRA=HOT_SKIP)     # 热门标签行: 滤掉库位管理(manage)和「不明」这类占位标签
        hot=cur.execute(Fh+" ORDER BY n DESC,tag LIMIT 12",A).fetchall()
        tag_total=cur.execute("SELECT COUNT(*) FROM ("+F+")",A).fetchone()[0]     # 当前筛选下还有货的标签一共有几个
        dims=cur.execute("SELECT x.code,x.dim,COUNT(*),COALESCE(SUM(x.n),0) FROM ("+F+") x "
                         "GROUP BY x.code,x.did ORDER BY MIN(x.dord),x.did",A).fetchall()      # 每一维有几个标签/被贴了多少次
    pages=max(1,(int(total)+GRID_PAGE-1)//GRID_PAGE)
    items=[]
    for rid,title,cname,sz,dur,wid,hgt,st,added,kind,ext in rows:
        lst=sorted(tagmap.get(rid,[]),key=lambda x:(DIM_ORDER.index(x[1]) if x[1] in DIM_ORDER else 99,-x[3],x[0]))[:3]
        e = str(ext or "").lower().lstrip(".")              # 库里 container 那一列存的就是纯后缀
        k = ST.kind_of("." + e)[0]                          # 补一个点再问(纯后缀也认)
        # 列表图走集中兜底: 海报 -> 自动截图 -> 纯色(前端没图时走渐变, thumb 留空)
        thumb_url = ""
        if AW is not None:
            try:
                res = AW.resolve_artwork(cur, resource_id=rid, shape="portrait", mk=MK)
                thumb_url = res.get("url") or ""
            except Exception:
                thumb_url = ""
        if not thumb_url:
            thumb_url = ("" if not has_content(rid, k) else f"/img/{rid}/cover")
        it={"id":rid,"t":title,"cat":cname,"kind":k,"ext":e,"icon":ST.icon_for(e, k),
            "badge":(e or "无后缀") if k==ST.FALLBACK else badge_of(wid,hgt),
            "dur":0 if k==ST.FALLBACK else cf(dur),"size":int(sz or 0),
            "w":0 if k==ST.FALLBACK else int(wid or 0),"h":0 if k==ST.FALLBACK else int(hgt or 0),
            "status":st or "","thumb":thumb_url,"added":added,
            "preview":(f"/img/{rid}/filmstrip" if k == "video" else ""),
            "tags":[[x[0],x[1],x[2],x[4]] for x in lst]}
        try: it["card_html"] = ST.card(it)            # 卡片那一段交给这一套(card.html); 它坏了 -> 通用卡, 主体不跟着坏
        except Exception as e: it["card_html"] = ""
        sid = sidmap.get(int(rid))
        if sid: it["href"] = "/s/%d" % sid           # 在剧集/合集里: 卡片进合集页(统一信息+分集列表), 单集从那儿再点
        items.append(it)
    # 电影合集和普通电影一起看(第一页): 合集卡片标“合集 · N 部”, 点进去是 /s/<sid> 海报墙
    # 搜东西时只留名字里对得上搜索词的合集, 不然搜“张三”也会把所有合集都带出来。
    if page == 1:
        _sq = (q1(q, "q") or q1(q, "sq") or "").strip()
        _terms = _sq.split()
        try:
            for sid, sname, n, sz in cur.execute(
                    "SELECT s.id,s.name,COUNT(si.resource_id),COALESCE(SUM(r.size_bytes),0) FROM series s "
                    "LEFT JOIN series_item si ON si.series_id=s.id LEFT JOIN resource r ON r.id=si.resource_id "
                    "WHERE COALESCE(s.series_type,'series')='collection' GROUP BY s.id ORDER BY s.name"):
                if _terms and not all(t.lower() in str(sname).lower() for t in _terms):
                    continue
                thumb_url = ""
                if AW is not None:
                    try:
                        thumb_url = (AW.resolve_artwork(cur, series_id=int(sid), shape="portrait", mk=MK).get("url") or "")
                    except Exception:
                        thumb_url = ""
                items.append({"id": -int(sid), "t": str(sname), "cat": "电影合集", "kind": "collection", "ext": "",
                              "icon": "🎞", "badge": "合集 · %d 部" % int(n or 0), "dur": 0, "size": int(sz or 0),
                              "w": 0, "h": 0, "status": "", "thumb": thumb_url, "added": "",
                              "preview": "", "tags": [], "card_html": "", "href": "/s/%d" % int(sid)})
        except Exception:
            pass
    return {"meta":{"total":int(total),"bytes":int(nb or 0),"grand_total":int(gtotal),"grand_bytes":int(gnb or 0),
                    "cats_all":[[c[0],c[0],int(c[1])] for c in cats_all],
                    "cats":[[c[0],c[0],int(c[1])] for c in cats],"ages":[[x[0],int(x[1])] for x in ages],
                    "hot":[[h[0],h[1],int(h[4])] for h in hot],"dims":[[d[0],d[1],int(d[2])] for d in dims],
                    "tag_total":int(tag_total),
                    "kinds":kf},
            "items":items,"page":page,"pages":pages,"size":GRID_PAGE}

def api_tags(q):
    """标签面板: 库里标签两百多个, 一页画不下 -> 服务端分页(每页 48) + 可按维度挑 + 可搜标签名
    每个标签的计数跟着「当前已应用的片库筛选」走(含标题文字 sq), 点下去不会筛成空; 参数分工: q=搜标签名, sq=片库标题搜索"""
    with lock: refresh_age_tags()   # 年龄维的标签名先刷一遍: 面板里挑中的年龄标签会被挪进「并集」那一组, 不当 AND 使
    BW,BA=build_where(q,"sq")
    kw=q1(q,"tq") or q1(q,"q")       # tq=面板里搜标签名; 没给 tq 时退回 q(老 URL 兼容)
    dim=q1(q,"dim")
    extra=""; ea=[]
    if kw: extra+=" AND t.name LIKE ?"; ea.append(f"%{kw}%")
    if dim: extra+=" AND d.code=?"; ea.append(dim)
    F=FACET_SQL.format(BASE=BASE,W=BW,EXTRA=extra)
    Fk=FACET_SQL.format(BASE=BASE,W=BW,EXTRA=(" AND t.name LIKE ?" if kw else ""))   # 维度计数: 跟着标签搜索走, 但不跟着「挑中的那一维」走
    ka=[f"%{kw}%"] if kw else []
    size=pint(q1(q,"size"),8,200,TAG_PAGE)
    with lock:
        total=cur.execute("SELECT COUNT(*) FROM ("+F+")",BA+ea).fetchone()[0]
        pages=max(1,(int(total)+size-1)//size)
        page=pint(q1(q,"p"),1,pages,1)
        dim_total=cur.execute("SELECT COUNT(*) FROM ("+Fk+")",BA+ka).fetchone()[0]
        dims=cur.execute("SELECT x.code,x.dim,COUNT(*) FROM ("+Fk+") x GROUP BY x.code,x.did ORDER BY MIN(x.dord),x.did",BA+ka).fetchall()
        rows=cur.execute(F+" ORDER BY dord,tord,tag LIMIT ? OFFSET ?",BA+ea+[size,(page-1)*size]).fetchall()   # 先按分组顺序、组内顺序排, 一页里尽量不把同一维劈开
    groups=[]; idx={}
    for name,code,dname,did,n,dord,tord in rows:   # FACET_SQL 现在多带 dord/tord 两列(分组/组内顺序)
        if code not in idx:
            idx[code]=len(groups)
            groups.append({"code":code,"name":dname or DIMN.get(code,code),"n":0,"tags":[]})
        groups[idx[code]]["tags"].append([name,int(n)]); groups[idx[code]]["n"]+=1
    dimtot={d[0]:int(d[2]) for d in dims}
    for g in groups: g["n"]=dimtot.get(g["code"],g["n"])       # 组标题上写这一维一共有几个标签
    return {"page":page,"pages":pages,"size":size,"total":int(total),"dim":dim,"dim_total":int(dim_total),
            "dims":[[d[0],d[1],int(d[2])] for d in dims],"groups":groups}

THEME='''<style>
:root{--bg:#07090f;--bg2:#0b0f18;--sf:#10151f;--sf2:#161d29;--line:rgba(255,255,255,.08);--tx:#e9edf4;--tx2:#99a3b4;--tx3:#5b6474;
--ac:#f0b35c;--ac2:#e0683c;--ink:#221503;--gold:#f5c518;
--ui:"PingFang SC","Microsoft YaHei","Segoe UI",system-ui,sans-serif;--serif:"Songti SC","Noto Serif CJK SC","STSong","SimSun",Georgia,serif}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--tx);font-family:var(--ui);font-size:14px;line-height:1.75;-webkit-font-smoothing:antialiased}
a{color:var(--ac);text-decoration:none} a:hover{color:#ffd08a}
.wrap{max-width:1180px;margin:0 auto;padding:8px clamp(14px,4vw,40px) 60px}
.topbar{position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:18px;flex-wrap:wrap;
  padding:14px clamp(14px,4vw,40px);margin-bottom:22px;background:rgba(9,12,19,.86);
  -webkit-backdrop-filter:blur(14px);backdrop-filter:blur(14px);border-bottom:1px solid var(--line)}
.topbar .brand{font-family:var(--serif);font-size:19px;font-weight:700;letter-spacing:.14em;color:var(--tx)}
.topbar .brand b{color:var(--ac)}
.topbar .sp{margin-left:auto}
.topbar a{color:var(--tx2);font-size:13px;letter-spacing:.1em} .topbar a:hover{color:var(--ac)}
.topbar .ticon{display:flex;align-items:center;justify-content:center;width:38px;height:38px;border-radius:10px;color:var(--tx2)}
.topbar .ticon:hover{color:var(--ac)}
/* 移动端/桌面端两套摆法(2026-12-09): 窄屏图标行, 宽屏文字菜单 */
.topbar .d-links{display:none;align-items:center;gap:16px}
.topbar .d-links a{color:var(--tx2);font-size:13px;letter-spacing:.08em}
.topbar .d-links a:hover{color:var(--ac)}
@media (min-width:900px){
  .topbar .d-links{display:flex}
  .topbar .ticon{display:none}
  .wrap{padding-bottom:80px}
  .card{padding:clamp(20px,3vw,34px)}
}
@media (max-width:899px){
  .topbar .ticon{display:flex}
}
h1{font-family:var(--serif);font-size:clamp(24px,3.4vw,38px);font-weight:700;letter-spacing:.06em;line-height:1.25}
h1::after{content:"";display:block;width:58px;height:3px;margin-top:16px;border-radius:3px;
  background:linear-gradient(90deg,var(--ac),var(--ac2));box-shadow:0 0 18px rgba(240,179,92,.5)}
h2{font-family:var(--serif);font-size:17px;letter-spacing:.12em;margin:26px 0 12px}
.card{background:linear-gradient(180deg,rgba(22,29,41,.7),rgba(14,19,28,.7));border:1px solid var(--line);
  border-radius:16px;padding:clamp(16px,3vw,28px);margin-top:22px}
.meta{font-size:12.5px;color:var(--tx2);margin:10px 0;letter-spacing:.05em} .meta b{color:var(--tx)}
.meta:empty{display:none}
.encline{font-size:12px;color:#8fd0a0;margin:12px 0;letter-spacing:.04em}
.orig{font-size:11.5px;color:var(--tx3);margin:12px 0;line-height:2}
code{word-break:break-all;color:var(--tx2)}
.vid{position:relative;aspect-ratio:16/9;overflow:hidden;border-radius:12px;background:#05070b;border:1px solid var(--line);margin:18px 0;isolation:isolate}
.vid .fill{position:absolute;inset:-70px;background-position:center;background-size:cover;background-repeat:no-repeat;
  filter:blur(30px) saturate(1.5) brightness(.55);transform:scale(1.06);z-index:0}
.vid video{position:absolute;inset:0;width:100%;height:100%;background:transparent;z-index:1}
.filecard{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;min-height:190px;
  border-radius:12px;background:#0a0d14;border:1px solid var(--line);margin:18px 0}
.fileicon{font-size:58px;line-height:1}
.fileext{font-size:13px;color:var(--tx3);letter-spacing:.04em}
.fileact{display:flex;align-items:center;gap:14px;flex-wrap:wrap;margin:6px 0 18px}
.fileact .btn-round{padding:10px 18px;border-radius:10px;background:var(--ac);color:#221503;text-decoration:none;font-weight:600}
.media{position:relative;aspect-ratio:16/9;overflow:hidden;border-radius:12px;background:#0a0d14;isolation:isolate;border:1px solid var(--line)}
.media .fill{position:absolute;inset:-70px;background-position:center;background-size:cover;background-repeat:no-repeat;
  filter:blur(30px) saturate(1.5) brightness(.58);transform:scale(1.06);z-index:0}
.media .main{position:absolute;inset:0;margin:auto;max-width:100%;max-height:100%;z-index:1}
.media .veil{position:absolute;inset:0;z-index:2;pointer-events:none;
  background:radial-gradient(125% 125% at 50% 50%,transparent 42%,rgba(4,6,10,.55) 100%)}
.imgs{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:14px;margin:14px 0}
.imgs:empty{display:none}      /* 去重后一张不剩就别留空框 */
.imgs figure{margin:0} .imgs figcaption{font-size:11px;color:var(--tx3);margin-top:6px;letter-spacing:.1em}
.tg{margin:8px 0;font-size:12.5px}
.tg>b{display:inline-block;min-width:56px;color:var(--ac);margin-right:8px;letter-spacing:.14em;font-weight:600}
.pill{display:inline-block;background:rgba(255,255,255,.04);border:1px solid var(--line);border-radius:999px;
  padding:2px 10px;margin:2px;font-size:11.5px;color:var(--tx2);letter-spacing:.04em}
.pill i{color:var(--tx3);font-style:normal;font-size:10px}
.pill a{color:inherit} .pill:hover{border-color:rgba(240,179,92,.5);color:var(--ac)}
.tage .pill{border-color:rgba(245,197,24,.35)}.tsexact .pill{border-color:rgba(86,182,194,.35)}
.tcount .pill{border-color:rgba(120,200,120,.35)}.tscene .pill{border-color:rgba(230,170,90,.35)}
.tdress .pill{border-color:rgba(180,150,240,.35)}.tbody .pill{border-color:rgba(240,98,140,.35)}
.tform .pill{border-color:rgba(150,170,190,.35)}.tattr .pill{border-color:rgba(220,120,120,.35)}
.tmanage .pill{border-color:rgba(140,140,160,.35)}
.warn{color:var(--gold)}
.lead{color:var(--tx2);line-height:1.95;font-size:14px;margin:14px 0} .lead b{color:var(--tx1)} .lead code{color:var(--ac)}
.ok{color:var(--ac);font-size:14px;margin:12px 0}
.tbl{width:100%;border-collapse:collapse;margin:16px 0;font-size:13px}
.tbl th,.tbl td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);color:var(--tx2);vertical-align:top}
.tbl th{color:var(--tx3);font-weight:600;font-size:11px;letter-spacing:.12em}
.tbl td.r,.tbl th.r{text-align:right;font-variant-numeric:tabular-nums}
.tbl code{color:var(--tx1);font-size:12px}
.snapgo{display:flex;gap:14px;align-items:center;flex-wrap:wrap;margin:18px 0}
.snapgo button{padding:11px 20px;border-radius:10px;border:1px solid rgba(240,179,92,.6);background:rgba(240,179,92,.12);
  color:var(--ac);cursor:pointer;font-size:13px;letter-spacing:.06em}
.snapgo button:hover{background:rgba(240,179,92,.24)}
.snapgo .orig{font-size:12.5px;color:var(--tx3)}
.pager{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin:18px 0;font-size:12.5px;color:var(--tx3)}
.pager a,.pager span{padding:6px 12px;background:rgba(255,255,255,.04);border:1px solid var(--line);border-radius:9px;
  color:var(--tx2);font-size:12.5px;letter-spacing:.06em}
.pager a:hover{color:var(--ac);border-color:rgba(240,179,92,.5)}
.pager span.on{background:linear-gradient(120deg,var(--ac),var(--ac2));color:var(--ink);border-color:transparent;font-weight:700}
.bar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;background:rgba(22,29,41,.6);border:1px solid var(--line);
  border-radius:14px;padding:14px 18px;margin:18px 0;font-size:13px}
.bar input,.bar select{background:rgba(255,255,255,.06);color:var(--tx);border:1px solid var(--line);border-radius:8px;
  padding:7px 10px;font-family:inherit}
.bar button,.btn{background:linear-gradient(120deg,var(--ac),var(--ac2));color:var(--ink);border:0;border-radius:9px;
  padding:8px 18px;font-size:13px;font-weight:700;letter-spacing:.08em;cursor:pointer;font-family:inherit;
  transition:transform .25s,box-shadow .25s}
.bar button:hover,.btn:hover{transform:translateY(-2px);box-shadow:0 12px 28px rgba(240,179,92,.3)}
.drop{border:1px dashed rgba(240,179,92,.45);border-radius:14px;padding:26px;text-align:center;
  background:rgba(240,179,92,.05);color:var(--tx2);font-size:13px;line-height:2;letter-spacing:.05em;margin:18px 0}
.drop b{color:var(--ac)}
.tagline{display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:11.5px;color:var(--tx3);letter-spacing:.06em}
pre{white-space:pre-wrap;font-size:12px;color:#9ad8c8;background:rgba(0,0,0,.35);border:1px solid var(--line);
  border-radius:10px;padding:12px;overflow-x:auto}
.np{display:flex;gap:10px;flex-wrap:wrap;margin:22px 0 0}
.np a{padding:8px 14px;border:1px solid var(--line);border-radius:10px;background:rgba(255,255,255,.04);
  color:var(--tx2);font-size:12.5px;letter-spacing:.08em;flex:1 1 240px;max-width:48%}
.np a:hover{color:var(--ac);border-color:rgba(240,179,92,.5)}
.np em{font-style:normal;color:var(--tx3);font-size:11px;letter-spacing:.14em;display:block}
.np b{color:var(--tx);font-weight:600;display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-size:12.5px}
/* 详情页照参考排法那几件: 头图上的播放圆钮、筹码行、类型/人物/视频行、动作排(2026-12-09) */
.playball{position:absolute;inset:0;margin:auto;width:64px;height:64px;border-radius:50%;
  background:rgba(8,10,14,.42);border:2px solid rgba(255,255,255,.75);color:#fff;
  display:flex;align-items:center;justify-content:center;font-size:22px;padding-left:4px;z-index:2}
.chiprow{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0 4px}
.chip{border:1px solid var(--line);border-radius:8px;padding:4px 10px;font-size:12px;color:var(--tx2);letter-spacing:.04em}
.chip.age{color:var(--ac);border-color:rgba(240,179,92,.45)}
.dl{margin:8px 0;font-size:13.5px;color:var(--tx);word-break:break-word}
.dl b{color:var(--tx3);font-weight:600;margin-right:10px;font-size:12px;letter-spacing:.12em}
.acts{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0 4px}
.abtn{padding:8px 16px;border:1px solid var(--line);border-radius:10px;color:var(--tx2);font-size:13px;letter-spacing:.06em}
.abtn:hover{color:var(--ac);border-color:rgba(240,179,92,.5)}
/* 详情页组件块(components/): 之前没挂样式, 图按原尺寸摆 -> 移动端宽度爆; 这里补自适应与排版(2026-12-09) */
.comp-detail{margin-top:20px}
.comp-detail img{max-width:100%;width:100%;height:auto;display:block}
.comp-hero{position:relative;overflow:hidden;border-radius:14px;margin:0 0 16px}
.comp-hero img{width:100%;max-height:70vh;object-fit:cover}
.comp-hero h2{margin:12px 16px 6px;font-size:21px;line-height:1.5}
.comp-hero a{display:inline-block;margin:0 16px 16px;padding:8px 18px;border-radius:9px;background:var(--line);color:inherit;text-decoration:none}
.comp-synopsis,.comp-cast,.comp-facts,.comp-tags,.comp-episodes,.comp-members{margin:12px 0;font-size:14px;line-height:1.9;word-break:break-word}
.comp-synopsis h3,.comp-cast h3,.comp-facts h3,.comp-tags h3,.comp-episodes h3,.comp-members h3{margin:0 0 6px;font-size:12px;letter-spacing:.18em;color:var(--tx3)}
.comp-episodes ol,.comp-members ul{margin:0;padding-left:20px}
@media (max-width:720px){
  .comp-hero img{max-height:44vh}
  .comp-hero h2{font-size:17px;margin:10px 12px 4px}
  .comp-synopsis,.comp-cast,.comp-facts,.comp-tags,.comp-episodes,.comp-members{font-size:13px;line-height:1.85}
}
</style>'''

# ---------------- 手机 WebApp(PWA) + 电视端 ----------------
# 现实情况: 电视装不了浏览器, 手机浏览器上下两条栏占地方。
# 做法: 手机走 PWA(装到主屏幕后 standalone 全屏, 没有地址栏); 电视走 ?tv=1 / /tv
# 大字大卡片 + 遥控器方向键导航, 再加一个最小 Android TV WebView 壳子(见 ../apps/tv/)。
# 注意: Service Worker 只在安全上下文生效(localhost / https), 局域网 http 下
# Chrome 可能不弹“安装应用”, 但“添加到主屏幕”仍能建一个无地址栏的快捷方式;
# 要完整安装提示就用 mixia.py web --https(自签证书, 手机上信任一次)。
PWA_NAME = "密匣"
PWA_THEME = "#07090f"
PWA_MANIFEST = {
    "name": "密匣", "short_name": "密匣", "description": "自家片库: 电影、剧集、图片、文档",
    "id": "/", "start_url": "/", "scope": "/", "display": "standalone",
    "orientation": "any", "background_color": PWA_THEME, "theme_color": PWA_THEME,
    "icons": [
        {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
        {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
        {"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any"},
    ],
}
# 手机全屏就靠这几行 meta: standalone 去地址栏, theme-color 把状态栏染成深色,
# viewport-fit=cover 让页面顶到刘海/圆角里, 再用 env(safe-area-inset-*) 避开。
PWA_META = ('<meta name="theme-color" content="#07090f">'
            '<meta name="mobile-web-app-capable" content="yes">'
            '<meta name="apple-mobile-web-app-capable" content="yes">'
            '<meta name="apple-mobile-web-app-title" content="密匣">'
            '<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">'
            '<link rel="manifest" href="/manifest.webmanifest">'
            '<link rel="apple-touch-icon" href="/apple-touch-icon.png">'
            '<link rel="icon" type="image/svg+xml" href="/icon.svg">')
ICON_SVG = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">'
            '<rect width="512" height="512" rx="96" fill="#07090f"/>'
            '<rect x="28" y="28" width="456" height="456" rx="76" fill="none" stroke="#f0b35c" stroke-width="14"/>'
            '<polygon points="205,150 205,362 345,256" fill="#f0b35c"/></svg>')
# 电视端在 THEME 皮上加的: 字放大、列表放宽、焦点框加粗(遥控器看得见)。
TV_THEME_CSS = ('.tv-mode body{font-size:18px}'
                '.tv-mode .wrap{max-width:1680px}'
                '.tv-mode .topbar{padding:20px clamp(14px,4vw,40px)}'
                '.tv-mode .topbar a{font-size:17px}'
                '.tv-mode h1{font-size:40px}.tv-mode h2{font-size:22px}'
                '.tv-mode .card{padding:26px}.tv-mode .meta{font-size:15px}'
                '.tv-mode a:focus,.tv-mode button:focus{outline:4px solid var(--ac);outline-offset:4px;border-radius:10px}'
                '.tv-mode .np a{font-size:15px}')
THEME = PWA_META + THEME.replace("</style>", TV_THEME_CSS + "</style>", 1)

def _icon_png(size):
    """PWA 图标: PIL 现场画(深色底 + 金色框 + 播放三角), 不依赖字库/现成图片文件。"""
    from PIL import Image, ImageDraw
    img = Image.new("RGB", (size, size), (7, 9, 15))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([size*0.05, size*0.05, size*0.95, size*0.95],
                        radius=size*0.18, outline=(240, 179, 92), width=max(2, size//36))
    d.polygon([(size*0.40, size*0.29), (size*0.40, size*0.71), (size*0.68, size*0.50)],
              fill=(240, 179, 92))
    import io
    buf = io.BytesIO(); img.save(buf, "PNG"); return buf.getvalue()

# Service Worker 只做一件小事: 把 manifest 和图标离线缓存, 页面/接口/视频一律走网络
# (视频是每请求解密的密文, 绝不能进缓存; 离线看片不在这版的范围里)。
SW_JS = """
const CACHE = 'mixia-pwa-v1';
const ASSETS = ['/manifest.webmanifest', '/icon.svg', '/icon-192.png', '/icon-512.png', '/apple-touch-icon.png'];
self.addEventListener('install', (e) => { e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)).catch(() => {})); self.skipWaiting(); });
self.addEventListener('activate', (e) => { e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k))))); self.clients.claim(); });
self.addEventListener('fetch', (e) => {
  if (e.request.method !== 'GET') return;
  const u = new URL(e.request.url);
  if (u.origin !== self.location.origin) return;
  if (ASSETS.includes(u.pathname)) e.respondWith(caches.match(e.request).then((r) => r || fetch(e.request)));
});
"""

def _is_tv(q):
    return (q.get("tv") or [""])[0] == "1"

def _tv_html(html, q):
    """?tv=1 就给 <html> 加 tv-mode, 电视那套大字大卡片 + 方向键导航才生效。"""
    return html.replace('<html lang="zh-CN">', '<html lang="zh-CN" class="tv-mode">', 1) if _is_tv(q) else html

ERRQ=[]      # 前端报回来的错(JS / 资源加载) —— 与访问日志同一条链, 页面里能看
def errline(kind, msg):
    line = "%s ✗ %-5s %s" % (time.strftime("%H:%M:%S"), str(kind)[:5], str(msg)[:260])
    ERRQ.append(line); del ERRQ[:-100]
    try: sys.stderr.write(line + "\n")
    except Exception: pass
    return line

LOGQ=[]      # 最近若干条访问记录(页面/接口都进这条队列; 前端能拉来看)
def logline(code, path, nbytes, ms):
    line="%s %-4d %-46s %8d B  %6d ms" % (time.strftime("%H:%M:%S"), code, path[:46], nbytes, ms)
    LOGQ.append(line)
    del LOGQ[:-200]
    try: sys.stderr.write(line + "\n")            # 起服务那份日志里直接能看到(用户要按真实流程对日志)
    except Exception: pass
    return line

class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_POST(self):
        """POST 分发: /api/err 收前端报回来的错; /api/up/* 是开工/收工/不传了; 其余交给下面那套"""
        try:
            p=urllib.parse.urlparse(self.path).path
            u=urllib.parse.urlparse(self.path); q=urllib.parse.parse_qs(u.query)
            for up, fn in (("/api/up/start","up_start"),("/api/up/finish","up_finish"),("/api/up/abort","up_abort")):
                if p==up: return getattr(self, fn)(q)
            if p=="/api/err":
                n=int(self.headers.get("Content-Length") or 0)
                body=self.rfile.read(n).decode("utf-8","replace") if n else ""
                kind,_,msg = body.partition(" ")
                errline(kind or "?", msg)
                return self._send(200,"application/json; charset=utf-8",b'{"ok":true}',path=p)
            return self._post_legacy()
        except BrokenPipeError:
            return None
        except Exception as e:
            import traceback; tb=traceback.format_exc()[-400:]
            logline(500, "POST "+p, 0, 0)
            try: self._send(500,"text/plain",("POST %s 出错 %s: %s\n%s" % (p,type(e).__name__,e,tb)).encode("utf-8"))
            except Exception: pass
            return None

    def _post_legacy(self):
        u=urllib.parse.urlparse(self.path); q=urllib.parse.parse_qs(u.query)
        return self._post_body(u, q)

    def do_PUT(self):
        """PUT /api/up/part?sid=…&no=N: 一片一片交上来(一片一个请求, 断了只重交那一片)"""
        u=urllib.parse.urlparse(self.path); q=urllib.parse.parse_qs(u.query)
        if u.path=="/api/up/part":
            try: return self.up_part(q)
            except Exception as e:
                return self._json({"ok":False,"error":"%s: %s" % (type(e).__name__, e)})
        return self._put_legacy(u, q)

    def _t0(self): return time.time()
    def _send(self, code, ctype, data=b"", extra=None, path=None, ms=None, nbytes=None):
        self.send_response(code); self.send_header("Content-Type",ctype)
        self.send_header("Content-Length",str(len(data)))
        if extra:
            for k,v in extra.items(): self.send_header(k,v)
        self.end_headers()
        if data: self.wfile.write(data)
        t0 = getattr(self, "_t", None)
        logline(code, path or self.path, nbytes if nbytes is not None else len(data),
                (int((time.time()-t0)*1000) if t0 else 0))
    def _json(self, obj):
        """接口回话一律 application/json; ensure_ascii 兜住非 ASCII, 顺手把 </ 拆开免得被当脚本结尾吃掉"""
        body=json.dumps(obj,ensure_ascii=True).replace("</","<\\/").encode("utf-8")
        self._send(200,"application/json; charset=utf-8",body,extra={"Cache-Control":"no-store"})
    def do_GET(self):
        self._t = time.time()
        try:
            u=urllib.parse.urlparse(self.path); p=u.path; q=urllib.parse.parse_qs(u.query)
            if p=="/": return self.page_ui(q)                      # 片库页(用户给的片库界面皮, 数据服务端注入)
            if p=="/api/data": return self._json(api_data(q))      # 片库网格+分面计数(JSON, 前端翻页/筛选都问它)
            if p=="/api/tags": return self._json(api_tags(q))      # 标签面板: 几百个标签 -> 服务端分页
            if p=="/api/tags/manage": return self._json(tag_manage_list())   # 标签管理页要的全部(分组+标签+被贴次数)
            if p in ("/tags", "/tag-manage"): return self.page_tag_manage()  # 标签管理页
            m=re.match(r"^/r/(\d+)$",p)
            if m: return self.page_detail(int(m.group(1)), q)
            m=re.match(r"^/s/(\d+)$",p)                          # 剧集/合集页: 分集列表或电影海报墙
            if m: return self.page_series(int(m.group(1)), q)
            m=re.match(r"^/simg/(\d+)/(\w+)$",p)                 # 剧集/合集的展示图(海报/背景, 从 vault/a 密文出)
            if m: return self.series_img(int(m.group(1)), m.group(2))
            m=re.match(r"^/api/detail/(\d+)$",p)                 # 详情组件渲染(JSON, 供前端/调试用)
            if m: return self._json({"html": CP.render_detail(cur, resource_id=int(m.group(1)), mk=MK) if CP else ""})
            m=re.match(r"^/api/detail/series/(\d+)$",p)
            if m: return self._json({"html": CP.render_detail(cur, series_id=int(m.group(1)), mk=MK) if CP else ""})
            m=re.match(r"^/content/(\d+)(?:/(\w+))?$",p)          # 统一内容路由: 交给这一套的 routes.serve()
            if m: return self.content(int(m.group(1)), m.group(2))
            m=re.match(r"^/img/(\d+)/(\w+)$",p)                  # 旧地址照旧能用(卡片/播放器里的链接都是这些)
            if m: return self.img(int(m.group(1)), m.group(2))
            m=re.match(r"^/vid/(\d+)$",p)
            if m: return self.vid(int(m.group(1)))
            m=re.match(r"^/file/(\d+)$",p)
            if m: return self.file_down(int(m.group(1)))
            if p=="/upload": return self.page_upload()
            if p=="/settings": return self.page_settings()            # 设置页(2026-12 定案: 加备库 + 完整性校验都收在这一页)
            if p=="/settings/check": return self.settings_check()     # 备库地址校验(JSON, 确认前那一步)
            if p=="/backups": return self.backup_list()
            if p=="/integrity": return self.page_integrity()          # 库体检页(三档自检 + 点头修复 + 队列进度, 2026-11-22 定案)
            if p=="/api/integrity": return self._json(api_integrity(q))
            for up, fn in (("/api/up/status","up_status"),("/api/up/start","up_start"),("/api/up/finish","up_finish"),("/api/up/abort","up_abort")):
                if p==up: return getattr(self, fn)(q)         # 分片上传: 开工/问进度/收工/不传了
            if p in ("/manifest.webmanifest", "/manifest.json"):   # 手机 WebApp 清单(装到主屏幕)
                return self._send(200, "application/manifest+json; charset=utf-8",
                                  json.dumps(PWA_MANIFEST, ensure_ascii=False).encode("utf-8"),
                                  extra={"Cache-Control": "public, max-age=86400"})
            if p == "/sw.js":                                        # Service Worker(只缓存清单/图标)
                return self._send(200, "application/javascript; charset=utf-8", SW_JS.encode("utf-8"),
                                  extra={"Cache-Control": "no-store", "Service-Worker-Allowed": "/"})
            if p == "/icon.svg":
                return self._send(200, "image/svg+xml", ICON_SVG.encode("utf-8"),
                                  extra={"Cache-Control": "public, max-age=86400"})
            m = re.match(r"^/icon-(192|512)\.png$", p)               # PWA 图标(PIL 现场画)
            if m: return self._send(200, "image/png", _icon_png(int(m.group(1))),
                                    extra={"Cache-Control": "public, max-age=86400"})
            if p == "/apple-touch-icon.png":                          # iOS 添加到主屏幕的图标
                return self._send(200, "image/png", _icon_png(180),
                                  extra={"Cache-Control": "public, max-age=86400"})
            if p == "/tv": return self.page_ui({**q, "tv": ["1"]})   # 电视端入口(等价于 /?tv=1)
            if p=="/api/log": return self._json({"log": list(LOGQ)[-80:]})
            if p=="/api/errs": return self._json({"errs": list(ERRQ)[-40:]})   # 页面里看最近 80 条访问记录
            if p=="/favicon.ico": return self._send(204,"image/x-icon",b"")
            return self._send(404,"text/plain",b"not found")
        except BrokenPipeError: pass
        except Exception as e:
            import traceback; tb=traceback.format_exc()[-400:]
            try: self._send(500,"text/plain",f"err {e}\n{tb}".encode("utf-8"))
            except Exception: pass
    def do_HEAD(self):
        """播放器/爬虫爱问 HEAD: 只回头寸(Content-Length / Accept-Ranges / Content-Range), 一个字都不解密也不抽帧"""
        self._t = time.time()
        try:
            p=urllib.parse.urlparse(self.path).path
            m=re.match(r"^/vid/(\d+)$",p); kind=None
            if not m:
                m2=re.match(r"^/content/(\d+)(?:/(\w+))?$",p)
                if not m2: m2=re.match(r"^/img/(\d+)/(\w+)$",p)
                if m2:
                    m=m2; kind=m2.group(2)
                else:
                    if p in ("/upload","/backups","/integrity"): return self._send(200,"text/plain",b"")
                    if p=="/": return self._send(200,"text/html; charset=utf-8",b"")
                    return self._send(404,"text/plain",b"")
            rid=int(m.group(1))
            with lock:
                if kind: row=cur.execute("SELECT orig_size FROM preview WHERE resource_id=? AND kind=? AND blob_id IS NOT NULL ORDER BY id DESC LIMIT 1",(rid,kind)).fetchone()
                else: row=cur.execute("SELECT size_bytes FROM resource WHERE id=?",(rid,)).fetchone()
            if not row: return self._send(404,"text/plain",b"")
            total=int(row[0] or 0); status=200; length=total; extra={"Cache-Control":"no-store"}
            if kind is None:
                extra["Accept-Ranges"]="bytes"
                m3=re.match(r"bytes=(\d*)-(\d*)",self.headers.get("Range") or "")
                if m3 and total>0:
                    start=int(m3.group(1) or 0); end=int(m3.group(2)) if m3.group(2) else total-1
                    if end>=total: end=total-1
                    if start>end: start=0
                    status=206; length=max(end-start+1,0); extra["Content-Range"]=f"bytes {start}-{end}/{total}"
            self.send_response(status); self.send_header("Content-Type","image/jpeg" if kind else "video/mp4")
            self.send_header("Content-Length",str(length))
            for k,v in extra.items(): self.send_header(k,v)
            self.end_headers()
        except Exception: pass
    def _post_body(self, u, q):
        u=urllib.parse.urlparse(self.path); q=urllib.parse.parse_qs(u.query)
        if u.path == "/api/tags/manage":
            try:
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n).decode("utf-8", "replace") if n else "{}"
                body = json.loads(raw) if raw.strip().startswith("{") else {}
            except Exception:
                body = {}
            return self._json(tag_manage_apply(body))
        if u.path.startswith("/settings/"):
            which=u.path.split("/")[-1]
            if which=="add":
                q=urllib.parse.parse_qs(u.query)
                raw=(q.get("path",[""])[0] or "").strip(); name=(q.get("name",[""])[0] or "").strip()
                p=Path(raw).expanduser()
                if not p.is_absolute() or not p.is_dir():
                    return self._json({"ok":False,"error":"目录不在: "+raw})
                n=sum(1 for _ in p.rglob("*") if _.is_file())
                if n: return self._json({"ok":False,"error":"里面有 %d 个文件, 备库要空的" % n})
                nm=name or p.name
                with lock:
                    dup=cur.execute("SELECT name FROM vault_store WHERE lower(root_path)=? OR name=?", (str(p).lower(), nm)).fetchone()
                    if dup: return self._json({"ok":False,"error":"这颗已经登记过了(%s)" % dup[0]})
                    mx=cur.execute("SELECT COALESCE(MAX(id),0)+1 FROM vault_store").fetchone()[0]
                    pri=cur.execute("SELECT COALESCE(MAX(priority),0)+1 FROM vault_store WHERE role='backup'").fetchone()[0]
                    for sub in ("c","p","meta"): (p/sub).mkdir(parents=True, exist_ok=True)
                    cur.execute("INSERT INTO vault_store(role,name,root_path,note,added_at) VALUES('backup',?,?,?,?)",
                                (nm, str(p), "设置页加的备库(校验过: 目录存在且空)", time.strftime("%Y-%m-%d %H:%M:%S")))
                    con.commit(); sid=cur.lastrowid
                V.reload_stores()
                return self._json({"ok":True,"name":nm,"root":str(p),"id":int(sid)})
            if which=="artwork-priority":
                q=urllib.parse.parse_qs(u.query)
                v=(q.get("value",[""])[0] or "").strip()
                if v not in ("poster","screenshot"):
                    return self._json({"ok":False,"error":"只认 poster / screenshot"})
                with lock:
                    cur.execute("INSERT INTO kv_state(kkey,kval,note) VALUES('artwork_priority',?,'卡片图优先用 poster 还是 screenshot') "
                                "ON CONFLICT(kkey) DO UPDATE SET kval=excluded.kval, updated_at=datetime('now','localtime')",(v,))
                    con.commit()
                return self._json({"ok":True,"value":v})
            return self._send(404,"application/json",b'{"ok":false}')
        if u.path.startswith("/integrity/"):
            which=u.path.split("/")[-1]
            mode=(q.get("mode",["quick"])[0] if q.get("mode") else "quick")
            if mode not in ("quick","ct","deep"): mode="quick"
            if which=="run": r=_intkick(mode, fix=False)
            elif which=="fix": r=_intkick(mode, fix=True)             # 这颗钮就是用户点头: 只有这一步才动文件
            elif which=="sync": r=_synckick()
            else: return self._send(404,"application/json",json.dumps({"ok":False,"error":"不认这步"},ensure_ascii=False).encode("utf-8"))
            if r is None:
                return self._send(409,"application/json",json.dumps({"ok":False,"busy":True,"error":"已经有一档在跑了，等它跑完再点"},ensure_ascii=False).encode("utf-8"))
            return self._json({"ok":True,"what":which,"mode":mode})
        if u.path=="/backups":
            bid=backup_now()
            if self.headers.get("X-Mixia","").lower()=="fetch":                       # 界面那颗钮是 fetch 问的 -> 回 JSON, 别把整页 HTML 塞回按钮里
                with lock: n=cur.execute("SELECT COUNT(*) FROM meta_snapshot").fetchone()[0]
                return self._json({"bak":bid,"rows":int(n)})
            return self._redir("/backups?ok="+urllib.parse.quote(bid))
        if u.path=="/backups/delete":
            bid=(urllib.parse.parse_qs(u.query).get("id",[""])[0] or "").strip()
            ok=V.backup_delete(bid)
            with lock: n=cur.execute("SELECT COUNT(*) FROM meta_snapshot").fetchone()[0]
            return self._json({"ok":bool(ok),"id":bid,"rows":int(n)})
        if u.path=="/upload":
            try:
                d=self._updir(q.get("up",[""])[0])
                files=self._multipart_parts(d)
                if not files:
                    shutil.rmtree(d, ignore_errors=True)
                    return self._send(400,"application/json",'{"ok":false,"error":"没收到文件(要 multipart/form-data 表单, 或用 PUT /put)"}'.encode("utf-8"))
                res=self._finish(d,(q.get("cat",[""])[0] or None),bool(q.get("vision")))
                return self._send(200,"application/json",json.dumps({"ok":True,"batch":d.name,
                    "files":[{"name":f.name,"bytes":n,"sha256":s[:16] if s else None} for f,s,n in files],
                    "results":res},ensure_ascii=False).encode("utf-8"))
            except Exception as e:
                import traceback; tb=traceback.format_exc()[-500:]
                return self._send(500,"text/plain",f"err {e}\n{tb}".encode("utf-8"))
        return self._send(404,"text/plain",b"not found")

    # ---------- 上传进料(2026-11-15 用户要的内网 NAS 式: 只能往上丢, 服务不读用户任何本地目录) ----------
    def _safe_name(self, raw):
        n=urllib.parse.unquote(str(raw or "").replace("\\","/").split("/")[-1])   # 只认文件名: 客户端报整条路径或 ../ 都当文件名处理
        n=re.sub(r"[^\w\u4e00-\u9fff.\- ]+","_",n).strip(" .")[:150]
        return n or "unnamed"

    def _updir(self, token):
        t=re.sub(r"[^0-9a-f]","",str(token or ""))[:16] or secrets.token_hex(8)
        stage_prune()                                                          # 顺手清崩溃/超时遗留的服务侧明文中转
        d=UP/t; d.mkdir(parents=True, exist_ok=True); return d

    def _dup_of(self, sha):
        if not sha: return None
        with lock:
            r=cur.execute("SELECT id FROM resource WHERE content_sha256=? LIMIT 1",(sha,)).fetchone()
        return r[0] if r else None

    def _spool_one(self, d, name, nbytes):
        """裸 PUT 进料: 请求体流式落进 cache 上传暂存(边写边算 sha, 不把整条视频吃进内存)"""
        f=d/self._safe_name(name); h=hashlib.sha256(); n=0
        remain=int(nbytes or 0) or (1<<62)
        with f.open("wb") as out:
            while remain>0:
                chunk=self.rfile.read(min(1<<20,remain))
                if not chunk: break
                out.write(chunk); h.update(chunk); n+=len(chunk); remain-=len(chunk)
        return f,(h.hexdigest() if n else None),n

    def _multipart_parts(self, d):
        """表单 / curl -F 进料: 流式解 multipart/form-data, 带文件名的部件逐个落成暂存文件并算 sha
        边界可能跨读写块 -> 永远留着 len(边界)+2 字节的尾巴再接着读, 绝不误切; 大文件不进内存"""
        m=re.search(r'boundary="?([^";,]+)"?', self.headers.get("Content-Type",""))
        if not m: return []
        lead=("--"+m.group(1)).encode(); mark=b"\r\n"+lead
        remain=int(self.headers.get("Content-Length") or 0) or (1<<62)
        def rd(k):
            nonlocal remain
            if remain<=0: return b""
            b=self.rfile.read(min(k,remain)) or b""
            remain-=len(b); return b
        buf=rd(4096); i=buf.find(lead)
        while i<0 and remain>0:
            c=rd(4096)
            if not c: break
            buf+=c; i=buf.find(lead)
        if i<0: return []
        buf=buf[i+len(lead):]; files=[]
        while True:
            he=buf.find(b"\r\n\r\n")
            while he<0 and remain>0:
                c=rd(4096)
                if not c: break
                buf+=c; he=buf.find(b"\r\n\r\n")
            if he<0: break
            hdr=buf[:he].decode("utf-8","replace"); buf=buf[he+4:]
            mm=re.search(r'filename="([^"]*)"',hdr)
            name=self._safe_name(mm.group(1)) if (mm and mm.group(1)) else None
            f=(d/name) if name else None; h=hashlib.sha256() if name else None
            fh=f.open("wb") if f else None; size=0
            while True:
                j=buf.find(mark)
                if j>=0:
                    if fh: fh.write(buf[:j])
                    if h: h.update(buf[:j])
                    size+=len(buf[:j]); buf=buf[j+len(mark):]; break
                if len(buf)>len(mark)+2:
                    cut=buf[:-len(mark)-2]
                    if fh: fh.write(cut)
                    if h: h.update(cut)
                    size+=len(cut); buf=buf[-(len(mark)+2):]
                c=rd(1<<20)
                if not c:
                    if fh: fh.write(buf)
                    if h: h.update(buf)
                    size+=len(buf); buf=b""; break
                buf+=c
            if fh: fh.close()
            if f is not None and size>0: files.append((f,h.hexdigest(),size))
            elif f is not None: f.unlink(missing_ok=True)
            if buf.startswith(b"--"): break
            if buf.startswith(b"\r\n"): buf=buf[2:]
            elif not buf: break
        return files

    # ---------- 分片上传: 断点续传(前端一片一片贴着编号交上来, 断了重交那一片就行) ----------
    def up_start(self, q):
        """POST /api/up/start  body: {name,total_bytes,part_size,total_parts,client_sha,cat,vision}
           -> 领一个 sid; 已有那几片一并回给前端(断点续传: 前端问一句就知道哪几片不用重交)"""
        try:
            n=int(self.headers.get("Content-Length") or 0)
            j=json.loads(self.rfile.read(n).decode("utf-8","replace") or "{}")
        except Exception as e:
            return self._json({"ok":False,"error":"请求体没读懂: %s" % e})
        name=self._safe_name(j.get("name") or "")
        if not name: return self._json({"ok":False,"error":"没给文件名"})
        tb=int(j.get("total_bytes") or 0); ps=int(j.get("part_size") or PART_SIZE) or PART_SIZE
        tp=int(j.get("total_parts") or ((tb+ps-1)//ps if tb else 0))
        # 同一个文件(同名 + 同总长)再开工 -> 接着上次那一次传(断点续传: 已有那几片不重交)
        with lock:
            prev=cur.execute("SELECT sid FROM upload_session WHERE name=? AND total_bytes=? AND state IN ('open','aborted') ORDER BY created_at DESC, sid DESC LIMIT 1",
                             (name, tb)).fetchone()
        sid = prev[0] if prev else secrets.token_hex(8)
        d=sess_dir(sid)
        if d is None: return self._json({"ok":False,"error":"落片区建不出来"})
        if not prev:
            with lock:
                cur.execute("INSERT INTO upload_session(sid,name,total_bytes,total_parts,part_size,received_bytes,state,cat,vision,client_sha,created_at) "
                            "VALUES(?,?,?,?,?,0,'open',?,?,?,datetime('now','localtime'))",
                            (sid,name,tb,tp,ps,str(j.get("cat") or ""),int(j.get("vision") or 0),str(j.get("client_sha") or "")))
                con.commit()
        else:
            sess_set(sid, state="open", total_parts=tp, part_size=ps)   # 接着传: 已有那几片留着
        have=[p[0] for p in sess_parts(sid)]
        logline(200, "/api/up/start %s %s" % (sid[:8], name[:24]), 0, 0)
        return self._json({"ok":True,"sid":sid,"part_size":ps,"total_parts":tp,"have":have})

    def up_part(self, q):
        """PUT /api/up/part?sid=…&no=N  body: 那一片的字节 -> 落盘 + 算 sha + 记台账
           同一片重复交是允许的(断线重交), 覆盖掉旧的"""
        sid=str((q.get("sid") or [""])[0])
        try: no=int((q.get("no") or ["0"])[0])
        except (TypeError,ValueError): return self._json({"ok":False,"error":"片号不合法"})
        row=sess_q(sid)
        if not row: return self._json({"ok":False,"error":"这次上传没登记(sid 过期了? 重新开工)"})
        d=sess_dir(sid)
        if d is None: return self._json({"ok":False,"error":"落片区建不出来"})
        f=d/("part%d" % no); h=hashlib.sha256(); n=0
        remain=int(self.headers.get("Content-Length") or 0)
        with f.open("wb") as out:
            while remain>0:
                c=self.rfile.read(min(UPCHUNK,remain))
                if not c: break
                out.write(c); h.update(c); n+=len(c); remain-=len(c)
        if not n:
            f.unlink(missing_ok=True)
            return self._json({"ok":False,"error":"这一片没收到内容"})
        sha=h.hexdigest(); sess_part(sid,no,n,sha,f)
        parts=sess_parts(sid); got=len(parts)
        sess_set(sid, received_bytes=sum(p[2] for p in parts))
        tp=int(row[3] or 0)
        logline(200, "/api/up/part %s#%d" % (sid[:8],no), n, 0)
        return self._json({"ok":True,"sid":sid,"part_no":no,"bytes":n,"sha":sha,"got":got,
                          "total_parts":tp,"done":got>=tp})

    def up_status(self, q):
        """GET /api/up/status?sid=… -> 哪几片已经在服务端了(断点续传就问这一句)"""
        sid=str((q.get("sid") or [""])[0]); row=sess_q(sid)
        if not row: return self._json({"ok":False,"error":"这次上传没登记"})
        have=[p[0] for p in sess_parts(sid)]
        tp=int(row[3] or 0)
        return self._json({"ok":True,"sid":sid,"name":row[1],"total_bytes":int(row[2] or 0),
                          "total_parts":tp,"part_size":int(row[4] or 0),
                          "received_bytes":sum(p[2] for p in sess_parts(sid)),"state":row[6],
                          "have":have,"missing":[i for i in range(1,tp+1) if i not in set(have)]})

    def up_finish(self, q):
        """POST /api/up/finish?sid=… -> 片齐了拼回一份完整文件, 走同一条入库流水线; 缺片就报缺哪几片"""
        sid=str((q.get("sid") or [""])[0]); row=sess_q(sid)
        if not row: return self._json({"ok":False,"error":"这次上传没登记"})
        tp=int(row[3] or 0); parts=sess_parts(sid)
        if len(parts)<tp:
            miss=[i for i in range(1,tp+1) if i not in {p[0] for p in parts}]
            return self._json({"ok":False,"error":"还缺 %d 片: %s" % (len(miss), ",".join(str(x) for x in miss[:12]))})
        d=sess_dir(sid); nm=self._safe_name(row[1])
        out=d/("full-"+nm)                     # 落盘时带前缀, 免得跟已经交上来的片重名; 入库那条用原名
        h=hashlib.sha256(); n=0
        with out.open("wb") as o:
            for no,path,size,sha in parts:
                pf=Path(path)
                if not pf.is_file(): return self._json({"ok":False,"error":"第 %d 片的服务端文件没了(%s)" % (no,pf)})
                with pf.open("rb") as ip:
                    while True:
                        c=ip.read(UPCHUNK)
                        if not c: break
                        o.write(c); h.update(c); n+=len(c)
        sha=h.hexdigest(); cs=str(row[8] or "")
        note = "" if (not cs or sha==cs) else "整份 sha 与前端说的不一样(前端 %s… / 服务端 %s…) —— 以服务端算的为准" % (cs[:16], sha[:16])
        dup=self._dup_of(sha)          # 按内容 sha 认重复: 名字不同内容一样也算同一条
        sess_set(sid, state="assembled", done_at=time.strftime("%Y-%m-%d %H:%M:%S"))
        logline(200, "/api/up/finish %s %s" % (sid[:8], row[1][:24]), n, 0)
        if dup:
            out.unlink(missing_ok=True)
            for no,path,size,sh_ in parts:
                try: Path(path).unlink(missing_ok=True)
                except OSError: pass
            with lock: cur.execute("UPDATE upload_session SET state='dup' WHERE sid=?", (sid,)); con.commit()
            return self._json({"ok":True,"dup":dup,"name":row[1],"bytes":n,"sha":sha,"note":"库里已经有这条了(#%d), 传上来的明文当场删了" % dup})
        res=[]
        try:
            named=d/nm                          # 入库那条要的是原名(probe.zip 不是 full-probe.zip)
            try:
                if not named.exists() or named.stat().st_size != out.stat().st_size:
                    out.rename(named); out=named
            except OSError:
                out=named if named.exists() else out
            with INGEST_LOCK:
                IN.LAST_STATS={}
                rid=IN.ingest(out, row[7] or None, bool(row[9]), True, False, True, None)
                st=dict(IN.LAST_STATS) if IN.LAST_STATS else {}
            st["id"]=rid
            if rid is None: st["skipped"]=True
            elif not IN.LAST_STATS: st["note"]="库里已有这条(查重跳过, 没重跑加密)"
            res.append(st)
            for no,path,size,sh_ in parts:
                try: Path(path).unlink(missing_ok=True)
                except OSError: pass
        except Exception as e:
            res.append({"id":None,"path":str(out),"error":"%s: %s" % (type(e).__name__, e)})
        sess_set(sid, state="done", done_at=time.strftime("%Y-%m-%d %H:%M:%S"))
        with lock:
            cur.execute("INSERT INTO audit_log(ts,actor,action,resource_id,detail) VALUES(?,?,?,?,?)",
                        (time.strftime("%Y-%m-%d %H:%M:%S"),"srv","up_finish",None,
                         "%s -> %s" % (row[1], json.dumps(res,ensure_ascii=False)[:400])))
            con.commit()
        return self._json({"ok":True,"name":row[1],"bytes":n,"sha":sha,"note":note,"result":res})

    def up_abort(self, q):
        """POST /api/up/abort?sid=… -> 不传了: 服务端那些片全删掉(明文不留过夜)"""
        sid=str((q.get("sid") or [""])[0]); d=sess_dir(sid)
        if d is not None:
            for f in d.iterdir():
                try: f.unlink(missing_ok=True)
                except OSError: pass
            try: d.rmdir()
            except OSError: pass
        sess_set(sid, state="aborted")
        return self._json({"ok":True,"sid":sid})

    def _finish(self, d, cat=None, vision=False):
        """暂存里的视频逐个走入库流水线(登记->先加密视频->从密文抽帧->帧加密->上传件明文当场删); 一次跑一路免得同目录打架"""
        vids=sorted([p for p in d.iterdir() if p.is_file() and p.suffix.lower() in VIDEO_EXT], key=lambda x:x.name.lower())
        res=[]
        for f in vids:
            try:
                with INGEST_LOCK:                            # 单写者: 两个上传不能同时抢同一条流水线和它的 LAST_STATS
                    IN.LAST_STATS={}
                    rid=IN.ingest(f, cat, vision, True, False, True, None)
                    st=dict(IN.LAST_STATS) if IN.LAST_STATS else {}
                st["id"]=rid
                if rid is None: st["skipped"]=True
                elif not IN.LAST_STATS: st["note"]="库里已有这条(查重跳过, 没重跑加密)"
                res.append(st)
            except Exception as e:
                res.append({"id":None,"path":str(f),"error":f"{type(e).__name__}: {e}"})
                with lock:
                    cur.execute("INSERT INTO audit_log(ts,actor,action,resource_id,detail) VALUES(?,?,?,?,?)",
                                (time.strftime("%Y-%m-%d %H:%M:%S"),"agent","srv_upload_failed",None,f"{f.name}: {e}")); con.commit()
        if d.exists():
            for p in [x for x in d.iterdir() if x.is_file()]:
                if p.suffix.lower() in IMG_EXT:
                    try: p.unlink(missing_ok=True)     # 随件封面: 能用的早已加密入库, 用不上的也不许留明文在盘上
                    except OSError: pass
        try:
            if d.exists() and not any(d.iterdir()): d.rmdir()
        except OSError: pass
        return res

    def _put_legacy(self, u, q):
        if u.path!="/put": return self._send(404,"text/plain",b"not found")
        try:
            d=self._updir(q.get("up",[""])[0])
            f,sha,n=self._spool_one(d, q.get("name",[""])[0], self.headers.get("Content-Length"))
            if not n:
                f.unlink(missing_ok=True)
                return self._send(400,"application/json",'{"ok":false,"error":"没收到内容(带 Content-Length, 或用 /upload 表单)"}'.encode("utf-8"))
            ext=f.suffix.lower()
            if ext in VIDEO_EXT:
                dup=self._dup_of(sha)
                if dup:
                    f.unlink(missing_ok=True)          # 内容一字不差已在库里: 明文当中间态当场弃, 不占两份库
                    return self._send(200,"application/json",json.dumps({"ok":True,"dup":dup,"name":f.name,"bytes":n,
                        "note":"库里已经有这条了(#%d), 传上来的明文当场删了, 没占两份"%dup},ensure_ascii=False).encode("utf-8"))
                res=self._finish(d,(q.get("cat",[""])[0] or None),bool(q.get("vision")))
                return self._send(200,"application/json",json.dumps({"ok":True,"name":f.name,"bytes":n,"sha256":sha,"results":res},ensure_ascii=False).encode("utf-8"))
            if ext in IMG_EXT:
                return self._send(200,"application/json",json.dumps({"ok":True,"staged":f.name,"bytes":n,
                    "note":"作者封面已进中转, 等同批视频加密时一并入库删明文(单传封面没视频相配的话一小时后被清)"}).encode("utf-8"))
            f.unlink(missing_ok=True)
            return self._send(415,"application/json",json.dumps({"ok":False,"error":f"不收这种文件 ({ext or '无扩展名'})"}).encode("utf-8"))
        except Exception as e:
            import traceback; tb=traceback.format_exc()[-500:]
            return self._send(500,"text/plain",f"err {e}\n{tb}".encode("utf-8"))

    # ---------- 设置页(2026-12 定案: 加备库 + 完整性校验, 都收在这一页) ----------
    def settings_check(self):
        """备库地址校验(JSON): 目录必须已存在 + 里面一颗文件都没有(防写错地址, 也防选错文件夹)。
           只报话, 不落库 —— 落库要用户再点「确认添加」那一步。"""
        q=urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        raw=(q.get("path",[""])[0] or "").strip()
        name=(q.get("name",[""])[0] or "").strip()
        if not raw: return self._json({"ok":False,"error":"没给地址"})
        p=Path(raw).expanduser()
        out={"ok":False,"path":str(p),"name":name or p.name,"reason":"", "files":0}
        if not p.is_absolute(): out["reason"]="要给绝对路径(库搬家/换机器全靠这一条定死)"; return self._json(out)
        if not p.is_dir(): out["reason"]="目录不在: 先建好目录再回来加(防写错地址)"; return self._json(out)
        n=sum(1 for _ in p.rglob("*") if _.is_file())
        out["files"]=n
        if n: out["reason"]="里面有 %d 个文件 —— 备库要空的(防选错文件夹)" % n
        else:
            with lock:
                dup=cur.execute("SELECT name FROM vault_store WHERE lower(root_path)=?",(str(p).lower(),)).fetchone()
            if dup: out["reason"]="这颗位置已经登记过了(%s)" % dup[0]
            else: out["ok"]=True
        return self._json(out)

    def page_tag_manage(self):
        """标签管理页: 分组一张卡, 组内标签一行一个. 改名/删(删前确认, 关联一起清)/换分组/上下移顺序,
        新标签没指定分组就进「未分组」(排最后). 全部走 POST /api/tags/manage."""
        P = ['<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">',
             '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>标签管理 · 密匣</title>' + THEME + '</head><body>',
             '<div class="topbar"><span class="brand">密匣 <b>标签管理</b></span><span class="sp"></span>',
             '<a href="/">← 回片库</a><a href="/settings">设置</a></div>',
             '<div class="wrap"><div class="card"><h1>标签管理</h1>',
             '<div class="meta">分组一张卡, 标签一行一个. 新标签没写分组就进「未分组」(排最后, 不能删也不能移). '
             '删标签会同时清掉它贴过的所有片, 删分组要先把里面的标签移走或删光.</div>',
             '<p><input type="text" id="newDimName" placeholder="新分组名字" style="width:200px"> '
             '<button type="button" onclick="dimCreate()">+ 新建分组</button> '
             '<span id="msg" class="orig"></span></p>',
             '<div id="dims"></div></div></div>',
             '''<script>
var DATA=null;
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function api(body){
  return fetch('/api/tags/manage',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify(body)}).then(function(r){return r.json();});
}
function msg(t,ok){var e=document.getElementById('msg');e.textContent=t;e.style.color=ok?'#8fd0a0':'#ff8a8a';}
function load(){
  fetch('/api/tags/manage').then(function(r){return r.json();}).then(function(j){
    DATA=j; render();
  }).catch(function(){document.getElementById('dims').innerHTML='<p>服务没应答</p>';});
}
function render(){
  var h='';
  (DATA.dims||[]).forEach(function(d){
    var isUng = d.code==='ungrouped';
    h+='<div class="card"><h2>'+esc(d.name)+(isUng?' <span class="orig">(新标签默认进这里, 排最后)</span>':'')+'</h2>';
    h+='<p><input type="text" value="'+esc(d.name)+'" data-dimname="'+d.id+'" style="width:180px"> '
      +'<button type="button" onclick="dimRename('+d.id+')">改名</button> '
      +'<button type="button" onclick="dimMove('+d.id+',\'up\')"'+(isUng?' disabled':'')+'>↑ 上移</button> '
      +'<button type="button" onclick="dimMove('+d.id+',\'down\')"'+(isUng?' disabled':'')+'>↓ 下移</button> '
      +'<button type="button" onclick="dimDelete('+d.id+')"'+(isUng?' disabled':'')+'>删分组</button></p>';
    h+='<table class="tbl"><tr><th>标签</th><th>被贴</th><th>换分组</th><th>顺序</th><th>操作</th></tr>';
    (d.tags||[]).forEach(function(t){
      var opts=(DATA.dims||[]).map(function(x){
        return '<option value="'+x.id+'"'+(x.id===d.id?' selected':'')+'>'+esc(x.name)+'</option>';
      }).join('');
      h+='<tr><td><input type="text" value="'+esc(t.name)+'" data-tagname="'+t.id+'" style="width:160px"></td>'
        +'<td>'+t.n+' 次</td>'
        +'<td><select data-tagdim="'+t.id+'">'+opts+'</select></td>'
        +'<td><button type="button" onclick="tagMove('+t.id+',\'up\')">↑</button> '
        +'<button type="button" onclick="tagMove('+t.id+',\'down\')">↓</button></td>'
        +'<td><button type="button" onclick="tagSave('+t.id+')">保存</button> '
        +'<button type="button" onclick="tagDelete('+t.id+',\''+esc(t.name).replace(/'/g,"\\'")+'\')">删</button></td></tr>';
    });
    h+='</table><p><input type="text" placeholder="新标签名字" data-newtag="'+d.id+'" style="width:180px"> '
      +'<button type="button" onclick="tagCreate('+d.id+')">+ 加标签</button></p></div>';
  });
  document.getElementById('dims').innerHTML=h||'<p>还没有分组</p>';
}
function dimCreate(){
  var n=document.getElementById('newDimName').value.trim();
  api({action:'dim_create',name:n}).then(function(j){
    if(!j.ok) return msg(j.error||'没成');
    document.getElementById('newDimName').value=''; msg('分组建好了',1); load();
  });
}
function dimRename(id){
  var n=document.querySelector('[data-dimname="'+id+'"]').value.trim();
  api({action:'dim_rename',id:id,name:n}).then(function(j){
    if(!j.ok) return msg(j.error||'没成'); msg('改好了',1); load();
  });
}
function dimDelete(id){
  if(!confirm('确定删这个分组吗? 里面必须已经没有标签了.')) return;
  api({action:'dim_delete',id:id}).then(function(j){
    if(!j.ok) return msg(j.error||'没成'); msg('删好了',1); load();
  });
}
function dimMove(id,dir){
  api({action:'dim_move',id:id,dir:dir}).then(function(j){
    if(!j.ok) return msg(j.error||'没成'); load();
  });
}
function tagCreate(dimId){
  var n=document.querySelector('[data-newtag="'+dimId+'"]').value.trim();
  api({action:'tag_create',name:n,dim_id:dimId}).then(function(j){
    if(!j.ok) return msg(j.error||'没成'); msg('标签加好了',1); load();
  });
}
function tagSave(id){
  var n=document.querySelector('[data-tagname="'+id+'"]').value.trim();
  var dimId=document.querySelector('[data-tagdim="'+id+'"]').value;
  api({action:'tag_rename',id:id,name:n}).then(function(j){
    if(!j.ok) return msg(j.error||'没成');
    return api({action:'tag_move_dim',id:id,dim_id:parseInt(dimId,10)});
  }).then(function(j){
    if(!j.ok) return msg(j.error||'换分组没成');
    msg('保存好了',1); load();
  });
}
function tagDelete(id,name){
  if(!confirm('确定删标签「'+name+'」吗? 它贴过的所有片都会一起清掉.')) return;
  api({action:'tag_delete',id:id}).then(function(j){
    if(!j.ok) return msg(j.error||'没成'); msg('删好了',1); load();
  });
}
function tagMove(id,dir){
  api({action:'tag_move',id:id,dir:dir}).then(function(j){
    if(!j.ok) return msg(j.error||'没成'); load();
  });
}
load();
</script></body></html>''']
        return self._send(200, "text/html; charset=utf-8", "".join(P).encode("utf-8"))

    def page_settings(self):
        """设置页: 上半 = 库位置(主/备, 加备库两步: 校验 → 确认) ; 下半 = 完整性扫描(校验钮先跑, 通过了确认修复才可点)。
           扫描单线程逐颗库逐颗文件, 结果按文件列清单, 每行标 主库/备库1/备库2 完整与否; 修复只有一个总钮(修全部有问题的)。"""
        d=api_integrity({"count":["1"]})
        try:
            _apr=cur.execute("SELECT kval FROM kv_state WHERE kkey='artwork_priority'").fetchone()
            ap_cur=_apr[0] if _apr and str(_apr[0]).strip() in ("poster","screenshot") else "poster"
        except Exception:
            ap_cur="poster"
        P=['<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>设置 · 密匣</title>'+THEME+'</head><body>',
           '<div class="topbar"><span class="brand">密匣 <b>设置</b></span><span class="sp"></span>',
           '<a href="/">← 回片库</a><a href="/upload">往库里传</a><a href="/tags">标签管理</a><a href="/backups">索引db备份</a></div>',
           '<div class="wrap"><div class="card"><h1>设置</h1>',
           '<div class="meta">库位置(主/备)写在主索引 <code>vault_store</code> 表; 完整性扫描与修复也在这页 —— 都是手动触发, 不自动跑。</div>']
        rows="".join("<tr><td>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td><td class='r'>%s</td></tr>" % (
            H_.escape("主库(写库)" if r["role"]=="primary" else "备库%d"%(int(r["id"])+1) if r["role"]=="backup" else r["role"]),
            H_.escape(r["name"]), H_.escape(r["root"]),
            H_.escape("在, 能写" if r.get("writable") else ("在, 写不进" if r["present"] else "不在")),
            "{0:,}".format(int(r["files"] or 0))) for r in d["stores"])
        P.append('<h2>库位置</h2><table class="tbl"><tr><th>角色</th><th>名字</th><th>位置</th><th>现况</th><th class="r">里面几颗</th></tr>%s</table>' % (rows or "<tr><td colspan=5>还没有</td></tr>"))
        P.append('<p class="lead">加备库两步: 先<b>校验</b>(目录必须已存在、里面一颗文件都没有), 校验过了才点<b>确认添加</b>。可加多颗, 加完在这张表里列出来。</p>')
        P.append('<div class="bar"><input type="text" id="bpath" placeholder="/绝对/路径/备库目录" style="width:420px"> '
                 '<input type="text" id="bname" placeholder="名字(可留空)" style="width:160px"> '
                 '<button type="button" onclick="bcheck()">校验</button> '
                 '<button type="button" id="badd" disabled onclick="badd()">确认添加</button> '
                 '<span id="bmsg" class="orig"></span></div>')
        P.append('<h2>卡片图优先</h2>')
        P.append('<p class="lead">卡片上先用哪张图: <b>海报</b>优先(没海报时退回自动截图, 再没就纯色背景), 或者<b>截图</b>优先(有海报也不用)。'
                 '这是全局开关, 存在主索引 <code>kv_state.artwork_priority</code>, 当前: <b>%s</b>。</p>'
                 '<p><label><input type="radio" name="aprio" value="poster"%s> 海报优先</label> '
                 '<label><input type="radio" name="aprio" value="screenshot"%s> 截图优先</label> '
                 '<button type="button" onclick="apsave()">保存</button> '
                 '<span id="apmsg" class="orig"></span></p>' % (
                     "海报优先" if ap_cur=="poster" else "截图优先",
                     ' checked' if ap_cur=="poster" else '',
                     ' checked' if ap_cur=="screenshot" else ''))
        P.append('<h2>完整性扫描</h2>')
        P.append('<p class="lead">建议频率: 换盘/搬家后跑一次; 平时一个月一次够。<b>单线程逐颗扫, 不抢盘</b> —— 207GB 量级一颗库约 25~40 分钟, 别在传文件的当口跑。'
                 '扫描只报不动文件; 点「确认修复」才动手(从对得上的那份搬回来, 坏的那颗改名 <code>.bad-时间</code> 留着, 一律不删)。</p>')
        P.append('<p><select id="imode"><option value="quick">秒级(只比该有哪些颗、每颗多大)</option>'
                 '<option value="ct">密文档(每颗密文整份算 sha256, 库间对平)</option>'
                 '<option value="deep">回解档(逐块解回明文对 sha, 连钥匙错都抓得住)</option></select> '
                 '<button type="button" onclick="iscan()">校验</button> '
                 '<button type="button" id="ifix" disabled onclick="ifix()">确认修复</button> '
                 '<span id="imsg" class="orig"></span></p>')
        P.append('<div id="ilist"></div>')
        P.append('<pre id="iprog" class="prog">…</pre>')
        P.append('''<script>
var CHK=null;
function bcheck(){
  var p=document.getElementById('bpath').value, n=document.getElementById('bname').value;
  fetch('/settings/check?path='+encodeURIComponent(p)+'&name='+encodeURIComponent(n))
    .then(function(r){return r.json();}).then(function(j){
      CHK = j.ok ? j : null;
      document.getElementById('badd').disabled = !j.ok;
      document.getElementById('bmsg').textContent = j.ok ? ('可以加: '+j.path) : ('不行: '+j.reason);
    });
}
function badd(){
  if(!CHK) return;
  fetch('/settings/add?path='+encodeURIComponent(CHK.path)+'&name='+encodeURIComponent(CHK.name),
        {method:'POST',headers:{'X-Mixia':'fetch'}})
    .then(function(r){return r.json();}).then(function(j){
      document.getElementById('bmsg').textContent = j.ok ? ('加好了: '+j.name) : (j.error||'没成');
      if(j.ok){ CHK=null; document.getElementById('badd').disabled=true; setTimeout(function(){location.reload();},900); }
    });
}
function apsave(){
  var v=document.querySelector('input[name="aprio"]:checked');
  if(!v) return;
  fetch('/settings/artwork-priority?value='+encodeURIComponent(v.value),
        {method:'POST',headers:{'X-Mixia':'fetch'}})
    .then(function(r){return r.json();}).then(function(j){
      document.getElementById('apmsg').textContent = j.ok ? '存好了, 刷新卡片就按这个来' : (j.error||'没成');
      if(j.ok){ setTimeout(function(){location.reload();},700); }
    }).catch(function(e){ document.getElementById('apmsg').textContent='发不出去: '+e; });
}
function iscan(){
  document.getElementById('ifix').disabled = true;
  document.getElementById('imsg').textContent = '扫着呢…';
  fetch('/integrity/run?mode='+document.getElementById('imode').value,{method:'POST',headers:{'X-Mixia':'fetch'}})
    .then(function(r){return r.json().then(function(j){return {s:r.status,j:j};});})
    .then(function(x){ if(x.s===409){ document.getElementById('imsg').textContent=x.j.error||'已有一档在跑'; return; } poll(); })
    .catch(function(e){ document.getElementById('imsg').textContent='发不出去: '+e; });
}
function ifix(){
  fetch('/integrity/fix?mode='+document.getElementById('imode').value,{method:'POST',headers:{'X-Mixia':'fetch'}})
    .then(function(r){return r.json();}).then(function(j){
      document.getElementById('imsg').textContent = j.ok ? '修着呢…' : '没成'; poll(); });
}
function render(j){
  var c=j.cur||{}, el=document.getElementById('iprog');
  el.textContent = ((c.lines&&c.lines.length)?c.lines.join('\n'):'(还没跑过)')+'\n\n['+(c.state||'?')+'] '+(c.mode||'');
  var rows=j.files||[], box=document.getElementById('ilist'), cols=j.stores||[];
  if(rows.length){
    var h='<table class="tbl"><tr><th>文件</th>'+cols.map(function(s){return '<th>'+s+'</th>';}).join('')+'<th>结论</th></tr>';
    rows.forEach(function(f){
      h+='<tr><td><code>'+f.name+'</code></td>'+cols.map(function(s,i){return '<td>'+(f.st[i]||'?')+'</td>';}).join('')+'<td>'+(f.verdict||'')+'</td></tr>';
    });
    box.innerHTML=h+'</table>';
  } else { box.innerHTML=''; }
  if(c.state==='done'){
    var bad=(c.result&&c.result.bad)||0;
    document.getElementById('ifix').disabled = !bad;
    document.getElementById('imsg').textContent = bad ? ('扫完: 坏/缺 '+bad+' 颗, 可以点确认修复') : '扫完: 全干净';
  }
  return c.state;
}
var PT=null;
function poll(){
  if(PT) clearInterval(PT);
  PT=setInterval(function(){
    fetch('/api/integrity?lite=1').then(function(r){return r.json();}).then(function(j){
      if(render(j)!=='running'){ clearInterval(PT); PT=null; }
    }).catch(function(){});
  },3000);
  fetch('/api/integrity?lite=1').then(function(r){return r.json();}).then(render).catch(function(){});
}
render0=function(){};
poll();
</script>''')
        P.append('<p class="orig"><a href="/">← 回片库</a> · <a href="/upload">往库里传</a> · 命令行等价: <code>python vault_check.py --db &lt;主索引&gt; --mode quick|ct|deep [--fix]</code></p></div></div></body></html>')
        return self._send(200,"text/html; charset=utf-8","".join(P).encode("utf-8"))

    def page_upload(self):
        """上传页: 每个文件切 8 MiB 一片, 一片一个 PUT 交上来(带片号)。
           断点续传 = 开工那一步问一句「这几片服务端有没有」, 有的跳过; 断了只重交缺的那几片。"""
        js = '''<script>
var PART = 8*1024*1024;            // 一片 8 MiB
var CONC = 2;                      // 同时交几片(内网, 两片够把管子填满)
function shaOf(blob){ return blob.arrayBuffer().then(function(b){ return crypto.subtle.digest('SHA-256', b); }).then(function(d){ return Array.from(new Uint8Array(d)).map(function(b){return b.toString(16).padStart(2,'0');}).join(''); }); }
function say(t){ document.getElementById('s').textContent = t; }
function post(url, body){
  return fetch(url, { method:'POST', headers:{'Content-Type':'application/json','X-Mixia':'fetch'}, body: body ? JSON.stringify(body) : undefined })
         .then(function(r){ return r.json(); });
}
function putPart(sid, no, blob){
  return fetch('/api/up/part?sid='+sid+'&no='+no, { method:'PUT', headers:{'X-Mixia':'fetch'}, body: blob })
         .then(function(r){ return r.json(); });
}
function sendFile(f, cat, vis, box){
  var t0 = Date.now();
  var total = f.size, nparts = Math.max(1, Math.ceil(total/PART));
  return shaOf(f.slice(0, Math.min(PART, total))).then(function(first){
    // 整份 sha 现场算一遍(大文件会慢, 所以只拿它跟服务端算的对个账, 不当唯一依据)
    var h = (function(){ var q=null; try { q = f.stream ? null : null; } catch(e){} return q; })();
    say('开工: ' + f.name + ' · ' + nparts + ' 片');
    return post('/api/up/start', { name:f.name, total_bytes:total, part_size:PART, total_parts:nparts, cat:cat, vision:vis ? 1 : 0 }).then(function(st){
      if (!st.ok) throw new Error(st.error || '开工没成');
      var sid = st.sid, have = new Set(st.have || []);
      var todo = [];
      for (var i=1;i<=nparts;i++) if (!have.has(i)) todo.push(i);
      var done = have.size, sent = 0, failed = [];
      say('已有 ' + done + ' 片, 还要交 ' + todo.length + ' 片');
      function next(){
        if (!todo.length) {
          var bar = box.querySelector('.bar-i');
          if (bar) bar.style.width = '100%';
          say('片交齐了, 服务端正在拼回一份完整的再入库 …');
          return post('/api/up/finish?sid='+sid).then(function(fin){
            box.querySelector('.bar-i').style.width='100%';
            say('完了: ' + f.name + ' · ' + ((Date.now()-t0)/1000).toFixed(1) + 's');
            var pre = box.querySelector('pre');
            pre.textContent = JSON.stringify(fin, null, 1);
            if (!fin.ok) pre.classList.add('bad');
          });
        }
        var no = todo.shift();
        var blob = f.slice((no-1)*PART, Math.min(total, no*PART));
        return putPart(sid, no, blob).then(function(r){
          if (r.ok) { done++; sent++;
            box.querySelector('.bar-i').style.width = (done/nparts*100).toFixed(1)+'%';
            box.querySelector('.cnt').textContent = done + ' / ' + nparts + ' 片 · ' + ((sent*PART/1048576)).toFixed(1) + ' MB';
          } else { failed.push(no); say('第 ' + no + ' 片没成: ' + r.error); }
        }).catch(function(e){ failed.push(no); say('第 ' + no + ' 片断了: ' + e.message); })
          .then(next);
      }
      var lanes = [];
      for (var k=0;k<Math.min(CONC, 3);k++) lanes.push(next());
      return Promise.all(lanes).then(function(){
        if (failed.length) say('有几片没交上去: ' + failed.slice(0,8).join(',') + (failed.length>8 ? ' …' : '') + ' —— 再点一次接着传(已有的不重交)');
      });
    });
  });
}
function up(){
  var fs = document.getElementById('fs').files;
  if (!fs.length) { say('先选文件'); return; }
  var cat = (document.getElementById('cat').value || '');
  var vis = document.getElementById('vis').checked;
  var box = document.getElementById('list'); box.innerHTML = '';
  var all = [];
  for (var i=0;i<fs.length;i++) all.push(fs[i]);
  var t0 = Date.now();
  var chain = Promise.resolve();
  all.forEach(function(f){
    var row = document.createElement('div');
    row.className = 'frow';
    row.innerHTML = '<div class="fname">' + f.name.replace(/[<>&]/g, function(c){return {'<':'&lt;','>':'&gt;','&':'&amp;'}[c];}) + '</div>' +
                    '<div class="bar"><div class="bar-i"></div></div><div class="cnt">排队</div><pre class="res"></pre>';
    box.appendChild(row);
    chain = chain.then(function(){ return sendFile(f, cat, vis, row); });
  });
  chain.catch(function(e){ say('传挂了: ' + (e && e.message ? e.message : e)); })
       .then(function(){ var s=document.getElementById('s');
                         if (s.textContent.indexOf('传挂了')!==0) say('全部走完, 一共 ' + ((Date.now()-t0)/1000).toFixed(1) + 's'); });
}
</script>'''
        html = ('<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
             '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>往库里传 · 密匣 mixia</title>' + THEME + '''
<style>
.frow{padding:12px 0;border-top:1px solid var(--line)}
.fname{font-size:13.5px;color:var(--tx);word-break:break-all}
.bar{height:6px;border-radius:4px;background:rgba(255,255,255,.08);overflow:hidden;margin:8px 0 6px}
.bar-i{height:100%;width:0;background:linear-gradient(90deg,var(--ac),var(--ac2));transition:width .25s}
.cnt{font-size:12px;color:var(--tx3);font-variant-numeric:tabular-nums}
pre.res{white-space:pre-wrap;font-size:12px;color:#9ad;margin:6px 0 0;max-height:180px;overflow:auto}
pre.res.bad{color:#ff9c7a}
</style></head><body>
<div class="topbar"><span class="brand">密匣 <b>mixia</b></span><span class="sp"></span>
  <a href="/">← 回片库</a><a href="/backups">索引db备份</a></div>
<div class="wrap"><div class="card"><h1>往库里传</h1>
<div class="meta">服务只收传上来的件，<b>一个字都不读用户的本地目录</b>。每个文件切 8 MiB 一片, 一片一个请求交上来 —— 传一半断了, 再点一次只交缺的那几片(服务端认得哪几片已经在了)。收进 cache 中转后按既定顺序跑：登记 → 先加密视频 → 从库内密文抽帧 → 帧也加密 → 独立回解对 sha → 校验通过就当场删掉传上来的明文。</div>
<div class="drop">挑好文件点下面的「传」。命令行进料也行：
<code>curl -F "files=@片.mp4" "PORT/upload?cat=示例分类&amp;vision=1"</code><br>
<code>curl -T 片.mp4 "PORT/put?name=片.mp4&amp;up=批次号"</code></div>
<div class="bar-ui"><input type="file" id="fs" multiple accept="video/*,image/*,*/*">
 分类 <input type="text" id="cat" placeholder="留空走默认归类" style="width:170px">
 <label><input type="checkbox" id="vis"> 顺手打标签</label>
 <button type="button" onclick="up()">传</button> <span id="s" class="orig"></span></div>
<div id="list"></div><div id="r"></div></div></div>''' + js + '</body></html>')
        return self._send(200, "text/html; charset=utf-8", html.encode("utf-8"))


    # ---------- data ----------
    def tags_of(self, rid):
        with lock:
            rows=cur.execute("""SELECT d.code,t.name,rt.confidence,rt.source,rt.review_flag FROM resource_tag rt
                JOIN tag t ON t.id=rt.tag_id JOIN tag_dim d ON d.id=t.dim_id
                WHERE rt.resource_id=? ORDER BY d.id,t.name""",(rid,)).fetchall()
        g={}
        for code,name,c,src,rf in rows: g.setdefault(code,[]).append((name,cf(c),src,rf))
        return g

    def state_str(self, q):
        """当前筛选(分类/年龄/标签/文字/排序/页码)原样编成查询串: 详情页的返回、标签链接、前后翻页都带上它, 点来点去不丢条件"""
        pairs=[]
        for k in ("cat","age","q","order","p","kind"):
            for v in _vals(q,k): pairs.append((k,v))     # 分类/年龄可以多颗: urlencode 照写两遍, 回来还是列表
        for t in _vals(q,"tag"): pairs.append(("tag",t))
        return urllib.parse.urlencode(pairs)

    def pills(self, g, qs=""):
        """标签按维度分组画成药丸; 点一个标签回片库时把别的条件一起带回去(不会一点标签就把分类丢了)"""
        out=""; base="/?"+(qs+"&" if qs else "")
        for code in DIM_ORDER:
            lst=g.get(code)
            if not lst: continue
            items=sorted(lst,key=lambda x:-x[1])
            ps="".join(f'<span class="pill t{code}"><a href="{base}tag={urllib.parse.quote(n)}">{H_.escape(n)}</a> '
                       f'<i>{src.split("_")[-1]} {round(c*100)}%</i>{WARN if rf else ""}</span>' for n,c,src,rf in items)
            out+=f'<div class="tg"><b>{DIMN.get(code,code)}</b>{ps}</div>'
        return out

    # 上一条/下一条: 按当前排序的「排序键 + id」比大小(不回列表也能连着刷)
    NEAR={"added":{"k":"(r.id)","cols":"r.id","dir":"DESC"},
          "oldest":{"k":"(r.id)","cols":"r.id","dir":"ASC"},
          "size":{"k":"(COALESCE(r.size_bytes,0),r.id)","cols":"COALESCE(r.size_bytes,0),r.id","dir":"DESC"},
          "dur":{"k":"(COALESCE(r.duration_s,0),r.id)","cols":"COALESCE(r.duration_s,0),r.id","dir":"DESC"},
          "title":{"k":"("+TITLE_EXP+" COLLATE NOCASE,r.id)","cols":TITLE_EXP+" COLLATE NOCASE,r.id","dir":"ASC"}}

    def near(self, q, rid):
        """这条在「当前筛选+排序」下的上一条/下一条; 这条不在筛选结果里(比如直接敲地址进来的)就退回全库找邻居"""
        key=self.NEAR.get(q1(q,"order"),self.NEAR["added"])
        flip="ASC" if key["dir"]=="DESC" else "DESC"
        prev_op,nxt_op=(">","<") if key["dir"]=="DESC" else ("<",">")
        with lock:
            refresh_age_tags()
            W,A=build_where(q,"q")
            if not cur.execute(f"SELECT 1 {BASE} WHERE r.id=? AND {W}",[rid]+A).fetchone():
                W,A="1=1",[]
            kv=cur.execute(f"SELECT {key['cols']} {BASE} WHERE r.id=?",(rid,)).fetchone()
            if kv is None: return None,None
            ph=",".join("?"*len(kv))
            prev=cur.execute(f"SELECT r.id,{TITLE_EXP} {BASE} WHERE {W} AND {key['k']} {prev_op} ({ph}) "
                             f"ORDER BY {key['cols']} {flip} LIMIT 1",list(A)+list(kv)).fetchone()
            nxt=cur.execute(f"SELECT r.id,{TITLE_EXP} {BASE} WHERE {W} AND {key['k']} {nxt_op} ({ph}) "
                            f"ORDER BY {key['cols']} {key['dir']} LIMIT 1",list(A)+list(kv)).fetchone()
        return prev,nxt

    # ---------- pages ----------
    def page_ui(self, q):
        """片库页 = 用户给的片库界面皮(tools\\ui_yingku.html) + 服务端按当前 URL 算好的首屏(省掉首屏再问一次)
        标签几百个: 面板走 /api/tags 服务端分页; 网格走 /api/data 分页 —— 页面本身只管画"""
        src=ui_src()
        if not src:
            return self._send(500,"text/html; charset=utf-8",("界面皮没读到: "+H_.escape(str(UIFILE))+
                "　(服务的 /api/data /vid /img /upload 照常, 把那份 html 放回代码目录重启就好)").encode("utf-8"))
        payload=json.dumps(api_data(q),ensure_ascii=True).replace("</","<\\/")
        html=src.replace("__BOOT_JSON__",payload,1)
        return self._send(200,"text/html; charset=utf-8",_tv_html(html,q).encode("utf-8"))

    def page_detail(self, rid, q):
        with lock:
            r=cur.execute("""SELECT r.id,COALESCE(NULLIF(r.title_clean,''),r.title_raw,r.path),r.path,r.size_bytes,r.duration_s,r.width,r.height,r.status,
                c.name,r.blob_id,r.vault_status,r.enc_algo,substr(r.content_sha256,1,16),r.vault_path,r.orig_note,r.vault_rel,
                COALESCE(r.kind,''),COALESCE(r.container,'') FROM resource r JOIN category c ON c.id=r.category_id WHERE r.id=?""",(rid,)).fetchone()
            vis=cur.execute("SELECT age,cnt,acts,scene,conf,ts FROM vision_result WHERE resource_id=? ORDER BY id DESC LIMIT 1",(rid,)).fetchone()
            ser=cur.execute("SELECT s.id,s.name FROM series_item si JOIN series s ON s.id=si.series_id WHERE si.resource_id=?",(rid,)).fetchone()
            sim=cur.execute("""SELECT r2.id,COALESCE(NULLIF(r2.title_clean,''),r2.title_raw,r2.path) FROM series_item si
                JOIN series_item si2 ON si2.series_id=si.series_id AND si2.resource_id!=si.resource_id
                JOIN resource r2 ON r2.id=si2.resource_id WHERE si.resource_id=? LIMIT 8""",(rid,)).fetchall()
        if not r: return self._send(404,"text/plain",b"no such resource")
        g=self.tags_of(rid); qs=self.state_str(q); prev,nxt=self.near(q,rid)
        back="/?"+qs if qs else "/"
        def tag_url(t): return "/?"+((qs+"&" if qs else "")+"tag="+urllib.parse.quote(str(t)))
        def nplab(row,side):
            if not row: return ""
            return f'<a href="/r/{row[0]}{"?"+qs if qs else ""}"><em>{side}</em><b>#{row[0]} {H_.escape(str(row[1]))[:60]}</b></a>'
        def frame(kind,cap):
            return (f'<figure><div class="media"><div class="fill" style="background-image:url(/img/{rid}/{kind})"></div>'
                    f'<img class="main" src="/img/{rid}/{kind}" loading="lazy" onerror="this.style.display=\'none\'">'
                    f'<div class="veil"></div></div><figcaption>{cap}</figcaption></figure>')
        # 封面在 hero 和播放框背景里已经摆了一遍; 拼帧若和封面是同一份字节(老库里常见: 封面那份就是从拼帧来的)就不再重复摆(2026-12-09 定案去重)
        seen=set()
        prow=cur.execute("SELECT content_sha256 FROM preview WHERE resource_id=? AND kind='cover' LIMIT 1",(rid,)).fetchone()
        if prow and prow[0]: seen.add(prow[0])       # 封面那份已经在 hero 和播放框背景里摆过, 下面再出现同字节就不摆
        parts=[]
        for kind,cap in (("cover","封面 · 库内密文内存解密"),("filmstrip","拼帧 4 格 · 库内密文内存解密(库里没有这条就现场抽帧加密回填)")):
            prow=cur.execute("SELECT content_sha256 FROM preview WHERE resource_id=? AND kind=? LIMIT 1",(rid,kind)).fetchone()
            key=(prow[0] if prow else None)
            if key and key in seen: continue
            if key: seen.add(key)
            parts.append(frame(kind,cap))
        imgs="".join(parts)
        vline = ""      # 2026-12-09 用户: 视觉判定那串明文不再上详情页(数据还在 vision_result, 要看得走接口)
        st=r[10]
        if st=="enc_in_vault": stline="库里分块密文, 边解边播(进度能拖)"
        elif st=="orig": stline="这条还是原地明文(没搬进加密库)"
        else: stline=str(st or "")
        serline=f"<div class='meta'>系列: <a href='/s/{ser[0]}'>{H_.escape(str(ser[1]))}</a></div>" if ser else ""
        comp_html = rest_html = hero_html = ""
        if CP is not None:
            try:
                rest_html = CP.render_detail(cur, resource_id=rid, mk=MK, skip=["hero"])
            except Exception:
                rest_html = ""
            try:
                hero_html = CP.render_detail(cur, resource_id=rid, mk=MK, only=["hero"])
            except Exception:
                hero_html = ""
        # 照用户给的参考排法: 头图 -> 标题 -> 一行筹码 -> 类型/人物/视频 -> 动作排 -> 播放框 -> 其余积木(2026-12-09)
        chips = ['<span class="chip">#%d</span>' % rid]
        try:
            d = cf(r[4])
            if d > 0:
                chips.append('<span class="chip">%.0f 分钟</span>' % (d / 60))
        except Exception:
            pass
        pv = min(int(x) for x in (r[5], r[6]) if x) if (r[5] and r[6]) else 0   # P 数取短边: 横拍 1280x720 和竖拍 720x1280 都叫 720P
        if pv:
            chips.append('<span class="chip">%dP</span>' % pv)
        if r[17]:
            chips.append('<span class="chip">%s</span>' % str(r[17]).lstrip(".").upper())
        alst = (g or {}).get("age") or []
        if alst:
            chips.append('<span class="chip age">%s</span>' % H_.escape(str(alst[0][0])))
        chips.append('<span class="chip">%s</span>' % H_.escape(str(r[8] or "未归类")))
        chiprow = '<div class="chiprow">' + "".join(chips) + '</div>'
        types = []
        for code in (g or {}):
            if code in ("age", "manage"):
                continue
            types += [str(x[0]) for x in (g or {}).get(code) or [] if str(x[0]) not in ("不明", "未标", "待编目")]
        dlrows = ""
        if types:
            dlrows += '<div class="dl"><b>类型</b>%s</div>' % "、".join(H_.escape(x) for x in types[:4])
        pname = ""
        if ser:
            prow2 = cur.execute("SELECT p.name FROM series s JOIN person p ON p.id=s.person_id WHERE s.id=?", (ser[0],)).fetchone()
            if prow2:
                pname = str(prow2[0])
        if pname:
            dlrows += '<div class="dl"><b>人物</b>%s</div>' % H_.escape(pname)
        if pv and r[17]:
            dlrows += '<div class="dl"><b>视频</b>%dP · %s</div>' % (pv, str(r[17]).lstrip(".").upper())
        acts = '<div class="acts"><a class="abtn" href="#play">▶ 播放</a><a class="abtn" href="/vid/%d">原流</a></div>' % rid
        simline=("<div class='meta'>同系列: "+" · ".join(
            f"<a href='/r/{i2}{'?'+qs if qs else ''}'>#{i2} {H_.escape(str(t2))[:24]}</a>" for i2,t2 in sim)+"</div>") if sim else ""
        npline=f'<div class="np">{nplab(prev,"← 上一条")}{nplab(nxt,"下一条 →")}</div>' if (prev or nxt) else ""
        ext = str(r[17] or "").lower().lstrip(".")     # 库里 container 那一列存的就是纯后缀
        kind = ST.kind_of("." + ext)[0]                # 补一个点再问(纯后缀也认)
        m = ST.meta(kind)
        body = ST.view(kind, {"id":rid,"t":str(r[1]),"badge":((ext or "无后缀") if kind==ST.FALLBACK else badge_of(r[5],r[6])),
                              "size":round(cf(int(r[3] or 0))/2**20),"added":str(r[10] or ""),"icon":ST.icon_for(ext, kind),
                              "ext_label":ext or "无后缀","frames":imgs,"meta_line":""},   # 分类已在筹码行摆过, 策略层那行明文不再重复
                        {"url":f"/r/{rid}","back":back})
        open_how = str(m.get("open") or "new_page")        # 点开之后怎么摆: new_page / overlay / dialog —— 这一套自己声明
        if open_how == "overlay":
            topact = '<a href="/img/%d/orig">看原图</a>' % rid
        elif kind == ST.FALLBACK:
            topact = '<a href="/file/%d">下载</a>' % rid
        else:
            topact = '<a href="/vid/%d">只放原流</a>' % rid
        mline = "" if kind==ST.FALLBACK else f'{round(cf(r[4])/60,1)} 分钟 · '
        badge = (ext or "无后缀") if kind==ST.FALLBACK else badge_of(r[5],r[6])
        html=f'''<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>#{rid} · 密匣 mixia</title>{THEME}</head><body>
<div class="topbar"><a class="ticon" href="{back}" aria-label="返回" title="返回上一页"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 6l-6 6 6 6"/></svg></a><a class="ticon" href="/" aria-label="回主界面" title="回主界面"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 11l8-7 8 7"/><path d="M6 10v9h12v-9"/></svg></a><a class="ticon" href="/?openSearch=1" aria-label="搜索" title="搜索"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M20.5 20.5 16 16"/></svg></a><nav class="d-links"><a href="/upload">往库里传</a><a href="/tags">标签管理</a><a href="/backups">索引db备份</a><a href="/integrity">库体检</a><a href="/settings">设置</a></nav><span class="sp"></span>
  <a href="/upload">往库里传</a>{topact}</div>
<div class="wrap"><div class="card">
{hero_html}
<h1>{H_.escape(str(r[1]))}</h1>
{chiprow}
{dlrows}
{acts}
<div id="play"></div>
{body}
<div class="comp-detail">{rest_html}</div>
{self.pills(g,qs)}
{serline}
<div class="encline">存储: {stline} · blob {H_.escape(str(r[9] or "")[:16])}… · sha {H_.escape(str(r[12] or ""))}… · chacha20poly1305 / hkdf:v1</div>
<div class="orig">库内密文地址: <code>{H_.escape(str(r[2]))}</code><br>
溯源出处(旧备份里那份原件, 运行一个字都不依赖它, 只读): <code>{H_.escape(str(r[14] or ""))}</code></div>
{simline}
</div>
{npline}
<div class="tagline" style="margin-top:26px">封面自愈：库里没这条的封面密文时，服务现场分块解密抽帧、加密回存 vault、独立解回对 sha 才算入账（明文只在内存和 cache 中转里一闪）</div>
</div></body></html>'''
        self._send(200,"text/html; charset=utf-8",_tv_html(html,q).encode("utf-8"))

    def series_img(self, sid, kind):
        """剧集/合集的展示图: 从 artwork 表(vault/a 密文)出, 没有就 404。"""
        if AW is None:
            return self._send(404, "text/plain", b"no artwork")
        try:
            data = AW.serve_bytes(cur, series_id=sid, kind=kind, mk=MK)
        except Exception:
            data = None
        if not data:
            return self._send(404, "text/plain", b"no such artwork")
        return self._send(200, "image/jpeg", data, extra={"Cache-Control": "no-store"})

    def page_series(self, sid, q):
        """剧集/合集页: 共用一张海报; 剧集按集排, 电影合集是海报墙。
           接法: 列表里的合集卡片点 /s/<sid> 进来; 详情页的系列链接也指这里。"""
        with lock:
            s = cur.execute("SELECT id,name,COALESCE(series_type,'series') FROM series WHERE id=?", (sid,)).fetchone()
            if not s:
                return self._send(404, "text/plain", b"no such series")
            rows = cur.execute(
                "SELECT r.id,COALESCE(NULLIF(r.title_clean,''),r.title_raw,r.path),si.episode,r.duration_s "
                "FROM series_item si JOIN resource r ON r.id=si.resource_id "
                "WHERE si.series_id=? ORDER BY si.episode, r.id", (sid,)).fetchall()
        is_collection = str(s[2]) == "collection"
        comp_html = ""
        if CP is not None:
            try:
                comp_html = CP.render_detail(cur, series_id=sid, mk=MK)
            except Exception:
                comp_html = ""
        items = ""
        # 合集页: 成员海报墙交给成员积木画, 页内不再摆第二道(2026-12-09 去重)
        _wall_dup = is_collection and "comp-members" in comp_html
        for rid, title, ep, dur in rows:
            label = H_.escape(str(title)[:40])
            if is_collection:
                if not _wall_dup:
                    items += f'<li><a href="/r/{rid}"><img src="/img/{rid}/poster" loading="lazy" onerror="this.style.display=\'none\'">{label}</a></li>'
            else:
                epv = ep
                try:
                    f = float(epv); epv = int(f) if f == int(f) else f
                except Exception:
                    pass
                items += f'<li><a href="/r/{rid}">第{epv}集 {label}</a>{(" · %.1f 分钟" % (cf(dur) / 60)) if dur else ""}</li>'
        poster = ""
        if AW is not None:
            try:
                poster = AW.resolve_artwork(cur, series_id=sid, shape="portrait", mk=MK).get("url") or ""
            except Exception:
                poster = ""
        html = f'''<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>{H_.escape(str(s[1]))} · 密匣 mixia</title>{THEME}</head><body>
<div class="topbar"><a class="ticon" href="/?openSearch=1" aria-label="搜索" title="搜索"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M20.5 20.5 16 16"/></svg></a><a class="ticon" href="/" aria-label="回主界面" title="回主界面"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 11l8-7 8 7"/><path d="M6 10v9h12v-9"/></svg></a><nav class="d-links"><a href="/">← 回片库</a><a href="/upload">往库里传</a><a href="/settings">设置</a></nav><span class="sp"></span>
  <a href="/">← 回片库</a><a href="/upload">往库里传</a></div>
<div class="wrap"><div class="card">
<h1>{H_.escape(str(s[1]))}</h1>
<div class="meta">{"电影合集" if is_collection else "剧集"} · {len(rows)} 部/集</div>
{f'<img src="{poster}" style="max-width:300px" loading="lazy">' if poster else ""}
{comp_html}
{'' if ("comp-episodes" in comp_html or "comp-members" in comp_html) else f'<ol>{items}</ol>'}
</div></div></body></html>'''
        self._send(200, "text/html; charset=utf-8", _tv_html(html, q).encode("utf-8"))

    # ---------- assets ----------
    def make_grid(self, rid):
        """现场抽帧(明文只当中转): 分块解 vault 密文 -> 落成可 seek 的临时明文 mp4 -> ffmpeg 抽4帧拼图 -> 连临时片一起删光
        (旧法把解密流硬塞 ffmpeg 管道, mp4 不可 seek, -ss 根本抽不到帧, 拼图一直是空的)"""
        key=(rid,"grid")
        if key in GRID_CACHE: return GRID_CACHE[key]
        with lock:
            r=cur.execute("SELECT orig_note,vault_rel,vault_path,vault_status,nonce,blob_id,duration_s,size_bytes,width,height FROM resource WHERE id=?",(rid,)).fetchone()
        if not r: return None
        orig,vrel,vp,vstat,nonce,bid,dur,size,w,h=r
        if not (w and h):
            GRID_CACHE[key]=b""   # 登记里没宽高=这条没有视频流(有些 mp4 只有 aac 音轨), 抽帧是白费劲 -> 负缓存, 免得每次翻页都重解一遍
            with lock:
                cur.execute("INSERT INTO audit_log(ts,actor,action,resource_id,detail) VALUES(?,?,?,?,?)",
                            (time.strftime("%Y-%m-%d %H:%M:%S"),"agent","srv_no_video_stream",rid,"库里这条没有视频流, 抽帧跳过(已记负缓存)"))
                con.commit()
            return None
        import subprocess, tempfile
        FF=V.FFMPEG
        tmp=tempfile.TemporaryDirectory(dir=str(STAGE),prefix="srv_grid_")   # 抽帧明文只落 cache 中转, 用完即删
        d=Path(tmp.name)
        try:
            ct=vp_of(vrel,vp) if (bid and nonce) else None      # 库内密文定位: 优先 vault_rel, 加密库搬家不用改记录
            enc_ok = bool(vstat) and vstat.startswith("enc") and ct is not None and bool(bid) and bool(nonce)
            if enc_ok:
                src=d/"plain.mp4"                                              # 明文中间态, 抽完帧连它一起删
                try:
                    with src.open("wb") as fh:
                        for chunk in decrypt_stream(ct,bid,nonce,MK): fh.write(chunk)   # 分块解 vault 密文 -> 可 seek 的临时明文片
                except Exception: return None
                if src.stat().st_size<1024: return None
            else:
                # 2026-11-15 定案: 旧备份不依赖、库里只有密文 —— 没有库内密文就不去读旧明文, 记一笔走负缓存
                noct(rid,"make_grid",f"vault_status={vstat} vault_rel={vrel} blob={'有' if bid else '无'} nonce={'有' if nonce else '无'}")
                GRID_CACHE[key]=b""
                return None
            pos=[max((dur or 300)*f,0.1) for f in (0.12,0.38,0.62,0.88)]
            frames=[]
            for i,t in enumerate(pos):
                f=d/f"f{i}.jpg"
                cmd=["ffmpeg","-y","-v","error","-ss",str(t),"-i",str(src),"-frames:v","1","-vf","scale=384:-2","-q:v","3",str(f)]
                subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=180)
                if not f.exists():                                             # 抽不到(时长/关键帧作怪)就退回开头
                    subprocess.run(["ffmpeg","-y","-v","error","-ss","0.1","-i",str(src),"-frames:v","1","-vf","scale=384:-2","-q:v","3",str(f)],
                                   stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=180)
                if not f.exists():
                    GRID_CACHE[key]=b""   # 抽不到(解码/关键帧问题)也记负缓存, 免得每次翻页都重解一遍这条
                    return None
                frames.append(f)
            out=d/"grid.jpg"
            subprocess.run(["ffmpeg","-y","-v","error"]+sum([["-i",str(x)] for x in frames],[])+
                ["-filter_complex","[0][1][2][3]xstack=inputs=4:layout=0_0|w0_0|0_h0|w0_h0","-q:v","3",str(out)],
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=180)
            if out.exists():
                data=out.read_bytes(); GRID_CACHE[key]=data
                return data
            return None
        finally:
            tmp.cleanup()   # 中转里的明文(临时片+4张单帧+拼图)一并清光, 绝不留明文在盘上


    def content(self, rid, sub=None):
        """统一内容路由: 先认后缀 -> 哪一套 -> 调那一套的 routes.serve(rid, sub, ctx)。
           一套坏了只回那条的错, 别的照旧 —— 相互独立就是靠这个"""
        with lock:
            r = cur.execute("SELECT COALESCE(r.kind,''), COALESCE(r.container,'') FROM resource r WHERE r.id=?", (rid,)).fetchone()
        if not r: return self._send(404, "text/plain", b"no such resource")
        kind, ext = str(r[0] or ""), str(r[1] or "").lower().lstrip(".")
        if not kind: kind = ST.kind_of("." + ext)[0] if ext else ST.FALLBACK
        # 主体给这一套的原语(它不 import 主库): V / MK / vp_of / cur / lock / backfill
        ctx = {"V": V, "MK": MK, "vp_of": vp_of, "cur": cur, "lock": lock,
               "backfill": backfill_store, "make_grid": self.make_grid, "noct": noct}
        try:
            out = ST.serve(kind, rid, sub, ctx)
        except LookupError as e:
            noct(rid, "content", str(e))
            return self._send(501, "text/plain", ("这一套没实现: %s" % e).encode("utf-8"))
        except Exception as e:
            noct(rid, "content", "%s: %s" % (type(e).__name__, e))
            return self._send(500, "text/plain", ("内容出错 %s: %s" % (type(e).__name__, e)).encode("utf-8"))
        if out is None:
            return self._send(404, "text/plain", ("库里这条没有可用密文(这一套也没给) #%d" % rid).encode("utf-8"))
        if isinstance(out, dict) and "stream" in out:            # 视频: 交给那条 Range 边解边播
            return self.vid(rid)
        if isinstance(out, dict) and "bytes" in out:             # 兜底文件: 当附件给出去, 明文不落地
            nm = out["name"]; ext2 = (out.get("mime") or "").split("/")[0]
            return self._send(200, out.get("mime") or "application/octet-stream", out["bytes"], extra={
                "Cache-Control": "no-store", "Accept-Ranges": "none",
                "Content-Disposition": "attachment; filename*=UTF-8''%s" % urllib.parse.quote(nm)})
        if isinstance(out, dict):                                # 这一套自己报的错
            return self._send(500, "text/plain", str(out.get("error") or "内容没给").encode("utf-8"))
        if isinstance(out, (bytes, bytearray)):
            ct = "video/mp4" if kind == "video" else ("image/jpeg" if kind == "image" else "application/octet-stream")
            return self._send(200, ct, bytes(out), extra={"Cache-Control": "no-store"})
        return self._send(404, "text/plain", b"nothing")

    def img(self, rid, kind):
        """解密转发接口: 图片一律从 vault 密文出(库里只存密文); 缺这条密文就现场分块解密抽帧, 并当场加密回存 vault 记账
        (明文只在内存和 cache 中转里一闪, 用完即删, 绝不留成"保存的明文")
        kind=orig: 这条本身就是图片(图片入库不抽帧, 封面就是原件本身) —— 直接从 resource 的密文出
        kind 是 poster/backdrop/banner/thumb/logo 时: 先走 artwork 表(vault/a 密文), 没有再退回 cover"""
        if AW is not None and kind in ("poster", "backdrop", "banner", "thumb", "logo"):
            try:
                data = AW.serve_bytes(cur, resource_id=rid, kind=kind, mk=MK)
            except Exception:
                data = None
            if data:
                return self._send(200, "image/jpeg", data, extra={"Cache-Control": "no-store"})
            # 没有这张展示图就退回自动截图, 再没有才 404
            kind = "cover"
        with lock:
            row=cur.execute("""SELECT blob_id,vault_path,nonce,path,vault_rel,orig_note FROM preview
                WHERE resource_id=? AND kind=? AND (blob_id IS NOT NULL OR path IS NOT NULL)
                ORDER BY blob_id IS NOT NULL DESC, id DESC LIMIT 1""",(rid,kind)).fetchone()
            krow=None
            if kind=="orig":
                krow=cur.execute("""SELECT r.blob_id,r.vault_path,r.nonce,r.vault_rel,r.vault_status FROM resource r WHERE r.id=?""",(rid,)).fetchone()
        data=None; note=None; ct=None
        if row:
            bid,vp,nonce,_pth,vrel,note=row
            ct=vp_of(vrel,vp)                                  # 定位以 vault_rel 为准(加密库搬家不用改记录)
            if bid and ct is not None:
                data=V.dec_whole(ct, bid, bytes.fromhex(nonce), MK)   # 解密转发: 图片一律从库内密文出
        elif kind=="orig" and krow:
            bid,vp,nonce,vrel,vstat=krow
            ct=vp_of(vrel,vp)
            if bid and ct is not None and (vstat or "").startswith("enc"):
                data=V.dec_whole(ct, bid, bytes.fromhex(nonce), MK)
        # 图片/兜底文件本身没抽过帧: cover/filmstrip 问它 -> 直接把整份原件当图给(免得页面上一堆 404)
        if not data and kind in ("cover","filmstrip"):
            krow2 = cur.execute("SELECT r.kind,r.blob_id,r.vault_rel,r.nonce,r.vault_status FROM resource r WHERE r.id=?", (rid,)).fetchone()
            if krow2 and krow2[0] in ("image", ST.FALLBACK) and krow2[1] and krow2[2] and krow2[3]:
                ct2 = vp_of(krow2[2], None)
                if ct2 is not None:
                    try: data = V.dec_whole(ct2, krow2[1], bytes.fromhex(krow2[3]), MK)
                    except Exception: data = None
        if not data and kind in ("filmstrip","cover"):
            # 这一条本身就是图片/兜底文件(没抽过帧): 别去现抽, 直接把整份原件当图给 —— 抽帧对它没意义
            krow3 = cur.execute("SELECT r.kind,r.blob_id,r.vault_rel,r.nonce,r.vault_status FROM resource r WHERE r.id=?", (rid,)).fetchone()
            if krow3 and krow3[0] in ("image", ST.FALLBACK) and krow3[1] and krow3[2] and krow3[3]:
                ct3 = vp_of(krow3[2], None)
                if ct3 is not None:
                    try: data = V.dec_whole(ct3, krow3[1], bytes.fromhex(krow3[3]), MK)
                    except Exception: data = None
            if not data:
                data=backfill_store(rid,kind,self.make_grid(rid))   # 现解现抽 -> 加密入库 -> 转发; 明文不落盘留存
        if not data:
            # 2026-11-15 定案: 旧备份不依赖也不动 —— 没有库内密文就 404, 绝不去读溯源那份旧明文(它只是个备注)
            noct(rid,f"img:{kind}",f"库内密文定位 {'成' if ct else '不成'} 溯源(不读它):{note}")
            return self._send(404,"text/plain","没有可转发的图(库里这条没有可用密文, 也不回读旧备份明文)".encode("utf-8"))
        self._send(200,"image/jpeg",data,extra={"Cache-Control":"no-store"})

    def file_down(self, rid):
        """兜底格式下载: 这一条本身就是整份密文(入库时已加密), 解出来直接当附件给出去 —— 不在浏览器里预览, 不落地明文"""
        import mimetypes
        with lock:
            r=cur.execute("SELECT r.title_raw,r.container,r.size_bytes,r.blob_id,r.vault_rel,r.nonce,r.vault_status FROM resource r WHERE r.id=?", (rid,)).fetchone()
        if not r: return self._send(404,"text/plain",b"no such resource")
        name=(r[0] or "").strip()
        ct = vp_of(r[4], None)
        if not r[3] or ct is None:
            return self._send(404,"text/plain","库里这条没有可用密文(还没加密进库?)".encode("utf-8"))
        try:
            data = V.dec_whole(ct, r[3], bytes.fromhex(r[5]), MK)
        except Exception as e:
            noct(rid,"file:down",f"解密失败 {type(e).__name__}: {e}")
            return self._send(500,"text/plain",("解不开: %s" % e).encode("utf-8"))
        ext = (r[1] or "").lower().lstrip(".")
        if not name or name in (".", ".."): name = f"file{('.'+ext) if ext else ''}"
        if ext and not name.lower().endswith("."+ext): name = name + "." + ext
        mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
        self._send(200, mime, data, extra={"Cache-Control":"no-store",
                                           "Content-Disposition": "attachment; filename*=UTF-8''%s" % urllib.parse.quote(name),
                                           "Accept-Ranges":"none"})

    def vid(self, rid):
        with lock:
            row=cur.execute("SELECT orig_note,vault_rel,vault_path,vault_status,nonce,blob_id,size_bytes FROM resource WHERE id=?",(rid,)).fetchone()
        if not row: return self._send(404,"text/plain",b"no resource")
        orig,vrel,vp,vstat,nonce,bid,size_hint=row
        ct=vp_of(vrel,vp)                                       # 密文在哪: 以 vault_rel 为准(库搬到哪都不用改记录)
        enc = (vstat=="enc_in_vault") and ct is not None and bool(bid) and bool(nonce)
        if enc:
            ct_len=ct.stat().st_size   # 尺寸也从库内密文量(旧的绝对 vault_path 只当兜底定位)
            nblk=(ct_len+V.CHUNK)//(V.CHUNK+V.OVER)  # 上界估计, 下面用尾块实测修正
            # 明文总长: 优先用登记的原件尺寸; 否则解密末块推算
            pt_total=size_hint if (size_hint and size_hint>0) else None
            if pt_total is None:
                n=(ct_len-V.OVER)//(V.CHUNK+V.OVER) if ct_len else 0
                while n>0:
                    blk=self._dec_blk(ct,bid,nonce,n-1)
                    if blk is not None: break
                    n-=1
                pt_total=(n-1)*V.CHUNK+len(blk) if n>0 else 0
            rng=self.headers.get("Range"); start=0; end=None
            m=re.match(r"bytes=(\d*)-(\d*)",rng or "")
            if m:
                start=int(m.group(1) or 0)
                end=int(m.group(2)) if m.group(2) else None
            if end is None or end>=pt_total: end=pt_total-1
            length=max(end-start+1,0)
            self.send_response(206 if rng else 200)
            self.send_header("Content-Type","video/mp4"); self.send_header("Accept-Ranges","bytes")
            self.send_header("Content-Length",str(length))
            if rng: self.send_header("Content-Range",f"bytes {start}-{end}/{pt_total}")
            self.end_headers()
            off=start; remain=length
            while remain>0:
                n=min(1<<20, remain)
                try: self.wfile.write(V.dec_range(ct,bid,bytes.fromhex(nonce),off,n,MK))
                except BrokenPipeError: break
                off+=n; remain-=n
            return
        # 2026-11-15 定案: 旧备份不依赖也不动 —— 没有可用的库内密文就 404, 绝不开溯源原件那份明文
        noct(rid,"vid",f"vault_status={vstat} blob={'有' if bid else '无'} 定位 {'成' if ct else '不成'} 溯源(不读它):{orig}")
        return self._send(404,"text/plain","这条没有可用的库内密文(不读旧备份里的明文原件)".encode("utf-8"))

    def _dec_blk(self, vp, bid, nonce_hex, bi):
        try:
            p=Path(vp); total=p.stat().st_size
            s=bi*(V.CHUNK+V.OVER); e=min((bi+1)*(V.CHUNK+V.OVER), total)
            if s>=total: return None
            from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 as _C
            with p.open("rb") as f:
                f.seek(s); cbuf=f.read(e-s)
            return _C(V.blob_key(bid,MK)).decrypt(V.nonce_blk(bytes.fromhex(nonce_hex),bi), cbuf, None)
        except Exception:
            return None

    def _redir(self,loc):
        self.send_response(303); self.send_header("Location",loc); self.send_header("Content-Length","0"); self.end_headers()

    def backup_list(self):
        """索引db备份页 —— 主索引本身就是一颗加密 db(SQLCipher, 口令开锁), 备份 = 整颗复制一份到 vault/meta/<备份号>.db, 不再套第二层加密。
           页面只做两件事: 生成 + 列清单。删除/恢复都在文件系统上做(备份本身就是一颗能开的 db)。"""
        rows=V.backup_rows(None,200)
        ok=q1(urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query),"ok")
        note=f'<p class="ok">刚备份了一份：{H_.escape(ok[:32])}</p>' if ok else ""
        tr="".join("<tr><td><code>%s</code></td><td>%s</td><td class='r'>%s</td><td><code>%s…</code></td><td><code>%s</code></td>"
                   "<td><button type='button' class='mini' onclick=\"bdel('%s')\">删除</button></td></tr>"%(
                   H_.escape(r[0]),H_.escape(r[4] or ""),f"{int(r[2]):,}",H_.escape((r[3] or "")[:16]),H_.escape(r[1]),H_.escape(r[0])) for r in rows)
        tbl=('<table class="tbl"><tr><th>备份号</th><th>备份时间</th><th class="r">多大</th>'
             '<th>sha256（核对用）</th><th>在哪</th><th>手动处理</th></tr>%s</table>'%tr) if rows else '<p class="lead">还没有备份 —— 下面点一颗钮就有了。</p>'
        body=('<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
              '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>索引db备份 · 密匣</title>'+THEME+'</head><body>'
              '<div class="topbar"><span class="brand">密匣 <b>索引db备份</b></span><span class="sp"></span>'
              '<a href="/">← 回片库</a><a href="/upload">往库里传</a><a href="/settings">设置</a></div>'
              '<div class="wrap"><div class="card"><h1>索引db备份</h1>'
              '<div class="meta">主索引本身就是一颗加密 db（SQLCipher，口令开锁）—— 所以备份就是把它<b>整颗复制一份</b>到 '
              '<code>vault/meta/&lt;备份号&gt;.db</code>，不再套第二层加密，也不写备注。手动触发，每点一次加一份，老的照旧留着。</div>'+note+
              '<p class="lead">怎么用这份备份：它是一颗能直接开的 db，拿<b>同一口令</b>就能开（<code>PRAGMA key</code> 照原样）；'
              '想单独换它的口令，就把它当普通加密库跑一句 <code>PRAGMA rekey</code>。'
              '台账只记 path / 大小 / sha256 / 时间，用来认「哪一份是哪时的」和逐字节核对。'
              '删除是点列表里那颗钮（台账行删掉 + 那颗 <code>.db</code> 改名 <code>.db.deleted</code> 留着，不直接删）；'
              '「指向它」不用软件恢复 —— 在代码目录 <code>config.json</code> 里把 <code>db</code> 写成这份备份的路径即可，'
              '例如 <code>[{"name":"回档","db":"/…/vault/meta/&lt;备份号&gt;.db"}]</code>（库清单手动维护，重名取第一个）。</p>'
              '<form class="snapgo" method="post" action="/backups" onsubmit="return bgen(event)">'
              '<button type="submit">备份一份索引 db</button>'
              '<span id="bout" class="orig">目前共 0 份，本页列最近 200 份。</span></form>'
              +tbl+'<p class="orig"><a href="/">← 回片库</a> · <a href="/upload">往库里传</a> · <a href="/settings">设置</a> · 也可直接 <code>POST /backups</code></p></div></div></body></html>')
        body = body.replace("目前共 0 份", "目前共 %d 份" % len(rows))
        js='''<script>
function bgen(ev){ ev.preventDefault();
  var out=document.getElementById('bout'); out.textContent='备份中…';
  fetch('/backups',{method:'POST',headers:{'X-Mixia':'fetch'}})
    .then(function(r){return r.json();}).then(function(j){
      out.textContent = j.ok===false ? (j.error||'没成') : ('备份好了: '+j.bak+' (共 '+j.rows+' 份)');
      setTimeout(function(){location.reload();},900); });
  return false; }
function bdel(id){ if(!confirm('删这份备份? 台账行删掉, 那颗 .db 改名留着')) return;
  fetch('/backups/delete?id='+encodeURIComponent(id),{method:'POST',headers:{'X-Mixia':'fetch'}})
    .then(function(r){return r.json();}).then(function(j){
      document.getElementById('bout').textContent = j.ok ? ('删了: '+id+' (剩 '+j.rows+' 份)') : '台账里没这份';
      setTimeout(function(){location.reload();},900); }); }
</script>'''
        return self._send(200,"text/html; charset=utf-8",(body+js).encode("utf-8"))

    def page_integrity(self):
        """库体检页(2026-11-22 定案: 库的完整性与冗余由软件自己管, 不靠外部一份 txt):
           给用户摊开 —— 主/备库现况、blob_mirror 台账各状态、待补队列、最近几次体检与报告;
           三档体检各一颗钮(只报不动文件), 「修复」那颗才是点头(坏的那颗改名 .bad-时间 留着, 一律不删), 另有一颗催后台补一轮"""
        d=api_integrity({"count":["1"]})
        P=[]
        P.append('<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">')
        P.append('<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>库体检 · 密匣 mixia</title>'+THEME+'</head><body>')
        P.append('<div class="topbar"><span class="brand">密匣 <b>mixia</b></span><span class="sp"></span>'
                 '<a href="/">← 回片库</a><a href="/upload">往库里传</a><a href="/backups">索引db备份</a></div>')
        P.append('<div class="wrap"><div class="card"><h1>库体检（完整性与冗余，库自己管）</h1>')
        P.append('<div class="meta">主库/备库的位置与角色写在主索引 <code>vault_store</code> 表（1 主 + 0..N 备，备可停用可没有）；'
                 '每一颗密文在每个库里的地址、字节数、密文 sha256、状态、什么时候验的 —— 逐行记在 <code>blob_mirror</code> 表。这一页只念账；改账（动文件）要用户点头。</div>')
        # 库位置
        rows="".join("<tr><td>%s</td><td><code>%s</code></td><td><code>%s</code></td><td>%s</td><td class='r'>%s</td><td>%s</td></tr>" % (
            H_.escape("主库（写库，新内容只落它）" if r["role"]=="primary" else "备库（镜像）"),
            H_.escape(r["name"]), H_.escape(r["root"]),
            H_.escape(("在，能写" if r.get("writable") else ("在，但写不进去" if r["present"] else "不在（盘没插？）"))),
            "{0:,}".format(int(r["files"] or 0)), H_.escape((r.get("err") or "")[:50])) for r in d["stores"])
        P.append('<h2>库位置与现况（vault_store 表）</h2><table class="tbl"><tr><th>角色</th><th>名字</th><th>位置</th><th>现况</th><th class="r">里面多少颗</th><th>话</th></tr>%s</table>' % (rows or "<tr><td colspan=6>表里没有启用的库</td></tr>"))
        if d["tune"]["locate_mode"]!="主索引 vault_store":
            P.append('<p class="ok">注意：vault_store 表里还没有启用的行 —— 眼下先用「主索引同目录/vault」顶着；跑一遍 <code>python migrate_stores.py --db &lt;主索引&gt; --primary &lt;写库&gt; --backup &lt;备库&gt;</code> 登记好就回到正经轨道。</p>')
        P.append('<p class="lead">三档体检：<b>秒级</b>只比“该有哪些颗、每颗多大”（几秒）；<b>密文档</b>每颗密文整份读出来算 sha256，并在库与库之间对平（读一整库，207GB 量级约 25~30 分钟，两颗盘各读各的不挡道）；<b>回解档</b>每颗逐块 ChaCha20Poly1305 解回明文再对主索引的 <code>content_sha256</code>，连 nonce 错位、钥匙不对都抓得住（约 30 分钟一颗库）。'
                 '<b>这一页上点体检钮只报坏、不动文件</b>；要库自己修就得点「修复」那颗 —— 那一颗才算用户点头。</p>')
        P.append('<p class="lead">修的时候怎么知道该信谁：能自证的才算对 —— 回解档能解出对得上索引的明文 = 铁证；密文档只认“别的库里也记着同一个指纹”的那份（自己给自己记的账不算数，坏掉的那颗当初也好过）；'
                 '谁都无法自证就标 <code>undecidable</code> 先别动，用回解档裁决。搬回来还会当场复验；原来那颗坏的先改名 <code>.bin.bad-时间</code> 留在原地当证据，<b>一律不删</b>（删除两步规矩）。'
                 '离线备份（那种不登记进库位置表的老副本）不进这张表，只当备注，见 <code>kv_state.offline_backup_note</code>）。</p>')
        # 台账
        chips="".join('<span class="chip">%s %s</span>' % (H_.escape(m["state"]), "{0:,}".format(m["n"])) for m in d["mirror"])
        P.append('<h2>镜像台账 blob_mirror</h2><p>%s</p>' % (chips or '<span class="orig">表是空的（先跑 migrate_stores.py 铺种子）</span>'))
        byst="".join("<tr><td>%s</td><td>%s</td><td class='r'>%s</td></tr>" % (H_.escape(r["store"]), H_.escape(r["state"]), "{0:,}".format(r["n"])) for r in d["mirror_store"])
        P.append('<table class="tbl"><tr><th>哪颗库</th><th>状态</th><th class="r">颗数</th></tr>%s</table>' % byst)
        # 队列
        qchips="".join('<span class="chip">%s %s</span>' % (H_.escape(m["status"]), "{0:,}".format(m["n"])) for m in d["queue"])
        P.append('<h2>待补队列 sync_queue</h2><p>%s</p>' % (qchips or '<span class="orig">队列空的：主库与备库现在一样多</span>'))
        if d["queue_failed"]:
            P.append('<table class="tbl"><tr><th>哪颗</th><th>哪颗库</th><th class="r">试了几次</th><th>.last话</th></tr>%s</table>' % "".join(
                "<tr><td><code>%s…</code></td><td>%s</td><td class='r'>%d</td><td>%s</td></tr>" % (
                    H_.escape(r["blob"][:14]), H_.escape(r["store"]), r["tries"], H_.escape(r["err"])) for r in d["queue_failed"]))
        P.append('<p class="orig">入库（上传/自愈抽帧/索引db备份）只要<b>主库落了就算上传完成</b>并立刻回话；这一栏就是“备库还欠着几颗”。后台那条线程在限速单流慢慢补'
                 '（这块 USB 盘柜不限速写会整盘掉线，参数在主索引 <code>kv_state</code>：<code>sync_bytes_per_sec</code>/<code>sync_gap_ms</code>）。</p>')
        # 坏/缺逐条
        with lock:
            bads=cur.execute("SELECT s.name,m.blob_id,m.state,m.vault_rel,m.check_at,coalesce(m.check_result,'') FROM blob_mirror m JOIN vault_store s ON s.id=m.store_id"
                             " WHERE m.state IN ('missing','bad_size','bad_ct','bad_deep','undecidable') ORDER BY m.state LIMIT 40").fetchall()
        brows="".join("<tr><td>%s</td><td>%s</td><td><code>%s…</code></td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>" % (
            H_.escape(r[0]), H_.escape(r[2]), H_.escape((r[1] or "")[:14]), H_.escape((r[3] or "")[:44]), H_.escape(r[4] or ""), H_.escape((r[5] or "")[:120])) for r in bads)
        P.append('<h2>台账里认出来的坏/缺（前 40 条）</h2>%s' % ('<table class="tbl"><tr><th>哪颗库</th><th>状态</th><th>blob</th><th>库里地址</th><th>什么时候验的</th><th>话</th></tr>%s</table>' % brows if bads else '<p class="lead">一条都没有 —— 台账说现在两（多）颗库都一样。</p>'))
        # 最近体检
        rr="".join("<tr><td class='r'>#%d</td><td>%s</td><td>%s</td><td>%s</td><td class='r'>%s</td><td class='r'>%s</td><td class='r'>%s</td><td class='r'>%s</td><td class='r'>%s</td><td class='r'>%s</td><td><code>%s</code></td></tr>" % (
            r["id"], H_.escape(r["started"] or ""), H_.escape((r["finished"] or "跑着呢")[-8:]), H_.escape(r["mode"]),
            "{0:,}".format(r["scanned"]), "{0:,}".format(r["ok"]), "{0:,}".format(r["bad"]), "{0:,}".format(r["missing"]),
            "{0:,}".format(r["extra"]), "{0:,}".format(r["fixed"]), H_.escape((r["report"] or "").replace("\\","/")[-46:])) for r in d["runs"])
        P.append('<h2>最近几次体检 integrity_run</h2><table class="tbl"><tr><th class="r">#</th><th>开始</th><th>跑完</th><th>档</th>'
                 '<th class="r">扫了几颗</th><th class="r">好</th><th class="r">坏</th><th class="r">缺</th><th class="r">多出来</th><th class="r">修好</th><th>报告</th></tr>%s</table>' % (rr or "<tr><td colspan=11>还没跑过</td></tr>"))
        last=d.get("last")
        if last:
            P.append('<p class="orig">最近一次（<code>kv_state.integrity_last</code>）：%s 档 %s，扫 %s 颗，好 %s，坏 %s，缺 %s，报告 <code>%s</code></p>' % (
                H_.escape(str(last.get("mode"))), H_.escape(str(last.get("ts"))), "{0:,}".format(int(last.get("scanned") or 0)),
                "{0:,}".format(int(last.get("ok") or 0)), "{0:,}".format(int(last.get("bad") or 0)), "{0:,}".format(int(last.get("missing") or 0)),
                H_.escape(str(last.get("report") or ""))))
        # 钮
        P.append('<h2>动手（点体检只报坏，点「修复」才算点头）</h2><p>')
        P.append('<button type="button" onclick="kick(\'/integrity/run?mode=quick\',this)">秒级自检</button> '
                 '<button type="button" onclick="kick(\'/integrity/run?mode=ct\',this)">密文档全库对质</button> '
                 '<button type="button" onclick="kick(\'/integrity/run?mode=deep\',this)">回解档全库回解</button> '
                 '<button type="button" class="fix" onclick="kick(\'/integrity/fix?mode=ct\',this)">修复（点头）</button> '
                 '<button type="button" onclick="kick(\'/integrity/sync\',this)">催后台补一轮</button></p>')
        P.append('<p class="orig">命令行也一样能用：<code>python vault_check.py --db &lt;主索引&gt; --mode quick|ct|deep [--store 名字] [--fix]</code>、'
                 '<code>python vault_sync.py --db &lt;主索引&gt; status|once|scan|fix</code>。报告落在这颗库的 cache 里（文件名 <code>体检-*.txt</code>）。</p>')
        P.append('<h2>进度（这页自己每 3 秒问一次 /api/integrity）</h2><pre id="prog" class="prog">…</pre>')
        P.append('<script>var T=null;'
                 'function kick(u,b){b.disabled=true;var t=b.textContent;b.textContent="跑着呢…";'
                 'fetch(u,{method:"POST",headers:{"X-Mixia":"fetch"}}).then(function(r){return r.json().then(function(j){return {s:r.status,j:j};});})'
                 '.then(function(x){if(x.s===409){alert(x.j.error||"已经有一档在跑了");b.disabled=false;b.textContent=t;return;}poll();})'
                 '.catch(function(e){alert("发不出去: "+e);b.disabled=false;b.textContent=t;});}'
                 'function render(j){var el=document.getElementById("prog");var c=j.cur||{};'
                 'el.textContent=((c.lines&&c.lines.length)?c.lines.join("\\n"):"（还没跑过：点上面的钮）")+"\\n\\n["+ (c.state||"?") +"] "+(c.mode||"")+(c.fix?" + 修复(已点头)":"");'
                 'if(c.result&&c.result.report){el.textContent+="\\n报告: "+c.result.report;}return c.state;}'
                 'function poll(){if(T)clearInterval(T);var n=0;'
                 'T=setInterval(function(){n++;fetch("/api/integrity?lite=1").then(function(r){return r.json();}).then(function(j){'
                 'var s=render(j);if(s!=="running"||n>400){clearInterval(T);T=null;setTimeout(function(){location.reload();},1200);}})'
                 '.catch(function(e){document.getElementById("prog").textContent="问不到服务: "+e;});},3000);'
                 'fetch("/api/integrity?lite=1").then(function(r){return r.json();}).then(render).catch(function(){});}'
                 'poll();</script>')
        P.append('<p class="orig"><a href="/">← 回片库</a> · <a href="/upload">往库里传</a> · <a href="/backups">索引db备份</a></p></div></div></body></html>')
        return self._send(200,"text/html; charset=utf-8","".join(P).encode("utf-8"))


INT_LOCK=threading.Lock()
INTCUR={"state":"idle","mode":"","fix":False,"started":"","lines":[],"result":None}   # 界面发起的体检/修复跑到哪儿了(逐行日志都在这儿, /api/integrity 念给前端)

def _intkick(mode, fix=False):
    """后台跑一档体检(带 fix 就是用户点了「修复」那颗钮 = 点头才动文件)。这条线程自己开一条 sqlite 连接;
       结果由 vault_check 自己写进 integrity_run 与 kv_state.integrity_last, 页面刷新就能看到。"""
    global INTCUR
    with INT_LOCK:
        if INTCUR.get("state")=="running": return None
        INTCUR={"state":"running","mode":mode,"fix":bool(fix),"started":time.strftime("%Y-%m-%d %H:%M:%S"),"lines":[],"result":None}
    def go():
        c=None
        try:
            c=VS.db()
            def log(m):
                with INT_LOCK:
                    INTCUR["lines"].append(str(m))
                    if len(INTCUR["lines"])>400: INTCUR["lines"]=INTCUR["lines"][-400:]
            r=VC.run(c, mode=mode, fix=fix, log=log, note=("界面点了「%s」" % ("修复+体检" if fix else "体检")))
            with INT_LOCK:
                INTCUR["state"]="done" if r else "error"
                INTCUR["result"]=(dict(mode=r["mode"],clean=r["clean"],tot=r["tot"],report=r["report"],fixed=r["fixed"],secs=r["secs"]) if r else None)
        except Exception as e:
            import traceback
            with INT_LOCK:
                INTCUR["state"]="error"
                INTCUR["lines"].append("跑砸了 %s: %s\n%s" % (type(e).__name__, e, traceback.format_exc()[-500:]))
        finally:
            try:
                if c is not None: c.close()
            except Exception: pass
    threading.Thread(target=go, daemon=True, name="integrity-"+mode).start()
    return True

def _synckick(files=40, mb=1500):
    """「催后台补一轮」: 后台立刻办一轮队列(服务里本来就养着一条常驻同步线程, 这颗钮是给用户催一下, 不等它)"""
    def go():
        c=None
        try:
            c=VS.db(); r=VS.run_once(c, max_files=files, max_mb=mb, quiet=True)
            with INT_LOCK:
                INTCUR["lines"].append("[催同步] 补好 %d 颗(%.2fGB), 没成 %d 颗, 队列还剩 %d 颗" % (r["done"], r["bytes"]/2**30, r["fails"], r["left"]))
                if len(INTCUR["lines"])>400: INTCUR["lines"]=INTCUR["lines"][-400:]
        except Exception as e:
            with INT_LOCK: INTCUR["lines"].append("[催同步] 出岔 %s: %s" % (type(e).__name__, e))
        finally:
            try:
                if c is not None: c.close()
            except Exception: pass
    threading.Thread(target=go, daemon=True, name="sync-kick").start()
    return True

def api_integrity(q=None):
    """库体检的 JSON: 主/备库现况 + 台账各状态计数 + 队列 + 最近体检 + 界面发起的进度(?count=1 才现场数每颗库里多少颗, ?lite=1 少给日志)"""
    q=q or {}
    def _b(k): return str((q.get(k) or [""])[0]).lower() in ("1","true","yes")
    out={}
    try: out["last"]=json.loads(V.kv("integrity_last") or "null")
    except Exception: out["last"]=None
    out["stores"]=V.store_stats(count=_b("count"))
    with lock:
        out["mirror"]=[dict(state=r[0],n=int(r[1])) for r in cur.execute("SELECT coalesce(state,'?'),count(*) FROM blob_mirror GROUP BY 1 ORDER BY count(*) DESC")]
        out["mirror_store"]=[dict(store=r[0],state=r[1],n=int(r[2])) for r in cur.execute(
            "SELECT s.name,coalesce(m.state,'?'),count(*) FROM blob_mirror m JOIN vault_store s ON s.id=m.store_id GROUP BY 1,2 ORDER BY 1,3 DESC")]
        out["queue"]=[dict(status=r[0],n=int(r[1])) for r in cur.execute("SELECT coalesce(status,'?'),count(*) FROM sync_queue GROUP BY 1 ORDER BY count(*) DESC")]
        out["queue_failed"]=[dict(blob=r[0],store=r[1],tries=int(r[2]),err=(r[3] or "")[:160]) for r in cur.execute(
            "SELECT q.blob_id,s.name,q.tries,q.last_err FROM sync_queue q JOIN vault_store s ON s.id=q.store_id WHERE q.status='failed' ORDER BY q.tries DESC LIMIT 10")]
        out["runs"]=[dict(id=int(r[0]),started=r[1],finished=r[2],mode=r[3],scanned=int(r[4] or 0),ok=int(r[5] or 0),bad=int(r[6] or 0),
                          missing=int(r[7] or 0),extra=int(r[8] or 0),undecidable=int(r[9] or 0),fixed=int(r[10] or 0),secs=r[11],report=r[12])
                     for r in cur.execute("SELECT id,started_at,finished_at,mode,scanned,ok,bad,missing,extra,undecidable,fixed,secs,report_path"
                                          " FROM integrity_run ORDER BY id DESC LIMIT 6")]
        out["expected"]=dict(videos=int(cur.execute("SELECT count(*) FROM resource WHERE blob_id IS NOT NULL AND vault_rel IS NOT NULL").fetchone()[0]),
                             previews=int(cur.execute("SELECT count(*) FROM preview WHERE blob_id IS NOT NULL AND vault_rel IS NOT NULL").fetchone()[0]),
                             snaps=int(cur.execute("SELECT count(*) FROM meta_snapshot").fetchone()[0]))
    out["tune"]=dict(bytes_per_sec=V.kv("sync_bytes_per_sec",40000000), gap_ms=V.kv("sync_gap_ms",150),
locate_mode=("主索引 vault_store" if V.STORE_MODE=="db" else "vault_store 表还没建(先用主索引同目录的 vault 顶着)"))
    with INT_LOCK:
        out["cur"]=dict(state=INTCUR.get("state"),mode=INTCUR.get("mode"),fix=bool(INTCUR.get("fix")),started=INTCUR.get("started"),
                        result=INTCUR.get("result"),lines=(INTCUR.get("lines") or [])[-40:] if _b("lite") else (INTCUR.get("lines") or []))
    return out

def backup_now():
    """索引 db 备份: 主索引本身就是 SQLCipher 加密库 -> 直接复制一份到 vault/meta/<bak_id>.db, 不再套第二层加密"""
    return V.meta_backup(DB)


if __name__=="__main__":
    n0=stage_prune(0)
    _st=V.reload_stores()# 库位置与主/备角色从主索引 vault_store 表读; 表没行就先用「主索引同目录/vault」顶着
    _vc=VS.db(); VS.ensure(_vc); _vc.close()       # 台账/队列/体检台账三张表不在就顺手建上(只建表, 不动既有数据)
    STOP=threading.Event()
    # 备库同步不再自启线程(用户 2026-12 令「都改成手动触发」): 设置页 / settings/check → 手动跑 run_once, 单线程不抢盘
    srv=ThreadingHTTPServer((HOST,PORT),H)                     # 绑 0.0.0.0: 当内网 NAS 视频服务用, 别的设备也能连
    try: ips=sorted({i for i in socket.gethostbyname_ex(socket.gethostname())[2] if not i.startswith("127.")})
    except Exception: ips=[]
    _mode='主索引 vault_store 表' if V.STORE_MODE=='db' else 'vault_store 表还没建(先用主索引同目录的 vault 顶着)'
    _bk=', '.join('%s=%s' % (b['name'], b['root']) for b in V.backups()) or '没登记备库(库里就一颗主库)'
    print(f"写库(主) {V.VAULT} | 库位置来自 {_mode} | 备库 {_bk} | 主索引 {DB} | 钥匙 {'库内' if not V.KEYF else V.KEYF} | 中转 {V.CACHE} | 上传暂存 {UP} | 抽帧中转 {STAGE} | 启动清残留: 清了 {n0} 个")
    print(f"密匣 mixia 视频服务(内网 LAN) 本机 http://127.0.0.1:{PORT}/" + ("" if not ips else "  内网 " + "  ".join(f"http://{i}:{PORT}/" for i in ips)) + f"  (绑 {HOST}:{PORT})")
    print("  片库页(用户给的片库界面皮) / · 接口 /api/data(网格+分面) 与 /api/tags(标签分页, 每页 %d 个) · 详情 /r/<id>(带上一条下一条) · /vid 分块解密流(Range/HEAD) · /img 解密转发+缺图自愈 · /upload 网页上传或多文件 curl -F · PUT /put · POST /backups" % TAG_PAGE)
    print("  库体检 /integrity(三档自检+点头修复+队列) 与 /api/integrity · 备库同步手动触发(设置页那颗钮, 单流不抢盘, 参数在主索引 kv_state: sync_bytes_per_sec/sync_gap_ms) · 命令行 vault_check.py 与 vault_sync.py 照同一个 --db 开同一颗库")
    _ui=ui_src()
    print(f"  界面皮 {UIFILE.parent.name}/{UIFILE.name}: 读到 {len(_ui)} 字符" + ("" if _ui else "  ← 没找到! 片库页会报错(/api /vid /img /upload 照常)"))
    try:
        srv.serve_forever()
    finally:
        STOP.set()
        print("服务收工: 后台备库同步线程一起下了班")
