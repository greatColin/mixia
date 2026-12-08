# -*- coding: utf-8 -*-
"""vault_sync.py — 主库↔备库 镜像台账 + 异步补齐 + 「点头才修」

加密库的冗余不靠外面一份 txt/脚本, 长在库软件自己身上 ——
  · 主库/备库的位置与角色写在主索引 `vault_store` 表: 1 主 + 0..N 备(备可开关、可以没有)
  · 每一颗密文在每一颗启用的库里都该有一份: `blob_mirror` 逐颗记账(库内相对地址 + 密文字节 + 密文 sha256 + 状态 + 何时验过)
  · 入库/自愈抽帧/索引db备份: 主库落了 + 索引提交了就算上传完成, 这边往 `sync_queue` 塞一条, 手动触发慢慢补备库
    (写慢的盘(USB 盘柜一类)不限速写会整盘掉线, 所以串行 + 限速 + 每颗 fsync; 限速参数在主索引 kv_state)
  · 体检(vault_check.py) 只报坏报缺; 只有点头(`--fix` 或界面点「修复」) 才动手: 从指纹对得上的那份整颗搬回来、
    搬来当场复验; 坏的那颗改名 `.bin.bad-时间` 留着当证据, 一律不删(删除两步: 先列清单, 点了头才动)
状态词(state, 每颗 blob × 每颗库一行): unknown 没验过 | pending 排队待补 | synced 在场且长度对 |
  synced_ct 密文 sha 与另一颗对平(或与记录相符)过 | synced_deep 连回解密+明文 sha 都对过 | missing 该在却不在 |
  bad_size 长度不对 | bad_ct 密文 sha 不对 | bad_deep 回解/明文 sha 不对 | undecidable 几颗各说各话(要 deep 档裁决) |
  extra 盘上有、索引没登记(不算错, 只报) | evidence .bad-* 那种留档的证据文件

用法(照抄即用; --db 指哪颗库就办哪颗库, 也可设环境变量 FKY_DB):
  python vault_sync.py --db <主索引> status
  python vault_sync.py --db <主索引> once [--files 40] [--mb 1500]         # 跑一轮队列(服务里那条后台线程干的就是这个)
  python vault_sync.py --db <主索引> scan [--mode quick|ct] [--store 名字]  # 扫盘对账: 该有没有的/指纹不对的入队(不动文件)
  python vault_sync.py --db <主索引> fix [--mode ct|deep] [--store 名字] [--limit 20]   # 修复(这条就等于点头)
  python vault_sync.py --db <主索引> enqueue <vault_rel 或 blob_id> [--store 名字]
"""
import argparse, hashlib, os, sqlite3, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vault_lib as V                    # 定位/钥匙/密文原语全走它: 库位置来自 vault_store 表

CHUNK, OVER = V.CHUNK, V.OVER
BADMAX = 5                                # 队列里一颗连试这么多次就标 failed(不再空转, status 里看得见)


def now(): return time.strftime("%Y-%m-%d %H:%M:%S")
_Row = None
try:
    import sqlcipher3 as _sq
    _Row = _sq.Row
except ImportError:
    pass


def db():
    c = V.conn(V.DBF, timeout=60)          # 加密主索引统一走 vault_lib.conn(口令在 CFG 里)
    c.execute("PRAGMA busy_timeout=60000")
    if _Row is not None: c.row_factory = _Row
    return c


DDL = [
 "CREATE TABLE IF NOT EXISTS vault_key("
 " id INTEGER PRIMARY KEY, kid TEXT NOT NULL, key_b64 TEXT NOT NULL, note TEXT, added_at TEXT)",
 "CREATE TABLE IF NOT EXISTS resource_part("
 " resource_id INTEGER NOT NULL REFERENCES resource(id) ON DELETE CASCADE,"
 " part_no INTEGER NOT NULL, part_sha256 TEXT NOT NULL, size_bytes INTEGER NOT NULL,"
 " PRIMARY KEY(resource_id, part_no))",
 "CREATE TABLE IF NOT EXISTS upload_session("
 " sid TEXT PRIMARY KEY, name TEXT, total_bytes INTEGER, total_parts INTEGER,"
 " part_size INTEGER, received_bytes INTEGER DEFAULT 0, state TEXT DEFAULT 'open',"
 " cat TEXT, vision INTEGER DEFAULT 0, client_sha TEXT, created_at TEXT, done_at TEXT)",
 "CREATE TABLE IF NOT EXISTS upload_part("
 " sid TEXT NOT NULL, part_no INTEGER NOT NULL, path TEXT NOT NULL, size_bytes INTEGER,"
 " part_sha256 TEXT, PRIMARY KEY(sid, part_no))",
 "CREATE TABLE IF NOT EXISTS vault_store("
 " id INTEGER PRIMARY KEY, role TEXT NOT NULL, name TEXT NOT NULL UNIQUE, root_path TEXT NOT NULL,"
 " enabled INTEGER NOT NULL DEFAULT 1, priority INTEGER NOT NULL DEFAULT 0, note TEXT,"
 " added_at TEXT, last_seen_at TEXT)",
 "CREATE TABLE IF NOT EXISTS blob_mirror("
 " blob_id TEXT NOT NULL, store_id INTEGER NOT NULL, kind TEXT, vault_rel TEXT NOT NULL,"
 " ct_bytes INTEGER, ct_sha256 TEXT, state TEXT NOT NULL DEFAULT 'unknown',"
 " sync_at TEXT, check_at TEXT, check_result TEXT, note TEXT,"
 " PRIMARY KEY(blob_id, store_id))",
 "CREATE TABLE IF NOT EXISTS sync_queue("
 " id INTEGER PRIMARY KEY, blob_id TEXT NOT NULL, store_id INTEGER NOT NULL, kind TEXT,"
 " vault_rel TEXT, ct_bytes INTEGER, ct_sha256 TEXT,"
 " status TEXT NOT NULL DEFAULT 'pending', tries INTEGER NOT NULL DEFAULT 0,"
 " created_at TEXT, done_at TEXT, last_err TEXT,"
 " UNIQUE(blob_id, store_id))",
 "CREATE TABLE IF NOT EXISTS integrity_run("
 " id INTEGER PRIMARY KEY, started_at TEXT, finished_at TEXT, mode TEXT NOT NULL, stores TEXT,"
 " scanned INTEGER DEFAULT 0, ok INTEGER DEFAULT 0, bad INTEGER DEFAULT 0, missing INTEGER DEFAULT 0,"
 " extra INTEGER DEFAULT 0, undecidable INTEGER DEFAULT 0, fixed INTEGER DEFAULT 0, secs REAL,"
 " report_path TEXT, note TEXT)",
 "CREATE INDEX IF NOT EXISTS ix_mirror_state ON blob_mirror(state)",
 "CREATE INDEX IF NOT EXISTS ix_mirror_blob  ON blob_mirror(blob_id)",
 "CREATE INDEX IF NOT EXISTS ix_queue_state  ON sync_queue(status, store_id)",
 "CREATE INDEX IF NOT EXISTS ix_part_res     ON resource_part(resource_id, part_no)",
 "CREATE INDEX IF NOT EXISTS ix_upsess_state ON upload_session(state)",
 "CREATE TABLE IF NOT EXISTS meta_snapshot(bak_id TEXT PRIMARY KEY, path TEXT NOT NULL UNIQUE, "
 " bytes INTEGER, sha256 TEXT, made_at TEXT)",
]


def ensure(con=None):
    """建表(不存在才建), 不动既有数据; 返回 (con, 是否本次新表由调用方看 vault_store 有没有行)"""
    own = con is None
    c = con if not own else db()
    try:
        for s in DDL:
            c.execute(s)
        c.commit()
    finally:
        if own: c.close()
    return c


# ---------- 索引里该有什么 ----------
def expected(con):
    """主索引登记的每一颗密文: rel -> {kind,label,blob_id,nonce,pt_sha,pt_bytes,ct_bytes,mode}
       密文期望长度: 分块=明文+每块16; 整份=明文+16; 备份是整颗加密 db 复制件, 逐字节比 sha。没 blob_id/vault_rel/nonce 的行跳过(登记了但还没落库的)"""
    exp = {}; skip = 0
    for r in _currows(con.execute("SELECT id,blob_id,nonce,vault_rel,content_sha256,size_bytes,enc_algo,kind FROM resource")):
        if not (r["blob_id"] and r["vault_rel"] and r["nonce"]):
            skip += 1; continue
        pt = int(r["size_bytes"] or 0); n = (pt + CHUNK - 1) // CHUNK
        exp[r["vault_rel"]] = dict(kind="video", label="resource#" + str(r["id"]), blob_id=r["blob_id"], nonce=r["nonce"],
                                   pt_sha=r["content_sha256"], pt_bytes=pt, ct_bytes=pt + n * OVER, mode="chunk")
    for r in _currows(con.execute("SELECT id,blob_id,nonce,vault_rel,content_sha256,orig_size FROM preview")):
        if not (r["blob_id"] and r["vault_rel"] and r["nonce"]):
            skip += 1; continue
        pt = int(r["orig_size"] or 0)
        exp[r["vault_rel"]] = dict(kind="preview", label="preview#" + str(r["id"]), blob_id=r["blob_id"], nonce=r["nonce"],
                                   pt_sha=r["content_sha256"], pt_bytes=pt, ct_bytes=pt + OVER, mode="whole")
    try:
        for r in _currows(con.execute("SELECT id,blob_id,nonce,vault_rel,content_sha256,orig_size,kind FROM artwork")):
            if not (r["blob_id"] and r["vault_rel"] and r["nonce"]):
                skip += 1; continue
            pt = int(r["orig_size"] or 0)
            exp[r["vault_rel"]] = dict(kind="artwork", label="artwork#" + str(r["id"]), blob_id=r["blob_id"], nonce=r["nonce"],
                                       pt_sha=r["content_sha256"], pt_bytes=pt, ct_bytes=pt + OVER, mode="whole")
    except Exception:
        pass  # 老库还没建 artwork 表: 跳过, 不拦路
    for r in _currows(con.execute("SELECT bak_id,path,bytes,sha256 FROM meta_snapshot")):   # 备份是整颗加密 db 复制件: 逐字节比 sha, 不逐页解密
        bid = r["bak_id"]
        # db 备份在单独目录里(init --db-backup 指定、不在任何一颗库下面)时, 不进主备同步:
        # 它是独立的一份, 靠 meta_snapshot 里的 sha 单独核对, 别把它报成“主库里缺了”
        try:
            roots = [Path(s["root"]).resolve() for s in V.stores()]
            p = Path(str(r["path"])).expanduser().resolve()
            if roots and not any(str(p).startswith(str(rt) + os.sep) or p == rt for rt in roots):
                skip += 1; continue
        except Exception:
            pass
        exp["meta/" + bid + ".db"] = dict(kind="backup", label="backup:" + bid, blob_id="bak:" + bid, nonce=None,
                                          pt_sha=r["sha256"], pt_bytes=int(r["bytes"] or 0), ct_bytes=int(r["bytes"] or 0), mode="whole")
    return exp, skip


def by_blob(exp):
    m = {}
    for rel, e in exp.items(): m[e["blob_id"]] = (rel, e)
    return m


def exp_ct_bytes(e):
    if e is None: return None
    return e["ct_bytes"]


# ---------- 盘上实际有什么 ----------
def walk_store(store, only_bin=True):
    """一颗库里的文件: rel -> 字节数(库根下面的相对路径, 与索引 vault_rel 同构)"""
    root = Path(store["root"]); out = {}
    for sub in ("c", "p", "meta", "a"):   # a 是 artwork 的密文, 别漏了, 不然海报会被报成“缺了”
        d = root / sub
        if not d.is_dir(): continue
        for dp, dn, fn in os.walk(d):
            for f in fn:
                if only_bin and not (f.endswith(".bin") or f.endswith(".db")): continue   # meta 下是索引 db 备份(.db), 其余是 .bin
                rel = (Path(dp) / f).relative_to(root).as_posix()
                try: out[rel] = os.stat(os.path.join(dp, f)).st_size
                except OSError: out[rel] = -1
    return out


def sha_file(p, block=1 << 20):
    """整颗文件的 sha256 + 字节数(流式, 不进内存)"""
    h = hashlib.sha256(); tot = 0
    with open(p, "rb") as f:
        while True:
            b = f.read(block)
            if not b: break
            h.update(b); tot += len(b)
    return h.hexdigest(), tot


def deep_ok(p, e, mk):
    """逐块回解密 + 明文 sha 对索引 + 明文长对 + 密文长对期望 -> (是不是全对, 密文sha, 明文sha, 明文长, 错在哪)
       备份条目(整颗加密 db 复制件, 没有 nonce)另走一条: 逐字节比 sha 就够, 它本来就是一颗能开的库"""
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    esz = exp_ct_bytes(e); asz = os.path.getsize(p)
    if e.get("mode") == "whole" and not e.get("nonce"):
        sh, _ = sha_file(p)
        return (asz == esz and (not e.get("pt_sha") or sh == e["pt_sha"])), sh, sh, asz, ""
    if esz is not None and asz != esz:
        return False, None, None, 0, "密文长 %d != 期望 %d" % (asz, esz)
    c = ChaCha20Poly1305(V.blob_key(e["blob_id"], mk)); nb = bytes.fromhex(e["nonce"])
    hc = hashlib.sha256(); hp = hashlib.sha256(); pt = 0
    try:
        if e["mode"] == "chunk":
            i = 0
            with open(p, "rb") as f:
                while True:
                    buf = f.read(CHUNK + OVER)
                    if not buf: break
                    blk = c.decrypt(V.nonce_blk(nb, i), buf, None)
                    hc.update(buf); hp.update(blk); pt += len(blk); i += 1
        else:
            with open(p, "rb") as f: ct = f.read()
            hc.update(ct)
            data = c.decrypt(nb, ct, None); hp.update(data); pt = len(data)
    except Exception as ex:
        return False, hc.hexdigest(), None, pt, "回解失败 %s: %s" % (type(ex).__name__, ex)
    if e["pt_bytes"] and pt != e["pt_bytes"]:
        return False, hc.hexdigest(), hp.hexdigest(), pt, "明文长 %d != 登记 %d" % (pt, e["pt_bytes"])
    if e["pt_sha"] and hp.hexdigest() != e["pt_sha"]:
        return False, hc.hexdigest(), hp.hexdigest(), pt, "明文 sha 与索引 content_sha256 不符"
    return True, hc.hexdigest(), hp.hexdigest(), pt, ""


# ---------- 限速(这块 USB 盘柜不限速写会掉盘) ----------
class Pace:
    """按 kv_state 的字节/秒限速(<=0 不限)。写完每颗 fsync, 免得掉盘时留半颗在盘上"""
    def __init__(self, bps=None):
        self.bps = int(bps if bps is not None else (V.kv("sync_bytes_per_sec", 40000000) or 0))
        self.t0 = time.time(); self.moved = 0
    def take(self, n):
        self.moved += n
        if self.bps <= 0: return
        want = self.moved / self.bps; sleep = want - (time.time() - self.t0)
        if sleep > 0: time.sleep(sleep)


def copy_verified(src, dst, pace=None, block=1 << 20):
    """整颗搬 + 当场复验: 先写到 .part-<pid>, 边读边算源 sha、边写边算 sha, fsync 后再落到真名、再把落盘的读回来算一遍。
       返回 (源sha, 字节, 落盘sha, 落盘字节, 用的临时名); 任何一步炸都清掉临时名, 真位置不会留半颗"""
    src = Path(src); dst = Path(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(dst.name + ".part-%d" % os.getpid())
    if tmp.exists(): tmp.unlink()
    hs = hashlib.sha256(); hw = hashlib.sha256(); tot = 0
    try:
        with open(src, "rb") as fi, open(tmp, "wb") as fo:
            while True:
                b = fi.read(block)
                if not b: break
                hs.update(b); hw.update(b); fo.write(b); tot += len(b)
                if pace: pace.take(len(b))
            fo.flush(); os.fsync(fo.fileno())
        os.replace(tmp, dst)
    except BaseException:
        try: tmp.unlink(missing_ok=True)
        except OSError: pass
        raise
    hd, sd = sha_file(dst, block)
    return hs.hexdigest(), tot, hd, sd


# ---------- 记账 ----------
def mirror_set(con, blob_id, store_id, rel=None, kind=None, ct_bytes=None, ct_sha256=None,
               state=None, sync_at=None, check_at=None, check_result=None, note=None):
    """blob_mirror 一行: 有就只改给到的字段(没给的保持原样, 别让 quick 档把已经录到的密文 sha 抹了)"""
    cols = ["blob_id", "store_id"]; vals = [blob_id, int(store_id)]
    upd = []
    for k, v in (("vault_rel", rel), ("kind", kind), ("ct_bytes", ct_bytes), ("ct_sha256", ct_sha256),
                 ("state", state), ("sync_at", sync_at), ("check_at", check_at), ("check_result", check_result), ("note", note)):
        if v is None: continue
        cols.append(k); vals.append(v); upd.append("%s=excluded.%s" % (k, k))
    sql = "INSERT INTO blob_mirror(%s) VALUES(%s)" % (",".join(cols), ",".join("?" * len(cols)))
    if upd:
        sql += " ON CONFLICT(blob_id, store_id) DO UPDATE SET " + ", ".join(upd)
    else:
        sql += " ON CONFLICT(blob_id, store_id) DO NOTHING"
    con.execute(sql, vals)


def _currows(cu):
    """游标结果统一成字典行。有的调用方(服务 media_srv / 入库 ingest_new)那条连接没设 row_factory=sqlite3.Row,
       拿回来的是 tuple —— 直接 dict(r) 会「cannot convert dictionary update sequence element #0…」(2026-11-22 真上传一次就砸在这儿)。"""
    names = [d[0] for d in (cu.description or [])]
    return [dict(zip(names, tuple(r))) for r in cu]


def enabled_stores(con, ids=None, roles=None):
    q = "SELECT * FROM vault_store WHERE enabled=1"; a = []
    if ids: q += " AND id IN (%s)" % ",".join("?" * len(ids)); a += [int(i) for i in ids]
    if roles: q += " AND role IN (%s)" % ",".join("?" * len(roles)); a += list(roles)
    q += " ORDER BY CASE role WHEN 'primary' THEN 0 ELSE 1 END, priority, id"
    out = _currows(con.execute(q, a))
    for d in out:
        d["root"] = d.get("root_path") or d.get("root")   # vault_lib.stores() 里这颗叫 root; 表里那列叫 root_path —— 两个名字都给, 免得调用方挑着挑着就 KeyError
    return out


def store_of(con, ref):
    for s in enabled_stores(con):
        if str(s["id"]) == str(ref) or s["name"] == ref: return s
    return None


# ---------- 入队 / 出队 ----------
def enqueue(con, items, stores_ids=None, note="", front=False):
    """items: [{blob_id, vault_rel, kind, ct_bytes, ct_sha256}] —— 默认塞给所有启用的**备库**(主库是写口, 它落的那份就是真的)"""
    ss = enabled_stores(con, ids=stores_ids) if stores_ids else enabled_stores(con, roles=("backup",))
    if not ss: return 0
    n = 0
    for it in items:
        for s in ss:
            con.execute(
                "INSERT INTO sync_queue(blob_id,store_id,kind,vault_rel,ct_bytes,ct_sha256,status,created_at) "
                "VALUES(?,?,?,?,?,?,'pending',?) "
                "ON CONFLICT(blob_id,store_id) DO UPDATE SET status='pending', tries=0, created_at=excluded.created_at,"
                " vault_rel=COALESCE(excluded.vault_rel, sync_queue.vault_rel),"
                " kind=COALESCE(excluded.kind, sync_queue.kind),"
                " ct_bytes=COALESCE(excluded.ct_bytes, sync_queue.ct_bytes),"
                " ct_sha256=COALESCE(excluded.ct_sha256, sync_queue.ct_sha256)",
                (it["blob_id"], s["id"], it.get("kind"), it.get("vault_rel"), it.get("ct_bytes"), it.get("ct_sha256"), now()))
            mirror_set(con, it["blob_id"], s["id"], rel=it.get("vault_rel"), kind=it.get("kind"),
                       ct_bytes=it.get("ct_bytes"), state="pending", note=(note or None))
            n += 1
    con.commit()
    return n


def new_blob(con, blob_id, rel, kind, ct_bytes=None, ct_sha=None, src_note=""):
    """主库刚落一颗(入库/自愈/备份): 先把主库那行记成已验, 再给每颗备库塞一条队列。主库完成即上传完成 —— 主人这条照办"""
    c = con if con is not None else db()
    own = con is None
    try:
        P = next((s for s in enabled_stores(c) if s["role"] == "primary"), None)
        if P is None: return []
        mirror_set(c, blob_id, P["id"], rel=rel, kind=kind, ct_bytes=ct_bytes, ct_sha256=ct_sha,
                   state=("synced_ct" if ct_sha else "synced"), sync_at=now(), check_at=now(),
                   check_result=("主库刚落+复验通过" + ((" ct_sha=" + ct_sha[:16]) if ct_sha else "")),
                   note=(src_note or None))
        n = enqueue(c, [dict(blob_id=blob_id, vault_rel=rel, kind=kind, ct_bytes=ct_bytes, ct_sha256=ct_sha)])
        return [s["name"] for s in enabled_stores(c, roles=("backup",))]
    finally:
        if own: c.close()


def pending(con, limit=50, store_id=None):
    q = ("SELECT q.*, s.name store_name, s.role store_role, s.priority store_priority, s.root_path store_root,"
         " (SELECT ct_sha256 FROM blob_mirror m2 WHERE m2.blob_id=q.blob_id AND m2.store_id!=q.store_id"
         "  AND m2.ct_sha256 IS NOT NULL AND m2.state IN ('synced_ct','synced_deep') LIMIT 1) known_sha"
         " FROM sync_queue q JOIN vault_store s ON s.id=q.store_id"
         " WHERE q.status='pending' AND s.enabled=1")
    a = []
    if store_id is not None: q += " AND s.id=?"; a.append(int(store_id))
    q += " ORDER BY CASE s.role WHEN 'primary' THEN 0 ELSE 1 END, s.priority, q.id LIMIT ?"; a.append(int(limit))
    return _currows(con.execute(q, a))


def note_done(con, store_id):
    con.execute("UPDATE vault_store SET last_seen_at=? WHERE id=?", (now(), int(store_id)))


def process(con, qrow, pace=None, exp_map=None, mk=None):
    """办一条队列: 找一份对得上指纹的源 -> 整颗搬进目标库 -> 复验 -> 记账。返回 dict(ok, blob, store, why, sha, bytes)"""
    rel = qrow.get("vault_rel"); bid = qrow["blob_id"]
    if not rel:
        m = by_blob(expected(con)); rel = (m.get(bid) or (None, None))[0]
        if not rel: return dict(ok=False, why="索引里没这颗的 vault_rel(登记不全?), 不动文件")
    e = (exp_map or {}).get(rel) if exp_map is not None else None      # 索引里没登记的(比如刚入队还没落账)就不带期望, 只搬+复验内部一致
    tgt = Path(qrow["store_root"]) / rel
    mk = mk or V.master_key()
    known = qrow.get("known_sha")
    # 找源: 主库优先(新内容真值就在主库), 其次别的库里"指纹对得上"或"长度对得上"的那份
    cand = []
    for s in enabled_stores(con):
        if s["id"] == qrow["store_id"]: continue
        p = Path(s["root_path"]) / rel
        if not p.is_file(): continue
        sz = p.stat().st_size
        if e and exp_ct_bytes(e) is not None and sz != exp_ct_bytes(e):
            cand.append((s, p, sz, "长度 %d 与期望 %d 不符" % (sz, exp_ct_bytes(e)), None)); continue
        if known and known not in ("", None):
            sh, _ = sha_file(p)
            if sh != known:
                cand.append((s, p, sz, "指纹与已记录的 (%s...) 不符" % known[:12], sh)); continue
            cand.insert(0, (s, p, sz, "指纹对得上已记录的那份", sh)); break
        if s["role"] == "primary":
            cand.insert(0, (s, p, sz, "主库那份(新内容的真值)", None)); break
        cand.append((s, p, sz, "这份在场但没指纹可比", None))
    good = next((c for c in cand if c[3].startswith(("主库", "指纹对得上"))), None)
    if good is None:
        if cand and all("长度" in c[3] for c in cand):
            return dict(ok=False, why="能当源的几份长度都不对: " + "; ".join("%s:%s" % (c[0]["name"], c[3]) for c in cand))
        if cand:
            good = cand[0]; good = (good[0], good[1], good[2], "没有可比指纹, 用最先找到的那份(搬回后仍会复验)", good[3])
        else:
            return dict(ok=False, why="启用的库里都没这颗(主库也没有?), 不动文件")
    s, p, sz, why, _ = good
    try:
        ssz, stot, dsz, dsz2 = copy_verified(p, tgt, pace)
    except OSError as ex:
        return dict(ok=False, why="搬到 %s 失败: %s" % (qrow["store_name"], ex))
    if ssz != dsz or stot != dsz2:
        return dict(ok=False, why="%s 落盘复验不过(源 sha %s != 落盘 %s) —— 已清临时名, 没留半颗" % (qrow["store_name"], ssz[:12], dsz[:12]))
    if e and exp_ct_bytes(e) is not None and dsz2 != exp_ct_bytes(e):
        return dict(ok=False, why="%s 落盘 %d 字节 != 期望 %d(源那份本身就怪)" % (qrow["store_name"], dsz2, exp_ct_bytes(e)))
    okd, ctsh, ptsh, ptsz, err = _maybe_deep(tgt, e, mk)
    state = "synced_deep" if (okd and e and e.get("pt_sha")) else "synced_ct"
    if not okd: state = "synced_ct"; why += " | 但逐块回解没过: " + err
    mirror_set(con, bid, qrow["store_id"], rel=rel, kind=qrow.get("kind") or (e and e["kind"]), ct_bytes=dsz2, ct_sha256=ctsh,
               state=state, sync_at=now(), check_at=now(),
               check_result="从 %s 搬来+落盘复验通过(%s)%s" % (s["name"], ("回解也对" if state == "synced_deep" else "sha 对平"), (" " + why if why else "")))
    mirror_set(con, bid, s["id"], rel=rel, ct_bytes=sz, ct_sha256=(ssz if known is None else known or ssz),
               state="synced_ct", check_at=now(), check_result="当过 %s 的源 @%s" % (qrow["store_name"], now()))
    con.execute("UPDATE sync_queue SET status='done', done_at=?, ct_sha256=?, ct_bytes=?, tries=tries+1, last_err=NULL WHERE blob_id=? AND store_id=?",
                (now(), ctsh, dsz2, bid, qrow["store_id"]))
    note_done(con, qrow["store_id"]); con.commit()
    return dict(ok=True, blob=bid, store=qrow["store_name"], sha=ctsh, bytes=dsz2, why=why, state=state)


def _maybe_deep(p, e, mk):
    if not e or not e.get("pt_sha"): return True, sha_file(p)[0], None, None, ""
    return deep_ok(p, e, mk)


def run_once(con=None, max_files=40, max_mb=1500, store_id=None, quiet=True, log=None):
    """跑一轮队列(服务的后台线程就是反复调这个): 有预算(颗数/MB), 免得一口气把盘榨太狠"""
    own = con is None; c = con if not own else db()
    t0 = time.time(); done = fails = nf = nb = 0; errs = []
    try:
        ensure(c)
        exp_map, _ = expected(c)
        pace = Pace()
        gap = int(V.kv("sync_gap_ms", 150) or 0)
        budget = int(max_mb) * 2**20
        while True:
            rows = pending(c, limit=max(1, max_files - done), store_id=store_id)
            if not rows: break
            q = rows[0]
            r = process(c, q, pace=pace, exp_map=exp_map)
            if r.get("ok"):
                done += 1; nf += 1; nb += int(r.get("bytes") or 0)
            else:
                fails += 1; errs.append("%s@%s: %s" % (q["blob_id"][:12], q["store_name"], r.get("why")))
                c.execute("UPDATE sync_queue SET tries=tries+1, last_err=? WHERE blob_id=? AND store_id=?",
                          ((";" + str(r.get("why")))[:400], q["blob_id"], q["store_id"]))
                t = (_currows(c.execute("SELECT tries FROM sync_queue WHERE blob_id=? AND store_id=?", (q["blob_id"], q["store_id"]))) or [None])[0]
                if t and int(t["tries"]) >= BADMAX:
                    c.execute("UPDATE sync_queue SET status='failed' WHERE blob_id=? AND store_id=?", (q["blob_id"], q["store_id"]))
                    c.execute("UPDATE blob_mirror SET state='bad_deep', check_at=?, check_result=? WHERE blob_id=? AND store_id=?",
                              (now(), "补了 %d 次没成: %s" % (int(t["tries"]), str(r.get("why"))[:200]), q["blob_id"], q["store_id"]))
                c.commit()
            if done >= max_files or nb >= budget: break
            if gap: time.sleep(gap / 1000.0)
        c.commit()
        left = _currows(c.execute("SELECT count(*) n FROM sync_queue q JOIN vault_store s ON s.id=q.store_id WHERE q.status='pending' AND s.enabled=1"))[0]["n"]
        out = dict(done=done, fails=fails, files=nf, bytes=nb, secs=round(time.time() - t0, 1), left=int(left), errs=errs[:10])
        if not quiet:
            print("这一轮: 补好 %d 颗 (%.2fGB, %.1fs)  没成的 %d 颗  队列还剩 %d 颗" % (nf, nb / 2**30, out["secs"], fails, out["left"]))
            for e in out["errs"]: print("   [!] " + e)
        return out
    finally:
        if own: c.close()


def worker_loop(stop, log=print, idle=20, busy=0.4, max_files=40, max_mb=1200):
    """服务里那条后台线程: 平时每颗限速单流, 队列空了就歇 idle 秒(参数在主索引 kv_state 里也能改)"""
    while not stop.is_set():
        try:
            r = run_once(max_files=max_files, max_mb=max_mb, quiet=True)
            if r["fails"]: log("[同步] 这一轮 %d 颗没成(还剩 %d 颗): %s" % (r["fails"], r["left"], "; ".join(r["errs"][:2])))
            elif r["done"]: log("[同步] 补好 %d 颗 (%.2fGB), 队列还剩 %d 颗" % (r["done"], r["bytes"] / 2**30, r["left"]))
            stop.wait(idle if r["done"] == 0 and r["fails"] == 0 else busy)
        except Exception as ex:
            try: log("[同步] 这一轮出岔: %s: %s (10 秒后再来)" % (type(ex).__name__, ex))
            except Exception: pass
            stop.wait(10)


# ---------- 扫盘对账(不动文件) ----------
def scan_fill(con=None, mode="quick", store_id=None, max_add=200000, log=print):
    """把「该在却没有 / 长度不对(quick)」或「密文 sha 与记录或对面对不上(ct)」的入队; 盘上多出来的只报不碰"""
    own = con is None; c = con if not own else db()
    try:
        ensure(c)
        exp_map, skip = expected(c)
        st = [s for s in enabled_stores(c) if store_id is None or s["id"] == int(store_id)]
        rep = dict(stores=0, missing=0, size=0, ct_bad=0, extra=0, evidence=0, queued=0, skip=skip)
        for s in st:
            rep["stores"] += 1
            have = walk_store(s)
            ev = [k for k in have if ".bad-" in k]
            rep["evidence"] += len(ev)
            items = []
            for rel, e in exp_map.items():
                sz = have.get(rel)
                if sz is None:
                    rep["missing"] += 1; items.append(dict(blob_id=e["blob_id"], vault_rel=rel, kind=e["kind"], ct_bytes=e["ct_bytes"]))
                    mirror_set(c, e["blob_id"], s["id"], rel=rel, kind=e["kind"], state="missing", check_at=now(),
                               check_result="%s 档: %s 里没有这颗" % (mode, s["name"]))
                elif sz != e["ct_bytes"]:
                    rep["size"] += 1; items.append(dict(blob_id=e["blob_id"], vault_rel=rel, kind=e["kind"], ct_bytes=e["ct_bytes"]))
                    mirror_set(c, e["blob_id"], s["id"], rel=rel, kind=e["kind"], ct_bytes=sz, state="bad_size", check_at=now(),
                               check_result="%s 档: %s 里这颗 %d 字节, 期望 %d" % (mode, s["name"], sz, e["ct_bytes"]))
            for rel in have:
                if rel not in exp_map and ".bad-" not in rel:
                    rep["extra"] += 1
                    log("[多出来] %s 盘上有、索引没登记: %s (%d 字节) —— 只报, 不碰" % (s["name"], rel, have[rel]))
            if mode == "ct":
                for rel, e in exp_map.items():
                    p = Path(s["root"]) / rel
                    if not p.is_file(): continue
                    row = (_currows(c.execute("SELECT ct_sha256,state FROM blob_mirror WHERE blob_id=? AND store_id=?", (e["blob_id"], s["id"]))) or [None])[0]
                    sh, sz = sha_file(p)
                    ref = (row["ct_sha256"] if row and row["ct_sha256"] else None)
                    if ref and sh != ref:
                        rep["ct_bad"] += 1
                        mirror_set(c, e["blob_id"], s["id"], rel=rel, kind=e["kind"], ct_bytes=sz, state="bad_ct", check_at=now(),
                                   check_result="ct 档: 实算 %s != 账上 %s" % (sh[:16], ref[:16]))
                        items.append(dict(blob_id=e["blob_id"], vault_rel=rel, kind=e["kind"], ct_bytes=sz))
                    elif ref is None:
                        mirror_set(c, e["blob_id"], s["id"], rel=rel, kind=e["kind"], ct_bytes=sz, ct_sha256=sh, state="synced_ct", check_at=now(),
                                   check_result="ct 档: 头一回记指纹(%s), 还没与对面对平过" % s["name"])
            if items: rep["queued"] += enqueue(c, items[:max_add], stores_ids=[s["id"]], note="scan %s" % mode)
        c.commit()
        return rep
    finally:
        if own: c.close()


# ---------- 修复(主人点头才走这条路) ----------
def find_bad(con, store_id=None, states=("missing", "bad_size", "bad_ct", "bad_deep", "undecidable")):
    """台账里认定为"坏/缺/没法裁决"的条目(fix 的默认对象; pending 是队列该干的活, 不在这里)"""
    q = ("SELECT m.*, s.name store_name, s.root_path store_root, s.role FROM blob_mirror m JOIN vault_store s ON s.id=m.store_id"
         " WHERE s.enabled=1 AND m.state IN (%s)" % ",".join("?" * len(states)))
    a = list(states)
    if store_id is not None: q += " AND s.id=?"; a.append(int(store_id))
    q += " ORDER BY CASE s.role WHEN 'primary' THEN 0 ELSE 1 END, s.priority, m.blob_id"
    return _currows(con.execute(q, a))


def repair(con=None, mode="ct", store_id=None, limit=None, dry=False, items=None, log=print):
    """点头后的修复: 对每一颗坏/缺的, 找一份"能证明确实对"的源搬回来, 搬来当场复验; 坏的原文件改名 .bin.bad-时间 留着当证据。
       mode=quick 只认长度; ct 认密文 sha(账上或对面那份); deep 连回解密+明文 sha 都对(最有裁决力)。"""
    own = con is None; c = con if not own else db()
    mk = V.master_key()
    out = dict(tried=0, fixed=0, undecidable=0, skipped=0, errs=[])
    try:
        ensure(c)
        exp_map, _ = expected(c); bmap = by_blob(exp_map)
        rows = items if items is not None else find_bad(c, store_id=store_id)
        for m in rows:
            if limit is not None and out["tried"] >= int(limit): break
            rel = m.get("vault_rel"); bid = m["blob_id"]; e = bmap.get(bid, (None, None))[1]
            tgt = Path(m["store_root"]) / rel if rel else None
            if tgt is None:
                out["skipped"] += 1; out["errs"].append("%s@%s: 账上没 vault_rel, 跳过" % (bid[:12], m["store_name"])); continue
            # 裁决"谁能自证对": deep 档逐块回解 + 明文 sha 对索引(最有说服力);
            #   ct 档只认"别的库里也记着同一个指纹"的那份 —— 自己给自己记的账不算数(坏掉的那颗当初也好过);
            #   quick 档只比长度。谁都无法自证就标 undecidable, 绝不瞎猜着覆盖。
            cands = []; cands_note = ""   # (store, 路径, 依据, 实算sha, 分量)
            wit = {}; wstore = {}
            if mode == "ct":
                for r in _currows(c.execute("SELECT store_id, ct_sha256 FROM blob_mirror WHERE blob_id=? AND store_id!=? AND ct_sha256 IS NOT NULL",
                                   (bid, m["store_id"]))):
                    wstore[int(r["store_id"])] = r["ct_sha256"]
                    wit[r["ct_sha256"]] = wit.get(r["ct_sha256"], 0) + 1      # 别库记着的指纹(当裁决依据)
            for s in enabled_stores(c):
                if s["id"] == m["store_id"]: continue
                p = Path(s["root_path"]) / rel
                if not p.is_file(): continue
                if e is None:
                    if s["role"] == "primary": cands.append((s, p, "主库那份(索引没登记这颗)", None, 50))
                    continue
                if mode == "deep":
                    ok, ctsh, ptsh, ptsz, err = deep_ok(p, e, mk)
                    if ok: cands.insert(0, (s, p, "逐块回解+明文 sha 都对过", ctsh, 100)); break
                    continue                              # 自己都解不过的, 别拿来当源
                if mode == "ct":
                    sh, sz = sha_file(p)
                    if wit:
                        corr = sum(1 for sid, v in wstore.items() if v == sh and sid != int(s["id"]))   # **自己给自己记的账不给自己当票**: 得有别的库也记着这个指纹才算对平
                        if corr: cands.append((s, p, "指纹与别库的账对平 x%d" % corr, sh, 60 + corr))
                        continue                          # 与别库的账对不平的就是嫌疑, 不当源
                    if s["role"] == "primary": cands.append((s, p, "全库都没记过指纹: 用主库那份", sh, 40))
                    else: cands.append((s, p, "全库都没记过指纹: 备份那份(弱)", sh, 20))
                    continue
                sz = p.stat().st_size
                if exp_ct_bytes(e) is not None and sz != exp_ct_bytes(e): continue
                cands.append((s, p, "长度与期望一致(quick 档只能到这)", None, 30 if s["role"] == "primary" else 10))
            accept = [x for x in cands if x[2]]
            prim = [x for x in accept if x[0]["role"] == "primary"]
            if mode == "ct" and not wit and not prim and len(accept) >= 2:
                cands_note = "几颗备份都没记过指纹、谁也证明不了自己"      # 全库都没指纹、又没有主库那份可比: 按主人的话不猜
            accept = [x for x in cands if x[2]]
            prim = [x for x in accept if x[0]["role"] == "primary"]
            if mode == "ct" and not wit and not prim and len(accept) >= 2:
                accept = []                                          # 谁也证不了自己 -> 走下面的 undecidable, 绝不猜着盖
            if not accept:
                out["undecidable"] += 1
                out["errs"].append("%s@%s: 没有一份能自证对上的源(%s%s) —— 这颗先别动, 用 --mode deep 裁决, 或拿离线备份那份人工修"
                                   % (bid[:12], m["store_name"], "; ".join("%s:%s" % (x[0]["name"], x[1].name) for x in cands[:4]),
                                      ("; " + cands_note) if cands_note else ""))
                mirror_set(c, bid, m["store_id"], rel=rel, state="undecidable", check_at=now(),
                           check_result="修复时没有可自证的源(需 deep 裁决)"); c.commit()
                continue
            s, p, how, sh = max(accept, key=lambda x: x[4])[:4]      # 分量最高的那份当源: deep > 指纹对平别库 > 主库 > 备份 > 只看长度
            if dry:
                out["tried"] += 1
                log("[dry] %s@%s 会从 %s 搬回(%s 那份, 依据 %s)" % (bid[:12], m["store_name"], s["name"], m["store_name"], how))
                continue
            bad_name = ""
            try:
                if tgt.is_file():
                    bad_name = "%s.bad-%s" % (tgt.name, time.strftime("%Y%m%d-%H%M%S"))
                    os.replace(tgt, tgt.with_name(bad_name))          # 坏的那颗改名留着, 不删(主人的删除两步规矩)
            except OSError as ex:
                out["errs"].append("改名坏档失败 %s: %s" % (tgt, ex))
            try:
                ssz, stot, dsz, dsz2 = copy_verified(p, tgt, Pace())
            except OSError as ex:
                out["errs"].append("%s@%s 搬回来失败: %s" % (bid[:12], m["store_name"], ex))
                if bad_name:
                    try: os.replace(tgt.with_name(bad_name), tgt)
                    except OSError: pass
                continue
            out["tried"] += 1
            if ssz != dsz or stot != dsz2:
                out["errs"].append("%s@%s 落盘复验不过(源 %s != 落盘 %s), 已清临时名" % (bid[:12], m["store_name"], ssz[:12], dsz[:12]))
                continue
            okd, ctsh, ptsh, ptsz, err = _maybe_deep(tgt, e, mk)
            state = "synced_deep" if (okd and e and e.get("pt_sha")) else ("synced_ct" if okd else "synced")
            mirror_set(c, bid, m["store_id"], rel=rel, kind=e and e["kind"], ct_bytes=dsz2, ct_sha256=ctsh, state=state,
                       sync_at=now(), check_at=now(),
                       check_result="修好了: 从 %s 搬来(%s), 落盘 sha 复验%s%s" % (s["name"], how, "且回解也对" if state == "synced_deep" else "", (" / 但回解没过:" + err) if not okd else ""),
                       note=("坏的那颗留档为 " + bad_name) if bad_name else None)
            mirror_set(c, bid, s["id"], rel=rel, ct_bytes=stot, ct_sha256=(sh or ctsh),
                       state="synced_ct" if not (how == "deep") else "synced_deep", check_at=now(),
                       check_result="当过 %s 的修复源 @%s" % (m["store_name"], now()))
            con.execute("UPDATE sync_queue SET status='done', done_at=?, last_err=NULL WHERE blob_id=? AND store_id=?",
                        (now(), bid, m["store_id"]))
            con.execute("INSERT INTO audit_log(ts,actor,action,detail) VALUES(?,?,?,?)",
                        (now(), "agent", "vault_repair",
                         "%s@%s 从 %s 搬回并复验(%s 档, 落盘 sha %s, %d 字节)%s" % (bid[:16], m["store_name"], s["name"], mode,
                          (ctsh or "")[:16], dsz2, (" 坏的那颗留档 " + bad_name) if bad_name else "")))
            con.commit()
            out["fixed"] += 1
            log("[修好] %s@%s <- %s (%s, %d 字节)%s" % (bid[:12], m["store_name"], s["name"], how, dsz2, ("  坏档留 " + bad_name) if bad_name else ""))
        c.commit()
        return out
    finally:
        if own: c.close()


# ---------- 看现状 ----------
def status(con=None, show_top=8):
    own = con is None; c = con if not own else db()
    try:
        ensure(c)
        print("库位置(主索引 vault_store 表):")
        for s in _currows(c.execute("SELECT * FROM vault_store ORDER BY CASE role WHEN 'primary' THEN 0 ELSE 1 END, priority, id")):
            d = Path(s["root_path"]); print("   [%s] %-10s role=%-7s  %s  enabled=%s priority=%s  %s"
                                            % ("在" if d.is_dir() else "不在", s["name"], s["role"], s["root_path"], s["enabled"], s["priority"], s["last_seen_at"] or ""))
            if not d.is_dir(): print("        %s" % s["note"])
        print("\n镜像台账 blob_mirror:")
        for r in _currows(c.execute("SELECT state, count(*) n FROM blob_mirror GROUP BY state ORDER BY n DESC")):
            print("   %-14s %d" % (r["state"], r["n"]))
        for r in c.execute("SELECT s.name, m.state, count(*) n FROM blob_mirror m JOIN vault_store s ON s.id=m.store_id"
                           " GROUP BY 1,2 ORDER BY s.role='primary' DESC, 1"):
            pass
        print("\n队列 sync_queue:")
        for r in _currows(c.execute("SELECT status, count(*) n FROM sync_queue GROUP BY status")): print("   %-8s %d" % (r["status"], r["n"]))
        for r in _currows(c.execute("SELECT q.blob_id, s.name, q.tries, q.last_err FROM sync_queue q JOIN vault_store s ON s.id=q.store_id"
                           " WHERE q.status='failed' ORDER BY q.tries DESC LIMIT %d" % show_top)):
            print("   [没成] %s@%s 试过 %d 次: %s" % (r["blob_id"][:12], r["name"], r["tries"], (r["last_err"] or "")[:120]))
        print("\n最近体检 integrity_run:")
        for r in _currows(c.execute("SELECT id,started_at,finished_at,mode,scanned,ok,bad,missing,extra,undecidable,fixed,secs,report_path"
                           " FROM integrity_run ORDER BY id DESC LIMIT 5")):
            print("   #%s %s->%s %s 扫%d 好%d 坏%d 缺%d 多%d 难判%d 修%d %.0fs  %s"
                  % (r["id"], r["started_at"], (r["finished_at"] or "进行中")[-8:], r["mode"], r["scanned"], r["ok"], r["bad"],
                     r["missing"], r["extra"], r["undecidable"], r["fixed"], r["secs"] or 0, r["report_path"] or ""))
        bad = _currows(c.execute("SELECT count(*) n FROM blob_mirror WHERE state IN ('missing','bad_size','bad_ct','bad_deep','undecidable')"))[0]["n"]
        pend = _currows(c.execute("SELECT count(*) n FROM sync_queue WHERE status='pending'"))[0]["n"]
        print("\n总话: 台账里坏/缺/难判 %d 条, 队列待补 %d 条 —— %s"
              % (bad, pend, "干净" if bad == 0 and pend == 0 else "需要补(补用 scan/once; 真要改文件用 fix, 等于主人点头)"))
        return dict(bad=int(bad), pending=int(pend))
    finally:
        if own: c.close()


def main():
    V.require_db()                                # 办哪颗库: --db 或环境变量 FKY_DB
    ap = argparse.ArgumentParser(description="主库↔备库 台账/补齐/修复 (--db 指哪颗库办哪颗库)")
    sp = ap.add_subparsers(dest="cmd")
    sp.add_parser("status")
    p = sp.add_parser("once"); p.add_argument("--files", default="40"); p.add_argument("--mb", default="1500")
    p = sp.add_parser("scan"); p.add_argument("--mode", default="quick", choices=["quick", "ct"]); p.add_argument("--store", default=None)
    p = sp.add_parser("fix"); p.add_argument("--mode", default="ct", choices=["quick", "ct", "deep"]); p.add_argument("--store", default=None); p.add_argument("--limit", default=None); p.add_argument("--dry", action="store_true")
    p = sp.add_parser("enqueue"); p.add_argument("rel"); p.add_argument("--store", default=None)
    p = sp.add_parser("worker"); p.add_argument("--idle", default="20")
    a = ap.parse_args()
    c = db()
    if a.cmd in (None, "status"):
        status(c)
    elif a.cmd == "once":
        run_once(c, max_files=int(a.files), max_mb=int(a.mb), quiet=False)
    elif a.cmd == "scan":
        sid = None
        if a.store:
            s = store_of(c, a.store); sid = s and s["id"]
        r = scan_fill(c, mode=a.mode, store_id=sid)
        print("扫完: 缺 %d, 长度差 %d, 密文 sha 不符 %d, 多出来 %d, 留档证据 %d, 入队 %d  (登记跳过的行 %d)"
              % (r["missing"], r["size"], r["ct_bad"], r["extra"], r["evidence"], r["queued"], r["skip"]))
        print("DONE %s" % ("CLEAN" if not (r["missing"] or r["size"] or r["ct_bad"]) else "NEEDS_WORK"))
    elif a.cmd == "fix":
        sid = store_of(c, a.store)["id"] if a.store else None
        r = repair(c, mode=a.mode, store_id=sid, limit=a.limit, dry=a.dry)
        print("修复: 办 %d 颗(成 %d), 没法裁决 %d, 跳过 %d" % (r["tried"], r["fixed"], r["undecidable"], r["skipped"]))
        for e in r["errs"][:20]: print("   [!] " + e)
        print("DONE %s" % ("FIXED" if r["fixed"] and not r["undecidable"] else ("DRY" if a.dry else ("CLEAN" if not r["tried"] else "SOME_LEFT"))))
    elif a.cmd == "enqueue":
        exp_map, _ = expected(c); m = by_blob(exp_map)
        rel, e = m.get(a.rel, (a.rel, None))
        if a.rel.startswith("c/") or a.rel.startswith("p/") or a.rel.startswith("meta/"): rel, e = a.rel, exp_map.get(a.rel)
        bid = (e or {}).get("blob_id") or a.rel
        ss = [store_of(c, a.store)["id"]] if a.store else None
        n = enqueue(c, [dict(blob_id=bid, vault_rel=rel, kind=(e or {}).get("kind"), ct_bytes=(e or {}).get("ct_bytes"))], stores_ids=ss)
        print("入队 %d 条 (%s -> %s)" % (n, bid[:16], rel))
    elif a.cmd == "worker":
        import threading
        stop = threading.Event()
        try: worker_loop(stop, idle=float(a.idle), log=lambda m: print(m, flush=True))
        except KeyboardInterrupt: stop.set(); print("停")
    c.close()


if __name__ == "__main__":
    main()
