# -*- coding: utf-8 -*-
"""vault_lib.py — 加密原语 + 运行配置层(一份代码开多颗库)

主索引本身是 SQLCipher 加密库(2026-12 主人令: db 与钥匙合成一件事, 不再靠外部明文索引):
  · 开锁用的是**口令** -> PBKDF2-HMAC-SHA256(salt=mixia-sqlcipher-v1, 20 万轮, 32B) -> PRAGMA key = x'<hex>'
  · 这三个常数(KDF_SALT/KDF_ITERS/hash)写死在代码里: 改了以后旧库开不开, 得先跑迁移脚本 rekey
  · 库内另存一份**主密钥** 32B(vault_key 表, kid=fkycrypt-v1, base64): 密文库里的每一颗都是拿它派生的, 与口令无关
  · 主密钥只住在库里, 不写明文文件: init 默认不写 master.key, 也不在 cache 里留第二份。
    只有人显式给了 --key / --export-master-key, 才认/写那一份文件, 位置由人定。
    db 丢了就靠 db 备份(整颗加密 db 复制件, 里面有 vault_key)恢复, 不是靠数据库旁边那份明文。

一颗「库」= 主索引(SQLCipher 加密) + 主密钥(32B, 只在库内 vault_key 表) + 密文库(1 主 + 0..N 备)。这几处的位置一个字都不写死在代码里:
  命令行    --db <主索引>  [--key <显式指定的钥匙文件>] [--cache <明文中转根>] [--host 0.0.0.0] [--port 8090]
  环境变量   FKY_DB / FKY_KEY / FKY_CACHE / FKY_HOST / FKY_PORT   (命令行给了先认命令行, 没给才看环境)
  都没给    主索引认不出来就 require_db() 报话退下 —— 绝不猜着开一颗不相干的库;
            cache 默认「主索引同目录/cache」
  库里自带   密文库主/备位置与角色 = vault_store 表; 端口/监听/cache/ffmpeg/ffprobe/视觉端点/同步限速 = kv_state 表
            —— 换机器换系统只改库里那几行, 代码一字不用动; 库里写相对路径就按主索引所在目录算

于是「--db 不同」的两个进程 = 两颗互不相干的库(各自的库位置、各自的端口、各自的中转、各自的台账), 代码只有一份。

加密布局: 密文库 c\\<blob前2位>\\<blob_id>.bin 视频 | p\\ 预览拼帧 | meta\\ 索引db备份(整颗加密 db 复制件, 拿同一口令就能开) —— 库里只有密文, 没有任何明文
视频分块: 明文 1MiB/块, nonce = 文件 nonce(12B) XOR be16(block_no<<16), 密文块 = 1MiB+16
小文件:   整份加密, nonce 12B 随机;  file_key = HKDF-SHA256(MK, salt=b"fkycrypt-v1", info=b"blob:"+blob_id)
"""
import hashlib, os, sys, time, uuid
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
try:
    import sqlcipher3 as _sqldb            # 加密主索引用 SQLCipher(上游轮子, 不依赖 brew)
except ImportError:                        # 没装就报一句人话, 别抛一堆 traceback
    _sqldb = None

CODE_DIR = Path(__file__).resolve().parent      # 代码摞在哪(跟代码走的东西只有界面皮)
_BASE = CODE_DIR                                # 相对路径按哪儿算: 认了主索引就按主索引所在目录算
CFG = {"db": None, "key": None, "cache": None, "host": None, "port": None, "pass": None}
_ENV = {"db": "FKY_DB", "key": "FKY_KEY", "cache": "FKY_CACHE", "host": "FKY_HOST", "port": "FKY_PORT", "pass": "FKY_PASS"}

# 口令 -> db 开锁密钥: 这条链上的三个常数写死, 改了以后旧库要 rekey 才开得开
KDF_SALT = b"mixia-sqlcipher-v1"; KDF_ITERS = 200_000; KDF_HASH = "sha256"
KDF_SALT_LEGACY = b"fkycrypt-v1"; KDF_ITERS_LEGACY = 100_000      # 迁移认旧链用(rekey 时试)

# 下面这些都得等 configure() 认了哪颗库才算得出值, 认之前先是这些默认
DBF = KEYF = KEYF_OLD = CACHE = LEGACY = None
KV = {}
FFMPEG = "ffmpeg"; FFPROBE = "ffprobe"; VISION_API = "http://127.0.0.1:8080/v1/chat/completions"
HOST = "0.0.0.0"; PORT = 8090
STORES = []; STORES_MODE = ""; VAULT = None; STORE_MODE = ""; LOC = {}
CHUNK = 1024*1024
OVER = 16


def _abs_user(p):
    """人在命令行给的路径: 绝对的照用, 相对按当前工作目录算(shell 的老习惯), ~ 认家目录"""
    q = Path(str(p)).expanduser()
    return q if q.is_absolute() else (Path.cwd()/q).resolve()


def _abs(p, default=None):
    """库里的值(kv_state / vault_store): 绝对的照用, 相对按主索引所在目录算 —— 整库搬走不用改一行"""
    if p in (None, ""): p = default
    if p in (None, ""): return None
    q = Path(str(p)).expanduser()
    return q if q.is_absolute() else (_BASE/q).resolve()


def _int(v, default):
    try: return int(str(v).strip())
    except Exception: return default


def _db(db=None):
    """连主索引: 本模块只 SELECT 不写。统一走 conn() —— 主索引是 SQLCipher 加密库, 明文 sqlite3 一开就报错。
       注意: 门牌号没给或那颗索引不在就干脆别连 —— 一 connect 就顺手造出一颗空库, 会把人吓一跳"""
    p = DBF if db is None else db
    if p in (None, "") or not Path(str(p)).is_file():
        return None
    return conn(p)


# ---- 加密连接层: 全代码开库只走这一个口 ----
def db_key(passphrase):
    """口令 -> 32B 开锁密钥(PBKDF2-HMAC-SHA256, 常数写死)。空口令直接报错, 不猜。"""
    if passphrase in (None, ""): raise ValueError("没给口令: db 是加密的, 不给口令开不开")
    if _sqldb is None: raise RuntimeError("没装 sqlcipher3: python -m pip install sqlcipher3-wheels")
    return hashlib.pbkdf2_hmac(KDF_HASH, str(passphrase).encode("utf-8"), KDF_SALT, KDF_ITERS)

# 开库失败的话(口令错/缺库/缺口令)记在这一处, conn() 抛出, 调用方接住 —— SQLCipher 口令错不会当场炸,
# 是第一条 SQL 才炸, 所以必须探一句; 探完把话存下来, 后面每次再开同一颗库就直接报同一句
_OPEN_ERR = {}

def conn(db=None, passphrase=None, timeout=30):
    """开一颗加密主索引。passphrase 不给就取 configure 认下来的那一份(或环境变量)。
       口令不对: SQLCipher 不会当场报错, 是第一条 SQL 才炸 —— 所以这儿探一句 pragma 就验明文, 验不过报人话。"""
    p = Path(str(db if db not in (None, "") else (DBF or ""))).expanduser() if (db not in (None, "") or DBF) else None
    if p is None:
        raise SystemExit("没给主索引在哪: 命令行加 --db <路径>, 或环境变量 FKY_DB")
    if not p.is_file():
        raise FileNotFoundError("主索引不在: %s" % p)
    kw = passphrase if passphrase not in (None, "") else CFG.get("pass")
    if kw in (None, ""):
        raise SystemExit("没给口令: db 是加密的 —— 命令行 --pass <口令>, 或环境变量 FKY_PASS, 或在网页上输口令开库")
    ek = (str(p), str(kw))
    if _OPEN_ERR.get(ek): raise SystemExit(_OPEN_ERR[ek])
    c = _sqldb.connect(str(p), timeout=timeout, check_same_thread=False)
    try: c.execute("PRAGMA busy_timeout=%d" % int(max(30, timeout) * 1000))
    except Exception: pass
    try: c.execute("PRAGMA key = \"x'%s'\"" % db_key(kw).hex())
    except Exception as e: raise SystemExit("SQLCipher 装得不正: %s" % e)
    try: c.execute("SELECT count(*) FROM sqlite_master").fetchone()      # 探一句: 口令对不对
    except Exception:
        c.close()
        msg = "口令不对, 或这颗 db 不是同一套 KDF 建的(%s)" % p
        _OPEN_ERR[ek] = msg
        raise SystemExit(msg)
    c.text_factory = str
    try: c.row_factory = _row_factory
    except Exception: pass
    return c

_row_factory = None      # 要 Row 的调用方自己设(VS.db 照旧), 这里不越权


def mk_from_file(path=None):
    """读显式指定的钥匙文件那 32 字节(没有指定或没有就 None)。没指定 --key 就不读任何默认文件。"""
    q = path or KEYF
    if q in (None, ""): return None
    q = Path(str(q))
    return q.read_bytes() if q.is_file() else None


_KV_KEYS = ("cache_root","legacy_backup_readonly","ffmpeg","ffprobe","vision_api","listen_host","port",
            "sync_bytes_per_sec","sync_gap_ms","sync_verify","check_workers","ingest_path_rules","meta_backup_root")


def _kv_from_db():
    out = {}
    try:
        c = _db()
        if c is None: return out
        try:
            for k, v in c.execute("SELECT kkey,kval FROM kv_state WHERE kkey IN (%s)" % ",".join("?"*len(_KV_KEYS)), _KV_KEYS):
                out[k] = v
        finally: c.close()
    except Exception: pass
    return out


def kv(k, default=None, refresh=False):
    """可调参数都在主索引 kv_state(能进数据库的不留文件)。没记录就用默认; 标了 int 的自动转。"""
    if refresh: globals()["KV"] = _kv_from_db()
    v = KV.get(k)
    if v is None or str(v).strip() == "": return default
    if isinstance(default, int):
        try: return int(v)
        except Exception: return default
    return v


# ---- 库位置与角色(主/备全写在主索引 vault_store 表里: 1 主 + 0..N 备, 备可开关可没有) ----
def _load_stores():
    """从主索引读库位置: role='primary' 那颗是写库(新内容只落它), role='backup' 的是镜像备库。
       顺序: 主在前, 备按 priority 再按 id —— 读/修都照这个顺序找"另一份对得上指纹的"。
       表还没建或没启用的行: 先用「主索引同目录/vault」顶着并标个模式让上层看得见, 不让服务因此趴下。"""
    global STORES, STORES_MODE
    rows = []; mode = "db"
    try:
        c = _db()
        if c is not None:
            try:
                rows = list(c.execute("SELECT id,role,name,root_path,enabled,priority,coalesce(note,'') FROM vault_store "
                                      "WHERE enabled=1 ORDER BY CASE role WHEN 'primary' THEN 0 ELSE 1 END, priority, id"))
            finally: c.close()
    except Exception: rows = []
    if not rows:
        mode = "no-store"
        rows = [(1,"primary","(默认)", "vault", 1, 0,
                 "vault_store 表还没建或没启用的行: 先用「主索引同目录/vault」顶着, 跑 migrate_stores.py 登记即可")]
    out = []
    for r in rows:
        try: pr = int(r[5])
        except Exception: pr = 0
        out.append({"id": int(r[0]), "role": r[1], "name": r[2], "root": _abs(r[3], "vault"),
                    "enabled": int(r[4]), "priority": pr, "note": r[6]})
    STORES = out; STORES_MODE = mode
    return out


def stores(refresh=False):
    if refresh or not STORES: _load_stores()
    return STORES


def reload_stores(): return _load_stores()


def primary():
    s = [x for x in stores() if x["role"] == "primary"]
    return s[0] if s else (stores()[0] if stores() else None)


def backups(): return [x for x in stores() if x["role"] == "backup"]


def store_by(ref):
    """按 id 或名字找一颗库配置"""
    for s in stores():
        if str(s["id"]) == str(ref) or s["name"] == ref: return s
    return None


def store_stats(count=False):
    """给界面/启动体检用: 每颗库 位置/角色/在不在/能不能写(+可选现场数多少颗多少字节 —— 数档要走全库, 平时别开)"""
    out = []
    for s in stores(refresh=True):
        d = Path(s["root"]); ok = d.is_dir(); n = 0; tot = 0; err = ""
        if ok:
            if count:
                try:
                    for dp,dn,fn in os.walk(d):
                        for f in fn:
                            try:
                                sz = os.stat(os.path.join(dp,f)).st_size; n += 1; tot += sz
                            except OSError: pass
                except OSError as e: err = str(e)
        else: err = "目录不在(盘没插?)"
        out.append({"id":s["id"],"role":s["role"],"name":s["name"],"root":str(d),
                    "enabled":s["enabled"],"priority":s["priority"],"note":s.get("note",""),
                    "present":ok,"writable":_writable(d) if ok else False,"files":n,"bytes":tot,"err":err})
    return out


def _writable(d):
    """能不能写: 试写一颗小哨兵再删掉(只删自己刚写的, 不碰库里的东西)"""
    try:
        t = Path(d)/(".write_test_%d" % os.getpid())
        t.write_bytes(b""); t.unlink()
        return True
    except OSError:
        return False


# ---- 认库: 命令行 + 环境 -> 这一份进程开哪颗库 ----
def configure(db=None, key=None, cache=None, host=None, port=None, passphrase=None):
    """定下这一份进程开哪颗库。可反复调; 调过之后 DBF/KEYF/CACHE/HOST/PORT/VAULT/LOC 全按新值现拼。
       没给的参数往上看环境变量, 再看这颗库的 kv_state, 最后用代码默认 —— 库在哪这件事绝不瞎猜。
       passphrase 只进 CFG(开库时用), 绝不落盘、绝不打印 —— 口令本身不写进任何文件。"""
    global CFG, _BASE, DBF, KEYF, KEYF_OLD, CACHE, LEGACY, KV
    global FFMPEG, FFPROBE, VISION_API, HOST, PORT, VAULT, STORE_MODE, LOC
    for k, v in (("db",db),("key",key),("cache",cache),("host",host),("port",port),("pass",passphrase)):
        if v not in (None, ""): CFG[k] = str(v)
    for k, e in _ENV.items():
        if CFG.get(k) in (None, "") and os.environ.get(e): CFG[k] = os.environ[e]
    DBF = _abs_user(CFG["db"]) if CFG.get("db") not in (None, "") else None
    _BASE = DBF.parent if DBF is not None else CODE_DIR
    KEYF = _abs_user(CFG["key"]) if CFG.get("key") not in (None, "") else None
    KV = _kv_from_db()
    CACHE = _abs_user(CFG["cache"]) if CFG.get("cache") not in (None, "") else _abs(KV.get("cache_root"), "cache")
    KEYF_OLD = None                                                          # 新设计: 没有 cache 里的第二份钥匙, 主密钥只在库内
    LEGACY = _abs(KV.get("legacy_backup_readonly"))                          # 老的离线备份在哪: 只当备注溯源, 运行不依赖、也不进库位置表
    FFMPEG = KV.get("ffmpeg") or "ffmpeg"
    FFPROBE = KV.get("ffprobe") or "ffprobe"
    VISION_API = KV.get("vision_api") or "http://127.0.0.1:8080/v1/chat/completions"
    HOST = CFG.get("host") or KV.get("listen_host") or "0.0.0.0"
    PORT = _int(CFG.get("port") or KV.get("port"), 8090)
    _load_stores()
    STORE_MODE = STORES_MODE                                                 # 'db'=库位置来自主索引 vault_store; 'no-store'=表没建, 先用同目录 vault 顶着
    p = primary()
    VAULT = p["root"] if p else _abs("vault", "vault")                        # 写库(新内容只落这颗): 读定位请用 locate()
    LOC = {"vault_root":str(VAULT),"vault_role":(p.get("role") if p else "primary"),"vault_name":(p.get("name") if p else "(默认)"),
           "backups":[{"name":b["name"],"root":str(b["root"])} for b in backups()],
           "cache_root":str(CACHE),"key_file":str(KEYF or ""),"db_file":str(DBF),"legacy_backup_readonly":str(LEGACY or ""),
           "ffmpeg":FFMPEG,"ffprobe":FFPROBE,"vision_api":VISION_API,"listen_host":HOST,"port":PORT,
           "_说明":"兼容视图(值按 命令行 > 环境变量 > 主索引 kv_state/vault_store > 代码默认 现拼): 库位置与主/备角色在主索引 vault_store 表, "
                   "其余可调参数在 kv_state 表。新代码请用 stores()/locate()/kv(); 老脚本照旧能读这一份。"}
    return CFG


def configure_from_argv(argv=None, strip=True):
    """从命令行认 --db/--key/--pass/--cache/--host/--port(剩下不认的参数原样退回, 各脚本自己 argparse)。
       模块载入时自动跑一次 —— 于是每种入口(-h/--help 也算)都不用再各自处理这几个参数。"""
    argv = list(sys.argv[1:] if argv is None else argv)
    import argparse
    ap = argparse.ArgumentParser(add_help=False)
    for f in ("--db", "--key", "--pass", "--cache", "--host", "--port"): ap.add_argument(f)
    a, rest = ap.parse_known_args(argv)
    kw = getattr(a, "pass", None)      # argparse 把 --pass 存成 a.pass
    configure(db=a.db, key=a.key, cache=a.cache, host=a.host, port=a.port, passphrase=kw)
    if strip: sys.argv = [sys.argv[0]] + rest                                 # 把配置参数摘掉, 免得撞上各脚本自己的 argparse
    return rest


def help_requested(argv=None):
    """主人在看帮助(-h/--help): 这时候只报用法, 别去开索引、别去建中转目录"""
    argv = sys.argv[1:] if argv is None else list(argv)
    return any(x in ("-h", "--help") for x in argv)


def require_db():
    """开门先看门牌号: 主索引在哪没给就报话退下(不给就猜一颗库, 迟早串库)。在看帮助时不拦路。"""
    if help_requested(): return None
    if DBF is None:
        raise SystemExit("没给主索引在哪: 命令行加 --db <主索引路径>, 或设环境变量 FKY_DB;"
                         " 主密钥只在库内, 开库要口令; 中转默认主索引同目录的 cache")
    if not Path(DBF).is_file():
        raise SystemExit("主索引开不开: %s —— 路径对不对? 库在哪、端口多少都写在这颗索引里" % DBF)
    return DBF


def stage(*parts):
    """cache 下的明文中间态目录(自动建)。明文只当过路货, 加密校验通过后一律删干净。"""
    d = CACHE.joinpath(*parts); d.mkdir(parents=True, exist_ok=True); return d


def _norm_rel(rel):
    r = str(rel or "").strip()
    if r.startswith("vault:"): r = r[len("vault:"):]
    r = r.strip("/\\")
    return r or None


def vrel(p, store=None):
    """密文绝对路径 -> 库内相对定位(用 / 分隔)。库里存这个, 库搬到哪都不怕、主备两边路径一模一样。
       给哪颗库就用哪颗的根算; 没给就主库优先、再依次试启用的各颗(主备同构, 文件名是 blob_id 不会撞)。"""
    q = Path(str(p))
    roots = []
    if store is not None:
        s = store if isinstance(store, dict) else store_by(store)
        if s: roots = [s["root"]]
    roots.append(VAULT)
    roots += [s["root"] for s in stores() if s["root"] not in roots]
    for root in roots:
        try: return q.resolve().relative_to(Path(root).resolve()).as_posix()
        except Exception: pass
    return q.as_posix()


def vpath(rel):
    """库内相对定位(或 vault:xxx / 绝对路径) -> 写库(主库)里的绝对路径。老接口, 新代码定位一律走 locate()"""
    r = _norm_rel(rel)
    if r is None: return None
    p = Path(r)
    return p if p.is_absolute() else VAULT/p


def vpath_of(store, rel):
    """指定某颗库(store 行 / 名字 / id)里这颗密文的绝对路径 —— 主备同构, 同一份 vault_rel 在哪颗库就是哪颗"""
    s = store if isinstance(store, dict) else store_by(store)
    if s is None: return None
    r = _norm_rel(rel)
    if r is None: return None
    p = Path(r)
    return p if p.is_absolute() else Path(s["root"])/p


def locate(rel, refresh=False):
    """按 主→备 顺序找这颗密文, 返回 (store, 路径); 启用的库里都没有 -> (None, None)。
       定位只认 vault_rel + 数据库里的库位置, 索引里那个老绝对 vault_path 不当兜底。"""
    for s in stores(refresh):
        p = vpath_of(s, rel)
        try:
            if p is not None and p.is_file(): return s, p
        except OSError: pass
    return None, None


def locate_all(rel, refresh=False):
    """每颗启用的库里这颗该在哪: [(store, 路径)] —— 体检与修复照着这张表逐颗对"""
    return [(s, vpath_of(s, rel)) for s in stores(refresh)]


def vref(rel):
    """库内相对定位 -> 写在索引 path 列里的规范地址(以库内密文为主)"""
    return "vault:"+str(rel or "").lstrip("/\\")


def master_key(mk=None, passphrase=None):
    """主密钥 32B: 认的顺序 —— 显式给的 mk > 显式指定的 --key 文件 > 库内 vault_key 表(要口令)。
       绝不凭空生成新钥匙 —— 换了钥匙全库密文就成砖。
       新设计: 没有默认的 master.key 文件, 也没有 cache 里的第二份。db 丢了就靠 db 备份恢复, 备份里有 vault_key。"""
    if mk is not None: return mk
    f = mk_from_file()
    if f is not None: return f
    kw = passphrase if passphrase not in (None, "") else CFG.get("pass")
    if kw not in (None, "") and DBF is not None and Path(str(DBF)).is_file():
        try:
            c = conn(DBF, kw)
            try: row = c.execute("SELECT kid,key_b64 FROM vault_key ORDER BY id DESC LIMIT 1").fetchone()
            finally: c.close()
            if row:
                import base64 as _b64
                return _b64.b64decode(row[1])
        except Exception:
            pass
    raise FileNotFoundError("主密钥不在库内 vault_key 表(口令不对或库不对) — 勿自动生成新钥匙, 会成砖")


def blob_id(): return uuid.uuid4().hex


def blob_key(bid, mk=None):
    hk = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"fkycrypt-v1", info=b"blob:"+bid.encode())
    return hk.derive(mk if mk is not None else master_key())


def nonce_blk(base, i):
    b = bytearray(base); x = (i<<16).to_bytes(8, "big")
    for j in range(8): b[j+4] ^= x[j]
    return bytes(b)


def enc_stream(src_path, bid, base_nonce, out_path, mk=None, want_ct_sha=False):
    """分块加密整个文件 -> (pt_sha, pt_size, ct_size); want_ct_sha=True 时多回一个密文 sha256(边写边算, 不多读一次盘)"""
    c = ChaCha20Poly1305(blob_key(bid, mk)); h = hashlib.sha256(); hc = hashlib.sha256() if want_ct_sha else None
    pt = ct = 0
    with Path(src_path).open("rb") as fi, Path(out_path).open("wb") as fo:
        i = 0
        while True:
            blk = fi.read(CHUNK)
            if not blk: break
            h.update(blk); pt += len(blk)
            out = c.encrypt(nonce_blk(base_nonce, i), blk, None)
            fo.write(out); ct += len(out); i += 1
            if hc is not None: hc.update(out)
    if want_ct_sha: return h.hexdigest(), pt, ct, hc.hexdigest()
    return h.hexdigest(), pt, ct


def dec_range(ct_path, bid, base_nonce, pt_start, length, mk=None):
    """解密明文区间[pt_start, pt_start+length) -> bytes (seekable 播放核心)"""
    if length <= 0: return b""
    c = ChaCha20Poly1305(blob_key(bid, mk))
    b0 = pt_start//CHUNK; bend = (pt_start+length-1)//CHUNK
    p = Path(ct_path); total = p.stat().st_size
    out = bytearray()
    with p.open("rb") as f:
        for bi in range(b0, bend+1):
            s_off = bi*(CHUNK+OVER); e_off = min((bi+1)*(CHUNK+OVER), p.stat().st_size)
            f.seek(s_off); cbuf = f.read(e_off-s_off)
            if not cbuf: break
            pt_blk = c.decrypt(nonce_blk(base_nonce, bi), cbuf, None)
            lo = max(pt_start-bi*CHUNK, 0); hi = min(pt_start+length-bi*CHUNK, len(pt_blk))
            out += pt_blk[lo:hi]
    return bytes(out)


def enc_whole(src_path, bid, nonce, mk=None):
    data = Path(src_path).read_bytes()
    return ChaCha20Poly1305(blob_key(bid, mk)).encrypt(nonce, data, None), data


def dec_whole(ct_path, bid, nonce, mk=None):
    return ChaCha20Poly1305(blob_key(bid, mk)).decrypt(nonce, Path(ct_path).read_bytes(), None)


def _dec_blk_static(ct_path, bid, nonce_hex, bi, mk=None):
    """解第bi块(明文); 越界/损坏返回None"""
    try:
        p = Path(ct_path); total = p.stat().st_size
        s = bi*(CHUNK+OVER); e = min((bi+1)*(CHUNK+OVER), total)
        if s >= total: return None
        with p.open("rb") as f:
            f.seek(s); cbuf = f.read(e-s)
        return ChaCha20Poly1305(blob_key(bid, mk)).decrypt(nonce_blk(bytes.fromhex(nonce_hex), bi), cbuf, None)
    except Exception:
        return None


def target(kind, bid):
    d = VAULT/kind/bid[:2]; d.mkdir(parents=True, exist_ok=True)
    return d/(bid+".bin")


def ct_size_for(pt_size):
    n = (pt_size+CHUNK-1)//CHUNK
    return pt_size+n*OVER, n


SNAP_DDL = ("CREATE TABLE IF NOT EXISTS meta_snapshot(bak_id TEXT PRIMARY KEY, path TEXT NOT NULL UNIQUE, "
            "bytes INTEGER NOT NULL, sha256 TEXT NOT NULL, made_at TEXT)")
SNAP_COLS = "bak_id,path,bytes,sha256,made_at"


def meta_dir():
    """db 备份放在哪: kv_state 里给了 meta_backup_root 就用它(init 时 --db-backup 指定的),
       没给就是主库的 meta, 和以前一样。相对路径按主索引所在目录算, 绝对路径照用。"""
    root = KV.get("meta_backup_root") if isinstance(KV, dict) else None
    return _abs(root, "vault/meta") if root not in (None, "") else (VAULT / "meta")


def meta_backup(db_path=None, con=None):
    """索引 db 备份 = 把主索引那一整颗加密 db 复制一份到 <db备份目录>/<bak_id>.db。
       db 本身就是 SQLCipher 加密库 -> 不用再套一层: 复制过去就是密文, 拿同一口令就能开。
       副本不重新上锁(原样字节) —— 事后想给备份单独换口令: 拿它开库跑一句 PRAGMA rekey 即可。
       台账(path/大小/sha/时间)记进主索引 meta_snapshot 表; 页面上只列清单, 删除/恢复都在文件系统上做。"""
    import hashlib
    src = Path(str(db_path or DBF)).expanduser()
    if not src.is_file(): raise FileNotFoundError("主索引不在: %s" % src)
    bak_id = blob_id()[:16]
    d = meta_dir(); d.mkdir(parents=True, exist_ok=True)
    dst = d/(bak_id+".db")
    tmp = dst.with_suffix(".db.part")
    h = hashlib.sha256(); n = 0
    with src.open("rb") as fi, tmp.open("wb") as fo:
        while True:
            b = fi.read(1 << 20)
            if not b: break
            n += len(b); h.update(b); fo.write(b)
    tmp.rename(dst)                                              # 先落一半再改名: 断在半路不留半个成品
    own = con is None
    c = con if not own else conn(DBF, timeout=60)
    try:
        c.execute(SNAP_DDL)
        c.execute("INSERT OR REPLACE INTO meta_snapshot(bak_id,path,bytes,sha256,made_at) VALUES(?,?,?,?,?)",
                  (bak_id, str(dst), n, h.hexdigest(), time.strftime("%Y-%m-%d %H:%M:%S")))
        if own: c.commit()
    finally:
        if own: c.close()
    return bak_id


def backup_reap(ids, con=None):
    """把盘上这几颗备份 .db 改名收走(台账没行也能收, 用于「手工删了台账行/挪了文件」这类对不上账的情况)。"""
    own = con is None
    c = con if not own else conn(DBF, timeout=60)
    n = 0
    try:
        # 新的 db 备份目录 + 老的主库 meta 都看一眼, 免得换过位置后旧备份收不走
        for d in {meta_dir(), VAULT / "meta"}:
            if d.is_dir():
                for i in ids:
                    for f in (d/(str(i)+".db"), d/(str(i)+".db.part")):
                        if f.is_file(): f.rename(f.with_suffix(f.suffix+".deleted")); n += 1
        if own: c.commit()
    finally:
        if own: c.close()
    return n


def backup_rows(con=None, limit=200):
    """索引 db 备份清单(新的在前) —— 只列, 不动手。"""
    own = con is None
    c = con if not own else conn(DBF, timeout=60)
    try:
        c.execute(SNAP_DDL)
        if own: c.commit()
        return list(c.execute("SELECT %s FROM meta_snapshot ORDER BY made_at DESC LIMIT ?" % SNAP_COLS, (limit,)))
    finally:
        if own: c.close()


def backup_delete(bak_id, con=None):
    """删一份备份: 台账行删掉 + vault/meta 那颗 .db 改名 .db.deleted 留着(不直接删)。"""
    own = con is None
    c = con if not own else conn(DBF, timeout=60)
    try:
        c.execute(SNAP_DDL)
        row = c.execute("SELECT path FROM meta_snapshot WHERE bak_id=?", (bak_id,)).fetchone()
        if row:
            c.execute("DELETE FROM meta_snapshot WHERE bak_id=?", (bak_id,))
            if own: c.commit()
            p = Path(row[0])
            if p.is_file(): p.rename(p.with_suffix(".db.deleted"))   # 不直接删: 改名留着当证据
            return True
        if own: c.commit()
        return bool(backup_reap([bak_id], con=c))                   # 台账里没有那行(例如手工动过文件) -> 照样把盘上那颗改名收走

    finally:
        if own: c.close()
# 载入即认库: 命令行 + 环境变量里的 --db/--key/--cache/--host/--port(各脚本不用自己处理这几个)
configure_from_argv()
