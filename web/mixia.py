# -*- coding: utf-8 -*-
"""mixia.py — 密匣统一入口: 一条命令一个事。

    python mixia.py init <目录> [--pass 口令] [--primary <主库>] [--backup <备库> ...] [--db-backup <db备份目录>] [--export-master-key <导出路径>]
        给这个已存在的目录建一颗空库(db + vault 骨架)。
        三个位置都能空着不给: 默认主库在 <目录>/vault, 无备库, db 备份在主库的 meta 里, 和以前一样。
    python mixia.py web   [--pass 口令]         起 web 服务(先出开库页: 选库 + 输口令; 库清单在 config.json)
    python mixia.py ingest <目录/文件> [--pass 口令]   命令行入库(和 /upload 走同一条管线)

设计口径(2026-12 主人定案, 全新代码, 没有历史包袱):
  · 主索引是 SQLCipher 加密库: 口令 -> PBKDF2(salt=mixia-sqlcipher-v1, 20 万轮) -> 32B -> PRAGMA key
  · 主密钥 32B 与口令无关: init 时随机生成, 只写进库内 vault_key 表, 默认不写 master.key 文件。
    只有显式给了 --export-master-key <路径>, 才把主密钥写到那个位置(由人定, 比如离线 U 盘)。
    db 丢了就靠 db 备份(整颗加密 db 复制件, 里面有 vault_key)恢复, 不是靠数据库旁边那份明文。
  · 库清单 config.json(代码目录, git 忽略, 手动维护): [{"name":"某库","db":"/绝对/路径/media.db"}], 重名取第一个
  · web 开库页 = name(用户名) + 口令(密码), 会话只存 db 路径与口令到内存, 不落盘
"""
import argparse, getpass, json, os, secrets, shutil, sys, threading, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

CFG_FILE = HERE / "config.json"          # 库清单(手动维护, git 忽略)
DB_NAME = "media.db"                     # init 出来的主索引文件名
MK_NAME = "master.key"                   # init 出来的主密钥备份文件


def load_libs(passphrase=None, db=None):
    """把 vault_lib 认到指定库上再 import 别的模块(它们都是 import 时就读库的)。"""
    import vault_lib as V
    if db: V.configure(db=db, passphrase=passphrase)
    elif passphrase: V.configure(passphrase=passphrase)
    return V


def read_config():
    if not CFG_FILE.is_file(): return []
    try:
        data = json.loads(CFG_FILE.read_text("utf-8"))
    except Exception:
        return []
    return data if isinstance(data, list) else []


def write_config(items):
    CFG_FILE.write_text(json.dumps(items, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


# ---------------- init ----------------
def cmd_init(args):
    import sqlcipher3
    import vault_lib as V
    root = Path(args.dir).expanduser().resolve()
    if not root.is_dir():
        raise SystemExit("目录不在: %s —— 要先有目录才建库(防写错路径)" % root)
    dbp = root / DB_NAME
    if dbp.exists():
        raise SystemExit("这颗目录已经有主索引了: %s —— 不覆盖(要另起一颗换个目录, 或先挪走旧的)" % dbp)
    pw = args.pw or os.environ.get("FKY_PASS") or getpass.getpass("设一个开库口令(会再问一遍确认): ")
    pw2 = args.pw or os.environ.get("FKY_PASS") or getpass.getpass("再输一遍确认: ")
    if pw != pw2: raise SystemExit("两遍口令不一样, 没建")
    if len(pw) < 6: raise SystemExit("口令太短(至少 6 位): 以后开库就靠它")

    key = secrets.token_bytes(32)                       # 主密钥: 随机生成, 与口令无关
    c = sqlcipher3.connect(str(dbp))
    try:
        c.execute("PRAGMA busy_timeout=60000")
        c.execute("PRAGMA key = \"x'%s'\"" % V.db_key(pw).hex())
        for s in __import__("ddl_base").DDL_BASE: c.execute(s)
        # artwork 表 + 详情配置表, 新库直接建好
        for s in __import__("ddl_artwork").ARTWORK_DDL: c.execute(s)
        for s in __import__("components").DETAIL_CONFIG_DDL: c.execute(s)
        # series_type: 'series'(剧集, 含综艺/纪录片/课程) 或 'collection'(电影合集)
        try: c.execute("ALTER TABLE series ADD COLUMN series_type TEXT NOT NULL DEFAULT 'series'")
        except Exception: pass
        c.execute("CREATE TABLE IF NOT EXISTS vault_key(id INTEGER PRIMARY KEY, kid TEXT NOT NULL, key_b64 TEXT NOT NULL, note TEXT, added_at TEXT)")
        import base64
        c.execute("INSERT INTO vault_key(kid,key_b64,note,added_at) VALUES(?,?,?,?)",
                  ("fkycrypt-v1", base64.b64encode(key).decode("ascii"), "init 生成, 与口令无关", time.strftime("%Y-%m-%d %H:%M:%S")))
        c.execute("CREATE TABLE IF NOT EXISTS vault_store(id INTEGER PRIMARY KEY, role TEXT NOT NULL, name TEXT NOT NULL UNIQUE, root_path TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, priority INTEGER NOT NULL DEFAULT 0, note TEXT, added_at TEXT, last_seen_at TEXT)")
        # 三个位置都能空着: 主库默认 <目录>/vault, 备库默认没有, db 备份默认在主库的 meta 里
        def _resolve(p, default):
            return Path(str(p)).expanduser().resolve() if p else default
        vault_root = _resolve(getattr(args, "primary", None), root / "vault")
        backups = []
        for b in (getattr(args, "backup", None) or []):
            p = _resolve(b, None)
            if p and p != vault_root and p not in backups:
                backups.append(p)
        db_backup_dir = _resolve(getattr(args, "db_backup", None), vault_root / "meta")
        vault_root.mkdir(parents=True, exist_ok=True)
        for sub in ("c", "p", "a"): (vault_root / sub).mkdir(parents=True, exist_ok=True)
        db_backup_dir.mkdir(parents=True, exist_ok=True)
        c.execute("INSERT INTO vault_store(role,name,root_path,note,added_at) VALUES('primary','主库',?,? ,?)",
                  (str(vault_root), "init 建库时登记", time.strftime("%Y-%m-%d %H:%M:%S")))
        for i, b in enumerate(backups):
            b.mkdir(parents=True, exist_ok=True)
            for sub in ("c", "p", "meta"): (b / sub).mkdir(parents=True, exist_ok=True)
            c.execute("INSERT INTO vault_store(role,name,root_path,note,added_at) VALUES('backup',?,?,?,?)",
                      ("备库%d" % (i + 1), str(b), "init 建库时登记", time.strftime("%Y-%m-%d %H:%M:%S")))
        c.execute("CREATE TABLE IF NOT EXISTS kv_state(kkey TEXT PRIMARY KEY, kval TEXT, note TEXT, updated_at TEXT DEFAULT (datetime('now','localtime')))")
        kv_rows = [("cache_root", "cache", "明文中转根(相对主索引目录算)"),
                   ("sync_bytes_per_sec", "40000000", "备库同步限速"),
                   ("sync_gap_ms", "150", "备库同步每颗之间歇多久"),
                   ("sync_verify", "1", "补备库要不要复算密文 sha"),
                   ("artwork_priority", "poster", "卡片图优先用 poster 还是 screenshot")]
        if getattr(args, "db_backup", None):
            # 只在给了 --db-backup 时才记: 没给就是默认的主库 meta, 不用多记一行
            kv_rows.append(("meta_backup_root", str(db_backup_dir), "db 备份目录(给了 --db-backup 才记; 不给就是主库的 meta)"))
        for k, v, note in kv_rows:
            c.execute("INSERT OR IGNORE INTO kv_state(kkey,kval,note) VALUES(?,?,?)", (k, v, note))
        c.commit()
    finally:
        c.close()

    # 新设计: 默认不写 master.key 文件, 主密钥只在库内 vault_key 表。
    # 只有显式给了 --export-master-key, 才写到那个位置(由人定, 比如离线 U 盘)。
    export_key = getattr(args, "export_master_key", None)
    if export_key:
        p = Path(str(export_key)).expanduser().resolve()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(key)
    (root / "cache").mkdir(exist_ok=True)

    items = read_config()
    name = root.name or str(root)
    items.append({"name": name, "db": str(dbp)})
    write_config(items)
    print("建好了: %s" % dbp)
    print("  主密钥: 只在库内 vault_key 表%s" % (", 已导出到 %s" % export_key if export_key else ", 默认不写 master.key 文件"))
    print("  主库: %s" % vault_root)
    print("  备库: %s" % (", ".join(str(b) for b in backups) if backups else "(没有)"))
    print("  db 备份: %s" % db_backup_dir)
    print("  已加进 %s: name=%s" % (CFG_FILE, name))
    print("  起服务: python mixia.py web  → 开库页输 %s + 口令" % name)


# ---------------- web ----------------
def cmd_web(args):
    items = read_config()
    if not items:
        raise SystemExit("库清单是空的: %s 里写几行 [{\"name\":\"某库\",\"db\":\"/绝对路径/media.db\"}] 再来 "
                         "(README 里有例子, 手动维护即可)" % CFG_FILE)
    seen = {}
    for it in items:
        n = str(it.get("name") or "")
        if n and n not in seen: seen[n] = str(it.get("db") or "")
    if args.pw:
        pick = seen.items() if args.name is None else [(args.name, seen.get(args.name, ""))]
        for n, d in pick:
            if not d or not Path(d).is_file():
                raise SystemExit("name=%s 的 db 不在: %s" % (n, d))
        name, dbp = next(iter(pick))
        _serve(dbp, args.pw, host=args.host, port=args.port, no_page=True,
               https=args.https, cert=args.cert, key=args.key)
        return
    _pick_page(seen, https=args.https, cert=args.cert, key=args.key, port=args.port)


def ensure_cert(cert_dir):
    """自签 TLS 证书: 有 cryptography 就用它生成, 没有就试 openssl, 都没有就回 None(回落 HTTP)。
       证书/私钥默认放给定的目录(库目录), 不是 SSH 密钥 —— SSH 密钥不能当 TLS 证书用。
       自签证书浏览器会提示不安全, 本地用点一次信任就行; 对外用请换正式证书。"""
    d = Path(str(cert_dir))
    d.mkdir(parents=True, exist_ok=True)
    cert, key = d / "cert.pem", d / "key.pem"
    if cert.is_file() and key.is_file():
        return str(cert), str(key)
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        import datetime, ipaddress
        k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mixia.local")])
        now = datetime.datetime.now(datetime.timezone.utc)
        c = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
             .public_key(k.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
             .add_extension(x509.SubjectAlternativeName(
                 [x509.DNSName("localhost"), x509.DNSName("mixia.local"),
                  x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
             .sign(k, hashes.SHA256()))
        key.write_bytes(k.private_bytes(serialization.Encoding.PEM,
                                        serialization.PrivateFormat.TraditionalOpenSSL,
                                        serialization.NoEncryption()))
        cert.write_bytes(c.public_bytes(serialization.Encoding.PEM))
        return str(cert), str(key)
    except Exception:
        pass
    try:
        import subprocess
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(key), "-out", str(cert), "-days", "3650",
                        "-subj", "/CN=mixia.local"],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=60, check=True)
        if cert.is_file() and key.is_file():
            return str(cert), str(key)
    except Exception:
        pass
    return None, None


def _wrap_https(srv, cert, key):
    """给一个 HTTPServer 套上 TLS。没有证书就原样回 HTTP。"""
    if not cert or not key:
        return srv, False
    try:
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        return srv, True
    except Exception as e:
        print("HTTPS 开不起来, 回落 HTTP: %s" % e)
        return srv, False


def _pick_page(seen, https=False, cert=None, key=None, port=None):
    """开库页: 选库(name) + 输口令 -> POST /_open -> 起真服务。端口先用 8090, 真服务端口在库里可另配。
       口令只走 POST, 不进网址: 起好服务后跳到 / , 开库页自己退下, 同一端口让给正式服务。"""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    opts = "".join('<option value="%s">%s</option>' % (n, n) for n in seen)
    page = ('<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">'
            '<meta name="theme-color" content="#07090f">'
            '<meta name="mobile-web-app-capable" content="yes">'
            '<meta name="apple-mobile-web-app-capable" content="yes">'
            '<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">'
            '<title>密匣 · 开库</title>'
            '<style>body{background:#07090f;color:#e9edf4;font-family:"PingFang SC",system-ui,sans-serif;display:grid;place-items:center;height:100vh;height:100dvh}'
            'form{background:#10151f;border:1px solid rgba(255,255,255,.08);border-radius:14px;padding:34px 38px;min-width:340px}'
            'h1{font-size:19px;letter-spacing:.14em;margin:0 0 18px}select,input{width:100%;padding:10px 12px;margin:7px 0;border-radius:9px;'
            'border:1px solid rgba(255,255,255,.14);background:#0b0f18;color:#e9edf4;font-size:14px}'
            'button{width:100%;padding:11px;margin-top:12px;border:0;border-radius:9px;background:#f0b35c;color:#221503;font-weight:700;cursor:pointer}'
            'p{color:#5b6474;font-size:12px;margin:14px 0 0;line-height:1.8}</style></head><body><form method="POST" action="/_open">'
            '<h1>密匣 · 开哪颗库</h1><select name="name">__OPTS__</select>'
            '<input type="password" name="pass" placeholder="开库口令" autocomplete="current-password">'
            '<button type="submit">开库</button><p>库清单在代码目录 config.json(手动维护)。口令不落盘、不进日志。</p>'
            '</form></body></html>').replace("__OPTS__", opts)
    # 注意: 上面这段 CSS 里有 width:100% 这类百分号, 不能用 % 格式化拼 opts, 原代码这么写一启动就报错

    opened = []  # POST 选好的库先记在这儿, 开库页退下后主线程再起正式服务(前台跑, 进程不退出)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers(); self.wfile.write(page.encode("utf-8"))
        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n).decode("utf-8", "replace")
            q = dict(kv.split("=", 1) for kv in body.split("&") if "=" in kv)
            import urllib.parse as up
            q = {k: up.unquote_plus(v) for k, v in q.items()}
            name = q.get("name", ""); pw = q.get("pass", "")
            dbp = seen.get(name)
            if not dbp or not Path(dbp).is_file():
                self.send_response(400); self.send_header("Content-Type", "text/plain; charset=utf-8"); self.end_headers()
                self.wfile.write(("name=%s 的 db 不在" % name).encode("utf-8")); return
            opened.append((dbp, pw))
            # 口令只走 POST, 不进网址: 回一个 2 秒后跳转的页面, 开库页退下, 主线程再起正式服务
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.end_headers()
            self.wfile.write(('<meta http-equiv="refresh" content="2;url=/">'
                              '<p>已开库, 正在跳转到片库…</p>').encode("utf-8"))
            threading.Thread(target=srv.shutdown, daemon=True).start()
    port = int(port or os.environ.get("FKY_PORT") or 8090); HOST = "0.0.0.0"; PORT = port
    srv = ThreadingHTTPServer((HOST, port), H)
    if https:
        if not cert or not key:
            cert, key = ensure_cert(HERE / "tls")
        srv, _ok = _wrap_https(srv, cert, key)
        https = _ok
    scheme = "https" if https else "http"
    print("开库页 %s://127.0.0.1:%d/  (选库 + 输口令; 库清单 config.json)" % (scheme, port))
    try: srv.serve_forever()
    except KeyboardInterrupt: print("收工"); return
    srv.server_close()  # serve_forever 退出后 socket 还占着端口, 不关就起不了正式服务
    if opened:
        dbp, pw = opened[0]
        try:
            # 正式服务用同一份证书(开库页那份), 浏览器不用再认一次
            _serve(dbp, pw, host=HOST, port=PORT, no_page=True,
                   https=https, cert=cert, key=key)
        except SystemExit as e:
            print("开库失败: %s" % e)


def _serve(dbp, passphrase, host, port, no_page=False, stop_after_open=False, https=False, cert=None, key=None):
    import vault_lib as V
    V.configure(db=dbp, passphrase=passphrase)
    V.require_db()
    import media_srv as MS
    import vault_sync as VS
    VS.ensure(VS.db())
    MS.CON = V.conn(V.DBF, timeout=60)
    MS.CUR = MS.CON.cursor()
    MS.LOCK = threading.Lock()
    MS.MK = V.master_key()
    srv = MS.ThreadingHTTPServer((host, port), MS.H)
    if https:
        if not cert or not key:
            cert, key = ensure_cert(Path(str(dbp)).expanduser().resolve().parent / "tls")
        srv, https = _wrap_https(srv, cert, key)
    scheme = "https" if https else "http"
    print("密匣服务 %s://127.0.0.1:%d/  (库 %s)" % (scheme, port, dbp))
    if stop_after_open:
        t = threading.Thread(target=srv.serve_forever, daemon=True, name="pick")
        t.start()
        print("  已开库 → 正式服务在 %d, 开库页退下" % port)
        return
    try: srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
        MS.CON.close()


# ---------------- ingest(命令行入库: 与 /upload 同管线) ----------------
def cmd_ingest(args):
    import vault_lib as V
    V.configure(db=args.db or None, passphrase=args.pw or None)
    V.require_db()
    import ingest_new as IN
    import vault_sync as VS
    VS.ensure(VS.db())  # 同步台账(blob_mirror 等)新库里没有, 入库前先建好, 不然 enc_video 记账会报错
    # 原代码调的 main_extra 在 ingest_new 里不存在, 入库入口是 ingest();
    # 位置参数叫 dir, 不是 path
    # 目录必须在这里展开: ingest() 只认单个文件, 把目录整只丢进去会被当成"无后缀文件"登记,
    # 紧接着 file 管线抛 IsADirectoryError(登记了却没入库, 白留一条坏记录)
    root = Path(args.dir)
    if root.is_dir():
        targets = sorted(x for x in root.rglob("*") if x.is_file())
    elif root.exists():
        targets = [root]
    else:
        print(f"没有这个路径: {root}"); return
    if not targets:
        print(f"目录里没有文件: {root}"); return
    ok = 0
    for t in targets:
        try:
            if IN.ingest(str(t), args.cat, args.vision, del_upload=args.del_upload) is not None:
                ok += 1
        except Exception as e:
            print(f"  FAIL {t}: {e}")
    print(f"INGEST DONE {ok}/{len(targets)}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("init", "web", "ingest"))
    ap.add_argument("dir", nargs="?", default=None, help="init: 目录(必须已存在)")
    ap.add_argument("--pass", dest="pw", default=None, help="开库/设库口令(不给就交互问)")
    ap.add_argument("--name", default=None, help="web: 直接开哪颗库(不给就出开库页)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8090)
    ap.add_argument("--db", default=None)
    ap.add_argument("--primary", default=None, help="init: 主库位置, 空着就是 <目录>/vault")
    ap.add_argument("--backup", action="append", default=[], help="init: 备库位置, 可给多次, 空着就是没有备库")
    ap.add_argument("--db-backup", dest="db_backup", default=None, help="init: db 备份目录, 空着就是主库的 meta")
    ap.add_argument("--export-master-key", dest="export_master_key", default=None, help="init: 把主密钥导出到这个位置, 空着就是不写 master.key 文件")
    ap.add_argument("--https", action="store_true", help="web: 用 HTTPS(自签证书, 没有就回落 HTTP)")
    ap.add_argument("--cert", default=None, help="web: TLS 证书路径, 空着就用自签的")
    # 注意: --key 已被 vault_lib 占用(主密钥文件), TLS 私钥只能叫 --tls-key
    ap.add_argument("--tls-key", dest="key", default=None, help="web: TLS 私钥路径, 空着就用自签的")
    ap.add_argument("--cat", default=None)
    ap.add_argument("--vision", action="store_true")
    ap.add_argument("--del-upload", action="store_true")
    args = ap.parse_args()
    if args.cmd == "init":
        if not args.dir: raise SystemExit("init 要给目录: python mixia.py init <目录>")
        cmd_init(args)
    elif args.cmd == "web":
        cmd_web(args)
    else:
        cmd_ingest(args)


if __name__ == "__main__":
    main()