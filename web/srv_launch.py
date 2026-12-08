# -*- coding: utf-8 -*-
"""srv_launch.py — 起服务前先把「开哪颗库」体检一遍，没问题就前台跑 media_srv.py（这个窗口/终端就是日志）

· 开哪颗库: --db <主索引>（或环境变量 FKY_DB），另可给 --key / --cache / --host / --port —— 全在 vault_lib 里认，
  这颗脚本不写死任何路径；库在哪、主/备角色、端口、cache、ffmpeg、视觉端点都从那颗主索引里读(vault_store / kv_state)
· 已经有人在听端口就报话退下，不再起第二个：media_srv 的 HTTP 服务开了 SO_REUSEADDR，Windows 上硬起会静默
  多出一个影子监听把旧的挡在后面（两个都在听，看不出哪个在管事），所以先探一口再动
· 服务就跑在打开这个脚本的窗口/终端里：窗口就是日志，关了服务就停，想最小化随人；后台跑也行(日志另抄一份进 cache)
· 只监听端口，绝不自动开浏览器 —— Windows/Linux 都一样，浏览器由使用的人自己开
"""
import os, runpy, socket, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)                      # vault_lib / media_srv 都跟代码摞在一起
import vault_lib as V

if V.help_requested(): print(__doc__); raise SystemExit(0)   # 在看帮助: 只报用法, 不开索引不碰端口
V.require_db()                                # 门牌号没给就报话退下(--db 或环境变量 FKY_DB)
HOST = V.HOST
PORT = int(V.PORT)
URL = f"http://127.0.0.1:{PORT}/"


class _Tee:
    """窗口里的话同时抄一份进那颗库 cache\\ 里的 服务启动.log：窗口关了也能回头翻，查故障认这一份"""

    def __init__(self, stream, fh):
        self.s, self.f = stream, fh

    def write(self, b):
        for x in (self.s, self.f):
            try:
                x.write(b); x.flush()
            except Exception:
                pass

    def flush(self):
        for x in (self.s, self.f):
            try:
                x.flush()
            except Exception:
                pass

    def isatty(self):
        try:
            return self.s.isatty()
        except Exception:
            return False


def open_log():
    """开日志并把 stdout/stderr 接上去（失败了不拦路，照样起服务）"""
    try:
        d = str(V.CACHE)
        os.makedirs(d, exist_ok=True)
        fh = open(os.path.join(d, "服务启动.log"), "a", encoding="utf-8-sig", errors="replace", buffering=1)
        fh.write(f"\n===== {time.strftime('%Y-%m-%d %H:%M:%S')} 起服务（--db {V.DBF}，绑 {HOST}:{PORT}，python {sys.executable}）=====\n")
        sys.stdout = sys.stderr = _Tee(sys.__stdout__ or sys.stdout, fh)
        return fh
    except Exception:
        return None


def busy(host=HOST, port=PORT, wait=1.5):
    """TCP 连得上 = 这颗端口有人在听（绑 0.0.0.0 的监听在回环上也接得住）；连不上 = 空着"""
    h = "127.0.0.1" if str(host) in ("0.0.0.0", "::", "") else str(host)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(wait)
    try:
        return s.connect_ex((h, int(port))) == 0
    except OSError:
        return False
    finally:
        s.close()


def key_state():
    """主密钥：只在库内 vault_key 表(要口令才能读)。显式给了 --key 文件时, 那份文件也算。
       没有默认的 master.key 文件, 也没有 cache 里的第二份 —— 新设计, 没有历史包袱。"""
    try:
        V.master_key()
        return True, "在库内 vault_key 表" + (f"(另有显式 --key 文件 {V.KEYF})" if V.KEYF else "")
    except Exception as e:
        return False, f"读不到(口令不对或库不对: {e}) — 勿凭空生成新钥匙, 会成砖"


def main():
    open_log()
    _mode = "主索引 vault_store 表" if V.STORE_MODE == "db" else "vault_store 表还没建(先用主索引同目录的 vault 顶着)"
    print(f"—— 映库·启动体检（库位置读 {_mode}）——")
    print(f"  主索引: {V.DBF}")
    print(f"  明文中转: {V.CACHE}")
    miss = []
    try:
        sts = V.store_stats()
    except Exception as ex:
        print(f"  库位置读岔了: {type(ex).__name__}: {ex}")
        sts = [dict(role="primary", name="?", root=str(V.VAULT), present=os.path.exists(str(V.VAULT)), writable=False, err="")]
    for s in sts:
        tag = "主库(写库)" if s["role"] == "primary" else "备库(镜像)"
        e = bool(s["present"])
        print(f"  {tag} {s['name']}: {'在' if e else '★ 不在'}  {s['root']}" + ("  能写" if s.get("writable") else ""))
        if not e:
            if s["role"] == "primary":
                miss.append("密文库(主库 " + s["name"] + ")")
            else:
                print(f"      （这颗备库不在不影响出片: 主库那份照放, 它回来之后后台按队列把欠的补齐 —— 台账在 blob_mirror）")
    for name, p in (("主索引", V.DBF), ("cache 中转", V.CACHE)):
        e = os.path.exists(str(p))
        print(f"  {name}: {'在' if e else '★ 不在'}  {p}")
        if not e:
            miss.append(name)
    k, note = key_state()
    print(f"  主密钥: {'在' if k else '★ 不在'}  {note}")
    if not k:
        miss.append("主密钥")

    if busy():
        print(f"  端口 {PORT}: 已经有服务在听了 → 浏览器直接开 {URL} ，不用再起第二个")
        print(f"           要重开就先关掉那个日志窗口(或停掉那个进程)，再起一次")
        return 0
    print(f"  端口 {PORT}: 空闲，这就起（绑 {HOST}:{PORT}，别的设备也能连，当内网 NAS 用）")
    if miss:
        print(f"  提醒：{'、'.join(miss)} 不在 —— 页面和接口照开，但主库缺了就出片 404；先把盘插好/"
              f"把路径改对（加/换库：python migrate_stores.py --db <主索引> --backup 新位置），再起")

    print(f"—— 起服务：{URL} 是片库页（库体检在 {URL}integrity）· 这个窗口就是日志（关掉即停，可最小化）——")
    sys.stdout.flush()
    runpy.run_path(os.path.join(HERE, "media_srv.py"), run_name="__main__")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except KeyboardInterrupt:
        print("\n（断了，服务停下）")
        sys.exit(0)
    except Exception as e:
        print(f"\n起不来：{type(e).__name__}: {e}")
        sys.exit(1)
