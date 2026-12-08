# -*- coding: utf-8 -*-
"""migrate_stores.py — 给一颗库登记「密文库在哪 + 谁是主谁是备」, 顺手把可调参数铺进主索引

为什么要有这颗脚本: 库软件自己管冗余与体检, 靠的就是主索引里两张表 ——
  · `vault_store`: role=primary(写库, 新内容只落它) / role=backup(镜像备库, 0..N 颗、可开关), enabled 开关, priority 定读与修的先后
  · `blob_mirror` / `sync_queue` / `integrity_run` 一并建好(语义见 vault_sync.py 顶上那段), 空台账时按现有登记铺一层种子行
  · `kv_state`: 同步限速、cache 中转、监听地址、端口、ffmpeg/ffprobe、视觉端点 这类可调参数都在库里 —— 换机器换系统只改库里的行, 代码不动

用法(照抄即用; --db 指哪颗库就登记哪颗库, 也可设环境变量 FKY_DB):
  python migrate_stores.py --db <主索引> --dry                                   # 先看要改什么, 一个字不落盘
  python migrate_stores.py --db <主索引>                                         # 表里已有主库就只补缺的参数
  python migrate_stores.py --db <主索引> --primary /盘/写库 --backup /盘/备库 [--backup 另一颗]
以后加/换备库不用改代码: 往 vault_store 加一行, 或再跑一遍这颗脚本给 --backup。
"""
import argparse, re, sqlite3, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vault_lib as V
import vault_sync as VS

# 缺了就补默认的调参(已存在的行一律不动): 限速是给慢盘兜底的, 真要快自己在 kv_state 里改
TUNE = [("sync_bytes_per_sec", "40000000", "备库同步限速(字节/秒): 慢盘(USB 盘柜一类)不限速写会整盘掉线, 串行+限速最稳; 想快就改这条"),
        ("sync_gap_ms", "150", "两颗之间歇多久(毫秒), 免得连着写把盘榨急眼"),
        ("sync_verify", "1", "补完备库要不要当场复算密文 sha 再记账(1=要; 0 只比长度, 不建议)")]


def slug(p, taken):
    """给一颗库起个短名: 有盘符就用盘符(Windows), 否则拿路径末尾的名拼一个(POSIX 也一样能起)"""
    m = re.match(r"^([A-Za-z]):[\\/]?", str(p))
    base = m.group(1).upper() if m else re.sub(r"[^0-9A-Za-z]+", "", Path(str(p)).name or str(p))[:10] or "S"
    n = base; i = 2
    while n in taken:
        n = "%s-%d" % (base, i); i += 1
    return n


def main():
    V.require_db()                                # 登记哪颗库: --db 或环境变量 FKY_DB
    ap = argparse.ArgumentParser(description="库位置/主备角色写进主索引 vault_store + 可调参数进 kv_state")
    ap.add_argument("--primary", default=None, help="写库(新内容只落它); 不给就用表里已有的那颗, 表里也没有就得给")
    ap.add_argument("--backup", action="append", default=[], help="备库根, 可给多次(0..N); 不给就不登记新备库")
    ap.add_argument("--note", default="", help="登记时附一句话, 记在 vault_store.note")
    ap.add_argument("--dry", action="store_true", help="只报要改什么, 一个字不落盘")
    a = ap.parse_args()
    now = time.strftime("%Y-%m-%d %H:%M:%S")

    con = VS.db()
    VS.ensure(con)
    have = {str(r["root_path"]).lower().rstrip("\\/"): r for r in VS._currows(con.execute("SELECT * FROM vault_store"))}
    taken = {r["name"] for r in VS._currows(con.execute("SELECT name FROM vault_store"))}
    cur_primary = next((r for r in VS._currows(con.execute("SELECT * FROM vault_store WHERE role='primary'"))), None)

    if a.primary:
        primary = a.primary
    elif cur_primary:
        primary = str(cur_primary["root_path"])
    else:
        primary = str(V._abs("vault", "vault"))
        print("[i] 表里还没有主库, 也没给 --primary: 先用「主索引同目录/vault」当主库 (%s)" % primary)
    backups = [b for b in a.backup if str(b).lower().rstrip("\\/") != str(primary).lower().rstrip("\\/")]

    print("=== 登记库位置进主索引 %s ===" % now)
    print("主索引:       %s" % V.DBF)
    print("主库(写库):   %s   存在=%s" % (primary, Path(str(primary)).is_dir()))
    for b in backups: print("备库:         %s   存在=%s" % (b, Path(str(b)).is_dir()))
    if not backups and not have:
        print("  (没给 --backup: 就登记主库 —— 备库可以以后再加, 加一颗就往表里加一行)")

    def add_store(role, root, prio, note):
        key = str(root).lower().rstrip("\\/")
        if key in have:
            print("  [已有] %-7s %s (role=%s name=%s) —— 不重复登记" % (role, root, have[key]["role"], have[key]["name"]))
            return have[key]["id"]
        nm = slug(root, taken); taken.add(nm)
        if not a.dry:
            con.execute("INSERT INTO vault_store(role,name,root_path,enabled,priority,note,added_at,last_seen_at) VALUES(?,?,?,?,?,?,?,?)",
                        (role, nm, str(root), 1, prio, note, now, (now if Path(str(root)).is_dir() else None)))
            con.commit()
        print("  [%s登记] %-7s %s  name=%s priority=%d" % ("dry-" if a.dry else "", role, root, nm, prio))
        return None

    add_store("primary", primary, 0, "写库: 新内容只落这颗; 主库落了 + 索引提交了就算上传完成, 备库随后异步补" + ((" | " + a.note) if a.note else ""))
    for i, b in enumerate(backups):
        add_store("backup", b, 10 + i, "主库的镜像备份: 后台限速单流补齐, 体检报坏缺时凭 blob_mirror 的指纹裁决谁能自证对上" + ((" | " + a.note) if a.note else ""))

    # 可调参数进 kv_state(已有的行一律不动)
    for kkey, val, note in TUNE:
        cur = con.execute("SELECT kval FROM kv_state WHERE kkey=?", (kkey,)).fetchone()
        if cur:
            print("  [已对] kv_state.%s = %s" % (kkey, cur["kval"])); continue
        if not a.dry:
            con.execute("INSERT INTO kv_state(kkey,kval,note,updated_at) VALUES(?,?,?,?)", (kkey, val, note, now))
        print("  [%s新增] kv_state.%s = %s" % ("dry-" if a.dry else "", kkey, val))
    con.commit()

    # 空台账才铺种子: 按现有登记给每颗密文 × 每颗库记一行(登记位置这件事本身不碰任何文件)
    n0 = con.execute("SELECT count(*) FROM blob_mirror").fetchone()[0]
    seeds = 0
    if n0 == 0:
        exp_map, skip = VS.expected(con)
        stores = VS.enabled_stores(con)
        for s in stores:
            for rel, e in exp_map.items():
                seeds += 1
                if not a.dry:
                    con.execute("INSERT OR IGNORE INTO blob_mirror(blob_id,store_id,kind,vault_rel,ct_bytes,state,note)"
                                " VALUES(?,?,?,?,?,'synced',?)",
                                (e["blob_id"], s["id"], e["kind"], rel, e["ct_bytes"],
                                 "种子: 按主索引现有登记记一行「在场且长度对」; 密文 sha 待 vault_check.py --mode ct 铺满, 回解档 --mode deep 才算铁证"))
            if not a.dry: con.commit()
        print("镜像台账 blob_mirror: 空表 -> 记 %d 行(%d 颗密文 × %d 颗库; 登记不全跳过的行 %d)" % (seeds, len(exp_map), len(stores), skip))
    else:
        print("镜像台账 blob_mirror: 已有 %d 行 —— 不动(只有空表才铺种子)" % n0)

    if not a.dry:
        try:
            con.execute("INSERT INTO audit_log(ts,actor,action,detail) VALUES(?,?,?,?)",
                        (now, "agent", "vault_stores_registered",
                         "库位置与主/备角色写进主索引 vault_store(主 %s; 备 %s); kv_state 缺的调参补默认(sync_bytes_per_sec/sync_gap_ms/sync_verify);"
                         " blob_mirror 铺种子 %d 行; 定位只认 vault_rel + vault_store。"
                         % (primary, ", ".join(backups) or "(这次没加新备库)", seeds)))
            con.commit()
        except Exception as ex:
            print("  [!] 审计没记上(不影响登记本身): %s" % ex)
    con.close()

    if a.dry:
        print("\ndry-run: 上面这些一个字都没落盘。要去掉 --dry 真办。")
    else:
        V.reload_stores()
        print("\n办完了。接下来(照抄即用, 都把 --db 换成同一颗主索引):")
        print("  1) 重启服务让它重读库位置: 关掉日志窗口再起, 或 python srv_launch.py --db <主索引>")
        print("  2) 秒级自检:     python vault_check.py --db <主索引> --mode quick")
        print("  3) 铺密文指纹:   python vault_check.py --db <主索引> --mode ct")
        print("  4) 看台账与队列: python vault_sync.py --db <主索引> status")
        print("  要点头才动文件的: vault_check.py --mode ct --fix  或  vault_sync.py fix --mode ct")
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
