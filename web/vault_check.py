# -*- coding: utf-8 -*-
"""vault_check.py — 加密库完整性体检(三档) + 台账 + 报告; 点头(--fix) 才修

库文件有效/完整这件事由库软件自己管, 不靠外面一份 txt。三档一档比一档狠:
  quick  只列目录对名字与字节数(密文期望长度能从明文长算出来) —— 几秒, 查"少了/多了/长度不对/放错地方"
  ct     每一颗密文整份读出来算 sha256 与账上/对面的对平 —— 读一整库的字节(两三百 GB 量级, 二十来分钟), 不解密,
         查静默位翻转/写坏一半; 两颗库同时在读各自的盘, 互不挡道(机械盘/USB 盘柜两条读流一般没事)
  deep   每一颗逐块 ChaCha20Poly1305 回解 + 明文 sha256 对主索引 content_sha256 + 明文长对 size_bytes/orig_size
         + 密文长对期望 —— 四道一起过才算好(约 30 分钟/颗库, 连 nonce 错位、钥匙不对都抓得住); 顺手把密文 sha 也记下
台账与账本都在主索引里: blob_mirror(每颗 × 每颗库: 地址/字节/密文 sha/状态/何时验的) + integrity_run(每次体检一行, 报告落在 cache)。
本脚本只**报**坏与缺; 真要把文件改回来得点头 —— 加 --fix(或界面上点「修复」) 才会从"能自证对上"的那份搬回来, 坏的那颗改名 .bin.bad-时间 留着当证据。

用法(照抄即用; --db 指哪颗库就体检哪颗库, 也可设环境变量 FKY_DB):
  python vault_check.py --db <主索引> --mode quick
  python vault_check.py --db <主索引> --mode ct               --jobs 2
  python vault_check.py --db <主索引> --mode deep             --report 某路径.txt
  python vault_check.py --db <主索引> --mode ct --store 名字   --limit 50    # 只查某颗库、抽 50 颗看看
  python vault_check.py --db <主索引> --mode ct --fix                        # 查完就修(这条等于点头)
"""
import argparse, json, os, sqlite3, sys, time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vault_lib as V
import vault_sync as VS

CAP = 300          # 报告里每类最多列多少行(多了只列前 300, 总数在汇总里)


def db(): return VS.db()
def now(): return VS.now()


def check_store(con, store, exp_map, mode, jobs=2, limit=None, log=print, tag=""):
    """一颗库跑一遍。worker 线程只读盘/算 hash, 记账一律回主线程(别几个线程抢一个 sqlite 连接)。
       返回 {scanned, ok, bad, missing, extra, evidence, undecidable, results:{blob_id:(state,ct_sha,ct_bytes,why)}, lines:[...]}"""
    st = {"scanned": 0, "ok": 0, "bad": 0, "missing": 0, "extra": 0, "evidence": 0, "undecidable": 0}
    res = {}; lines = []
    items = sorted(exp_map.items())
    if limit: items = items[:int(limit)]
    if mode == "quick":
        allfiles = VS.walk_store(store, only_bin=False)     # 一次列全目录就够: 密文与 .bad- 那种留档一起收
        have = {k: v for k, v in allfiles.items() if k.endswith(".bin") or k.endswith(".db")}   # meta 下是 .db 备份
        st["evidence"] = sum(1 for k in allfiles if ".bad-" in k)
        for rel, e in items:
            sz = have.get(rel)
            st["scanned"] += 1
            if sz is None:
                st["missing"] += 1
                res[e["blob_id"]] = ("missing", None, None, "%s: 该有却没有(索引登记了这颗, %s 盘上没有)" % (mode, store["name"]))
                if st["missing"] <= CAP: lines.append("MISSING\t%s\t%s" % (rel, e["label"]))
            elif sz != e["ct_bytes"]:
                st["bad"] += 1
                res[e["blob_id"]] = ("bad_size", None, sz, "%s: 长度不对, 实 %d 期望 %d" % (mode, sz, e["ct_bytes"]))
                if st["bad"] <= CAP: lines.append("BADSIZE\t%s\t%s\t实%d 期望%d" % (rel, e["label"], sz, e["ct_bytes"]))
            else:
                st["ok"] += 1
                res[e["blob_id"]] = ("synced", None, sz, "")
        for rel, sz in allfiles.items():
            if rel not in exp_map:
                if ".bad-" in rel: continue
                st["extra"] += 1
                if st["extra"] <= CAP: lines.append("EXTRA\t%s\t%d" % (rel, sz))
        return st, res, lines
    # ct / deep: 要读内容
    mk = V.master_key()
    t0 = time.time(); done = [0]; nbytes = [0]; lock_lines = []

    def one(rel_e):
        rel, e = rel_e
        p = Path(store["root"]) / rel
        if not p.is_file():
            return rel, e["blob_id"], "missing", None, None, "%s: 该有却没有" % mode
        try:
            sz = p.stat().st_size
        except OSError as ex:
            return rel, e["blob_id"], "bad_size", None, None, "读不到长度: %s" % ex
        if sz != e["ct_bytes"]:
            return rel, e["blob_id"], "bad_size", None, sz, "%s: 长度不对, 实 %d 期望 %d" % (mode, sz, e["ct_bytes"])
        if mode == "ct":
            try:
                sh, sz2 = VS.sha_file(p)
            except OSError as ex:
                return rel, e["blob_id"], "bad_size", None, sz, "读不出 sha: %s" % ex
            return rel, e["blob_id"], "seen", sh, sz2, ""
        ok, ctsh, ptsh, ptsz, err = VS.deep_ok(p, e, mk)
        return rel, e["blob_id"], ("deep_ok" if ok else "bad_deep"), ctsh, sz, ("" if ok else err)

    with ThreadPoolExecutor(max_workers=max(1, int(jobs))) as ex:
        for out in ex.map(one, items):
            rel, bid, state, ctsh, ctb, why = out
            done[0] += 1
            if ctb: nbytes[0] += ctb
            res[bid] = (state, ctsh, ctb, why)
            if done[0] % 500 == 0:
                el = max(time.time() - t0, 1e-6)
                log("[体检%s] %s %d/%d  读 %.2fGB %.0fMB/s  坏%d 缺%d  %.0fs"
                    % (tag, store["name"], done[0], len(items), nbytes[0] / 2**30, nbytes[0] / 1e6 / el,
                       sum(1 for v in res.values() if v[0].startswith("bad")), sum(1 for v in res.values() if v[0] == "missing"), el))
    # 归并这一颗库的结果
    for bid, (state, ctsh, ctb, why) in res.items():
        if state == "missing": st["missing"] += 1
        elif state.startswith("bad"): st["bad"] += 1
        elif state in ("seen", "deep_ok"): st["ok"] += 1
    # 逐条明细交给 run() 汇总写(那边带库名), 这里只留个单库自用的小抄
    for bid, (state, ctsh, ctb, why) in sorted(res.items()):
        if (state.startswith("bad") or state == "missing") and len(lines) < CAP:
            lines.append(state.upper() + "\t" + bid + ("\t" + why if why else ""))
    if mode == "deep":
        for bid, (state, ctsh, ctb, why) in res.items():
            if state == "deep_ok": res[bid] = ("synced_deep", ctsh, ctb, "")
    st["scanned"] = len(res)          # ct/deep 档上面一路只累 good/bad/missing, 这里把"扫了几颗"补上(quick 档早就算好了, 值一样)
    return st, res, lines


def run(con, mode="quick", stores=None, jobs=2, limit=None, report=None, fix=False, note="", log=print):
    """三档体检的总流程: 逐颗库核对 -> 密文 sha 在库间对平(ct 档要这一步才有裁决力) -> 记账 + 出报告 -> (主人点头才) 修 """
    VS.ensure(con)
    exp_map, skip = VS.expected(con)
    ss = stores or VS.enabled_stores(con)
    if not ss:
        print("主索引 vault_store 里没有启用的库 —— 先跑 tools\\migrate_stores.py 建表并登记主/备库"); return None
    t0 = time.time(); sid = now()
    report = Path(report) if report else (V.CACHE / ("体检-%s-%s-%d.txt" % (sid.replace(":", "").replace(" ", ""), mode, int(t0 * 1000) % 1000)))
    log("=== 库体检 [%s 档] %s ===" % (mode, sid))
    log("索引登记的密文: %d 颗(另有 %d 行登记不全先跳过); 要查的库: %s"
        % (len(exp_map), skip, ", ".join("%s(%s)" % (s["name"], s["role"]) for s in ss)))
    allres = {}; allst = {}; storelines = []
    todo = []
    for s in ss:
        root = Path(s["root_path"])
        if not root.is_dir():
            log("  [%s] 盘不在: %s —— 这颗库整个跳过(不记坏, 免得拔了盘就把全库标脏)" % (s["name"], root))
            storelines.append("STORE %s 盘不在 %s" % (s["name"], root))
            continue
        todo.append(s)

    def _go(s):     # 一颗库一条独立读取路(两颗盘各读各的, 互不挡道: 实测单盘读 ~190MB/s, 库内开几条读流也扛得住)
        return s["id"], check_store(con, s, exp_map, mode, jobs=jobs, limit=limit, log=log, tag=" " + s["name"] + " ")
    if todo:
        nth = max(1, min(len(todo), int(V.kv("check_store_threads", 1) or 1)))    # 单线程: 不抢盘(2026-12 主人令), 后续要快再调这一条
        with ThreadPoolExecutor(max_workers=nth) as ex:
            for sidd, (st, res, lines) in ex.map(_go, todo):
                allres[sidd] = res; allst[sidd] = st
    for s in ss:
        if s["id"] not in allst: continue
        st = allst[s["id"]]
        storelines.append("STORE %s(%s) %s  扫%d 好%d 坏%d 缺%d 多%d 证据%d  -> %s"
                          % (s["name"], s["role"], s["root_path"], st["scanned"], st["ok"], st["bad"], st["missing"], st["extra"], st["evidence"],
                             "干净" if not (st["bad"] or st["missing"]) else "有问题"))
        log("  [%s] 扫 %d 颗: 好 %d, 坏 %d, 缺 %d, 盘上多出来 %d, 留档证据 %d"
            % (s["name"], st["scanned"], st["ok"], st["bad"], st["missing"], st["extra"], st["evidence"]))
    # ct 档: 单看一颗库没裁决力(坏掉的库内部也是自洽的) —— 定规矩: **一颗库一票**。
    #   扫过的库投"今天算出来的 sha"; 没扫的库投"账上原先记的 sha"(它也算一票, 只是陈旧些)。
    #   自己给自己记的账不给自已投票(只拿来查它自已有没有漂移)。这样 --store K 单查一颗库也能拿 J 账上的指纹当证。
    if mode == "ct":
        sids = {int(x) for x in allres}
        TODAY = {}; LED = {}; REF = {}
        for sidd, res in allres.items():
            for bid, (state, ctsh, ctb, why) in res.items():
                if ctsh: TODAY.setdefault(bid, {})[sidd] = ctsh
        for r0 in VS.enabled_stores(con):
            sidd = int(r0["id"])
            rows = [(rr[0], rr[1]) for rr in con.execute(
                "SELECT blob_id, ct_sha256 FROM blob_mirror WHERE store_id=? AND ct_sha256 IS NOT NULL", (sidd,))]
            if sidd in sids:
                for bidx, sh in rows: REF[(bidx, sidd)] = sh                 # 这颗库账上原先记的: 拿来查它自己漂移
            else:
                for bidx, sh in rows: LED.setdefault(bidx, {})[sidd] = sh    # 没扫的库也有一票(投它账上原先记的)
        for sidd, res in allres.items():
            for bid, (state, ctsh, ctb, why) in list(res.items()):
                if state != "seen": continue
                t = TODAY.get(bid, {}); l = LED.get(bid, {})
                votes = {}
                for sh in set(list(t.values()) + list(l.values())):
                    votes[sh] = sum(1 for x in t.values() if x == sh) + sum(1 for x in l.values() if x == sh)
                mine = votes.get(ctsh, 0); extC = max(mine - 1, 0)           # 自己那票剔掉: 自己给自己记的账不算数
                rv = {sh: v for sh, v in votes.items() if sh != ctsh}
                extBest = max(rv.values()) if rv else 0
                tops = [sh for sh, v in rv.items() if v == extBest]
                own = REF.get((bid, sidd)); ov = (votes.get(own, 0) if own else 0)
                if extC >= 1 and extC >= extBest:
                    res[bid] = ("synced_ct", ctsh, ctb, "密文 sha 对上了: %d 票(今天算出 %d 颗库, 没扫的库账上原先记 %d 颗库)%s"
                                % (mine, sum(1 for x in t.values() if x == ctsh), sum(1 for x in l.values() if x == ctsh),
                                   "; 这颗库原先记的指纹不同, 以今天对上的为准" if own and own != ctsh else ""))
                elif own and own != ctsh and ov + 1 >= mine:
                    res[bid] = ("bad_ct", ctsh, ctb, "这颗库原先记的是 %s…, 今天算出 %s… —— 跟自己账上的指纹对不上(投原先那个说法的还有 %d 颗库), 嫌疑在它身上"
                                % (own[:16], ctsh[:16], max(ov - 1, 0)))
                    allst[sidd]["ok"] -= 1; allst[sidd]["bad"] += 1
                elif extBest >= 2 and extBest > extC and len(tops) == 1:
                    res[bid] = ("bad_ct", ctsh, ctb, "别处一共 %d 颗库都指向同一个说法 %s…, 就这颗库不一样 —— 嫌疑在它身上" % (extBest, tops[0][:16]))
                    allst[sidd]["ok"] -= 1; allst[sidd]["bad"] += 1
                elif extBest > extC or (extC >= 1 and extBest == extC):
                    res[bid] = ("undecidable", ctsh, ctb, "%d 种说法打在一块儿(一颗库一票: 今天算的 %d 颗 + 没扫的库账上记的 %d 颗), ct 档裁不了 —— 用 --mode deep 裁决"
                                % (len(votes), len(t), len(l)))
                    allst[sidd]["ok"] -= 1; allst[sidd]["bad"] += 1; allst[sidd]["undecidable"] += 1
                elif own and own == ctsh:
                    res[bid] = ("synced_ct", ctsh, ctb, "与这颗库原先记的指纹一致(没别的说法可对平)")
                else:
                    res[bid] = ("synced_ct", ctsh, ctb, "只有这颗库有份儿言状、也没旧指纹可对平 —— 先把指纹记下(下回体检就有票了)")
    # 记账: 每颗 blob × 每颗库一行进 blob_mirror。quick 档只证明"在场+长度对", 不许把之前 ct/deep 记下的更强结论抹掉
    tchk = now(); BM = VS.by_blob(exp_map)
    for sidd, res in allres.items():
        for bid, (state, ctsh, ctb, why) in res.items():
            rr = BM.get(bid); stw = state
            if mode == "quick" and state == "synced":
                cur = con.execute("SELECT state FROM blob_mirror WHERE blob_id=? AND store_id=?", (bid, sidd)).fetchone()
                if cur and cur["state"] in ("synced_ct", "synced_deep"): stw = None
            VS.mirror_set(con, bid, sidd, rel=(rr[0] if rr else None), kind=(rr[1]["kind"] if rr else None),
                          ct_bytes=ctb, ct_sha256=ctsh, state=stw, check_at=tchk,
                          check_result=(mode + ": " + (why or ("在场且长度对(上回更强的结论照旧算数)" if stw is None else "对平通过")))[:400])
    con.commit()
    # 报告 + 台账行
    tot = dict(scanned=0, ok=0, bad=0, missing=0, extra=0, evidence=0, undecidable=0)
    for sidd, st in allst.items():
        for k in tot: tot[k] += st[k]
    L = ["库体检报告 [%s 档] %s" % (mode, sid),
         "档位说明: quick=只比名字与字节数; ct=整颗密文 sha256 并在库间对平; deep=逐块回解+明文 sha 对索引+两侧长度",
         "索引登记 %d 颗待核(登记不全跳过的行 %d); 库 %s" % (len(exp_map), skip, ", ".join("%s=%s" % (s["name"], s["role"]) for s in ss)),
         "查了几颗库: %d   合计: 扫 %d 颗, 好 %d, 坏 %d(其中没法裁决 %d), 缺 %d, 盘上多出来 %d, 坏档留档 %d"
         % (len(allst), tot["scanned"], tot["ok"], tot["bad"], tot["undecidable"], tot["missing"], tot["extra"], tot["evidence"])]
    L += storelines
    detail = []
    for sidd, res in allres.items():
        nm = next(s["name"] for s in ss if s["id"] == sidd)
        for bid, (state, ctsh, ctb, why) in sorted(res.items()):
            if why: detail.append("%-10s %-11s %s\t%s" % (nm, state, bid, why))
    L.append("")
    L.extend(detail[:CAP * 4])
    if len(detail) > CAP * 4: L.append("(还有 %d 条同类, 报告只列前 %d 条)" % (len(detail) - CAP * 4, CAP * 4))
    fixed = 0; fixlines = []
    if fix:
        items = []
        for sidd, res in allres.items():
            s = next(x for x in ss if x["id"] == sidd)
            for bid, (state, ctsh, ctb, why) in res.items():
                if state in ("missing", "bad_size", "bad_ct", "bad_deep", "undecidable"):
                    items.append(dict(blob_id=bid, store_id=sidd, store_name=s["name"], store_root=s["root_path"],
                                      vault_rel=(BM.get(bid) or (None, None))[0]))
        if items:
            log("\n--- 主人点头(--fix): 开始修 %d 条 ---" % len(items))
            r = VS.repair(con, mode=("deep" if mode == "deep" else ("ct" if mode == "ct" else "quick")), items=items, log=log)
            fixed = r["fixed"]
            fixlines.append("修复: 办 %d 条, 搬回并复验成 %d 条, 没法裁决 %d 条, 跳过 %d 条"
                            % (r["tried"], r["fixed"], r["undecidable"], r["skipped"]))
            fixlines += ["  [!] " + e for e in r["errs"][:CAP]]
            L.append(""); L.extend(fixlines)
            for e in r["errs"][:12]: log("   [!] " + e)
            log("   修复合计: 办 %d, 成 %d, 没法裁决 %d" % (r["tried"], r["fixed"], r["undecidable"]))
            tot["bad"] = max(0, tot["bad"] - fixed); tot["missing"] = max(0, tot["missing"] - fixed)
    secs = round(time.time() - t0, 1)
    summary = "总计: 扫 %d 颗, 好 %d, 坏 %d(没法裁决 %d), 缺 %d, 多出来 %d  —— %s" % (
        tot["scanned"], tot["ok"], tot["bad"], tot["undecidable"], tot["missing"], tot["extra"],
        "两(多)颗库都干净 ALLOK" if (tot["bad"] == 0 and tot["missing"] == 0) else "有问题, 见上面逐条")
    L.append(""); L.append(summary)
    L.append("耗时 %.0fs; 报告 %s" % (secs, report))
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text("\n".join(L) + "\n", encoding="utf-8")
    con.execute("INSERT INTO integrity_run(started_at,finished_at,mode,stores,scanned,ok,bad,missing,extra,undecidable,fixed,secs,report_path,note)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (sid, now(), mode, ",".join("%s:%s" % (s["name"], s["id"]) for s in ss), tot["scanned"], tot["ok"], tot["bad"],
                 tot["missing"], tot["extra"], tot["undecidable"], fixed, secs, str(report),
                 (note or "") + (" 修复 %d 条" % fixed if fix else "")))
    con.execute("INSERT OR REPLACE INTO kv_state(kkey,kval,note,updated_at) VALUES(?,?,?,?)",
                ("integrity_last", json.dumps(dict(mode=mode, ts=sid, scanned=tot["scanned"], ok=tot["ok"], bad=tot["bad"],
                                                   missing=tot["missing"], extra=tot["extra"], undecidable=tot["undecidable"],
                                                   fixed=fixed, secs=secs, report=str(report)), ensure_ascii=False),
                 "最近一次库体检的结果摘要(vault_check.py); 逐颗明细在主索引 blob_mirror 表与报告文件里", now()))
    con.commit()
    for l in storelines: log("  " + l)
    log(summary); log("报告 -> %s" % report)
    clean = (tot["bad"] == 0 and tot["missing"] == 0)
    log("DONE %s (bad=%d missing=%d extra=%d undecidable=%d fixed=%d)"
        % ("ALLOK" if clean else "HASBAD", tot["bad"], tot["missing"], tot["extra"], tot["undecidable"], fixed))
    if not clean:
        log("下一步: 要让库自己修就加 --fix(或界面点「修复」); 几颗库各说各话就用 --mode deep 裁决; 修完再跑一遍这个档位确认 ALLOK")
    return dict(mode=mode, tot=tot, report=str(report), clean=clean, fixed=fixed, secs=secs)


def main():
    V.require_db()                                # 体检哪颗库: --db 或环境变量 FKY_DB
    ap = argparse.ArgumentParser(description="加密库完整性体检(quick/ct/deep) —— 只报; 加 --fix 才算点头动手修")
    ap.add_argument("--mode", default="quick", choices=["quick", "ct", "deep"])
    ap.add_argument("--store", default=None, help="只查某颗库(名字或 id, 逗号可给多个)")
    ap.add_argument("--jobs", default="1", help="每颗库几条读流(默认1=单线程不抢盘, 2026-12 主人令; 想快自己调大)")
    ap.add_argument("--limit", default=None, help="每颗库只抽前 N 颗(试跑用)")
    ap.add_argument("--report", default=None)
    ap.add_argument("--fix", action="store_true", help="查完就修 = 点头(坏的那颗改名 .bad-时间 留着, 一律不删)")
    ap.add_argument("--note", default="")
    a = ap.parse_args()
    ss = None
    if a.store:
        con0 = db()
        ss = []
        for ref in [x for x in a.store.split(",") if x.strip()]:
            s = VS.store_of(con0, ref.strip())
            if not s: print("库里没这个: %s (看 vault_sync.py status)" % ref); sys.exit(2)
            ss.append(s)
        con0.close()
    con = db()
    r = run(con, mode=a.mode, stores=ss, jobs=int(a.jobs), limit=a.limit, report=a.report, fix=a.fix, note=a.note)
    con.close()
    sys.exit(0 if (r and r["clean"]) else 1)


if __name__ == "__main__":
    main()
