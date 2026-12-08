# -*- coding: utf-8 -*-
"""ingest_new.py — 入库流水线(定下的顺序: 登记 -> 先加密原件进库 -> 从库内密文抽帧 -> 帧也加密 -> 明文当场删)
上传(服务 /upload 收进 cache\中转_上传\ 暂存) -> 登记(ffprobe; path 记 'vault:<库内密文地址>', 出处进 orig_note)
-> 先把视频加密进 vault(分块加密+头尾抽查) -> 再把库内密文分块解成 cache 里的临时明文片抽4帧拼4宫格(ffmpeg 要能 seek)
-> 帧同样走 加密->独立解回对sha->删明文 -> 上传那份明文在校验通过后当场删(--del-upload / 服务侧自动)
规矩: 明文只是中间态, 库里图片一律存密文; "抽帧->加密->删明文"由代码保证(回解校验不过就不删, 明文留着好看得见)
铁律: 旧文件只读(作者原件一律不动); 位置全以主索引为准, 密文定位用 vault_rel + 主索引 vault_store 表 —— 加密库搬家不用改库、也不用改代码。
断点: 同出处已登记则只补缺失阶段。"""
import argparse, base64, hashlib, json, os, secrets, shutil, sqlite3, subprocess, sys, time, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import vault_lib as V

if V.help_requested(): print(__doc__); raise SystemExit(0)   # 在看帮助: 别碰索引、别建中转目录
V.require_db()                                   # 开哪颗库: --db 或环境变量 FKY_DB 给(不给就报话退下)
DB=V.DBF                                         # 主索引(唯一明文索引): 命令行指哪颗就开哪颗; 库位置写在这颗索引的 vault_store 表
import vault_sync as VS                        # 入库落的每一颗密文都要在备库也有一份: 这儿只往 sync_queue 塞条目(主库完成即上传完成, 后台慢慢补)
PREV=V.stage("中转_预览")                      # 明文只做中间态: 抽帧/封面复制品落这里, 加密校验通过后当场删
UP=V.stage("中转_上传")                        # 上传暂存(服务 /upload 写它): 上传件明文加密校验通过即删
FFPROBE=V.FFPROBE; FFMPEG=V.FFMPEG               # 叫啥/在哪都写在这颗库的 kv_state 表: 换机器只改库里那一行
con=V.conn(V.DBF, timeout=60); con.text_factory=str; cur=con.cursor()   # 加密主索引统一走 vault_lib.conn(口令在 CFG 里); 服务多线程要调这条流水线: 跨线程靠 media_srv 的 INGEST_LOCK 串行
MK=V.master_key()

import strategies as ST          # 类型策略层: 后缀表在这里(strategies/<类型>/meta.json), 主体不再自己写死
VIDEO_EXT = tuple("."+e for e in ST.ext_table() if ST.kind_of("."+e)[0] == "video")
IMG_EXT   = tuple("."+e for e in ST.ext_table() if ST.kind_of("."+e)[0] == "image")
# 后缀谁都不认 -> ST.FALLBACK('file'): 整份加密入库, 列表一张图标卡, 点开可下载。
# 加一种格式 = 新建一个 strategies/<名>/ 目录 + 把后缀写进它的 meta.json, 这里一个字都不用改
PART_SIZE=256*2**20        # 超过这个尺寸的文件切 part1..partN(阈值可调, 见 kv_state.part_threshold)

def run_strategy(cur, rid, kind, path, opts):
    """把这一套的入库管线跑起来(strategies/<kind>/pipeline.py 的 run(cur, rid, path, opts))。
       这一套坏了 -> 回 {"ok":False,"why":…}, 主体自己决定怎么记, 不把整条入库带崩"""
    try:
        return ST.run(cur, rid, path, opts=opts, kind=kind)
    except LookupError as e:
        return {"ok": False, "why": str(e)}
    except Exception as e:
        return {"ok": False, "why": "%s: %s" % (type(e).__name__, e)}


def enc_image(rid):
    """图片加密: 整份加密进 vault\c\ -> 独立回解对 sha -> 记账。不抽帧不拼帧(它自己就是图)。
    kind='file' 也走这一条(兜底文件同样整份加密, 只是不探测宽高)。
    宽高用 Pillow 读(没装/不是图就留空, 列表上照旧显示 ?×?)"""
    orig,bid,vstat,size=cur.execute("SELECT orig_note,blob_id,vault_status,size_bytes FROM resource WHERE id=?",(rid,)).fetchone()
    if vstat and vstat.startswith("enc"): return "skip"
    src=Path(orig) if orig else None
    if src is None or not src.exists(): return "src_missing"
    bid=bid or V.blob_id(); nonce=os.urandom(12)
    tgt=V.target("c",bid)
    ct,pt=V.enc_whole(src,bid,nonce,MK)
    tgt.write_bytes(ct)
    back=V.dec_whole(tgt,bid,nonce,MK)
    spot=(hashlib.sha256(back).hexdigest()==hashlib.sha256(pt).hexdigest()) and len(back)==len(pt)
    if len(pt)!=size: print(f"    [!] 登记大小 {size:,}B 与实际 {len(pt):,}B 不符, 以实际为准记账")
    w=h=0
    try:
        from PIL import Image
        with Image.open(src) as im: w,h=im.size
    except Exception: pass
    cur.execute("""UPDATE resource SET blob_id=?,vault_path=?,vault_rel=?,enc_algo='chacha20poly1305',blob_key_id='hkdf:v1',
        nonce=?,chunk_size=?,content_sha256=?,vault_status=?,size_bytes=?,width=?,height=? WHERE id=?""",
        (bid,str(tgt),V.vrel(tgt),nonce.hex(),len(pt),hashlib.sha256(pt).hexdigest(),
         'enc_in_vault' if spot else 'enc_unverified',len(pt),w or None,h or None,rid))
    con.commit()
    VS.new_blob(con, bid, V.vrel(tgt), "image", ct_bytes=len(ct), ct_sha=hashlib.sha256(ct).hexdigest(),
                src_note="入库流水线 resource#%d (image)" % rid)
    return "ok" if spot else "unverified"

def ffprobe(p):
    try:
        if p.suffix.lower() in IMG_EXT:                     # 图片: 不走 ffprobe, Pillow 读宽高(没装就留空)
            try:
                from PIL import Image
                with Image.open(p) as im: return {"w": im.size[0], "h": im.size[1], "fps": 0, "dur": 0}
            except Exception: return {}
        r=subprocess.run([FFPROBE,"-v","error","-select_streams","v:0",
            "-show_entries","stream=width,height,avg_frame_rate,codec_name:format=duration",
            "-of","json",str(p)],capture_output=True,timeout=60)
        if r.returncode!=0: return None
        j=json.loads(r.stdout.decode("utf-8","replace"))
        st=(j.get("streams") or [{}])[0]; fmt=j.get("format") or {}
        fps=0
        fr=st.get("avg_frame_rate","") or ""
        if "/" in fr:
            a,b=fr.split("/");  fps=round(int(a)/int(b),2) if int(b) else 0
        return {"w":st.get("width"),"h":st.get("height"),"fps":fps,"codec":st.get("codec_name"),
                "dur":round(float(fmt.get("duration") or 0),1)}
    except Exception: return None

def _path_rules():
    """出处→分类 的老规矩是「数据」不是「代码」: 写在这颗库的 kv_state.ingest_path_rules 里(一串 [纹路, 分类名]),
       代码里不写死任何出处名; 没这条或读不成就当没有规矩(新内容走上传, 分类本来就是人/界面给的)。"""
    raw = V.kv("ingest_path_rules", "") or ""
    if not raw.strip(): return []
    try: j = json.loads(raw)
    except Exception: return []
    out = []
    for it in (j if isinstance(j, list) else []):
        if isinstance(it, (list, tuple)) and len(it) == 2 and str(it[0]).strip() and str(it[1]).strip():
            out.append((str(it[0]), str(it[1])))
    return out


def cat_for(path, override):
    """这条该归哪个分类: 给了 --cat(或上传时选了分类)就用它; 没给就看库里那条出处规矩; 都没对上落 "inbox"(ensure_cat 会顺手建)"""
    if override: return override
    p = str(path).lower()
    for frag, name in _path_rules():
        if frag.lower() in p: return name
    return "inbox"

def ensure_cat(name):
    row=cur.execute("SELECT id FROM category WHERE name=?",(name,)).fetchone()
    if row: return row[0]
    mx=cur.execute("SELECT COALESCE(MAX(sort),0)+1 FROM category").fetchone()[0]
    cur.execute("INSERT INTO category(name,sort) VALUES(?,?)",(name,mx)); con.commit()
    return cur.lastrowid

def has_blob(rid, kind):
    """库里该 kind 是否已有密文(有就跳过 ffmpeg, 不再产明文)"""
    row=cur.execute("SELECT id FROM preview WHERE resource_id=? AND kind=? AND blob_id IS NOT NULL LIMIT 1",(rid,kind)).fetchone()
    return row[0] if row else None

def clone_blob(rid, from_kind, to_kind):
    """库里有 from_kind 的密文但缺 to_kind: 解进内存 -> 当中转明文落一眼 -> 交给 enc_previews 加密校验后删
    (表上有 ux_pv_blob: 一条 blob 只能记一行, 所以只能另起一条 blob, 不能两行共用同一条)"""
    if has_blob(rid,to_kind): return False
    r=cur.execute("SELECT vault_rel,vault_path,blob_id,nonce FROM preview WHERE resource_id=? AND kind=? AND blob_id IS NOT NULL ORDER BY id DESC LIMIT 1",(rid,from_kind)).fetchone()
    if not r: return False
    src=None
    for cand in (V.vpath(r[0]), V.vpath(r[1])):            # 定位以 vault_rel 为准(库搬家不用改记录)
        if cand is not None and cand.exists(): src=cand; break
    if src is None: print(f"    [!] #{rid} {from_kind} 的密文找不到文件, 跳过"); return False
    try: data=V.dec_whole(src,r[2],bytes.fromhex(r[3]),MK)
    except Exception as e: print(f"    [!] 解 {from_kind} 的密文失败, 这条先跳过: {e}"); return False
    d=PREV/str(rid); d.mkdir(parents=True, exist_ok=True)
    f=d/f"{to_kind}_from_{from_kind}.jpg"
    f.write_bytes(data)
    upsert_preview(rid,to_kind,str(f),f"clone:{from_kind}")   # 溯源写清是从哪个 kind 的密文解出来的
    return True

def author_cover(video, cover_hint=None):
    """作者自带封面(原件目录里的 jpg/jpeg/png/webp): 标准名或与视频同名的优先, 再兜底挑张不大的 jpg
    只认路径、只读, 绝不改动作者原件"""
    if cover_hint and Path(cover_hint).exists(): return Path(cover_hint)
    if video is None: return None                 # 没出处视频可参照: 别瞎找, 有 cover_hint 上面就返回了
    vp=Path(video); stem=vp.stem.lower()
    pri={"index.jpg","cover.jpg","folder.jpg","thumbnail.jpg","index.jpeg","cover.jpeg",
         stem+".jpg",stem+".jpeg",stem+".png",stem+".webp"}
    try: imgs=[c for c in vp.parent.iterdir() if c.is_file() and c.suffix.lower() in (".jpg",".jpeg",".png",".webp")]
    except OSError: return None
    for c in sorted(imgs):
        if c.name.lower() in pri: return c
    for c in sorted(imgs, key=lambda x: x.name.lower()):
        try:
            if c.suffix.lower() in (".jpg",".jpeg") and c.stat().st_size<4_000_000: return c
        except OSError: pass
    return None

def in_stage(p):
    """这个明文文件是不是奴婢自己放在中转目录里的(只有这些才允许删; 作者原件一律不动)"""
    try: return Path(p).resolve().is_relative_to(PREV.resolve())
    except (OSError, ValueError): return False

def video_src(rid):
    """抽帧用的视频从哪来(主人定的顺序: 先加密, 抽帧就从密文来):
    已加密 -> 把库内密文分块解成 cache 中转里的临时明文片(ffmpeg 必须能 seek, 硬塞管道抽不出帧), 用完即删;
    还没加密(或解不出来) -> 退回登记出处那份明文文件(旧文件只读, 不动它)。返回 (明文视频路径|None, 是不是奴婢的临时片)"""
    r=cur.execute("SELECT vault_rel,vault_path,blob_id,nonce,vault_status,orig_note,width,height FROM resource WHERE id=?",(rid,)).fetchone()
    if not r: return None,False
    rel,vp,bid,nonce,vstat,orig,w,h=r
    if not (w and h): return None,False               # 库里宽高为空=这条没有视频流(比如只有 aac 音轨), 抽不出画面
    src=None
    _sto,src=V.locate(rel)                     # 定位只认 vault_rel + 主索引 vault_store 登记的主/备库(2026-11-22 主人令: 索引里旧绝对 vault_path 不再当兜底)
    if src is not None and bid and nonce:
        d=PREV/str(rid); d.mkdir(parents=True, exist_ok=True)
        tmp=d/"plain.mp4"
        try:
            ct_len=src.stat().st_size; bi=0
            with tmp.open("wb") as f:
                while bi*(V.CHUNK+V.OVER) < ct_len:   # 分块解: 明文1MiB/块, 密文块=1MiB+16
                    blk=V._dec_blk_static(str(src),bid,nonce,bi,MK)
                    if blk is None: break
                    f.write(blk); bi+=1
            if tmp.exists() and tmp.stat().st_size>0: return tmp,True
            tmp.unlink(missing_ok=True)
        except Exception as e:
            print(f"    [!] #{rid} 解密临时片失败: {e}"); tmp.unlink(missing_ok=True)
    p=Path(orig) if orig else None                     # 还没加密: 用登记出处那份明文(只读)
    if p is not None and p.exists(): return p,False
    return None,False

def _ffmpeg_shot(src,out,t):
    r=subprocess.run([FFMPEG,"-y","-v","error","-ss",str(t),"-i",str(src),
        "-frames:v","1","-vf","scale=384:-2","-q:v","3",str(out)],capture_output=True,timeout=120)
    return r.returncode==0 and out.exists()

def filmstrip(rid, cover_hint=None):
    """明文中间态: 从库内密文解出的临时片上抽4帧拼4宫格(临时片+4张单帧用完即删) + 作者封面复制一份进中转(原件不动)
    库里已有密文的 kind 直接跳过 ffmpeg(不重复产明文); 留在中转的 grid.jpg/cover.jpg 由 enc_previews 加密校验后删
    返回 (grid中转路径|None, cover中转路径|None, 作者封面原件路径|None)"""
    d=PREV/str(rid); grid=None; cp=None
    orig=cur.execute("SELECT orig_note FROM resource WHERE id=?",(rid,)).fetchone()
    orig=Path(orig[0]) if orig and orig[0] else None
    src,is_tmp=video_src(rid)
    try:
        if not has_blob(rid,"filmstrip"):
            if src is not None:
                d.mkdir(parents=True, exist_ok=True)
                g=d/"grid.jpg"
                if not g.exists():
                    info=ffprobe(src) or {}
                    dur=max(info.get("dur") or 0, 1)
                    ok=False
                    for pos in ([max(dur*f,0.1) for f in (0.12,0.38,0.62,0.88)], [0.1]*4):
                        good=all(_ffmpeg_shot(src,d/f"f{i}.jpg",t) for i,t in enumerate(pos))
                        if good: ok=True; break
                        for i in range(4): (d/f"f{i}.jpg").unlink(missing_ok=True)
                    if ok:
                        r=subprocess.run([FFMPEG,"-y","-v","error"]+sum([["-i",str(d/f"f{i}.jpg")] for i in range(4)],[])+
                            ["-filter_complex","[0][1][2][3]xstack=inputs=4:layout=0_0|w0_0|0_h0|w0_h0","-q:v","3",str(g)],
                            capture_output=True,timeout=120)
                        ok = r.returncode==0 and g.exists()
                    for i in range(4):
                        (d/f"f{i}.jpg").unlink(missing_ok=True)   # 4张单帧明文用完即删
                    if not ok: g=None
                grid=str(g) if (g and g.exists()) else None
        src_cover=author_cover(orig or src, cover_hint)   # 作者封面: 优先在"出处"那个目录里找(上传时随件传来的封面就在那儿)
        if src_cover is not None and not has_blob(rid,"cover"):
            d.mkdir(parents=True, exist_ok=True)
            c=d/"cover.jpg"
            if not c.exists(): shutil.copyfile(src_cover, c)      # 复制件当中间态, 作者原件一个字节没动
            cp=str(c) if c.exists() else None
        return grid, cp, src_cover
    finally:
        if is_tmp and src is not None:
            try: src.unlink(missing_ok=True)                       # 解出来的临时明文片用完即删, 绝不留明文在盘上
            except OSError as e: print(f"    [!] 临时明文片删不掉 {src}: {e}")

def upsert_preview(rid, kind, path, orig_note=None):
    """登记一条预览: path 先指中转里的明文(中间态); enc_previews 加密校验通过后把 path 改成 'vault:<库内地址>' 并删掉明文"""
    if not path or not Path(path).exists(): return
    cur.execute("INSERT OR IGNORE INTO preview(resource_id,kind,path,pending,orig_note) VALUES(?,'{}',?,0,?)".format(kind),(rid,path,orig_note))
    con.commit()

def enc_previews(rid):
    """明文->密文->删明文 三步钉死: 加密进 vault\p\ -> 独立解回对 sha -> 记账 -> 校验通过立刻删掉明文
    只删奴婢中转目录里的明文(in_stage 判定); 作者原件/校验不过的一律留着。返回 (加密成功, 删明文, 校验失败)"""
    rows=cur.execute("SELECT id,path FROM preview WHERE resource_id=? AND blob_id IS NULL AND path IS NOT NULL AND pending=0",(rid,)).fetchall()
    n=purged=bad=0
    for pid,path in rows:
        src=Path(path)
        if not src.exists(): continue
        data=src.read_bytes(); bid=V.blob_id(); nonce=os.urandom(12)
        ct,_=V.enc_whole(src,bid,nonce,MK)
        tgt=V.target("p",bid); tgt.write_bytes(ct)
        pt=V.dec_whole(tgt,bid,nonce,MK)
        h_pt=hashlib.sha256(pt).hexdigest(); h_dt=hashlib.sha256(data).hexdigest()
        if h_pt!=h_dt:                                       # 注意: hash 对象不能直接 ==/!=(比的是对象身份), 必须比 hexdigest
            tgt.unlink(missing_ok=True); bad+=1; continue          # 回解不符: 密文丢弃, 明文留着好查
        rel=V.vrel(tgt)                                  # path 改记库内密文地址(以库为主), 明文中转路径就此作废
        cur.execute("""UPDATE preview SET blob_id=?,vault_path=?,vault_rel=?,path=?,enc_algo='chacha20poly1305',blob_key_id='hkdf:v1',
            nonce=?,content_sha256=?,orig_size=? WHERE id=?""",
            (bid,str(tgt),rel,V.vref(rel),nonce.hex(),h_dt,len(data),pid))
        con.commit(); n+=1
        VS.new_blob(con, bid, rel, "preview", ct_bytes=len(ct), ct_sha=hashlib.sha256(ct).hexdigest(),
                    src_note="入库流水线 preview#%d rid=%d" % (pid, rid))   # 主库这行记好, 顺带给每颗备库塞一条待补(异步)
        try:
            if in_stage(str(src)):
                src.unlink(missing_ok=True); purged+=1             # 密文已核验 -> 明文使命完成
        except OSError as e:
            print(f"    [!] 明文删失败 {src}: {e}")
    shas={r[0] for r in cur.execute("SELECT content_sha256 FROM preview WHERE resource_id=? AND blob_id IS NOT NULL AND content_sha256 IS NOT NULL",(rid,))}
    d=PREV/str(rid)                                              # 断点兜底: 早先已入库却残留在中转的明文, 对过 sha 一样删(path 已改记密文地址, 只能按目录扫)
    if d.exists():
        for f in list(d.rglob("*")):
            if not f.is_file() or not in_stage(str(f)): continue
            try:
                if hashlib.sha256(f.read_bytes()).hexdigest() in shas:
                    f.unlink(missing_ok=True); purged+=1
            except OSError as e:
                print(f"    [!] 残留明文删失败 {f}: {e}")
    (d/"plain.mp4").unlink(missing_ok=True)              # 抽帧用的临时明文视频片(万一没删净)一并收走
    try:
        if d.exists() and not any(d.iterdir()): d.rmdir()
    except OSError: pass
    return n,purged,bad

def enc_video(rid):
    """视频加密: 读登记的那份明文(出处文件/上传暂存件) -> 分块加密进 vault\\c\\ -> 头尾各解回抽查 -> 记账(vault_rel 是库内定位, 搬家不怕)
    上传件明文要等 enc_previews 也把帧校验完才由调用方删, 这里只保证密文可信"""
    orig,bid,vstat,size=cur.execute("SELECT orig_note,blob_id,vault_status,size_bytes FROM resource WHERE id=?",(rid,)).fetchone()
    if vstat and vstat.startswith("enc"): return "skip"
    src=Path(orig) if orig else None                     # path 现在记的是库内密文地址, 明文在哪要看溯源备注
    if src is None or not src.exists(): return "src_missing"
    bid=bid or V.blob_id(); nonce=os.urandom(12)
    tgt=V.target("c",bid)
    sha,pt_sz,ct_sz,ct_sha=V.enc_stream(src,bid,nonce,tgt,MK,want_ct_sha=True)   # 边写边算密文 sha(不多读一遍盘): 体检与修复凭它认这颗密文该长啥样
    head=V.dec_range(tgt,bid,nonce,0,min(65536,pt_sz),MK)
    tail_off=max(pt_sz-65536,0)
    tail=V.dec_range(tgt,bid,nonce,tail_off,pt_sz-tail_off,MK) if pt_sz>65536 else b""
    with src.open("rb") as f:
        f.seek(0); h_exp=f.read(min(65536,pt_sz))
        f.seek(tail_off); t_exp=f.read(pt_sz-tail_off) if pt_sz>65536 else b""   # 必须显式 seek 到尾部, 否则比的是中段
    spot=head==h_exp and tail==t_exp and ct_sz==V.ct_size_for(pt_sz)[0]
    if size and pt_sz!=size: print(f"    [!] 登记大小 {size:,}B 与实际明文 {pt_sz:,}B 不符, 以实际为准记账")
    cur.execute("""UPDATE resource SET blob_id=?,vault_path=?,vault_rel=?,enc_algo='chacha20poly1305',blob_key_id='hkdf:v1',
        nonce=?,chunk_size=?,content_sha256=?,vault_status=?,size_bytes=? WHERE id=?""",
        (bid,str(tgt),V.vrel(tgt),nonce.hex(),V.CHUNK,sha,'enc_in_vault' if spot else 'enc_unverified',pt_sz,rid))
    con.commit()
    VS.new_blob(con, bid, V.vrel(tgt), "video", ct_bytes=ct_sz, ct_sha=(ct_sha if spot else None),
                src_note="入库流水线 resource#%d%s" % (rid, "" if spot else " (头尾抽查没过, 密文指纹先不记)"))
    return "ok" if spot else "unverified"

def ask_vision(grid, fname):
    """grid: 明文图片(字节或路径). 明文只是中间态, 能给字节就用字节, 不要求盘上还留着明文"""
    row=cur.execute("SELECT template FROM prompt_skill WHERE code='vision_single_title' AND enabled=1").fetchone()
    q=row[0] if row and row[0] else "输出一行: 标题|年龄|人数|玩法|场景|置信度"
    vc=dict(cur.execute("SELECT vkey,val FROM vocab_config"))
    for key,vid in (("age","age_vocab"),("count","count_vocab"),("act","act_vocab"),("scene","scene_vocab")):
        q=q.replace("{"+key+"}", vc.get(vid,""))
    q=q.replace("{fname}", fname)
    raw=grid if isinstance(grid,(bytes,bytearray)) else Path(grid).read_bytes()
    b64=base64.b64encode(raw).decode()
    body={"model":None,"messages":[{"role":"user","content":[
        {"type":"image_url","image_url":{"url":"data:image/jpeg;base64,"+b64}},
        {"type":"text","text":q}]}],"max_tokens":120,"temperature":0.2}
    req=urllib.request.Request(V.VISION_API,
        data=json.dumps(body).encode("utf-8"), headers={"Content-Type":"application/json"})
    with urllib.request.urlopen(req,timeout=180) as r:
        resp=json.loads(r.read().decode("utf-8"))
    msg=resp["choices"][0]["message"]
    return ((msg.get("content") or msg.get("reasoning_content") or "").strip().splitlines() or [""])[0]

def apply_vision(rid, line):
    parts=[p.strip() for p in line.split("|")]
    if len(parts)<6: return False
    title,age,cnt,acts,scene,conf=parts[:6]
    try: c=max(0.0,min(1.0,float(conf)))
    except: c=0.5
    cur.execute("INSERT OR REPLACE INTO vision_result(batch_key,resource_id,age,cnt,acts,scene,conf,raw) VALUES('ingest',?,?,?,?,?,?,?)",
                (rid,age,cnt,acts,scene,c,line))
    if title and title not in ("无","不明",""):
        cur.execute("UPDATE resource SET title_raw=?, title_clean=COALESCE(NULLIF(title_clean,''),?) WHERE id=? AND COALESCE(title_clean,'')=''",(title,title,rid))
    tag_of={}
    for tid,dim,name in cur.execute("SELECT t.id,d.code,t.name FROM tag t JOIN tag_dim d ON d.id=t.dim_id"):
        tag_of[(dim,name)]=tid
    import ast
    vc=dict(cur.execute("SELECT vkey,val FROM vocab_config"))
    def _vl(k): 
        try: return set(ast.literal_eval(vc.get(k,"")))
        except Exception: return set()
    AV=_vl("age_vocab"); CV=_vl("count_vocab"); XV=_vl("act_vocab"); SV=_vl("scene_vocab")
    def add(dim,name):
        tid=tag_of.get((dim,name))
        if tid: cur.execute("""INSERT INTO resource_tag(resource_id,tag_id,auto,source,confidence,review_flag)
            VALUES(?,?,0,'L1_vision',?,?) ON CONFLICT(resource_id,tag_id) DO UPDATE SET confidence=MAX(confidence,excluded.confidence)""",
            (rid,tid,c,0 if c>=0.6 else 1))
    if age in AV: add("age",age)
    if cnt in CV: add("count",cnt)
    import re as _re
    for a in _re.split(r"[,，、]",acts):
        if a.strip() in XV: add("sexact",a.strip())
    if scene in SV: add("scene",scene)
    con.commit()
    return True

LAST_STATS={}

def in_upload(p):
    """这份明文是不是上传暂存里的 —— 只有上传件才允许"加密校验通过就当场删", 旧库原件一律不动"""
    try: return Path(str(p)).resolve().is_relative_to(UP.resolve())
    except (OSError, ValueError): return False

def ingest(pth, cat_override=None, vision=False, encrypt=True, dry=False, del_upload=False, cover_hint=None, kind=None):
    """主人定的顺序: 登记 -> 先加密视频 -> 从库内密文抽帧(临时明文用完即删) -> 帧加密对sha删明文 -> [vision] -> 上传件明文当场弃
    kind=None 走后缀判类型(视频/图片), 给了就按它走; 图片走 image 分支(整份加密, 不抽帧)。
    del_upload=True 只在看门狗确认「视频加密校验过 + 帧零校验失败」且文件确实在上传暂存里时才动手删"""
    global LAST_STATS
    pth=Path(pth)
    if not pth.exists(): print(f"  跳过(不存在): {pth}"); return None
    ext=pth.suffix.lower()
    kind = kind or ST.kind_of(ext)[0]                        # 后缀 -> 哪一套(全不认归兜底)
    if kind == ST.FALLBACK: print(f"  认作兜底文件(后缀 {ext or '无'}): 整份加密入库, 列表上一张图标卡, 点开可下载")
    if kind is None:
        print(f"  跳过(不认的格式 {ext}): {pth}"); return None
    orig=str(pth.resolve())
    row=cur.execute("SELECT id,vault_status FROM resource WHERE orig_note=? OR path=? LIMIT 1",(orig,str(pth))).fetchone()
    if row:
        rid,vstat=row; print(f"  已登记 #{rid}(vault={vstat})")
    else:
        info=(ffprobe(pth) or {}) if kind in ("video","image") else {}   # 兜底文件不探测(ffprobe 对 exe/zip 只会报错)
        cat=ensure_cat(cat_for(pth,cat_override))
        st="ok" if (info or kind=="file") else "broken"
        if dry:
            print(f"  [dry] {pth} cat={cat_for(pth,cat_override)} probe={'ok' if info else 'fail'}"); return None
        bid=V.blob_id(); rel=V.vrel(V.target("c",bid))     # blob_id 先领: 登记那一刻库内密文地址就定了(path 记的就是它, 文件名里没有一个字是内容)
        cols="path,blob_id,vault_rel,orig_note,title_raw,size_bytes,width,height,fps,container,duration_s,status,category_id"
        ph=",".join("?" for _ in cols.split(","))          # 占位符个数由列名现算, 不再手数(上次就是手数少了一个 ?: 14 个值对 15 列)
        cur.execute(f"INSERT INTO resource(kind,{cols},added_at) VALUES(?,{ph},datetime('now','localtime'))",
            (kind, V.vref(rel),bid,rel,orig,pth.stem,pth.stat().st_size,
             info.get("w"),info.get("h"),info.get("fps"),ext.lstrip("."),info.get("dur"),st,cat))
        con.commit(); rid=cur.lastrowid
        print(f"  登记 #{rid} kind={kind} cat={cat_for(pth,cat_override)} probe={'ok' if info else 'fail'} 库内地址={V.vref(rel)}")
    enc={"video":None,"preview_enc":0,"plain_purged":0,"verify_fail":0,"upload_plain_removed":0,"cover_plain_removed":0}
    vrel_r=cur.execute("SELECT vault_rel FROM resource WHERE id=?",(rid,)).fetchone()[0] or ""
    if kind in ("image", ST.FALLBACK):
        # 图片 / 兜底文件: 管线交给这一套(strategies/<kind>/pipeline.py 的 run) —— 主体只给原语 + 记结果
        # 原语键名统一叫 enc_image(和函数同名): 早先这里传的是 enc_whole, 而 image/pipeline 只认 enc_image,
        # 两边键名对不上 -> 图片永远"没拿到原语", 登记了没加密, 封面/原图全 404
        r = run_strategy(cur, rid, kind, str(pth), {"V":V,"MK":MK,"enc_image":enc_image,
                                                    "del_upload": bool(encrypt and del_upload)})
        if not r.get("ok"):
            print(f"    [!] {kind} 管线没走完: {r.get('why')}")
        enc["image"] = r.get("image") or r.get("video")
        LAST_STATS=dict(enc, id=rid, path=str(pth), orig=orig, encrypted=bool(encrypt), kind=kind, **r)
        con.execute("INSERT INTO audit_log(actor,action,detail) VALUES('agent','ingest_new',?)",
                    (json.dumps(dict(LAST_STATS, enc=encrypt, vision=vision),ensure_ascii=False),)); con.commit()
        return rid
    # 1) 先把视频加密 —— 密文才是成品, 明文只是过路货
    if encrypt: enc["video"]=enc_video(rid)
    # 2) 抽帧: 只从库内密文解出的临时片上抽(没加密成功才退回出处明文); 作者封面复制进中转, 原件一个字节不动
    grid,cover,cover_src=filmstrip(rid, cover_hint)
    if grid: upsert_preview(rid,"filmstrip",grid,f"frame:vault:{vrel_r}")
    if cover: upsert_preview(rid,"cover",cover,str(cover_src) if cover_src else None)
    elif grid and not has_blob(rid,"cover"):
        # 没作者封面: 一条 blob 只能养一行, 不能让 filmstrip/cover 抢同一个明文文件(上次就是它俩抢 -> cover 饿死在没文件的 pending 上)
        # 4宫格复制成中转里的第二个文件, 各加密各的; 复制件同样是中间态, 校验通过照样删
        cp2=PREV/str(rid)/"cover_copy.jpg"
        try:
            cp2.parent.mkdir(parents=True, exist_ok=True); shutil.copyfile(grid, cp2)
            upsert_preview(rid,"cover",str(cp2),f"clone:grid:{vrel_r}")
        except OSError as e: print(f"    [!] 4宫格复制成 cover 失败: {e}")
    elif not has_blob(rid,"cover"): clone_blob(rid,"filmstrip","cover")                                  # 库里已有密文拼图(重跑这条): 解进中转另起一条 blob, 不留明文不多产明文
    # 3) 帧也走: 加密 -> 独立解回对 sha -> 记账(path 改记库内密文地址) -> 校验通过立刻删明文
    if encrypt:
        npv,npur,nbad=enc_previews(rid)
        enc["preview_enc"]=npv; enc["plain_purged"]=npur; enc["verify_fail"]=nbad
        if enc["video"]=="ok":
            sha=cur.execute("SELECT content_sha256 FROM resource WHERE id=?",(rid,)).fetchone()[0]
            dup=cur.execute("SELECT id FROM resource WHERE id<>? AND content_sha256=? LIMIT 1",(rid,sha)).fetchone()
            if dup:
                cur.execute("UPDATE resource SET status='dup_suspect' WHERE id=?",(rid,)); con.commit()
                enc["dup_of"]=dup[0]; print(f"  [!] 内容与 #{dup[0]} 一模一样 -> 这条标 dup_suspect(留哪条等主人定)")
    # 4) vision(可选): 明文早删了就从密文解进内存喂模型, 不落盘
    if vision:
        try:
            data=None
            if grid and Path(grid).exists(): data=Path(grid).read_bytes()
            else:
                vr=cur.execute("SELECT vault_rel,vault_path,blob_id,nonce FROM preview WHERE resource_id=? AND kind='filmstrip' AND blob_id IS NOT NULL ORDER BY id DESC LIMIT 1",(rid,)).fetchone()
                if vr:
                    for cand in (V.vpath(vr[0]),V.vpath(vr[1])):
                        if cand is not None and cand.exists(): data=V.dec_whole(cand,vr[2],bytes.fromhex(vr[3]),MK); break
            if data:
                line=ask_vision(data, pth.stem)
                if apply_vision(rid, line): print(f"  vision: {line[:60]}")
        except Exception as e: print(f"  vision失败: {e}")
    # 5) 上传件明文: 视频校验过 + 帧零失败 = 成品可信 -> 当场删(只删上传暂存里的, 旧库原件不碰)
    if encrypt and del_upload:
        if enc["video"]=="ok" and enc["verify_fail"]==0:
            for cand,key in ((pth,"upload_plain_removed"),(cover_src,"cover_plain_removed")):
                try:
                    if cand is None or not in_upload(cand): continue
                    Path(cand).unlink(missing_ok=True); enc[key]+=1
                    print(f"  上传件明文已删: {Path(cand).name}")
                except OSError as e: print(f"    [!] 上传件明文删不掉 {cand}: {e}")
            try:
                udir=pth.parent
                if in_upload(udir) and udir.exists() and not any(udir.iterdir()): udir.rmdir()
            except OSError: pass
        else:
            print(f"  上传件明文先留着(成品还不可信: video={enc['video']} 帧校验失败{enc['verify_fail']}件): {pth}")
    msg=f"  加密: 视频={enc['video']} 帧加密+{enc['preview_enc']} 明文已删+{enc['plain_purged']}"
    if enc["verify_fail"]: msg+=f" 帧校验失败{enc['verify_fail']}件(密文已丢, 明文留着等重跑)"
    print(msg)
    LAST_STATS=dict(enc, id=rid, path=str(pth), orig=orig, encrypted=bool(encrypt))
    con.execute("INSERT INTO audit_log(actor,action,detail) VALUES('agent','ingest_new',?)",
                (json.dumps(dict(LAST_STATS, enc=encrypt, vision=vision),ensure_ascii=False),))
    con.commit()
    return rid

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("paths",nargs="*",help="视频文件或目录")
    ap.add_argument("--glob",help="glob模式补充挑文件, 例: 某个目录/*.mp4(相对路径按当前工作目录算)")
    ap.add_argument("--cat",default=None)
    ap.add_argument("--vision",action="store_true")
    ap.add_argument("--no-encrypt",action="store_true")
    ap.add_argument("--del-upload",action="store_true",help="上传暂存里的件: 加密校验通过就当场删掉上传的明文(旧库原件一律不删)")
    ap.add_argument("--cover",default=None,help="随件封面文件路径(不填就自动在件旁边找 index.jpg/同名jpg 这些)")
    ap.add_argument("--dry-run",action="store_true")
    a=ap.parse_args()
    targets=[]
    for p in a.paths:
        p=Path(p)
        if p.is_dir(): targets += sorted(x for x in p.rglob("*") if x.is_file())   # 目录: 全都收(不认的后缀走兜底那一套)
        else: targets.append(p)
    if a.glob: targets += sorted(Path(x) for x in __import__("glob").glob(a.glob, recursive=True))
    if not targets: print("没有目标"); return
    t0=time.time(); done=0
    for t in targets:
        try:
            if ingest(t, a.cat, a.vision, not a.no_encrypt, a.dry_run, a.del_upload, a.cover) is not None: done+=1
        except Exception as e:
            print(f"  FAIL {t}: {e}")
    print(f"INGEST DONE {done}/{len(targets)} in {time.time()-t0:.0f}s  (收工记得 POST http://127.0.0.1:{V.PORT}/snapshot)")
    con.close()

if __name__=="__main__":
    main()
