# -*- coding: utf-8 -*-
"""ddl_artwork.py — artwork 独立表的 DDL(一份定义, 两处共用)。

新设计(2026-12 对齐, 全新代码, 没有历史包袱):
  · 每个归属每种图只留一张, 传新的覆盖旧的。没有 sort_order, 没有 is_primary,
    没有“多张 backdrop 轮播”——要轮播以后再加, 现在不留空字段。
  · 归属 resource 或 series 二选一, 各自带外键, 删 resource/series 时级联删图。
  · 种类 poster / backdrop / banner / thumb / logo, 够了。
  · 密文放 vault/a/, 整份加密(ChaCha20Poly1305, enc_whole), 复用 preview 那套字段。

与 preview 的分工:
  · preview: 机器生成的派生图, 只跟单个 resource 走
    cover(作者封面/抽帧)、filmstrip(4 宫格)、single_frame(单帧)。
  · artwork: 给人看的展示图, 可人工上传, 可属于 series
    poster / backdrop / banner / thumb / logo。
"""

ARTWORK_KINDS = ("poster", "backdrop", "banner", "thumb", "logo")

ARTWORK_KIND_INFO = {
    "poster":   {"label": "海报",   "ratio": "2:3",   "use": "竖卡片 / 详情页左侧大图", "min_w": 500,  "min_h": 750},
    "backdrop": {"label": "背景",   "ratio": "16:9",  "use": "详情页顶部背景 / 横卡片", "min_w": 1280, "min_h": 720},
    "banner":   {"label": "横幅",   "ratio": "~5:1",  "use": "横幅模式浏览",           "min_w": 0,    "min_h": 0},
    "thumb":    {"label": "缩略图", "ratio": "16:9",  "use": "首页 / 缩略图模式",       "min_w": 640,  "min_h": 360},
    "logo":     {"label": "标志",   "ratio": "不定",   "use": "详情页顶部透明标志(一般是 PNG)", "min_w": 0, "min_h": 0},
}

ARTWORK_DDL = [
    """CREATE TABLE artwork (
  id INTEGER PRIMARY KEY,
  resource_id INTEGER REFERENCES resource(id) ON DELETE CASCADE,
  series_id INTEGER REFERENCES series(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('poster','backdrop','banner','thumb','logo')),
  source TEXT NOT NULL DEFAULT 'manual'
    CHECK(source IN ('manual','local','generated','provider')),
  width INTEGER, height INTEGER,
  lang TEXT,
  blob_id TEXT, vault_path TEXT, vault_rel TEXT,
  enc_algo TEXT, blob_key_id TEXT, nonce TEXT,
  content_sha256 TEXT, orig_size INTEGER, orig_note TEXT,
  created_at TEXT DEFAULT (datetime('now','localtime')),
  updated_at TEXT,
  CHECK((resource_id IS NULL) <> (series_id IS NULL))
)""",
    # 一个归属 + 一种图只留一张: 传新的覆盖旧的, 靠这个唯一约束保证
    "CREATE UNIQUE INDEX ux_artwork_owner_kind "
    "ON artwork(COALESCE(resource_id,-1), COALESCE(series_id,-1), kind)",
    "CREATE UNIQUE INDEX ux_artwork_blob ON artwork(blob_id) WHERE blob_id IS NOT NULL",
    "CREATE INDEX idx_artwork_owner ON artwork(resource_id, series_id, kind)",
]

PREVIEW_KINDS_NEW = ("cover", "filmstrip", "single_frame")
