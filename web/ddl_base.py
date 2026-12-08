# -*- coding: utf-8 -*-
"""ddl_base.py — 空库骨架: 从现用库抄下来的全部表结构与索引。
init 建库时整套铺进新库(只建表, 不带一行数据), 所以新旧库表结构一模一样。
"""

DDL_BASE = [
 "CREATE TABLE audit_log (\n  id INTEGER PRIMARY KEY,\n  ts TEXT DEFAULT (datetime('now','localtime')),\n  actor TEXT, action TEXT, resource_id INTEGER, detail TEXT\n)",
 "CREATE TABLE category (\n  id INTEGER PRIMARY KEY,\n  parent_id INTEGER REFERENCES category(id),\n  name TEXT NOT NULL, sort INTEGER DEFAULT 0,\n  UNIQUE(parent_id, name)\n)",
 "CREATE TABLE kv_state(kkey TEXT PRIMARY KEY, kval TEXT, note TEXT,\n  updated_at TEXT DEFAULT (datetime('now','localtime')))",
 "CREATE TABLE pending_delete(\n  path TEXT PRIMARY KEY, kind TEXT, size TEXT, regen TEXT, status TEXT DEFAULT 'await_owner',\n  note TEXT, updated_at TEXT DEFAULT (datetime('now','localtime')))",
 "CREATE TABLE person (\n  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, face_photo_path TEXT\n)",
 "CREATE TABLE \"preview\" (\n  id INTEGER PRIMARY KEY,\n  resource_id INTEGER NOT NULL REFERENCES resource(id) ON DELETE CASCADE,\n  kind TEXT NOT NULL CHECK(kind IN ('cover','filmstrip','single_frame','poster','viz')),\n  path TEXT NOT NULL, frame_pos REAL, phash TEXT, pending INTEGER DEFAULT 0, blob_id TEXT, vault_path TEXT, vault_rel TEXT, orig_note TEXT, enc_algo TEXT, blob_key_id TEXT, nonce TEXT, content_sha256 TEXT, orig_size INTEGER,\n  UNIQUE(resource_id, kind, path)\n)",
 "CREATE TABLE prompt_skill(\n  id INTEGER PRIMARY KEY, code TEXT UNIQUE, name TEXT, scene TEXT,\n  template TEXT, vars TEXT, notes TEXT, version INTEGER DEFAULT 1,\n  enabled INTEGER DEFAULT 1, updated_at TEXT DEFAULT (datetime('now','localtime')))",
 "CREATE TABLE resource (\n  id INTEGER PRIMARY KEY,\n  kind TEXT NOT NULL CHECK(kind IN ('video','image','audio','file')),\n  path TEXT NOT NULL UNIQUE,\n  title_raw TEXT NOT NULL,\n  title_clean TEXT,\n  duration_s REAL, size_bytes INTEGER NOT NULL,\n  width INTEGER, height INTEGER, fps REAL, container TEXT,\n  status TEXT NOT NULL DEFAULT 'ok',          -- ok|inbox|broken|backup|dup_suspect\n  watched INTEGER DEFAULT 0,                  -- 0未看 1看过 2收藏\n  category_id INTEGER REFERENCES category(id),\n  source_id INTEGER REFERENCES source(id),\n  added_at TEXT DEFAULT (datetime('now','localtime')),\n  updated_at TEXT\n, vault_rel TEXT, orig_note TEXT\n, blob_id TEXT, vault_path TEXT, enc_algo TEXT, blob_key_id TEXT, nonce TEXT, chunk_size INTEGER, content_sha256 TEXT, vault_status TEXT DEFAULT 'none')",
 "CREATE TABLE resource_link (\n  id INTEGER PRIMARY KEY,\n  from_id INTEGER NOT NULL REFERENCES resource(id) ON DELETE CASCADE,\n  to_id INTEGER NOT NULL REFERENCES resource(id) ON DELETE CASCADE,\n  link_type TEXT NOT NULL CHECK(link_type IN ('ts_backup_of','same_content','upper_lower_ep','remux','dup_of','ref')),\n  verified INTEGER DEFAULT 0, note TEXT,\n  UNIQUE(from_id, to_id, link_type)\n)",
 "CREATE TABLE resource_tag (\n  resource_id INTEGER NOT NULL REFERENCES resource(id) ON DELETE CASCADE,\n  tag_id INTEGER NOT NULL REFERENCES tag(id),\n  auto INTEGER DEFAULT 1,\n  source TEXT DEFAULT 'L0_title',             -- L0_title|L0_prior|L0_series|L0_tech|L1_vision|series_inherit|manual\n  confidence REAL DEFAULT 1.0,\n  review_flag INTEGER DEFAULT 0,              -- 1=建议人工复核\n  PRIMARY KEY(resource_id, tag_id)\n)",
 "CREATE TABLE series (\n  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE,\n  person_id INTEGER REFERENCES person(id), note TEXT\n)",
 "CREATE TABLE series_item (\n  resource_id INTEGER PRIMARY KEY REFERENCES resource(id) ON DELETE CASCADE,\n  series_id INTEGER NOT NULL REFERENCES series(id),\n  episode REAL, UNIQUE(series_id, episode)\n)",
 "CREATE TABLE source (\n  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE,\n  kind TEXT CHECK(kind IN ('leak_site','studio','crawler','platform','unknown'))\n)",
 "CREATE TABLE system_doc(\n  code TEXT PRIMARY KEY, title TEXT, body TEXT,\n  updated_at TEXT DEFAULT (datetime('now','localtime')))",
 "CREATE TABLE tag (\n  id INTEGER PRIMARY KEY,\n  dim_id INTEGER NOT NULL REFERENCES tag_dim(id),\n  name TEXT NOT NULL, sort_order INTEGER NOT NULL DEFAULT 0, UNIQUE(dim_id, name)\n)",
 "CREATE TABLE tag_dim (\n  id INTEGER PRIMARY KEY,\n  code TEXT NOT NULL UNIQUE, name TEXT NOT NULL,\n  mutex INTEGER DEFAULT 1, sort_order INTEGER NOT NULL DEFAULT 0\n)",
 "CREATE TABLE vision_batch(batch_key TEXT PRIMARY KEY, resource_ids TEXT, done INTEGER DEFAULT 0)",
 "CREATE TABLE vision_result(\n  id INTEGER PRIMARY KEY, batch_key TEXT, resource_id INTEGER,\n  age TEXT, cnt TEXT, acts TEXT, scene TEXT, conf REAL, raw TEXT,\n  applied INTEGER DEFAULT 0, ts TEXT DEFAULT (datetime('now','localtime')),\n  UNIQUE(batch_key, resource_id))",
 "CREATE TABLE vocab_config(vkey TEXT PRIMARY KEY, val TEXT, note TEXT)",
 "CREATE INDEX idx_res_cat ON resource(category_id)",
 "CREATE INDEX idx_res_status ON resource(status)",
 "CREATE INDEX idx_res_title_raw ON resource(title_raw)",
 "CREATE INDEX idx_res_title_clean ON resource(title_clean)",
 "CREATE INDEX idx_series_name ON series(name)",
 "CREATE INDEX idx_tag_name ON tag(name)",
 "CREATE INDEX idx_rt_tag ON resource_tag(tag_id)",
 "CREATE INDEX idx_si_ser ON series_item(series_id)",
 "CREATE UNIQUE INDEX ux_pv_blob ON preview(blob_id) WHERE blob_id IS NOT NULL",
 "CREATE UNIQUE INDEX ux_res_blob ON resource(blob_id) WHERE blob_id IS NOT NULL"
]
