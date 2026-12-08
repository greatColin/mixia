# Skill: 命令行维护

## 什么时候用
用户说“体检一下库”“同步备库”“批量入库”“重新生成缩影”这类维护活时。按之前定好的分法，这些只走命令行，不放进网页和 App。网页和 App 只做看片、搜片、上传、“我的”（含一键备份）、标签管理。

命令都在 `web/` 目录下跑，`<库>` 指主索引 `media.db` 所在的目录。口令不要写进 skill、不要记在聊天里。

## 体检：只报，不修
```
python vault_check.py --db <库>/media.db --mode quick
python vault_check.py --db <库>/media.db --mode ct
python vault_check.py --db <库>/media.db --mode deep
```
- `quick`：只对台账，不读密文，最快，平时用它。
- `ct`：再核对密文指纹。
- `deep`：解密核对，最慢，出问题才用。
- 只报不修。想修先把报告给人看，人点头了再加 `--fix` 跑一遍。坏文件只改名成 `.bad-时间` 留着，一律不删。

## 主备同步
```
python vault_sync.py --db <库>/media.db status
python vault_sync.py --db <库>/media.db once
python vault_sync.py --db <库>/media.db scan
python vault_sync.py --db <库>/media.db fix
```
- 先 `status` 看缺多少，再 `once` 补齐。`fix` 同样先给人看结果再跑。
- 备库位置是在建库时登记的，事后加备库用 `migrate_stores.py`，不用重建库：
```
python migrate_stores.py --db <库>/media.db --primary <主库> --backup <备库>
```
备库可给多次，先 `--dry` 看一眼再落盘。

## 批量入库
单个文件走统一入口：
```
python mixia.py ingest <文件> [--cat <分类>] [--vision]
```
批量走入库流水线本身（它认目录和 glob，统一入口一次只吃一个文件）：
```
python ingest_new.py <目录> [--glob "<目录>/*.mp4"] [--cat <分类>] [--vision] [--dry-run]
```
先 `--dry-run` 看要收多少，再真跑。入库顺序是登记 → 加密原件进库 → 从库内密文抽帧 → 帧也加密 → 明文删掉，校验不过就不删明文。

## 缩影：没有单独的重新生成命令
封面和 4 帧关键帧是在入库时自动生成的，不用手动“保存”。如果某部片的缩影坏了或缺了，直接对那个文件再跑一次入库，流水线只补缺失的阶段，不会重复加密已有的原件：
```
python ingest_new.py <那个文件>
```

## db 备份：命令行没有单独命令
备份就是整颗加密 db 复制一份，带主密钥，拿同一口令就能开。平时在网页 `/backups` 页点“备份一份索引 db”，“我的”页里也有同一个按钮。没有图形界面的机器上，用 `POST /backups` 也行，不要自己去复制 `media.db`，正在跑的库直接拷可能拷到一半的写。

## 起服务
```
python mixia.py web [--pass <口令>] [--port 8090] [--https]
```
不给 `--pass` 就交互问。`--https` 用自签证书，没有就回落 HTTP 并提示。

## 做完要核对
- 体检：报告里缺失、损坏都是 0，或坏的已经改名留底。
- 同步：`status` 里主备一致，没有待补的。
- 批量入库：最后印的 `INGEST DONE n/m`，n 等于 m；失败的逐个看原因再补跑。
- 别在跑着的库上直接改文件：密文、数据库都只走上面这些命令。

## 代码位置
- 体检：`vault_check.py`
- 同步：`vault_sync.py`，备库登记：`migrate_stores.py`
- 入库：`ingest_new.py`，统一入口：`mixia.py`
- db 备份：`vault_lib.py` 的 `meta_backup()`，网页入口：`media_srv.py` 的 `/backups`
