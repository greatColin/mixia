# Skill: 创建新库

## 什么时候用
用户说“建个新库”“再建一个库”时。AI 按下面做，人确认后再跑命令。

## 先问清什么
- 库放哪：一个已经存在的空目录，数据库 `media.db` 就建在这里。
- 开库口令：至少 6 位，建议 12 位以上。口令不要写进 skill、不要记在聊天里。
- 三个位置，都能空着不给：
  - 主库：新内容落在哪，默认就是上面那个目录里的 `vault`。
  - 备库：要不要镜像备库，可以给多个，不同盘也行，默认没有。
  - db 备份：数据库备份放哪，默认在主库的 `meta` 里。

## 怎么做
跑这条命令，空着的位置就不写参数：

```
python mixia.py init <目录> --pass <口令> [--primary <主库>] [--backup <备库> ...] [--db-backup <db备份目录>]
```

例子：
```
python mixia.py init /data/movies --pass <口令>
python mixia.py init /data/movies --pass <口令> --primary /mnt/disk1/vault --backup /mnt/disk2/vault --db-backup /mnt/disk3/db-backup
```

主密钥另外说：这是全新代码，没有历史包袱。主密钥只写进库内 `vault_key` 表，默认不写 `master.key` 文件。db 丢了就靠 db 备份恢复，备份里有主密钥。只有用户显式要导出时，才加 `--export-master-key <路径>`，写到人定的位置（比如离线 U 盘），不要写在数据库旁边。

## 做完要核对
- 目录里有了 `media.db`、`vault/{c,p}`，给了 `--db-backup` 的话还有那个备份目录。默认没有 `master.key` 文件。
- 主库、备库都登记在数据库的 `vault_store` 表里，db 备份位置记在 `kv_state.meta_backup_root` 里（没给就不记）。
- 别覆盖已有的库：目录里已经有 `media.db` 就停下，换个目录或先挪走旧的。

## 代码位置
- 建库：`mixia.py` 的 `cmd_init`，参数在 `main()`
- db 备份目录：`vault_lib.py` 的 `meta_dir()` / `meta_backup()`，单独目录的备份不进主备同步
- 备库登记：`migrate_stores.py`，以后加备库跑它就行，不用重建库
