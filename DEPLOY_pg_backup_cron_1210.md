# PostgreSQL 定时备份（每天凌晨 3 点）

脚本 `scripts/backup.sh` 已存在：用 `pg_dump --format=custom` 做一致性备份，`pg_restore --list` 校验完整性，同时单独快照 `.env`（里面有 KEK，没它备份无法解密凭证），保留 14 天 dump + 10 份 env，写 SHA256SUMS，带 flock 防重入。

## 0. 生产现状快照（2026-12-15 已确认，以此为准）

- 服务器已安装 **`postgresql-client-15`**（来自 **PGDG 源**），不是发行版自带的默认客户端。
- `/opt/vettedroom/scripts/backup.sh` 已改为使用 **PG 15 客户端的绝对路径**：
  - `/usr/lib/postgresql/15/bin/pg_dump`
  - `/usr/lib/postgresql/15/bin/pg_restore`
  - 原因：PATH 里可能还有旧版本的默认客户端，用绝对路径避免版本错配导致 dump 无法在 PG 15 上恢复。脚本里对应变量为 `PG_DUMP_BIN` / `PG_RESTORE_BIN`（可用同名 `VR_` 环境变量覆盖）。
- 已手动执行真实备份并验证成功：`db-20261215-084317.dump`（26K），`sha256sum -c` 校验 **OK**，`pg_restore --list` 无报错。
- root crontab 已安装，每天 **03:00** 执行 `backup.sh`，日志写入 `/var/log/vettedroom/backup-cron.log`（脚本自身日志 `/var/log/vettedroom/backup.log`）。
- 提醒：`SHA256SUMS` 里存的是**相对文件名**，必须在 `/var/backups/vettedroom/db` **目录内**校验：
  ```bash
  cd /var/backups/vettedroom/db && sha256sum -c SHA256SUMS | tail -3
  ```
  直接 `sha256sum -c /var/backups/vettedroom/db/SHA256SUMS` 会因当前目录找不到对应文件而失败，不代表备份损坏。

## 1. 前置条件

```bash
sudo apt-get install -y postgresql-client-15   # PG 15 的 pg_dump / pg_restore（需 PGDG 源）
# 确认 .env 里仍有 DATABASE_URL（脚本只从 .env 读，systemd override 只放 Paddle/Redis 密钥）
grep -E '^DATABASE_URL=' /opt/vettedroom/.env | sed -E 's#://[^@]*@#://<redacted>@#'
```

若 `DATABASE_URL` 被搬去了 systemd override 而 `.env` 里没有，请把同一行也写回 `.env`（注意 `.env` 权限 600、owner 保持原来的部署用户）。**不要**把数据库密码写进 crontab 或命令行。

## 2. 安装脚本与目录

```bash
sudo install -d -m 750 -o ubuntu -g ubuntu \
  /var/backups/vettedroom/db /var/backups/vettedroom/env /var/log/vettedroom
sudo install -m 750 -o ubuntu -g ubuntu \
  scripts/backup.sh /opt/vettedroom/scripts/backup.sh
```

> 若服务账号不是 `ubuntu`，把上面两条命令里的 `ubuntu` 换成实际运行 uvicorn 的账号（用 `ps -o user= -p $(systemctl show -p MainPID --value vettedroom)` 查）。

## 3. 先手动跑一次

```bash
sudo -u ubuntu /opt/vettedroom/scripts/backup.sh --dry-run
sudo -u ubuntu /opt/vettedroom/scripts/backup.sh
sudo tail -n 30 /var/log/vettedroom/backup.log
ls -lh /var/backups/vettedroom/db | tail
```

期望日志出现 `dump ok`、`env snapshot`、`pg_restore --list` 无报错、`status=0`。

## 4. 配置 Crontab（每天 03:00）

```bash
sudo crontab -e
```

在文件顶部加（PATH 必须显式写，cron 默认环境很干净）：

```cron
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * /opt/vettedroom/scripts/backup.sh >> /var/log/vettedroom/backup-cron.log 2>&1
```

保存后确认：

```bash
sudo crontab -l | grep backup.sh
```

## 5. 验收与恢复演练

```bash
# 第二天早上检查
sudo tail -n 20 /var/log/vettedroom/backup.log
sudo tail -n 20 /var/log/vettedroom/backup-cron.log
cd /var/backups/vettedroom/db && sha256sum -c SHA256SUMS | tail -3   # 必须在 db 目录内校验（内含相对文件名）

# 恢复演练（在临时库上做，不要直接覆盖生产库）
PG_URL="$(grep -E '^DATABASE_URL=' /opt/vettedroom/.env | cut -d= -f2- | sed -E 's#^postgres(ql)?\+[A-Za-z0-9_]+://#postgresql://#')"
/usr/lib/postgresql/15/bin/pg_restore --list /var/backups/vettedroom/db/db-<时间戳>.dump | head
```

完整恢复步骤见 `DEPLOY_mobile_zk_backup_1208.md`：恢复 dump **同时**恢复对应时间点的 `.env` 快照，否则 KEK 丢失、凭证不可解密。

## 6. 可选：异地副本

设置 `VR_RCLONE_REMOTE` 后脚本会把 dump 复制到远端：

```bash
sudo -u ubuntu env VR_RCLONE_REMOTE=vettedroom-backups:db \
  /opt/vettedroom/scripts/backup.sh
```

并把同样的 `VR_RCLONE_REMOTE=` 加到 crontab 行前。异地失败只告警，不影响本地备份成功（退出码 4）。
