# OSS 同步

[返回 README](../../README.zh-CN.md)

## 同步模式

- 默认持续同步：完成初始同步后，持续监控本地文件变更；`oss2local` 和 `both` 还会按配置的间隔轮询 OSS。
- `--once` 一次性同步：完成初始同步后，重新比对本地与 OSS 中未排除文件的路径、大小和内容哈希；验证完成后立即退出，不会启动文件监控或持续轮询。

`--once` 的退出码：

- `0`：本地与 OSS 中所有未排除文件完全一致。
- `1`：仍存在内容、大小或文件集合差异，或同步过程中发生未处理错误。

一次性模式不会删除本地或 OSS 中的多余文件。因此一端存在另一端没有的文件时，校验会以 `1` 退出；如需镜像删除，须使用其他明确的清理流程。

## 延迟下载 MSDL 文件

CI 的 `oss-pull` 和独立同步的拉取方向会直接读取 OSS 中的 `msdl/` JSON。独立同步也会处理本地符号目录下的磁盘缓存记录。已恢复的 catalog 标记可跳过相同 PE 标识。对于新记录，同步会下载 PE、校验 PE 头与版本资源，再按 CodeView 信息获取 PDB，成功后将 PE 存入 SHA-256 目录。原 JSON 持续保留，可选的 `materialized` 字段供后续同步复用 PE 并补齐缺失的 PDB。单条下载失败会记录日志，留待下一次同步重试。普通文件同步跳过缓存记录前缀。

## 安装依赖

依赖由仓库根目录的 `pyproject.toml` 和 `uv.lock` 统一管理：

```powershell
uv sync
```

## 后台同步配置

OSS 同步使用 `alibabacloud-oss-v2`，连接配置与 `upload_server.py` 使用相同的环境变量：

- `KPHTOOLS_SYMBOLDIR`：本地符号目录，可选，默认为 `symbols`（与 `upload_server.py` 一致）
- `OSS_ACCESS_KEY_ID`：阿里云 AccessKey ID，必填
- `OSS_ACCESS_KEY_SECRET`：阿里云 AccessKey Secret，必填
- `OSS_SESSION_TOKEN`：STS 临时凭据的 session token，可选
- `KPHTOOLS_SERVER_OSS_REGION`：OSS region，必填，例如 `cn-hangzhou`
- `KPHTOOLS_SERVER_OSS_ENDPOINT`：OSS endpoint，必填
- `KPHTOOLS_SERVER_OSS_BUCKET`：OSS bucket 名称，必填
- `KPHTOOLS_SERVER_OSS_PREFIX`：OSS 路径前缀，可选，默认为空
- `KPHTOOLS_OSS_SYNC_CHECK_INTERVAL`：OSS 检查间隔（秒），可选，默认为 `60`
- `KPHTOOLS_OSS_SYNC_EXCLUDE`：排除路径，使用英文逗号分隔，可选，默认为 `.git,.stfolder`
- `KPHTOOLS_OSS_SYNC_EXCLUDE_EXTENSION`：排除扩展名，使用英文逗号分隔，可选，默认为 `.txt,.yaml,.pdb,.id0,.id1,.id2,.nam,.til,.i64,.log,.stignore`

同步方向通过命令行参数设置：

```bash
uv run --env-file .env oss_sync.py --direction local2oss
uv run --env-file .env oss_sync.py --direction oss2local
uv run --env-file .env oss_sync.py --direction both
```

在 CI 或批处理任务中使用 `--once`，以同步结果决定进程退出码：

```bash
uv run --env-file .env oss_sync.py --direction local2oss --once
```

