# BU-VPN 部署与运维备份项目

这是当前服务器 VPN 基站与管理面板的备份工程，目标是：

- 保留可复现部署流程
- 保留核心配置文件结构
- 隔离敏感信息，避免误上传
- 支持一键打包备份和恢复演练

## 当前架构

- `xray` 容器：Trojan + WebSocket 入站（本地 `127.0.0.1:10000`）
- `panel-api` 容器：管理后台与订阅接口（本地 `127.0.0.1:19080`）
- `nginx`（宿主机）：TLS 终止与反向代理
  - `vpn.example.com` -> Xray WS 入口
  - `panel.example.com` -> 管理面板 `/admin` 与 `/api`、`/sub`

## 目录说明

- `docker-compose.yml`：容器编排
- `xray/config.json`：Xray 主配置（生产文件，默认不入库）
- `nginx/*.conf`：Nginx 站点配置
- `panel-api/`：管理面板服务（Node.js）
- `docs/`：完整部署、运维、恢复文档
- `templates/`：脱敏模板（可公开）
- `scripts/backup-project.sh`：备份打包脚本

## 快速操作

```bash
# 启动/重建
docker compose up -d --build

# 查看状态
docker compose ps

# 仅重建面板
docker compose up -d --build panel-api
```

## 文档入口

- 部署流程：[docs/DEPLOYMENT.md](./docs/DEPLOYMENT.md)
- 日常运维：[docs/OPERATIONS.md](./docs/OPERATIONS.md)
- 安全与密钥管理：[docs/SECURITY.md](./docs/SECURITY.md)
- 备份与恢复：[docs/BACKUP_AND_RESTORE.md](./docs/BACKUP_AND_RESTORE.md)

## 重要说明

1. 当前仓库默认不跟踪 `.env`、数据库、管理员凭据、Xray 实配与真实 Clash 配置。
2. 上传 GitHub 建议使用私有仓库。
3. 若历史曾上传过真实密码/订阅信息，请立即轮换（管理员密码、Xray 用户密码、WS 路径、JWT 密钥）。
