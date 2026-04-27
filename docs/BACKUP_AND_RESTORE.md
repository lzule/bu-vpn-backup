# 备份与恢复文档

## 备份范围

### 必备（建议入 Git）

- 代码与配置模板
- Nginx 配置
- Docker Compose
- 部署脚本与文档

### 敏感（不要入公开仓库）

- `panel-api/.env`
- `secrets.env`
- `panel-api/admin-credentials.txt`
- `panel-api/data/panel.db*`
- 任何真实订阅 token / 用户密码

## 一键备份（脱敏）

```bash
./scripts/backup-project.sh
```

输出目录：`backup-output/`

## 一键备份（包含敏感文件，离线保存）

```bash
./scripts/backup-project.sh --include-secrets
```

请只保存到本地加密盘或私有对象存储，不要上传公网仓库。

## 恢复步骤

1. 克隆仓库
2. 填充 `.env` 与密钥文件（从离线安全备份恢复）
3. 恢复数据库文件到 `panel-api/data/`
4. 启动容器：

```bash
docker compose up -d --build
```

5. 校验域名与服务

## 最低恢复清单

- `docker-compose.yml`
- `xray/config.json`
- `nginx/*.conf`
- `panel-api/server.js`
- `panel-api/public/index.html`
- `panel-api/.env`（私有）
- `panel-api/data/panel.db`（私有）

