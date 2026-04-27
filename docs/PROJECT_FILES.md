# 项目文件索引

## 根目录

- `docker-compose.yml`：容器编排
- `finish-enable-https.sh`：VPN 域名证书与 Nginx TLS 生效
- `finish-enable-panel-https.sh`：面板域名证书与 Nginx TLS 生效
- `secrets.env`：本地敏感变量（不入库）
- `clash-verge-sample.yaml`：当前示例（含真实值时不应入公开仓库）

## xray

- `xray/config.json`：Xray 运行配置（生产文件，默认不入库）

## nginx

- 生产 Nginx 站点配置（本地私有，建议不入库）
- 公共模板位于 `templates/nginx.*.example.conf`

## panel-api

- `panel-api/server.js`：后端 API 与订阅生成逻辑
- `panel-api/public/index.html`：管理后台前端
- `panel-api/.env`：面板运行变量（不入库）
- `panel-api/data/panel.db*`：运行数据库（不入库）

## docs

- `docs/DEPLOYMENT.md`：部署文档
- `docs/OPERATIONS.md`：运维文档
- `docs/BACKUP_AND_RESTORE.md`：备份恢复文档
- `docs/SECURITY.md`：安全规范
- `docs/PROJECT_FILES.md`：当前文件索引

## templates

- `templates/panel-api.env.example`：面板环境变量模板
- `templates/secrets.env.example`：敏感变量模板
- `templates/xray.config.example.json`：Xray 模板
- `templates/clash-verge.sample.template.yaml`：Clash Verge 模板
- `templates/nginx.vpn.example.conf`：VPN 入口 Nginx 模板

## scripts

- `scripts/backup-project.sh`：项目备份脚本（可选包含敏感文件）
