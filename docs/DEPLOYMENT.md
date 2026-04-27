# 部署文档（生产可复现）

## 1. 前置条件

- Ubuntu/Debian 服务器
- 已安装：`docker`、`docker compose`、`nginx`、`certbot`
- 域名解析已完成：
  - `vpn.example.com` -> 服务器公网 IP
  - `panel.example.com` -> 服务器公网 IP

## 2. 克隆与目录

```bash
git clone <your-repo-url> bu-vpn
cd bu-vpn
```

## 3. 准备配置（使用模板生成真实文件）

```bash
cp templates/secrets.env.example secrets.env
cp templates/panel-api.env.example panel-api/.env
cp templates/xray.config.example.json xray/config.json
```

按实际值填充：

- `secrets.env`：WS path 与初始用户密码（如果仍用初始化流程）
- `panel-api/.env`：管理员账号、密码、JWT 密钥、公开域名
- `xray/config.json`：Trojan 用户、WS path

## 4. 启动容器

```bash
docker compose up -d --build
docker compose ps
```

预期：

- `xray-trojan-ws` 运行中，监听 `127.0.0.1:10000`
- `vpn-panel-api` 运行中，监听 `127.0.0.1:19080`

## 5. 配置 Nginx（宿主机）

将仓库内配置同步到系统目录：

```bash
sudo cp templates/nginx.vpn.example.conf /etc/nginx/sites-available/vpn.example.com
sudo cp templates/nginx.panel.example.http.conf /etc/nginx/sites-available/panel.example.com
sudo ln -sf /etc/nginx/sites-available/vpn.example.com /etc/nginx/sites-enabled/vpn.example.com
sudo ln -sf /etc/nginx/sites-available/panel.example.com /etc/nginx/sites-enabled/panel.example.com
sudo nginx -t && sudo systemctl reload nginx
```

## 6. 申请 TLS 证书并切换 HTTPS

VPN 入口：

```bash
./finish-enable-https.sh
```

面板入口：

```bash
./finish-enable-panel-https.sh
```

## 7. 连通性验证

```bash
curl -I https://panel.example.com/admin/
curl -I https://vpn.example.com/
```

- `panel` 应可访问后台登录页
- `vpn` 根路径通常为 `404`（正常，避免暴露站点）
