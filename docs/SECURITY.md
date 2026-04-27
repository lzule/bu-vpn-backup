# 安全基线与密钥管理

## 1. 仓库策略

- 推荐 GitHub 私有仓库。
- 严禁提交以下文件：
  - `panel-api/.env`
  - `secrets.env`
  - `panel-api/admin-credentials.txt`
  - `panel-api/data/*`

## 2. 密钥轮换建议

当发生误提交、成员变更或疑似泄露时，立即轮换：

1. 管理员账号密码
2. `JWT_SECRET`
3. Xray 用户密码（Trojan password）
4. WS 路径（`wsSettings.path`）
5. 订阅 token（面板支持重置）

## 3. 最小暴露面

- `xray` 与 `panel-api` 仅绑定 `127.0.0.1`
- 对公网仅暴露 Nginx 80/443
- VPN 主域名根路径返回 `404`

## 4. 客户端约束（必须）

- 协议：`Trojan + WS + TLS`
- 地址：`vpn.example.com:443`
- `SNI=vpn.example.com`
- `ws path` 必须与服务器配置一致

## 5. 日常安全检查

```bash
sudo nginx -t
docker compose ps
docker compose logs --tail=200 panel-api
docker compose logs --tail=200 xray
```
