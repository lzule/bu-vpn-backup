# 运维文档

## 常用命令

```bash
# 查看容器
docker compose ps

# 查看日志
docker compose logs -f xray
docker compose logs -f panel-api

# 重启服务
docker compose restart xray
docker compose restart panel-api

# 重建指定服务
docker compose up -d --build panel-api
docker compose up -d --build xray
```

## 面板访问

- 管理入口：`https://panel.example.com/admin/`
- 管理 API：`https://panel.example.com/api/...`
- 订阅接口：`https://panel.example.com/sub/<token>`

## 用户管理流程（面板）

1. 创建用户
2. 查看订阅
3. 重置密码（同步 Xray）
4. 禁用/启用账号
5. 重置订阅令牌

## DNS / 证书相关

- DNS 生效后，证书申请才能成功。
- 证书续期建议使用系统定时任务（certbot 默认机制），并定期执行：

```bash
sudo certbot renew --dry-run
```

## 故障排查

1. 面板不可访问
- 检查 `docker compose ps`
- 检查 `sudo nginx -t`
- 检查 `sudo systemctl status nginx`

2. 代理不可用
- 检查 `xray/config.json` 用户与 path
- 检查 `templates/nginx.vpn.example.conf` 对应的转发 path
- 客户端必须满足：`SNI=vpn.example.com`、正确 `ws path`

3. 数据异常
- 查看 `panel-api` 日志
- 检查 `panel-api/data/panel.db` 是否可读写
