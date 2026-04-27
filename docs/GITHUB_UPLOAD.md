# GitHub 上传说明

## 当前状态

- 已配置 `.gitignore`，避免敏感文件进入仓库。
- 建议创建 **Private Repository**。

## 本地初始化

```bash
git init
git add .
git commit -m "docs: add deployment, backup and secure templates"
```

## 创建远程并推送（SSH）

```bash
git remote add origin git@github.com:<your-user>/<your-repo>.git
git branch -M main
git push -u origin main
```

## 创建远程并推送（HTTPS）

```bash
git remote add origin https://github.com/<your-user>/<your-repo>.git
git branch -M main
git push -u origin main
```

如果启用 2FA，请使用 GitHub PAT 作为密码。

## 推送前检查

```bash
git status
git ls-files | grep -E '(^panel-api/.env$|^secrets.env$|^panel-api/admin-credentials.txt$|^xray/config.json$|^clash-verge-sample.yaml$)' || true
```

