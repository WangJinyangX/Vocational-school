# 从正式镜像快速开始

适用于从零体验已实际验证全新安装的 v1.1.0；正式发行分类以版本页为准。已有日常环境虽然已在本轮真实保护升级中验证，仍不能用本独立演示项目替代其他已有数据的升级。v1.0.3 的历史摘要与验收见[该版记录](releases/v1.0.3.md#actual-published-images)。需要 Git、PowerShell 7、Docker Engine 和 Compose，已验证平台为 Windows Docker Desktop 上的 Linux/amd64 容器。首次需要访问 GitHub 与 GHCR。三个正式组件均可匿名拉取，无须登录，也无需在宿主安装 Java、Maven、PostgreSQL、Node 或 FFmpeg。

以下示例为独立演示项目 `vocschool-release-demo`，使用端口 `28174`，不连接已有数据库或媒体卷。确认端口和项目名可用。

### 1. 获取同版源码并配置

正式标签固定的是源码快照；其中的 README 早于镜像发布。请沿用本页或 [v1.1.0 交付记录](https://github.com/WangJinyangX/Vocational-school/releases/tag/v1.1.0) 给出的实际已发布镜像摘要，不要沿用旧版示例。

在新的父目录执行：

```powershell
git clone --depth 1 --branch v1.1.0 https://github.com/WangJinyangX/Vocational-school.git Vocational-school-v1.1.0-demo
if ($LASTEXITCODE -ne 0) { throw '无法取得正式版本源码。' }
Set-Location Vocational-school-v1.1.0-demo
if (Test-Path -LiteralPath .env) { throw '配置已存在，请保留原配置。' }
Copy-Item .env.example .env -ErrorAction Stop
```

编辑本机 `.env`：为 `PG_ADMIN_PASSWORD` 和 `PG_APP_PASSWORD` 分别设置独立的强随机密码；为 `BOOTSTRAP_ADMIN_USERNAME`、`BOOTSTRAP_ADMIN_PASSWORD` 设置自己的初始管理员账号和强密码（至少 12 字符、UTF-8 不超过 72 字节），并将 `WEB_PORT` 设为 `28174`。凭据仅在本机配置，限制文件访问权限，不提交 Git。不要在宿主环境覆盖所选 .env 中的同名配置。

### 2. 固定实际发布的三个镜像

以下三个不可变摘要来自 [v1.1.0 实际发布及全新安装记录](releases/v1.1.0.md#actual-published-images)，为 GHCR 实际 Linux/amd64 manifest digest，而不是候选 config/image ID。从 `v1.1.0` 源码检出根目录创建仅供本地使用的覆盖文件：

```powershell
$override = @'
services:
  api:
    image: ghcr.io/wangjinyangx/vocational-school-api@sha256:e4c659449950da70839ffe9f28c01d1f38581fb0cada18b9ea4b9ae0218fa57e
    pull_policy: never
  web:
    image: ghcr.io/wangjinyangx/vocational-school-web@sha256:70c8af3c6789ee850997206e3db0c161a06d3908ae5fd9e92db6b39593bb0363
    pull_policy: never
  db:
    image: ghcr.io/wangjinyangx/vocational-school-db@sha256:0dee630d479c580cf5cd40282608915bbb0a6ab795eb75ce128f4713689fd787
    pull_policy: never
'@
if (Test-Path -LiteralPath .local/compose.release.yaml) { throw '覆盖文件已存在，请沿用已核实的原配置。' }
New-Item -ItemType Directory -Force -Path .local -ErrorAction Stop | Out-Null
Set-Content -LiteralPath .local/compose.release.yaml -Value $override -Encoding utf8 -ErrorAction Stop
```

### 3. 拉取、启动和访问

```powershell
$composeArgs = @('compose', '--env-file', '.env', '-p', 'vocschool-release-demo', '-f', 'compose.yaml', '-f', '.local/compose.release.yaml')
docker @composeArgs config --quiet
if ($LASTEXITCODE -ne 0) { throw '配置检查失败。' }
$images = @(docker @composeArgs config --images)
if ($LASTEXITCODE -ne 0 -or $images.Count -ne 3 -or @($images | Where-Object { $_ -notmatch '^ghcr\.io/wangjinyangx/vocational-school-(api|web|db)@sha256:[0-9a-f]{64}$' }).Count) {
    throw '未解析出三个按摘要固定的正式镜像。'
}
foreach ($image in $images) {
    docker pull $image
    if ($LASTEXITCODE -ne 0) { throw '正式镜像拉取失败。' }
}
docker @composeArgs up -d --no-build --pull never --wait
if ($LASTEXITCODE -ne 0) { throw '服务未全部就绪。' }
docker @composeArgs ps
```

打开 [http://127.0.0.1:28174](http://127.0.0.1:28174)，使用自己配置的初始管理员。管理员创建教师账号，学生可自主注册。演示课程请自行创建原创合成内容；首次启动不包含真实或旧课程资源。

初次确认管理员可以登录后，清空 `.env` 中两个 `BOOTSTRAP_ADMIN_*` 值，再使用相同两份 Compose 文件更新 API（保留数据库和媒体卷）：

```powershell
docker @composeArgs up -d --no-build --pull never --wait --no-deps --force-recreate api
if ($LASTEXITCODE -ne 0) { throw 'API 更新后未就绪。' }
```

### 日常操作

```powershell
docker @composeArgs ps
docker @composeArgs logs --tail 100 api web
docker @composeArgs stop
docker @composeArgs start --wait
```

重新打开 PowerShell 时，先回到原检出目录并重新设置同一个 `$composeArgs`。停止不会删除数据；不要执行 `down -v`。已有环境的升级、独立恢复及备份流程见 [容器交付与恢复](container-delivery.md#backup-restore-upgrading)。
