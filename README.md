# 职学堂 · Vocational-school

[![CI](https://github.com/WangJinyangX/Vocational-school/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/WangJinyangX/Vocational-school/actions/workflows/verify.yml)
[![Release](https://img.shields.io/github/v/release/WangJinyangX/Vocational-school)](https://github.com/WangJinyangX/Vocational-school/releases/latest)
[![MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

职学堂把职业技能课程的制作、审核、学习和班级考核放在同一个系统里。教师编辑课程，管理员审核发布，学生可以先试看，再通过模拟购买或加入教学班获得学习权益。

**推荐 [v1.0.2 正式版](https://github.com/WangJinyangX/Vocational-school/releases/tag/v1.0.2)**（源提交 `7963932`）。源码、对应第三方材料及三个实际通过验收的 [GHCR 镜像](https://github.com/WangJinyangX/Vocational-school/packages) 已公开；安装不需要真实支付、邮件、短信或外部 AI 账号。

[从正式镜像快速开始](#从正式镜像快速开始) · [三角色实拍](#一门课从草稿到学习笔记) · [架构](#架构与工程结构) · [开发与测试](docs/local-development.md)

**v1.0.2** 修复了切换班级、作业和学习小节时的操作问题。小节内容、笔记或进度读取失败时，页面会显示错误并隐藏笔记编辑框，避免把上节笔记保存到下一节。[查看本版变更与验收](docs/releases/v1.0.2.md)。

## 一门课从草稿到学习笔记

以《用电子表格做库存盘点》为例。发布后，学生能看到 30 分钟的课程大纲和 25 元的模拟价格。第一节可以试看，后两节需要学习权益。

![学生打开已发布的课程，第一节可试看，第二、三节需要学习权益](docs/screenshots/v1.0.1/catalog.png)

**这门课如何进入目录？** 教师录入出入库明细、账面结存和实存差异三个小节并送审。管理员打开待审核的草稿，核对第二节的公式和例题，点击「审核发布」。在此之前，学生查不到这门课。

<details>
<summary>查看教师编辑和管理员审核的完整界面</summary>

![教师在课程管理中编写第三节「核对实存与差异」](docs/screenshots/v1.0.1/teacher.png)

![管理员在待审核课程中查看第二节内容，可选择审核发布或驳回](docs/screenshots/v1.0.1/review.png)

</details>

**模拟支付后，学生能做什么？** 在「我的学习」打开第二节，算出账面结存 73 件，再把实存 71 件、差 2 件的复盘思路记入笔记。这个账号只通过订单获得权益，模拟退款后课程便从「我的学习」移出。如果同时拥有有效班级权益，仍可继续学习。

![学生在「我的学习」打开第二节并保存库存差异笔记](docs/screenshots/v1.0.1/study.png)

四张截图来自同一套隔离安装的 [v1.0.1 正式镜像](docs/releases/v1.0.1.md#actual-published-images)，使用合成账号和原创文字课程。示例小节没有视频，未发生实际扣款。

## 核心功能

| 角色 | 主要流程 |
| --- | --- |
| 学生 | 注册登录、课程检索和独立试看、模拟购买/退款、授权课程、学习进度与笔记、作业、考试及已发布成绩 |
| 教师 | 课程草稿、小节与媒体处理、提交审核、班级成员和转班、布置/延长/撤销作业、考试编制和评分、课堂答疑 |
| 管理员 | 账号启停、课程分类、审核发布/撤回、订单与运营汇总、管理员辅助密码恢复及模拟通知处理 |

课程审核通过后生成独立发布快照；订单和班级分别授予权益，避免撤销一种来源时误撤另一种有效权益。学习、媒体、教务等请求的权限由服务端校验。独立课程考试、答疑及经授权的历史记录兼容本地私有迁入；未知历史题型不自动续考或编造分数，缺失试看也不以完整视频替代。[历史数据兼容边界](docs/legacy-data-compatibility.md)

另有两项独立的[正式版浏览器验收](docs/releases/v1.0.2.md)。[三角色场景](web/e2e/learning.spec.ts)用原创合成视频验证独立试看、完整播放、学习进度和退款，并覆盖班级作业、考试、教师评分与学生查分。[密码恢复场景](web/e2e/password-recovery.spec.ts)验证管理员辅助恢复登录，真实身份仍需人工核验。

仓库不提供真实学生档案、原课程、教学视频或涉及私人资料的截图。

## 架构与工程结构

```mermaid
flowchart LR
    U["学生 / 教师 / 管理员浏览器"] --> W["Web · Nginx / Vue"]
    W --> A["API · Spring Boot 模块化单体"]
    A --> D[("PostgreSQL · 事务、业务与媒体元数据")]
    A --> M["私有媒体卷 · FFmpeg / FFprobe"]
```

- Java 21、Spring Boot 4.2.1、Spring Security、Flyway 与 PostgreSQL 16.16。
- Vue 3.5、TypeScript 5.9、Vite 8，三角色响应式页面。
- FFmpeg 9.1 私有媒体处理，完整视频和独立较短的试看视频；可选首音轨转换为 AAC，无音轨输入仍可使用。
- Compose 运行三个服务、两个持久卷。数据库和 API 在内部网络中，Web 默认仅绑定本机环回。

| 路径 | 职责 |
| --- | --- |
| [src/main/java/dev/vocschool](src/main/java/dev/vocschool) | 身份、课程、交易、学习、媒体、教务、考试、历史及运营模块 |
| [src/main/resources/db/migration](src/main/resources/db/migration) | 13 个 Flyway 数据库迁移 |
| [web/src](web/src) | 三角色前端页面与 API 客户端 |
| [compose.yaml](compose.yaml)、[deploy](deploy)、[web/Dockerfile](web/Dockerfile) | Compose 与固定构建输入的 DB/API/Web 镜像 |
| [src/test](src/test)、[web/e2e](web/e2e)、[scripts](scripts) | 持久化、业务并发、媒体、浏览器及分发验收 |

[模块责任与独立评审](docs/responsibilities.md) · [开发与测试](docs/local-development.md)

## 从正式镜像快速开始

适用于从零体验已验收的 v1.0.2。需要 Git、PowerShell 7、Docker Engine 和 Compose，已验证平台为 Windows Docker Desktop 上的 Linux/amd64 容器。首次需要访问 GitHub 与 GHCR。三个正式组件均可匿名拉取，无须登录，也无需在宿主安装 Java、Maven、PostgreSQL、Node 或 FFmpeg。

以下示例为独立演示项目 `vocschool-release-demo`，使用端口 `28174`，不连接已有数据库或媒体卷。确认端口和项目名可用。

### 1. 获取同版源码并配置

正式标签固定的是源码快照；其中的 README 早于镜像发布。请沿用本页或 [v1.0.2 交付记录](https://github.com/WangJinyangX/Vocational-school/releases/tag/v1.0.2) 给出的新版镜像摘要，不要沿用旧版示例。

在新的父目录执行：

```powershell
git clone --depth 1 --branch v1.0.2 https://github.com/WangJinyangX/Vocational-school.git Vocational-school-v1.0.2-demo
if ($LASTEXITCODE -ne 0) { throw '无法取得正式版本源码。' }
Set-Location Vocational-school-v1.0.2-demo
if (Test-Path -LiteralPath .env) { throw '配置已存在，请保留原配置。' }
Copy-Item .env.example .env -ErrorAction Stop
```

编辑本机 `.env`：为 `PG_ADMIN_PASSWORD` 和 `PG_APP_PASSWORD` 分别设置独立的强随机密码；为 `BOOTSTRAP_ADMIN_USERNAME`、`BOOTSTRAP_ADMIN_PASSWORD` 设置自己的初始管理员账号和强密码（至少 12 字符、UTF-8 不超过 72 字节），并将 `WEB_PORT` 设为 `28174`。凭据仅在本机配置，限制文件访问权限，不提交 Git。不要在宿主环境覆盖所选 .env 中的同名配置。

### 2. 固定实际发布的三个镜像

以下三个不可变摘要来自 [v1.0.2 正式验收及 Release](docs/releases/v1.0.2.md#actual-published-images)，从 `v1.0.2` 源码检出根目录创建仅供本地使用的覆盖文件：

```powershell
$override = @'
services:
  api:
    image: ghcr.io/wangjinyangx/vocational-school-api@sha256:a30e5798677f9d2ebf9e37c02ee7f5906236a56010a0a2c3e5f669f1b97f882a
    pull_policy: never
  web:
    image: ghcr.io/wangjinyangx/vocational-school-web@sha256:5deadc422e3c43d28aa14eefcc534bbd8deb3f7be46d34eeec6bbd7e2af2b1c7
    pull_policy: never
  db:
    image: ghcr.io/wangjinyangx/vocational-school-db@sha256:0a51eecf31cbce5d19599bb6f4d5157a8bca80cadde5c1fcc325021066a4c9be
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

重新打开 PowerShell 时，先回到原检出目录并重新设置同一个 `$composeArgs`。停止不会删除数据；不要执行 `down -v`。已有环境的升级、独立恢复及备份流程见 [容器交付与恢复](docs/container-delivery.md#backup-restore-upgrading)。

## 登录、注册与密码恢复

- 已有账号使用原用户名（区分大小写）或已迁入账号的原手机号、原密码；原密码不要求符合新密码策略。匿名页面首次探测未登录会话不是提交登录失败。
- 新学生账号由 3–80 位小写字母、数字、下划线、点或横线组成，首位须为小写字母或数字；新密码至少 12 字符且 UTF-8 不超过 72 字节。不需要管理员邀请。
- v1.0.1 提供 [管理员辅助密码恢复](docs/password-recovery.md)。用户先通过已有可信方式联系管理员核验身份；未验证手机号不是身份恢复凭据。没有可正常登录的可信管理员时，本应用不具备自助重置条件。

## 真实验收及边界

| v1.0.2 可核验范围 | 实际结果 |
| --- | --- |
| 工程与安全 | 24 项 PostgreSQL 集成测试和 4 项单元测试，无失败、错误、跳过；锁定依赖/Web 构建及四项 CodeQL 适用检查通过；候选源和三镜像全级扫描在当时的实际扫描范围内无报告发现 |
| 合成业务 | 浏览器 2/2，覆盖三角色业务、媒体试看/播放、模拟退款、学习权益、教务和管理员辅助密码恢复 |
| 正式交付 | 源码及第三方材料实际匿名核验；三正式镜像匿名取得并核验全部 24 层，独立全新安装通过 |
| 数据与启停 | 40 表、13 次迁移及 2 个合成媒体文件的独立恢复通过；经授权的私有数据独立恢复副本及实际日常升级中，原业务表、原迁移历史及全部已验证私有媒体保留一致；新容器首次启动及一次原容器直接停启复验通过 |

这些是对应正式版本的历史实测，不代表现在某台电脑的运行状态，也不代表实际验证了公网部署、真实通知或身份确认。未实际重置个人账号、付款或发送通知；学习时长是服务端观察值，不是注意力证明。公网部署的 HTTPS、限额、备份、监控与生产多副本需要另行设计和验收。详见 [v1.0.2 验收](docs/releases/v1.0.2.md)；历史记录：[v1.0.1](docs/releases/v1.0.1.md)、[v1.0.0](docs/releases/v1.0.0.md)。

## 源码开发、部署与参与

- [从源码构建 Docker 镜像](docs/container-delivery.md#source-build-and-first-installation)：需要修改应用或自建制品时使用；不要把当前 main 误认为已发布镜像对应的源码。
- [宿主开发与独立测试](docs/local-development.md)
- [备份、恢复与升级](docs/container-delivery.md#backup-restore-upgrading)
- [来源记录](docs/provenance.md)、[第三方依赖与许可](THIRD_PARTY_NOTICES.md)

[Releases](https://github.com/WangJinyangX/Vocational-school/releases) · [Tags](https://github.com/WangJinyangX/Vocational-school/tags) · [贡献指南](CONTRIBUTING.md) · [安全说明](SECURITY.md) · [MIT 自有代码许可](LICENSE)
