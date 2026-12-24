# 职学堂 · Vocational-school

一个面向职业技能课程和班级教学的原创全栈项目。学生可以发现课程、试学和学习；教师可以管理自己负责的课程及班级；管理员负责账号、课程审核与运营。项目重点是课程版本、学习权益和教务记录的完整业务闭环，而不是实际收款或已有教育资源的复制。

**版本：v1.0.0 独立正式首版候选。** 精确本地候选 `0e8583a` 已实际完成三镜像构建、全级安全扫描、三角色浏览器、兼容学习及独立合成恢复验收（详见[版本验收记录](docs/releases/v1.0.0.md)）。后续文档修订不等于新镜像已验证；正式发布前仍需核定最终精确制品、第三方材料和公开入口。计划在新独立仓库 `WangJinyangX/Vocational-school` 的 Releases 中提供 `v1.0.0`，Packages 中提供对应版本的 API、Web 和数据库 OCI 镜像。源码中的版本号与计划不能证明公开发布成功；未确认 Release 与镜像摘要时，请使用下面的源码构建方式。

## 核心功能

| 角色 | 已实现的主要流程 |
| --- | --- |
| 学生 | 注册登录、分类和搜索、试看、模拟购买/退款、授权课程、学习进度与笔记、班级作业、考试和已发布成绩 |
| 教师 | 课程草稿与小节、私有视频处理、提交审核、班级成员与转班、布置/延长/撤销作业、考试多题编制和评分、课堂问答 |
| 管理员 | 账号启停、分类与课程审核发布/撤回、订单与运营汇总、合成通知处理 |

课程发布后由独立发布快照支持学习；订单和班级授予的权益分别记录，避免取消一种来源时误撤另一种有效权益；服务端检查每一次受保护的学习和教务操作。模拟支付与通知不连接真实服务。视频只使用获授权内容，仓库不附带旧课程、视频、教学资料或真实账号。独立课程考试、答疑和经授权的历史权益/记录可兼容本地私有迁入；历史未知题型不自动续考或编造分数，缺失试看不替换为完整视频。详见[历史数据兼容边界](docs/legacy-data-compatibility.md)。

## 架构

```mermaid
flowchart LR
    U["学生 / 教师 / 管理员浏览器"] --> W["Web · Nginx / Vue"]
    W --> A["API · Spring Boot 模块化单体"]
    A --> D[("PostgreSQL · 事务、业务与媒体元数据")]
    A --> M["私有媒体卷 · FFmpeg / FFprobe"]
```

- 后端：Java 21、Spring Boot 4.2.1、Spring Security、Flyway、PostgreSQL 16.16。
- 前端：Vue 3.5、TypeScript 5.9、Vite 8，三角色响应式界面。
- 媒体：私有文件和数据库摘要，固定受控的 FFmpeg 9.1 处理参数，完整视频和独立较短试看视频；可选首音轨转换为 AAC，无音轨输入仍可使用。
- 运行：三个 Compose 服务、独立数据库/媒体卷、内部 API/数据库网络，默认只对本机环回开放 Web。

| 路径 | 职责 |
| --- | --- |
| [src/main/java/dev/vocschool](src/main/java/dev/vocschool) | identity、catalog、commerce、learning、media、teaching、operations、assessment、history 服务端模块 |
| [src/main/resources/db/migration](src/main/resources/db/migration) | 12 个数据库迁移 |
| [web/src](web/src) | 三角色页面与 API 客户端 |
| [compose.yaml](compose.yaml)、[deploy](deploy)、[web/Dockerfile](web/Dockerfile) | 独立本地编排及实际 API/DB/Web 镜像构建 |
| [src/test](src/test)、[web/e2e](web/e2e)、[scripts](scripts) | 独立持久化、并发、媒体和浏览器测试及安全审计 |

## 从源码快速开始

需要 Docker Engine、Compose v2、能访问 Docker Hub 及固定公共软件依赖的网络。已验证平台为 Linux amd64 容器（Windows Docker Desktop 宿主）。不需要真实支付、邮件、短信或外部 AI 账号。

在**新独立项目目录**中（Windows PowerShell）：

```powershell
Copy-Item .env.example .env
# 编辑 .env，生成独立强密码及初始管理员账号
docker compose config --quiet
$env:SOURCE_REVISION = (git rev-parse HEAD)
docker compose build
docker compose up -d --no-build --wait
```

访问 `http://127.0.0.1:18174`，使用自己配置的初始管理员登录。管理员创建教师账号，学生可自行注册。初始管理员建立后删除 `.env` 中的 bootstrap 两项并仅重启 API。不要复用原有业务数据库或上传未经授权的材料。

停机使用 `docker compose stop`，保留数据库和媒体卷。**不要执行 `down -v` 删除业务数据。** [容器安装、预构建镜像、备份与恢复](docs/container-delivery.md) · [宿主开发与测试](docs/local-development.md)

## 真实验收及边界

精确源码测试已在真实独立 PostgreSQL 上执行 Maven 23/23（0 失败、错误、跳过），应用 12 次迁移、39 张表；私有转换器在独立空库以合成数据验证逐行事务、回滚和拒绝重复导入。实际本地候选 `0e8583a` 的 API JAR 与该后端生产实现字节一致；其三角色浏览器完整流程 1/1（35.8 秒）、原媒体验权/播放及历史兼容、三类纯视觉静音/无音轨回归、源码和三实际镜像全级安全扫描、39/39 表与 4/4 合成媒体独立恢复及浏览器回读均已通过。旧 `5e7cd33` 的 10/10 与 24 表记录只保留为历史基线。以上结果仅对应已实际验证的源码/制品；任何新 revision 的对应制品、真实私有数据迁入、公开 Registry 拉取和日常部署仍需单独验收。完整安全扫描、官方源码构建和依赖材料范围见[版本验收记录](docs/releases/v1.0.0.md)。

该项目为个人开发和本地演示，默认不提供公网 TLS/生产多副本、支付、实际通知渠道或真实课程内容；学习时间是服务端观察值，不是注意力证明。需要公网部署时应另行设计认证、HTTPS、上传限额、备份与监控等措施。

[架构与责任](docs/responsibilities.md) · [来源记录](docs/provenance.md) · [贡献指南](CONTRIBUTING.md) · [安全说明](SECURITY.md) · [MIT 自有代码许可](LICENSE) · [第三方材料](THIRD_PARTY_NOTICES.md)
