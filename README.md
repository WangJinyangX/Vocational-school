# 职学堂 · Vocational-school

[![CI](https://github.com/WangJinyangX/Vocational-school/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/WangJinyangX/Vocational-school/actions/workflows/verify.yml)
[![Release](https://img.shields.io/github/v/release/WangJinyangX/Vocational-school)](https://github.com/WangJinyangX/Vocational-school/releases/latest)
[![MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

职学堂把职业技能课程的制作、审核、学习和班级考核放在同一个系统里。教师编辑课程，管理员审核发布，学生可以先试看，再通过模拟购买或加入教学班获得学习权益。

**已验收版本 [v1.1.0](https://github.com/WangJinyangX/Vocational-school/releases/tag/v1.1.0)**（发布源提交 `52ef90e`；正式发行标记以 [Releases](https://github.com/WangJinyangX/Vocational-school/releases/latest) 的实时状态为准）。源码、对应第三方材料及三个实际通过验收的 [GHCR 镜像](https://github.com/WangJinyangX/Vocational-school/packages) 已公开；安装不需要真实支付、邮件、短信或外部 AI 账号。

[从正式镜像快速开始](#从正式镜像快速开始) · [三角色实拍](#一门课从草稿到学习笔记) · [架构](#架构与工程结构) · [开发与测试](docs/local-development.md)

历史 **v1.0.3** 完善逐题评分与反馈的保存、提问和回答的独立匿名显示、三角色窄屏布局及退出表单清理；统一学习权限判断，减少课程草稿列表查询，并妥善处理媒体任务中断。[查看本版变更与验收](docs/releases/v1.0.3.md)。

[v1.1.0 源码变更与交付门禁](docs/releases/v1.1.0.md) 增加学习正文查证：学生在「我的学习」中按字面关键词查找本人有效学习权益内的当前已发布文字小节，结果带课程、小节、发布版本和摘录，可重新校验后跳转原文。同名课程和小节仍按唯一标识区分。不检索草稿、私人笔记、媒体及测验正文，不将关键词查找宣称为 AI 问答。对应源码 `52ef90e` 的[完整隔离候选验收](https://github.com/WangJinyangX/Vocational-school/actions/runs/52706702811) 已真实通过并独立复核；对应的 [v1.1.0 版本](https://github.com/WangJinyangX/Vocational-school/releases/tag/v1.1.0) 已公开五项资产及三只 GHCR 镜像，并完成匿名拉取、独立全新安装和合成浏览器验收；已有环境也完成了受保护备份、独立旧版恢复与旧→新→旧演练，以及原业务卷上的升级、同容器停启和恢复原停止状态。正式版本分类以发行页面为准；本机最终清退证据另行留存。

## 一门课从草稿到学习笔记

下列界面素材来自 v1.0.3 的真实合成演示；v1.1.0 新增正文查证，见[该版行为和实测记录](docs/releases/v1.1.0.md)。

以《用电子表格做库存盘点》为例。发布后，学生能看到 30 分钟的课程大纲和 25 元的模拟价格。第一节可以试看，后两节需要学习权益。

![学生打开已发布的课程，第一节可试看，第二、三节需要学习权益](docs/screenshots/v1.0.3/catalog.png)

**这门课如何进入目录？** 教师录入出入库明细、账面结存和实存差异三个小节并送审。管理员打开待审核的草稿，核对第二节的公式和例题，点击「审核发布」。在此之前，学生查不到这门课。

<details>
<summary>查看教师编辑和管理员审核的完整界面</summary>

![教师在课程管理中编写第三节「核对实存与差异」](docs/screenshots/v1.0.3/teacher.png)

![管理员在待审核课程中查看第二节内容，可选择审核发布或驳回](docs/screenshots/v1.0.3/review.png)

</details>

**模拟支付后，学生能做什么？** 在「我的学习」打开第二节，算出账面结存 73 件，再把实存 71 件、差 2 件的复盘思路记入笔记。这个账号只通过订单获得权益，模拟退款后课程便从「我的学习」移出。如果同时拥有有效班级权益，仍可继续学习。

![学生在「我的学习」打开第二节并保存库存差异笔记](docs/screenshots/v1.0.3/study.png)

<details>
<summary>查看手机上的课程详情与试看入口（390 像素宽）</summary>

![手机上的课程详情和分节试看入口](docs/screenshots/v1.0.3/mobile.png)

</details>

五张截图来自 v1.0.3 源码的同一套隔离测试环境，使用合成账号和原创文字课程。示例小节没有视频，未发生实际扣款。

## 核心功能

| 角色 | 主要流程 |
| --- | --- |
| 学生 | 注册登录、课程检索和独立试看、模拟购买/退款、授权课程、学习进度与笔记、作业、考试及已发布成绩 |
| 教师 | 课程草稿、小节与媒体处理、提交审核、通过 API 查看班级成员（`GET /api/classroom/classes/{id}/members`）、布置/延长/撤销作业、考试编制和评分、课堂答疑 |
| 管理员 | 账号启停、班级转班、课程分类、审核发布/撤回、订单与运营汇总、管理员辅助密码恢复及模拟通知处理 |

课程审核通过后生成独立发布快照；订单和班级分别授予权益，避免撤销一种来源时误撤另一种有效权益。学习、媒体、教务等请求的权限由服务端校验。独立课程考试、答疑及经授权的历史记录兼容本地私有迁入；未知历史题型不自动续考或编造分数，缺失试看也不以完整视频替代。[历史数据兼容边界](docs/legacy-data-compatibility.md)

另有两项独立的[正式版浏览器验收](docs/releases/v1.0.3.md)。[三角色场景](web/e2e/learning.spec.ts)用原创合成视频验证独立试看、完整播放、学习进度和退款，并覆盖班级作业、考试、教师评分与学生查分。[密码恢复场景](web/e2e/password-recovery.spec.ts)验证管理员辅助恢复登录，真实身份仍需人工核验。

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
| [compose.yaml](compose.yaml)、[Dockerfile](Dockerfile)、[数据库构建](deploy/docker/postgres)、[web/Dockerfile](web/Dockerfile) | Compose 与固定构建输入的 DB/API/Web 镜像 |
| [src/test](src/test)、[web/e2e](web/e2e)、[scripts](scripts) | 持久化、业务并发、媒体、浏览器及分发验收 |

[模块责任与独立评审](docs/responsibilities.md) · [开发与测试](docs/local-development.md)

## 从正式镜像快速开始

准备 Git、PowerShell 7 和 Docker Compose，按[独立安装指南](docs/quickstart.md)检出已公开并验证全新安装的 v1.1.0 固定源码标签、生成私有配置，再用三个固定摘要启动服务；历史 v1.0.3 摘要仍见其独立历史验收。首次登录后清除初始化管理员配置。演示入口为 `http://127.0.0.1:28174`，默认没有课程或学员数据。

已有环境请先按[升级与恢复指南](docs/container-delivery.md#backup-restore-upgrading)验证数据库和媒体备份，保留原 Compose 项目名与两个数据卷。本轮 v1.1.0 已实际完成独立恢复、回退演练及原日常数据保护升级；其他已有环境仍应按本指南独立验证，不可把全新演示安装当成数据迁移。

## 登录、注册与密码恢复

- 已有账号使用原用户名（区分大小写）或已迁入账号的原手机号、原密码；原密码不要求符合新密码策略。匿名页面首次探测未登录会话不是提交登录失败。
- 新学生账号由 3–80 位小写字母、数字、下划线、点或横线组成，首位须为小写字母或数字；新密码至少 12 字符且 UTF-8 不超过 72 字节。不需要管理员邀请。
- [管理员辅助密码恢复](docs/password-recovery.md)。用户先通过已有可信方式联系管理员核验身份；未验证手机号不是身份恢复凭据。没有可正常登录的可信管理员时，本应用不具备自助重置条件。

## 真实验收及边界

| v1.0.3 可核验范围 | 实际结果 |
| --- | --- |
| 工程与安全 | 28 项具名后端门禁测试（17 项数据库、3 项媒体数据库、4 项密码恢复数据库、3 项单元、1 项脱敏）、两个浏览器流程及四项 CodeQL 检查通过；四类工具链、源码及三个最终运行镜像的实际扫描范围内无报告发现；原始基础镜像有发现，其他中间阶段的独立报告未完全取得 |
| 合成业务 | 浏览器 2/2，覆盖三角色业务、媒体试看/播放、模拟退款、学习权益、教务和管理员辅助密码恢复 |
| 正式交付 | 源码及第三方材料实际匿名核验；三正式镜像实际匿名 Docker 拉取并核验全部 24 个有序层，独立全新安装通过 |
| 数据与启停 | 40 表、13 次迁移及 2 个合成媒体文件的独立恢复通过；经授权的私有数据独立恢复副本及实际日常升级中，原业务表、原迁移历史及全部已验证私有媒体保留一致；新容器首次启动及一次原容器直接停启复验通过 |

这些是对应正式版本的历史实测，不代表现在某台电脑的运行状态，也不代表实际验证了公网部署、真实通知或身份确认。未实际重置个人账号、付款或发送通知；学习时长是服务端观察值，不是注意力证明。公网部署的 HTTPS、限额、备份、监控与生产多副本需要另行设计和验收。详见 [v1.0.3 验收](docs/releases/v1.0.3.md)；历史记录：[v1.0.2](docs/releases/v1.0.2.md)、[v1.0.1](docs/releases/v1.0.1.md)、[v1.0.0](docs/releases/v1.0.0.md)。

## 源码开发、部署与参与

- [从源码构建 Docker 镜像](docs/container-delivery.md#source-build-and-first-installation)：需要修改应用或自建制品时使用；不要把当前 main 误认为已发布镜像对应的源码。
- [宿主开发与独立测试](docs/local-development.md)
- [备份、恢复与升级](docs/container-delivery.md#backup-restore-upgrading)
- [来源记录](docs/provenance.md)、[第三方依赖与许可](THIRD_PARTY_NOTICES.md)

[Releases](https://github.com/WangJinyangX/Vocational-school/releases) · [Tags](https://github.com/WangJinyangX/Vocational-school/tags) · [贡献指南](CONTRIBUTING.md) · [安全说明](SECURITY.md) · [MIT 自有代码许可](LICENSE)
