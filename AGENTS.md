# 职学堂项目协作规范

本文件适用于本仓库全部目录。优先遵守用户明确的任务范围，保持修改最小、可验证、可回退；未经许可不执行公开发布、业务数据迁移或删除。

## 代码与架构

- `src/main/java/dev/vocschool/` 为 Java 21 / Spring Boot 模块化单体。identity 负责身份、账号状态与权限；catalog 负责课程草稿、发布与目录；commerce 负责模拟交易及权益；learning 和 media 负责受权学习与私有媒体；teaching、assessment、history、operations 分别处理班级教务、课程测验、历史和运营。
- `src/main/resources/db/migration/` 使用 Flyway 管理 PostgreSQL 变更。已发行迁移不可直接改写；新变更应增加迁移、明确数据兼容与恢复边界。业务状态变更及权益授予/撤销必须以服务端权限和数据库事务为准，保留幂等、并发、到期和历史状态语义。
- `web/src/` 是 Vue 3.5 / TypeScript 页面，服务端授权不可由 UI 代替。异步操作应有清晰的等待、禁用、错误或恢复状态，不静默丢弃用户动作。新增功能要覆盖有效/无效身份和拒绝路径。
- 依赖、OCI 基础镜像与独立源构建采用明确版本和合法官方来源；保留成熟标准工具的签名、锁和校验。禁止为获得通过而隐藏漏洞、删除包元数据或降低安全门禁。
- 遵守 MIT 自有代码许可与第三方原许可证。不得将未经授权的教材、图片、视频、私人数据、凭据、原始安全报告或私有维护记录写入 Git、发行包或镜像。

## 验证

- 所有验证使用独立全新合成数据库、单独端口和媒体目录，不连接已有业务数据库，不调用真实支付、实际通知或外部服务。
- 后端：Java 21、Maven 3.9.16；`mvn verify`，设置 `VOC_INTEGRATION_DATABASE=true` 和合成 PostgreSQL 环境变量。当前完整持久化门禁至少 28 项，失败、错误、跳过均须为零。媒体测试另设置 `FFMPEG_PATH`、`FFPROBE_PATH` 和验证过的独立宿主 `VOC_TEST_FIXTURE_FFMPEG`。原有测试不可悄悄跳过。
- 前端：在 `web/` 中执行 `npm ci --ignore-scripts --no-audit --no-fund`、`npm run build`；`npm run test:e2e` 仅在已知独立合成服务、合成管理员及锁定 Chromium 的条件下执行。实际三角色验收应使用独立浏览器会话与本机环回访问。
- 媒体处理验证需区分宿主合成 fixture 工具与正式窄运行时。验证真实播放、Range、权限、缺独立试看、文件边界和哈希，不能把缺失试看替换为完整媒体，不使用私人原始素材作为测试 fixture。
- 同时执行 [CI 工作流](.github/workflows/verify.yml) 中的锁定依赖审计和实际测试。源码、构建、CI、业务/恢复以及正式制品身份属于不同门禁；无实测不得宣称通过。

## 构建、发行和运行

- 当前源码的应用版本以 `pom.xml` 的项目版本为准。同步更新 Web 包与锁文件中的应用版本、三份 Dockerfile 的 OCI 版本标签。Verify 先核对这些声明，发行时还需核对实际镜像身份。版本变更不影响 `target/vocschool.jar` 的路径。

- 运行入口是根目录 `compose.yaml`，构建配方是 `deploy/Dockerfile.api`、`deploy/Dockerfile.db`、`web/Dockerfile`。从新检出复制 `.env.example` 并生成独立强密码；`docker compose config --quiet`、设置 `SOURCE_REVISION` 为精确 Git SHA、`docker compose build`、`docker compose up -d --no-build --wait`。Web 默认仅 `127.0.0.1:18174`，API/DB 私有网络和非 root 运行边界不得随意放开。
- 停机使用 `docker compose stop` 保留业务数据。禁止对保留环境运行 `down -v` 或全局 Docker 清理；独立恢复、迁移和资源移除需明确项目、卷、镜像、数据范围并实际验证。
- 正式发行必须绑定精确 Git commit/tag、实际三镜像 OCI 身份/摘要、完整适用原许可证与对应源、全级安全扫描及独立真实业务与恢复证据。公开源和第三方材料实际可取得后才允许分发对应运行镜像；公开 Registry/Release 的匿名获取和实际安装是另外的门禁，不得以本地通过或替代重构镜像冒称。
- 当前公共说明需按实际状态更新 [README](README.md)、[正式版本验收](docs/releases/v1.0.0.md)、[v1.0.1 验收](docs/releases/v1.0.1.md)和[v1.0.2 验收](docs/releases/v1.0.2.md)、[本地测试](docs/local-development.md)、[容器交付](docs/container-delivery.md) 及必要架构/许可文档。历史验收记录不得伪造、覆盖或冒充新制品。普通说明更新不改变既有正式 tag 或实际发布镜像。
