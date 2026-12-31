# Skyski Velocity Bridge — 实验比较项目

**开发中。两个原始版本均为实验原型，禁止生产部署。** 本仓库只保存经审查的插件源码、合成测试与对照报告；不含 Spigot、Velocity、HyperZoneLogin 的发行 JAR、生产密钥、网盘资料、日志或世界文件。没有 GitHub Actions 工作流，构建仅在独立本地环境进行。

## 2027-01-01 — Velocity 核心交叉验证（当前选型依据）

核心不要求最新版；以兼容性与安全性决定。使用原始 Spigot 26.4、A 桥接插件、同一官方 HZL Weekly 与 Via 系列，实际对比 Velocity 4.4.1 / 4.4.2 两个正式构建。两者各 **35/35** 项通过，均有 8 次实际主世界进入；1.7/1.8 在两者上均被内置 HzLimbo 的 1.20.2+ 限制拒绝。4.4.1 为新增本地实测，4.4.2 为此前完成的本地实测。由于兼容性结果相同，且 PaperMC 明确推荐 4.4.2 安全更新，建议将 4.4.2 作为后续研发候选，不是因为最新版要求。未核准生产部署；未验证外部账号认证、长期稳定性或全部协议。

- [核心交叉验证报告](velocity-compat/upstream-tests/VELOCITY-COMPARISON.md)
- [结构化对照记录](velocity-compat/upstream-tests/velocity-comparison.json)

## 2027-01-01 — 最新上游版实测结果（当前推荐研发路径）

官方 HyperZoneLogin Weekly 26.W52.2 已加入 26.4 支持并内置 HzLimbo。实际测试采用原版 Spigot 26.4、Java 25、Velocity 4.4.2、原始 A 桥接插件；**不安装 RC 专用 Velocity 兼容组件，不引入 PicoLimbo**。关闭压缩的原生测试 12/12，通过注册、错误密码阻止、正确密码进入主世界；开启压缩并加入 ViaVersion 5.13.2、ViaBackwards 5.13.2、ViaRewind 4.2.1 的复测 23/23，原生 26.4、26.4.1、1.20.6 均通过实际认证和主世界进入。1.7/1.8 被官方 HzLimbo 的 1.20.2+ 限制阻断；没有降级 Modern Forwarding。ViaRewind 5.0.0 要求 5.13.3 Snapshot，因此仅校验其官方文件、暂未执行。最新兼容正式版优先，无兼容正式版再使用经批准的官方最新预发行版。**Weekly、A 均未核准正式部署，正版及第三方认证未验收。**

- [官方新版本测试与版本选择依据](velocity-compat/upstream-tests/RESULTS.md)
- [本地复现方式](velocity-compat/upstream-tests/README.md)

以下为之前的历史对照及 RC 兼容组件研发记录，保留以供审计。

## 对照版本

- `versions/A`：SkyskiModernForwarding；Modern v1，使用原生 Spigot 登录字段与 Bukkit 预登录保护，不启用传统 BungeeCord 转发。
- `versions/B`：SkyskiVelocityModernBridge；Modern v1/v4，签名校验后使用原生内部 BungeeCord 身份接入，固定回环隔离。两份基线源码保持原样；测试并不等于生产安全验收。

## 本地构建

依赖：JDK 25、Python 3，管理员自行使用官方 BuildTools 构建的 Spigot 26.4 JAR。请提供经过校验的独立副本，不要修改正式服务器。使用 `JAVA_HOME` 指向 JDK 25。

```sh
bash versions/A/build.sh /path/to/spigot-26.4.jar
python3 versions/B/tools/build.py --java "$JAVA_HOME/bin/java" --server /path/to/spigot-26.4.jar
```

原始代码未指定开放许可；公开可见不等同于授予额外许可。实际 Minecraft 启动测试前必须由管理员确认 EULA。测试网络与密钥必须仅限隔离环境，不使用生产凭据。

## 2026-12-31 实测结论

**两版均通过了真实 Spigot 26.4 + Velocity 4.4.2 的基础转发测试，但 HyperZoneLogin RC 的原生 26.4 完整认证尚未通过。不能部署到正式环境。** 关闭与开启压缩两种设置下，每版均完成 2/2 次后端世界进入；两版均拒绝错误签名等无效请求。B 未拒绝不在 A 配置白名单中的回环来源（不代表未授权登录成功），且缺失 api-version。建议以 A 为后续研发基础，参考 B 的边界测试。

HyperZoneLogin RC 的依赖和模块已实际加载。单独的协议 778 公钥探针确认，官方 Velocity 原始登录为 X25519，而 RC 发出 RSA 公钥请求；RC 仍使用传统 RSA 验证路径。当前 RC 仅作测试，完整注册/登录被阻断，不能宣称验证通过。

- [完整对照报告](COMPARISON.md)
- [结构化测试结果](comparison-results.json)
- [共同测试程序](comparison/compare.py)
- [独立加密握手探针](comparison/probe_hzl_encryption.py)

尚未核准任何正式发行版。未修改原 Spigot、原仓库、Google Drive 或生产服务器。

## 2027-01-01 — 选定 A 版，新增 Velocity 兼容组件

[独立 Velocity 组件](velocity-compat/README.md) 已在 Java 25 下编译。在 **两种压缩设置**下，真实 26.4 客户端的 X25519 和 LOGIN 成功（各 4 次），拒绝错误签名、重放和提前 ACK。RC 自带 NanoLimbo 在 CONFIGURATION 拒绝 26.4，因此完整注册、密码验证和正式世界进入仍未验收。详见[研发阶段报告](velocity-compat/TEST-RESULTS.md)。A/B 原基线和许可保持不变；仅新增组件使用 AGPL-3.0。实验中未修改第三方 JAR、旧仓库、Google Drive 或生产配置。
