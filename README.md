# Skyski Velocity Bridge — 实验比较项目

**开发中。两个原始版本均为实验原型，禁止生产部署。** 本仓库只保存经审查的插件源码、合成测试与对照报告；不含 Spigot、Velocity、HyperZoneLogin 的发行 JAR、生产密钥、网盘资料、日志或世界文件。没有 GitHub Actions 工作流，构建仅在独立本地环境进行。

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

对照验收正在进行：待发布本次实测结果。
