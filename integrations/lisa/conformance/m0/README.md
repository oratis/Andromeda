# T11-1 · 固定版本 LISA 的 Linux 对接验证

在仓库根目录运行。测量镜像由 T12-1 提供，仅需要 Docker；容器内沿用镜像的非特权 LISA 用户。两个脚本按源码复制进临时容器，适用于远程 Docker context。每次运行约需数秒。

```sh
images/linux/build.sh --target measure-lisa --arch arm64
integrations/lisa/conformance/m0/run.sh andromeda:measure-lisa-arm64
```

探针在空白的临时 HOME 及工作区创建已完成首次启动的测试会话、插件、标准输入输出 MCP 服务和一个仅用于记录参数的 `bwrap` 替身。在禁用外部网络的容器中，未修改的 CLI 向回环假网关发送四个 OpenAI 兼容流式请求。脚本逐次验证令牌、模型别名、模型可见的工具名及工具返回值。第三步有意允许的命令只返回垫片收据，垫片本身不执行命令。生产执行器与进程隔离由 M1 另行验收。

## 2026-12-04 实测

两轮分别使用 T12-1 按 tag 构建的 LISA 与同版本 npm 发布包。两轮的 CLI、钩子和 MCP 均由真实 LISA 加载。Docker arm64、Linux 6.8.0-100-generic、2 vCPU、6 GiB、Node 24.23.0、LISA v0.34.0。npm 的 gitHead 和 tag 都是 `016c44cfbb052d82f49e8f15c3247ad26446549a`。T11 设计评审引用的 `f45c07c` 在 tag 之后，仅更改 iOS companion 的项目文件。

| 检查 | 观测值 |
|---|---|
| 网关 | 4 次带测试令牌的 `/compat/_auto/chat/completions`，模型 `@m0/fixture` |
| MCP | 插件成功 initialize、tools/list、tools/call；下一轮模型输入包含 ping 回执 |
| PreToolUse | 钩子收到两个 bash 调用和会话 ID；拒绝项的原因回传模型，工作区标记文件不存在 |
| Linux 垫片 | 允许项触发一次 `bwrap` 调用；检查只读根、工作目录及目标 argv，模型收到垫片的专用回执 |
| Web | `GET /healthz` 返回 200 及 ok=true；根页面与 PNG 图标可读；`/api/client-capabilities` 返回 200 和 `X-Lisa-API-Version: 1` |
| 单个环境条目 | 4 KiB 内核页，含名字、等号和 NUL 共 131072 字节可启动 `/bin/true`，再加 1 字节是 E2BIG；其他页大小须另测 |

npm 包由 `npm install --omit=optional --ignore-scripts @oratis/lisa@0.34.0` 安装后，将整个临时安装目录的 `node_modules` 复制到相同镜像的 `/m0/node_modules` 并传 `/m0/node_modules/@oratis/lisa` 作为 `probe.mjs` 唯一参数。npm 包的 integrity 为 `sha512-0YK/FpOdSHBEticAElujYKt+xShcG9nd1xojgnDoS9K0bq9xqqQtOPiYlP7dLJViSI+/O2xKLooJYsKWF0DteQ==`。

## T11 待核实项

- §4.2.4 P5 选用上述 API 端点。固定 tag 的 `src/web/api-contract.ts` 还将 `/api`、`/api/*`、`/events`、`/chat` 归入版本化路由。健康检查另走 `/healthz`。
- §11.5 的 `src/tasks/workspace.ts` 使用 `mkdir` 和 `realpath` 获取任务目录。跨用户共享目录的所有权、清理语义与启用选择留到 T11-12。
- §4.5 的 Rust 信号 API 选型留到 T11-6；Web 污点文件持久化时间窗口留到 T11-8；跨版本 LISA_HOME 降级验证留到 F07 升级验收。FreeBSD Node 软件包可用性留到 T15/T11-18。
- 本次运行验证完整资产集。T12 §3 要求原样分发，T11 §4.2.1 提及的裁剪清单尚未提供。实际采用裁剪时，需在 T12-4/T11-2 复测同一 Web 探针。
