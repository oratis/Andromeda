# 安装与首次使用

从镜像到和 LISA 说第一句话，再到停止、备份与升级。对象是一个人在一台带 Docker 的机器上运行一个 Andromeda 容器。

**哪些步骤验证过**：标 ✅ 的由容器启动测试（[`tests/images/test-container-boot.sh`](../../tests/images/test-container-boot.sh)）在真容器里覆盖；
标 ⚠️ 的只有代码测试或设计文档，**还没有在真容器里照这里的写法跑过**，遇到不符以实际输出为准并报告。

| 步骤 | 状态 |
|---|---|
| 1 启动、`doctor` | ✅ |
| 2 `setup` | ⚠️ 向导有代码测试，没有用真实的服务商 key 在容器里跑过 |
| 3 打开对话 | `andromeda chat` 与 `chat pipe` ✅（取回 LISA 的首页）；`socat` 加浏览器 ⚠️ |
| 4 批准 | ⚠️ |
| 5 停止与恢复 | `docker stop`、`docker restart` ✅；`andromeda stop`、`resume` ⚠️ |
| 6 备份与升级 | 同一组卷从上一个正式版本换镜像启动、再换回去 ✅（[`test-upgrade.sh`](../../tests/images/test-upgrade.sh)）；`state export` 的容器写法 ⚠️ |

## 0. 需要什么

- Docker，能给容器 2 个 CPU 与 6 GB 内存，x86-64 或 arm64。宿主内核建议 Linux 6.7 或更新（见第 1 步的 `lisa_web_loopback_trusted`）；Docker Desktop 与 Colima 看的是它们虚拟机的内核。
- 一家服务商的 API key。
- 打开对话要在**运行容器的那台机器**上装 `socat`（`apt install socat`、`brew install socat`）。
- 镜像，v0.2.1 或更新（更早的没有 `andromeda chat`，第 3 步做不了）。按 digest 引用，用之前先验证签名，做法见[仓库首页](../../README.md)与该版本的发布说明：

```sh
IMAGE=ghcr.io/oratis/andromeda@sha256:9c6e8dfff2a4e836280b51cd25e2be5a4f1d571a72db61b0c834976741bd44e2     # 0.2.2-cli
```

也可以从本仓库构建：

```sh
images/linux/build.sh --target cli --arch amd64 --tag andromeda:dev     # 或 --arch arm64
IMAGE=andromeda:dev
```

## 1. 启动

```sh
docker volume create andromeda-state
docker volume create andromeda-ws

docker run -d --name andromeda \
  --cpus 2 --memory 6g --memory-swap 6g --stop-timeout 45 \
  --tmpfs /run:rw,nosuid,nodev,mode=0755,size=16m \
  -v andromeda-state:/var/lib/andromeda -v andromeda-ws:/workspace \
  "$IMAGE"

docker exec andromeda andromeda doctor
```

- 建议加 `--cap-add NET_ADMIN`：Andromeda 据此在容器自己的网络命名空间里装包过滤，挡住绕过代理的直接连接。不加时出网控制是协作式的，`doctor` 会如实说。
- `doctor` 报 `lisa_web_loopback_trusted` 失败时（内核低于 6.7 又没有 `NET_ADMIN`），`agent` 运行的命令连得到 LISA 的端口、能冒充你和 LISA 说话。先解决它，再让 LISA 处理不可信的内容。
- 不要把 `/tmp` 挂成 tmpfs（它计入内存限额），不要用 `-p` 发布端口：里面的服务只听容器回环，发布了也连不上。

## 2. 录入 key，选默认模型

```sh
docker exec -it andromeda andromeda setup
```

四步：选服务商、录入 key（不回显）、选模型、确认。key 只存在内核一侧，LISA 与它运行的命令都拿不到。结束时会提示用 `andromeda chat` 打开对话。
只想录入、更换或检查 key：`andromeda keys add|list|test|rm`。

## 3. 与 LISA 对话

LISA 的网页只在容器内部监听 `127.0.0.1:5757`。先问它准备好没有：

```sh
docker exec andromeda andromeda chat
```

就绪时它打印下面这条命令。在运行容器的机器上执行，并让它一直开着：

```sh
socat TCP-LISTEN:5757,bind=127.0.0.1,reuseaddr,fork \
  EXEC:'docker exec -i andromeda andromeda chat pipe'
```

然后在同一台机器的浏览器里打开 <http://127.0.0.1:5757/>。用完按 Ctrl-C 停掉 `socat`。

> **`socat` 开着的时候，这台机器上每个能连 `127.0.0.1:5757` 的用户和程序都能以你的身份和 LISA 说话**，包括点它界面里的批准。LISA 目前不对回环连接要求登录。
> 所以：保留 `bind=127.0.0.1`，不要改成 `0.0.0.0`，不要放到反向代理后面；多人共用的机器上不要这样做；用完就停。
> Docker Desktop 与 Colima 上，别的容器可能经 `host.docker.internal` 一类的名字连到这个端口。
> 拿到这个端口的人批准不了 Andromeda 的事项（第 4 步），也读不到 key。

- 5757 被占用时换一个本地端口：`TCP-LISTEN:5858,…`，打开 `http://127.0.0.1:5858/`。容器里的目标不变。
- Docker 在另一台机器上：在那台机器上运行 `socat`，再从自己的电脑 `ssh -L 5757:127.0.0.1:5757 <那台机器>`。
- 用 `docker exec -i`，不是 `-it`：`-t` 会改写字节，`chat pipe` 见到终端就拒绝。
- 每个浏览器连接是容器里的一个 `andromeda chat pipe` 进程，关掉页面后随连接结束。

连不上时，运行 `socat` 的终端里会有原因：

| 说法 | 退出码 | 怎么办 |
|---|---|---|
| LISA 还没就绪（starting、backoff……） | 1 | 刚启动或刚 `setup` 完等几秒；`andromeda services list`、`andromeda doctor` |
| 处于紧急停止 | 9 | `andromeda resume`（第 5 步） |
| 没有权限（当前身份是 `agent` 或 `lisa`） | 4 | 去掉 `docker exec -u …`，用默认的 root |
| 无法确认是 LISA 自己的端口 | 1 | 过几秒再试；一直如此就看 `doctor`，不要绕过 |
| 连不上 `andromedad` | 3 | `docker logs andromeda` |

**不要在容器里直接运行 `lisa`**：那会以 root 另起一个不受 Andromeda 管的 LISA，还会向你要真实的 key。现在的 `lisa` 命令只回答 `--version` 与 `--help`。

## 4. 批准

有两层，互不代替：

- **LISA 界面里的卡片**：LISA 自己对每条命令与每个 MCP 工具的询问，在网页里点。
- **Andromeda 的事项**：`git push`、装软件包、放宽规则等。对话会停在“运行中”，等你在另一个终端里决定：

```sh
docker exec -it andromeda andromeda console            # 看到末尾，输入确认码
docker exec -it andromeda andromeda approvals list     # 或逐条：approvals show|approve|deny <ID>
```

在对话里说“我同意”不起作用。一个文件的差异超过 64 KiB 的变更只能拒绝，因为 Andromeda 显示不全；让 LISA 拆成小的再提。

事后看做过什么：`andromeda audit tail`、`andromeda usage`、`andromeda gen list`。

## 5. 停止与恢复

```sh
docker exec andromeda andromeda stop --reason "……"      # 紧急停止：结束所有命令与 LISA，拒绝模型请求
docker exec -it andromeda andromeda resume              # 恢复，要输入确认码

docker stop andromeda                                   # 平常的关机；至多等 45 秒
docker start andromeda
```

紧急停止在容器重启之后仍然有效，直到 `resume`。停止期间对话断开，`andromeda chat` 会说明原因。

## 6. 数据、备份与升级

| 卷 | 内容 |
|---|---|
| `andromeda-state`（`/var/lib/andromeda`） | key、规则与代际、审计、LISA 的配置与记忆。**删掉它就是从头开始** |
| `andromeda-ws`（`/workspace`） | 你和 LISA 的工作文件 |

容器本身可以随时删掉重建，数据都在这两个卷里。升级就是换镜像、留下卷：

```sh
docker stop andromeda
mkdir -p backup
# 这里的 $IMAGE 要是正在用的旧镜像：新版本导出的包，旧版本不能导入
docker run --rm -v andromeda-state:/var/lib/andromeda -v "$PWD/backup:/backup" \
  --entrypoint /usr/bin/andromeda "$IMAGE" state export /backup/andromeda-state.tar

docker rm andromeda
IMAGE=<新镜像>
docker run -d --name andromeda …                        # 与第 1 步相同的参数、相同的两个卷
docker exec andromeda andromeda doctor
```

- 导出包**不含** key、会话、日志与工作区；换机器后 key 要重新录入，工作区另行备份。
- 新镜像第一次启动时可能迁移状态卷，之后旧镜像会拒绝启动。回到旧版本见 [F07 §3.7 与运行手册 D](../v0.2/dev/F07-recovery-update.md)。

## 更多

命令的完整说明在 [T10](../v0.2/dev/T10-cli-console.md)（`chat` 是 §4.6.12），故障与恢复在 [F07](../v0.2/dev/F07-recovery-update.md)，已知的残余风险在[开发文档总览](../v0.2/dev/README.md)。
