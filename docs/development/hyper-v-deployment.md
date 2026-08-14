# 在 Windows Hyper-V 上部署 Developer Preview

把 Developer Preview ISO 装进 Windows 宿主机上的 Hyper-V 虚拟机。面向想在自己机器上试用、而不是跑 CI 的人。

CI 的自动化验收路径见 [Developer Preview 安装与验收](./installable-preview.md)；这里描述的是**人手动装**的路径，两者用的是**不同的 ISO 变体**，见下。

## 先决条件

- Windows 10/11 Pro、Enterprise 或 Education（家庭版不带 Hyper-V）
- Hyper-V 已启用：`Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All`
- 宿主机可用内存 ≥ 12 GB、磁盘 ≥ 80 GB

## 一、取得 ISO

### 要哪一个

发布流程会产出**两种** ISO，装错会很难受：

| 变体 | GRUB 默认项 | 用途 |
|---|---|---|
| `Andromeda-Developer-Preview-x86_64.iso` | **图形安装器**（`installer_default: 0`） | **本文用这个** |
| `Andromeda-Developer-Preview-x86_64-ci.iso` | 自动清盘安装，10 秒倒计时 | 仅 CI，绝不可用于手动安装 |

CI 变体开机 10 秒后**无提示直接清空第一块硬盘**。它按 `*-ci.iso` 单独命名就是为了让这个区别在文件名上可见。下载后先核对文件名。

### 下载

ISO 约 4 GiB，超过 GitHub release 资产的 2 GiB 上限，因此作为 **workflow artifact** 发布，而不是挂在 release 页面上——在 release 页面找不到它是正常的。

```bash
# 列出可下载的 beta 发布运行
gh run list --repo oratis/Andromeda --workflow "Beta release" --limit 5

# 下载（把 <run-id> 换成上面挑中的那次）
gh run download <run-id> --repo oratis/Andromeda -n iso -D ./andromeda-iso
```

artifact 保留 14 天。过期后重新触发即可：

```bash
gh workflow run release-beta.yml --repo oratis/Andromeda \
  -f tag=v0.1.0-beta.1 -f build_iso=true
```

### 校验

4 GiB 的传输出错并不罕见，而错误会在安装到一半时才暴露：

```bash
cd andromeda-iso && shasum -a 256 -c Andromeda-Developer-Preview-x86_64.iso.sha256
```

同批产出的 `*.manifest.json` 里 `iso.sha256` 应与之一致，且 `installer_default` 必须是 `0`。这是确认拿到的不是 CI 变体的第二道检查。

## 二、创建虚拟机

**必须是 Generation 2。** 镜像只提供 UEFI 引导路径，Gen 1 是 BIOS 引导，根本起不来。

管理员 PowerShell：

```powershell
$vm  = "Andromeda"
$iso = "C:\path\to\Andromeda-Developer-Preview-x86_64.iso"

New-VM -Name $vm -Generation 2 -MemoryStartupBytes 8GB `
       -NewVHDPath "C:\Hyper-V\$vm.vhdx" -NewVHDSizeBytes 64GB `
       -SwitchName "Default Switch"

Set-VMProcessor $vm -Count 4
Set-VMMemory    $vm -DynamicMemoryEnabled $false
Set-VMFirmware  $vm -SecureBootTemplate MicrosoftUEFICertificateAuthority
Add-VMDvdDrive  -VMName $vm -Path $iso
Set-VMFirmware  $vm -FirstBootDevice (Get-VMDvdDrive -VMName $vm)
Set-VM          $vm -AutomaticCheckpointsEnabled $false
```

### 每一项为什么这么设

| 设置 | 原因 |
|---|---|
| Generation 2 | 镜像只有 UEFI 引导路径 |
| Secure Boot 模板 = **Microsoft UEFI Certificate Authority** | 镜像经 `shim` + `grub` 引导（构建 manifest 里的 `boot_provider: pc_uefi_shim`）。Hyper-V 默认的 **Microsoft Windows** 模板不信任 shim，会拒绝启动。这是本文最常见的失败点 |
| 关闭动态内存 | 安装器在内存被回收时行为不稳 |
| 4 vCPU / 8 GB | 与仓库端到端验收所用的客机配置一致 |
| ≥ 64 GB 磁盘 | 安装器的分区布局按 64 GB 验证过 |
| 关闭自动检查点 | 检查点会干扰 bootc 的 A/B 部署与回滚 |

## 三、安装

启动虚拟机并打开「虚拟机连接」窗口。

1. GRUB 默认项是 **Install Andromeda Developer Preview**（图形安装器）。等倒计时结束或直接回车。
2. 走 Anaconda 图形流程。
3. **必须自己创建用户。** 交互式 kickstart 刻意不预置任何账户，也不设 root 密码——它只做 bootc 安装、SELinux enforcing 和 UEFI 引导兜底。
4. 建议勾选「将此用户设为管理员」。不勾的话装完没有 sudo，而镜像里 SSH 是关的，补救会很麻烦。
5. 安装结束后关机，移除 DVD 再开机：

```powershell
Remove-VMDvdDrive -VMName Andromeda
Start-VM Andromeda
```

## 四、访问已安装的系统

**通过 Hyper-V 的「虚拟机连接」窗口，不要指望 SSH。**

消费镜像里 `sshd.service` 与 `sshd.socket` 都被禁用，开机自检还会断言 22 端口上没有任何监听（IPv4、IPv6 与双栈通配一并覆盖）。这是刻意的安全姿态，不是漏配。要远程访问就得自己承担开启它的后果。

首次登录用安装时创建的账户，进入 KDE Plasma（Wayland）会话。

### 图形性能

Hyper-V 对 Linux 客户机走基础显示适配器，**没有 3D 加速**，Plasma 的动画会明显发涩。这是 Hyper-V 的限制而非镜像问题。若要更接近真机的桌面体验，VMware Workstation 或 VirtualBox 的显卡支持更好；若要评估的是**引导链与更新/回滚**而非手感，Hyper-V 完全够用。

### 嵌套虚拟化

只有在客机内部还要再跑虚拟机时才需要（例如日后的 Windows 工作域特性）。在虚拟机**关机状态**下：

```powershell
Set-VMProcessor Andromeda -ExposeVirtualizationExtensions $true
```

## 五、验证装出来的系统

登录后：

```bash
systemctl is-active andromeda-taskd.service   # active
getenforce                                    # Enforcing
sudo bootc status                             # 当前部署与更新来源
andromeda --state-dir ~/.andromeda/state task list
```

`andromeda task` 需要显式指定读哪个任务存储：本地库模式用 `--state-dir`，连守护进程用 `--connect`。**没有默认值**——守护进程的存储在 `/var/lib/andromeda-taskd/state`，属主是它的 `DynamicUser`，别人读不到，所以一个"默认"的本地存储只会回一个空列表，让人误以为任务丢了。

## 常见故障

| 现象 | 原因 |
|---|---|
| 固件停在 UEFI Shell 或提示无可引导设备 | 用了 Generation 1，或 DVD 不是首选启动项 |
| Secure Boot 校验失败 | 模板选成了 Microsoft Windows；改成 Microsoft UEFI Certificate Authority |
| 开机 10 秒后直接开始清盘安装 | 拿到的是 `*-ci.iso`。立刻关机，换成不带 `-ci` 的那个 |
| 安装到一半失败 | 安装器会把 anaconda 与 bootc 的诊断写到 ESP 的 `EFI/Andromeda/diagnostics/`，挂载 VHDX 的 ESP 分区即可取出 |
| 装完无法 sudo | 建用户时没勾管理员。镜像里 SSH 是关的，最省事的办法是重装并勾上 |

## 与 CI 路径的关系

本文是**手动**路径。仓库同时有一条全自动路径：`os/scripts/test-install.sh` 用 CI 变体在 QEMU 里做无人值守安装，并跑完首启 → 更新 → 回滚的完整生命周期验收。两者装出来的系统内容相同，差别只在于谁来点下一步、以及用哪个 ISO 变体。

云端（GCP 嵌套 KVM）的等价路径见 [日用消费版候选与 GCP 端到端验收](./daily-driver-e2e.md)。
