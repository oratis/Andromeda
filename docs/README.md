# Andromeda 文档

Andromeda v0.2.0 聚焦内置 LISA 的 Linux CLI 边缘机。

## v0.2 开发

新定位是“轻量 AI 原生边缘机 + 内置 LISA”，与下文 v0.1 的桌面操作系统路线不同。
评审与改版计划集中在 [`v0.2/`](./v0.2/README.md)：

- [总览与已确认的产品决策](./v0.2/README.md)
- [现有设计与技术方案评审](./v0.2/01-design-and-tech-review.md)
- [目标架构](./v0.2/02-target-architecture.md)
- [平台版本与打包](./v0.2/03-platforms-and-packaging.md)
- [改版路线图](./v0.2/04-roadmap.md)
- [开发文档：模块拆分、共享约定与交接](./v0.2/dev/README.md)

现行入口包括[开发者入门](./development/getting-started.md)、[控制面](./development/task-control-plane.md)和[架构决策](./adr/README.md)。

## 已移动的桌面文档

[桌面路线归档索引](./legacy/desktop-v0.1/README.md)提供原路径与归档位置的对照。

## 调研

- [PC 与 macOS 操作系统全景及 Andromeda 架构建议](./legacy/desktop-v0.1/os-landscape-and-andromeda-architecture.md)
- [Windows 游戏、Office 与文件格式兼容](./legacy/desktop-v0.1/research/windows-gaming-office-formats.md)
- [PC/Mac 硬件、驱动与迁移](./legacy/desktop-v0.1/research/hardware-drivers-and-migration.md)
- [可靠更新、隔离与 AI Agent](./research/reliability-update-ai-agent.md)
- [桌面平台与发行工程](./legacy/desktop-v0.1/research/desktop-platform-and-distribution.md)
- [开源组件采用矩阵](./legacy/desktop-v0.1/research/open-source-adoption-matrix.md)

## 产品

- [Andromeda 产品开发计划](./legacy/desktop-v0.1/product-development-plan.md)
- [专题研究索引与研究方法](./research/README.md)

## 规格

- [Andromeda 威胁模型 v1 草案](./andromeda-threat-model-v1.md)（v0.2.0）与[威胁模型 v0](./andromeda-threat-model.md)（v0.1 控制面）
- [Migration Manifest v1 与只读迁移扫描器](./legacy/desktop-v0.1/development/migration-manifest.md)

## 评审

- [系统评审总览](./reviews/README.md)
- [当前实施缺口总审计（2026-08-05）](./legacy/desktop-v0.1/development/implementation-gap-review-2026-08-05.md)

## 开发

- [安装与首次使用](./development/install-and-first-use.md)
- [开发者入门](./development/getting-started.md)
- [Developer Preview 安装与验收](./legacy/desktop-v0.1/development/installable-preview.md)
- [在 Windows Hyper-V 上部署 Developer Preview](./legacy/desktop-v0.1/development/hyper-v-deployment.md)
- [日用消费版候选与 GCP 端到端验收](./legacy/desktop-v0.1/development/daily-driver-e2e.md)
- [任务控制面](./development/task-control-plane.md)
- [Hardware Compatibility Manifest](./legacy/desktop-v0.1/development/hardware-compatibility.md)
- [硬件普适性工程与自动矩阵](./legacy/desktop-v0.1/development/hardware-enablement.md)
- [实体硬件认证测试计划](./legacy/desktop-v0.1/development/hardware-certification-test-plan.md)

## 文档约定

- 优先引用操作系统项目、厂商和标准组织的一手资料。
- “覆盖所有系统”指覆盖对桌面 OS 架构与兼容策略有现实影响的系统家族；不等于枚举每个 Linux/BSD 发行版或每个历史版本。
- 外部事实注明检索日期。涉及许可证的内容仅作产品风险识别，不构成法律意见。
