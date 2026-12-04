# Andromeda 专题研究

本目录收录支撑 Andromeda 产品与架构决策的专题研究。

基础全景：

- [PC 与 macOS 操作系统全景及 Andromeda 架构建议](../legacy/desktop-v0.1/os-landscape-and-andromeda-architecture.md)

研究标准：

- 优先采用项目官方文档、源代码仓库、标准组织与厂商资料；
- 区分“开源可用”“技术上可行”“许可证允许”和“达到消费级产品质量”；
- 对关键项目记录许可证、成熟度、复用方式与已知缺口；
- 兼容性结论必须落实为版本化测试，不能仅依据项目宣传；
- “覆盖所有项目”按相关技术类别与代表性项目处理，不声称枚举互联网上每个实验性仓库；
- 涉及许可证的结论用于风险识别，不构成法律意见。
- 调研文档记录检索日期；进入 Adopt/Pilot 或发布镜像时必须把项目 release/tag/commit、构建选项、内容哈希与逐文件许可证锁定到 SBOM，不能把本页的动态上游状态当成可复现构建输入。
- 快速变化的上游状态声明（驱动/代际覆盖、桌面环境版本、项目成熟度等）一律视为检索日快照；任何组件进入 Adopt 前须按当日上游状态复核，不得直接引用本目录中的快照结论作为发布依据。

专题：

- [Windows 游戏、Office 与文件格式兼容](../legacy/desktop-v0.1/research/windows-gaming-office-formats.md)
- [PC/Mac 硬件、驱动与迁移](../legacy/desktop-v0.1/research/hardware-drivers-and-migration.md)
- [可靠更新、隔离与 AI Agent](./reliability-update-ai-agent.md)
- [桌面平台与发行工程](../legacy/desktop-v0.1/research/desktop-platform-and-distribution.md)

研究综合：

- [开源组件采用矩阵](../legacy/desktop-v0.1/research/open-source-adoption-matrix.md)
- [Andromeda 产品开发计划](../legacy/desktop-v0.1/product-development-plan.md)
