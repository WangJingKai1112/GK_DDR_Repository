# Section 2 材料目录

本目录为论文 Section 2 “Background and Problem Formulation”准备的项目材料，内容以当前工作区源码、配置、冻结功能目录和最新正式三 seed 产物为准。这里保存的是可引用的原始文件和说明，不是论文成稿。

- `source_docs/`：已有形式化、方法、实验协议文档。
- `code/`：候选 IR、轨迹转移、平台执行、档案、BridgeGen 和测试集选择的当前实现。
- `configs/`：搜索预算、算子调度、平台能力与执行配置；`mig_execution_legacy.json` 保存旧 Native UI 运行配置，Section 2 主口径使用 `vivado_xsim_mig.json` 的 AXI4 配置。
- `benchmark/`：跨平台目录、平台模型、评价协议、冻结记录和 4 条典型功能点样本。
- `experiments/`：`local_stream_20261219` 的 OpenDRAM/MIG 汇总、每个 seed 的搜索摘要；没有复制逐次仿真目录。

材料对应关系和使用注意事项见 `material_notes.md`。
