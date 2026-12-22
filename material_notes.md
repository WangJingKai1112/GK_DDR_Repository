# Section 2 材料说明

## 1. 现有符号和候选测试结构

沿用 `source_docs/formalization.md` 的符号。候选测试是 `x=((b_1,...,b_k),mu)`，语义块 `b_i` 由请求、地址关系、请求间隔、前置条件、后置条件和平台能力要求组成，`mu` 保存执行模式、初始等待、目标后缀、BridgeGen 设置和执行预算。当前代码的对应对象是 `code/ir.py` 中的 `WorkloadIR`、`SemanticBlock`、`RequestSpec`、`AddressRelation` 和 `TimingPolicy`。

`RequestSpec` 的实际字段为：`op`、`address`、`gap`、`label`、`source_id`、`arrival_cycle`、`transaction_id`、`write_data`、`byte_enable`、`burst_length`、`beat_data`、`beat_byte_enable`、`dependencies`、`auto_precharge`、`axi_timing`、`fault_xor_mask`、`byte_offset`。请求依赖是 `(request_label, accepted|completed)` 二元组；`WorkloadIR` 对 request-program 检查 label 唯一性、未知前驱和环。`RequestSpec.as_dict()` 会省略默认字段，实际 JSON 结构以 `code/ir.py` 为准。

## 2. 平台执行与反馈

平台执行器位于 `code/platform_search.py`。执行过程可写成 `Gamma_p(x;theta_p) -> (tau,z,q,c)`：平台后端产生事件轨迹，评价器记录执行状态、正确性和成本。真实账本字段包括：

- 执行身份和状态：`candidate_digest`、`status`、`launches`、`request_count`、`execution_condition_status`；状态值在代码中包括 `accepted`、`duplicate`、`illegal_or_unsupported`、`backend_failure`、`observation_incomplete`、`budget_exceeded`、`correctness_failure` 等。
- 轨迹和覆盖：`trace_digest`、`point_hits`、`observed_point_hits`、`new_points`、`public_point_statuses`、`public_scope_evaluation`、`family_hits`。
- 正确性和可观测性：`correctness`、`correctness_report`、`correctness_flags`、`observation_status`、`missing_evidence_ids`。功能命中和正确性由不同字段保存；只有通过执行状态与观察完整性检查的结果进入搜索奖励更新。
- 成本：`charged_cycles` 是真实后端启动的计费周期，另存 `base_payload_cycles`、`reset_calibration_cycles` 和 `measurement_rounding_cycles`；`completion_cycles` 是候选完成周期；共享搜索封装生成 `standalone_replay_cycles`，最终选集回放另行计费。`wall_seconds` 和 LLM 调用/令牌记录为单独成本。

`configs/search.json` 当前正式搜索口径是每 seed 96 次真实平台启动、初始 16 个候选、最多 256 个请求；静态拒绝和已验证重复不启动后端，参考执行、探测、BridgeGen、压缩和启动失败都会计入启动与周期账本。OpenDRAM 采用平台观察窗口计费，MIG 计入复位/校准后的平台窗口。`benchmark/opendram_protocol.json` 和 `benchmark/mig_protocol.json` 的 `supported`、`unsupported`、`observability` 与 `public_ids` 是平台能力和评价子集的直接来源。

## 3. 行为转移 token

当前实现是 `code/search.py` 的 `transition_tokens(trace, witnesses=None, occurrences=None)`，不是命令二元组的简单计数。它扫描实际事件轨迹并产生集合 token，包括：

- `service:<上一方向>><当前方向>:<same_row|conflict|same_bg|diff_bg>:open<数量>:pending<数量>`，由相邻 CAS 服务事件、bank/row、方向、打开行数量和在途请求形成；
- `queue:<旧队列摘要>><新队列摘要>`，由读写队列长度、上限和 write mode 形成；
- `interaction:...`、`service-R/W:...`，由 native state 的读写混合、掩码、读缓冲占用、转换器填充、RMW 等状态形成；
- `multiport:same-bank:<same-row|different-row>:<方向组合>`；
- `REF/PREA:open...:pending...:mode...`、`reset:recovered` 等维护转移。

函数同时可保存 token 的最小 request witness 和事件发生窗口。候选 token 集 `T(x)` 用于档案稀有转移目标和父代/交叉选择；算子调度不把 token 增量当主奖励。

## 4. 三个目标和调度口径

档案目标沿用 `source_docs/formalization.md`：功能族归一化覆盖与稀有覆盖的组合、轨迹 token 稀有度、负的归一化完成周期/请求数成本。`search.py:update_operator` 中算子调用的覆盖收益为全局新增功能点数量 `coverage_gain=len(new)`，正式文档同步为 `G_o=|Delta U_o|`；调度器在最近32次尝试上按启动归一化计费周期计算近期效用，并用生命周期成本形成 UCB 置信度。`transition_gain` 用于行为目标和父代选择，`efficiency_gain` 记录已验证测试集替换节省。

当前算子集合由 `search.py` 中的 `OPERATORS` 给出：`relation`、`relation_mutation`、`crossover`、`bridge`、`contraction`、`shrink`、`concrete_mutation`、`llm_proposal`、`llm_evolution`。`configs/search.json` 的 `operator_allocation` 使用最近 32 次尝试的成本归一化效用、生命周期 UCB、探索概率 0.15 和 UCB 系数 0.2；BridgeGen 的启动预算比例上限为 0.3。调度器固定保留窗口 32。

## 5. 离线测试集筛选和已验证替换

`code/protocol.py:select_search_suite` 先只接受 `status == accepted` 的记录，拒绝命中非公开点的记录，并要求 `standalone_replay_cycles > 0` 及 `completion_cycles` 存在。每轮从未选候选中最大化

`|H_p(x) - U_k| / standalone_replay_cycles(x)`，

并列依次使用 `completion_cycles`、`request_count` 和 `candidate_digest`。无法增加覆盖时停止。随后处理 `replacements`：只有子测试在可用候选中、父测试已在选集中、子测试覆盖和关键行为/数据检查保持、独立重执行成本低于被替换父测试成本，且替换后覆盖并集包含原并集时才替换。最终返回候选 digest、公开覆盖并集、独立重执行周期估计、完成周期和请求数总和。

这一区分了在线搜索成本（发现候选、计入 96 次启动预算）和离线测试集成本（对选集做独立 fresh replay）。

## 6. 功能目录与平台评价子集

`benchmark/catalogue.json` 是跨平台冻结目录；当前 `benchmark/opendram_protocol.json` 的 `public_ids` 有 187 项，`benchmark/mig_protocol.json` 的 `public_ids` 有 201 项。平台协议要求平台模型的所有 `implemented` 项都出现在公开评价子集中，并保留 unsupported/observation gap 项，不按搜索结果调整分母。`benchmark/selected_examples.json` 复制了以下典型条目：

1. `command.act`（`family=row_state`）：谓词为 `{type: command, cmd: ACT}`，要求完整映射命令总线观测；三个平台标为 implemented。
2. `timing.nrfc_ref_exercised`（`family=timing`）：谓词为 `REF -> ACT`、rank 范围、`nRFC` 参数、非 boundary 窗口；正确性是独立时序下界检查，三个平台标为 implemented。
3. `row_policy.read_auto_precharge`（`family=row_policy`）：谓词为 `RDA` 后同 bank 再次 ACT 的 auto-precharge recovery；三个平台标为 implemented，并写明恢复采用 `max(tRAS, read/write recovery)+tRP`，不是隐式立即 PRE。
4. `command.rd`（`family=row_state`）：谓词为 `{type: command, cmd: RD}`，展示基本命令点结构。

## 7. DDR4 机制与时序材料

论文背景可从当前目录和配置中组织以下实际范围：

- 主机接口：AXI4 的 AW/AR/W/R/B 通道、valid/ready 握手、R/B response backpressure、两 source、transaction ID、1/4/8 beat burst、逐 beat data/byte-enable、AW/W delay、R/B stall、transaction auto-precharge 和运行时 reset；这些能力在 `benchmark/mig_protocol.json` 的 `supported`/`observability` 与 `configs/search.json` 的 `request_features` 中列出。OpenDRAM 提供 request/RTL/state/timing 观测，并承担主机事务数据检查；协议中的 `data_bus` 缺项指物理 DRAM 引脚级 DQ 观测范围。
- 地址层级：请求地址经平台映射得到 rank、bank group、bank、row、column；`transition_tokens` 按 bank、row 以及 `banks_per_group` 区分 same-row、same-bank conflict、same-bank-group 和 different-bank-group。
- 行策略：ACT 打开行，PRE/PREA 关闭行，RD/WR 及 RDA/WRA 服务访问；`row_policy.read_auto_precharge` 和 `row_policy.write_auto_precharge` 是目录中的直接例子，自动预充电恢复涉及 tRAS、读写恢复和 tRP。
- 维护与阶段：REF/PREA 与在途请求并存时的 queue/pending 状态、重复刷新、刷新后恢复读写、复位恢复；MIG 配置支持 refresh、runtime reset、scheduler、native queues，当前用户维护动作关闭而自动刷新开启。
- 时序子集：目录实际使用 `nRCD`/ACT、`nRP`/PRE、`nRAS`/ACT、`nRC`、`nRRDS`/`nRRDL`/ACT、`nFAW`/ACT、`nCCDS`/`nCCDL`/RD/WR、`nRTP`/RD、`nCWL+nBL+nWR`、`nWTRS`/`nWTRL`、`nRFC`/REF 以及 `tREFI` 对应的刷新交通条目。Section 2 可将论文常用的 JEDEC 名称 `tRCD,tRP,tRAS,tWR,tWTR,tFAW,tRFC,tREFI` 与代码/目录里的 `n*` 周期化参数对应起来，数值以平台有效配置和目录谓词为准，不在材料中补写未出现的默认数值。

## 8. 最新三 seed 产物

材料区的 `experiments/comparison.json`、`experiments/comparison.md` 和六个 `*_seed*_summary.json` 来自 `experiments/comparison/local_stream_20261219/`。结果行是：

- OpenDRAM：seed 7/19/43 覆盖 180/178/179（分母 187），三组 96/96 完成；平均 179。
- MIG：seed 7/19/43 覆盖 180/177/177（分母 201），三组 96/96 完成；平均 178。
- 最终测试集独立回放在原产物中均为通过且覆盖匹配。

这些文件用于 Section 2 的实验设定交叉核对，不把实验数字写进形式化定义；Section 2 只需要引用分母、预算和平台映射。

## 9. 复制范围

已复制与 Section 2 直接相关的源码、配置、目录、冻结模型和汇总产物。没有复制平台 DUT、Vivado 工程、逐次仿真运行目录或无关历史产物。项目根目录已有用户修改和未跟踪文件保持不变；本轮没有修改 DUT、搜索实现或实验结果。
