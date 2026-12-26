# 检测器选型表（M1 交付物）

这张表回答一个问题：第 4 节列出的六个检测器，每一个用哪个仓库、吃什么输入、许可证是什么、复现要几天、最终是"能复现""需改造"还是"放弃"。表冻结以后，镜像、参数文件、训练数据来源都从这里出，后面任何实验不再改。

## 0. 判定口径

| 判定 | 含义 | 工作量 |
|---|---|---|
| 能复现 | 官方代码跑得通，输入格式本平台能产出，公开数据上能对上论文指标（±2 个百分点） | ≤ 3 天 |
| 需改造 | 思路可用，代码或输入要自己补一块（抽包、格式转换、打包镜像） | 3 天到 2 周 |
| 放弃 | 跑不起来，或者对本研究的问题没有信息量 | — |

## 1. 逐个检测器

### D1 熵 + EWMA（自研）

| 项 | 内容 |
|---|---|
| 出处 | 运维与文献里的通用做法；没有单一权威仓库 |
| 代码 | 自研，约 400 行 Python |
| 输入 | Zeek conn.log（每秒窗口） |
| 许可证 | 自研，随复现包以 MIT 发布 |
| 复现步骤 | Zeek 抓 conn 日志 → 每秒算源 IP 熵、目的端口熵、SYN 占比、新建连接数 → EWMA（α=0.3）→ 偏差合成分数 → 阈值取良性分布 1% 分位 |
| 难点 | 320 个源地址的熵天花板要提前算好，否则阈值会在良性期就抖 |
| 判定 | 能复现（自建即复现） |

### D2 频谱（自研）

| 项 | 内容 |
|---|---|
| 出处 | 低速率 DDoS 检测文献里的周期检测思路（Shrew 一类工作延续下来） |
| 代码 | 自研，约 300 行 Python，依赖 scipy |
| 输入 | 每源 1 Hz 到达计数序列，60 s 窗 |
| 许可证 | scipy/numpy 为 BSD-3；自研部分随复现包以 MIT 发布 |
| 复现步骤 | pcap 按源地址切序列 → Welch 法估功率谱 → 算峰均比与谱平坦度 → 60 s 窗判决 |
| 难点 | 背景流量本身的周期性（MAWI 回放带日内节律）会污染谱，要先做去趋势 |
| 判定 | 能复现 |

### D3 Kitsune

| 项 | 内容 |
|---|---|
| 出处 | Mirsky et al., NDSS 2018, "Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection" |
| 仓库 | github.com/ymirsky/Kitsune-py |
| 输入 | 原始 pcap（AfterImage 转 25 维包特征），KitNET 集成自编码器 |
| 许可证 | MIT |
| 训练数据 | UCI Kitsune 数据集（CC-BY 4.0），另用 30 分钟良性实验流量重训 |
| 复现步骤 | 拉仓库 → 按 pcap 路径喂 AfterImage → 训练 KitNET（dmax=10，fmax=75）→ 阈值取良性窗口 99 分位 |
| 难点 | Python 实现在全量包上跑不动，解析是瓶颈；仓库近年没有针对 Python 3 的持续维护记录，依赖要锁版本 |
| 处置 | 评测按 1:10 包抽样，论文里报告抽样率与全量换算后的处理速度 |
| 判定 | 需改造（约 5 天：抽包预处理 + 依赖锁 + 镜像化） |

### D4 Suricata

| 项 | 内容 |
|---|---|
| 出处 | OISF 项目，当前 8.0.x 线（8.0.0 于 2025 年 7 月发布） |
| 仓库 | github.com/OISF/suricata |
| 输入 | pcap，离线 `-r` 回放 |
| 许可证 | GPLv2 |
| 规则 | ET Open；SID 2000000–2099999 段为 BSD，2100000–2103999 段为 GPL；另写一组速率规则（同源 10 s SYN 数、同 URI 高频、异常头组合） |
| 复现步骤 | 镜像装 8.0.x → `suricata-update` 拉 ET Open → 加自定义规则文件 → 回放 pcap → eve.json 按 1 s 窗聚合 |
| 难点 | ET Open 的规则面针对公网扫描与已知 CVE，对本平台的自建请求形态覆盖低；这一条本身就是要测的东西 |
| 判定 | 能复现（约 2 天） |

### D5 FastNetMon

| 项 | 内容 |
|---|---|
| 出处 | FastNetMon 项目，Community 版 |
| 仓库 | github.com/pavel-odintsov/fastnetmon |
| 输入 | OVS 导出的 sFlow，实时 |
| 许可证 | GPL-2.0（Community 版）；Advanced 版为商业许可，本研究不用 |
| 复现步骤 | OVS 配 sFlow 指向 D5 容器 → Community 版按主机级 bps/pps 阈值报警 → 告警带时间戳入库 |
| 难点 | Community 版的判定是固定阈值加简单基线，没有自适应学习；六个检测器里只有它跑在直播路径上，时间对齐要单独校 |
| 判定 | 能复现（约 2 天） |

### D6 留出检测器

第 14 周才启用，开发期只当盲测对象，训练只用公开数据。

| 候选 | 内容 | 判定 |
|---|---|---|
| A. XGBoost + nfstream + CIC-DDoS2019 | 用 nfstream 抽流特征，在 CIC-DDoS2019 上训练梯度提升树；参考文献量大、指标可比 | 能复现（约 3 天） |
| B. 2025 年流级 transformer | arXiv 2508.10636（IoT DDoS transformer）、MDPI Algorithms 18(10):628（时序 transformer）；公开可运行仓库稀缺，现有仓库（如 shiva2vk/transformer-cnn-ddos）的数据与预处理跟论文对不上 | 需改造，视代码可得性；作为 A 的敏感性对照 |
| C. FLAD 联邦学习检测 | doriguzzi/flad-federated-learning-ddos，思路是跨节点联邦训练 | 放弃（本平台的检测点只有一个，联邦设定用不上） |

选型规则：盲测对象必须一次跑通、训练数据来源可追溯。按这条规则，D6 定为候选 A，B 在 A 跑通后作为敏感性分析补一组。nfstream 的许可证在版本之间有变化（PyPI 4.0.0 标 GPLv3，当前打包标 LGPLv3），装镜像时以仓库 LICENSE 文件为准，并记入 manifest。

## 2. 数据集盘点

| 数据集 | 内容 | 获取方式 | 条款 | 在本研究里的用途 | 判定 |
|---|---|---|---|---|---|
| CIC-DDoS2019 | 11 类 DoS/DDoS，CICFlowMeter 88 维特征，pcap + CSV | UNB CIC 官网申请表 | 申请制，研究用途；条款原文以申请表为准（官网页在本环境无法直接打开，条款待核） | D6 训练集 | 能复现（申请周期按 2 周算） |
| CIC-IDS2017 | 通用入侵检测，含 DDoS 类别 | 同上 | 同上 | D6 备选与跨数据集检验 | 能复现 |
| CIC DoS 2016 | 慢速 HTTP 类（Slowloris、slowbody、slowread、Apache DoS） | IMPACT 平台，注册审批 | 研究用途 | 慢速攻击检测的公开对照数据 | 参考用，不作主训练集 |
| MAWI / MAWILab | 真实骨干流量，MAWILab 附带异常标签 | 研究申请 | 研究用途 | 背景流量回放、良性基线、外部效度参考 | 能复现 |
| UCI Kitsune | 包级特征，多场景 | 直接下载 | CC-BY 4.0 | D3 训练对照 | 能复现 |
| CAIDA | 方向级与被动流量 | 申请 + AUP | 研究用途 | 本研究的合成拓扑用不上 | 放弃 |

## 3. 低速率轨迹来源

结论：公开数据里没有一个现成的"多源低速率协同"轨迹集。文献处理这个问题的通行办法是自己生成低速率流量，再注入背景轨迹（Shrew 之后的工作基本都这么做）。CIC DoS 2016 覆盖的是单机慢速 HTTP，MAWI 的异常标签以扫描和突发为主，两者都补不上这块空位。

所以本研究的 txgen 承担两件事：一是产出攻击轨迹，二是把"低速率协同流量生成器 + 轨迹"做成可复用资产随复现包发布（生成器只含流量参数，不含攻击指令模板）。

## 4. 2024 年以后 Agent 攻击文献扫描（类别定位用）

| 工作 | 视角 | 与本研究的关系 |
|---|---|---|
| Radware, "When DDoS Meets Agentic AI"（产业博客） | 攻击方，观点性 | 主张 AI botnet 更自适应、更快，没有给出测量方法 |
| Google GTIG Agentic Threat Tracker | 攻击方，观测 | 记录到 agentic 活动规模化（LLM API 滥用），观测轴是 API 调用量 |
| Unit 42, "Recent Trends and Tactics of Agentic AI Attacks" | 攻击方，攻击链 | 讲 agent 如何被武器化，落点在入侵链 |
| arXiv 2510.23883, Agentic AI Security 综述 | 防御方 | 把 flooding/replay 列为 agent 系统的主要攻击，被攻击对象是 agent 基础设施本身 |
| arXiv 2506.23260, From Prompt Injections to Protocol Exploits | 防御方 | agent 协议层威胁面 |
| GRIDAI（arXiv 2510.13257） | 防御方 | agent 驱动流量的检测，可视为本研究主题的防御镜像 |
| ToolHijacker（NDSS 2026） | 攻击方 | 工具劫持，与流量形态无关 |
| Finistrella et al., CEUR-WS 2024；Malialis, IAAAI 2013 | 防御方 | 多智能体协同做 DDoS 响应，是"协同"这个词在防御侧的用法 |

现有工作分成三块：把 LLM/agent 当被攻击对象、产业界判断 AI botnet 更危险但缺少可复现测量、防御方的多智能体协同。三块都不碰"多个 agent 协同调制流量节奏带来的形态变化"。这个空位就是本研究的落点，类别名保留，论文相关工作按这三块组织。

## 5. 冻结清单

| 组件 | 版本 | 许可证 | 判定 |
|---|---|---|---|
| Zeek | 7.x | BSD-3-Clause | 能复现 |
| Suricata | 8.0.x | GPLv2 | 能复现 |
| ET Open | 随镜像锁定 | SID 分段：BSD / GPL | 能复现 |
| FastNetMon Community | 最新稳定 | GPL-2.0 | 能复现 |
| Kitsune-py | 仓库 HEAD + 依赖锁 | MIT | 需改造 |
| nfstream | 锁定版本 | GPLv3 / LGPLv3（按 LICENSE 定） | 能复现 |
| scipy / numpy | 随镜像 | BSD-3 | 能复现 |
| D1 / D2 | 自研 | MIT | 能复现 |
| D6（A 方案） | XGBoost + CIC-DDoS2019 | Apache-2.0（XGBoost） | 能复现 |

## 6. 与 plan.md 的同步项

1. 4.1 表补"许可证"一列。
2. 4.2 里 D4 的版本从 7.x 改为 8.0.x。
3. 4.2 里 D6 的候选写法收敛为本表的三候选，定 A、备 B、弃 C。
4. 第 8 节决策记录补 D-04（检测器许可证与判定冻结，指向本文件）。
