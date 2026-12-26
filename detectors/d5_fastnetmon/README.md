# D5: FastNetMon 告警采集

FastNetMon 社区版跑在直播路径上：从 core 的 sFlow 采样里按主机统计 bps/pps/flow 数，超阈值就封源。它的判决不是分数，是一次 ban 事件。这个目录做两件事：把事件落成 JSONL，再把事件放到运行的相对时间轴上。

## 部署

FastNetMon 装在哪台机器上都可以，实验里放在 obs 容器的旁边：

1. 装社区版（仓库 `pavel-odintsov/fastnetmon`，GPL-2.0）。社区版吃 sFlow，`make up` 里的 `topology_ops.py sflow` 已经把 core 指向 `10.20.0.250:6343`，把这里的地址改成 FastNetMon 所在节点的地址即可。
2. 在 FastNetMon 的配置里把 `notify_script_path` 指到本目录的 `notify.py`，并给它执行权限。
3. 运行开始时设置 `D5_ALERTS=/runs/<run>/fastnetmon.jsonl`，`run.py` 启动背景和攻击的同时就能收到事件。

## 折窗

```
detector.py --alerts /runs/<run>/fastnetmon.jsonl --t0 <capture_start_epoch> \
            --out <run>/d5.jsonl --run-id <run>
```

`--t0` 取抓包开始的 epoch 秒（`run.py` 写进 manifest 的 `started_utc`）。不给 t0 时以第一条告警为零点，只适合语法自检。每秒的分数是该秒的 ban 事件数，一条即报警。

## 与其他检测器的差别

D5 只认主机级阈值，单源贡献低于阈值的分布式攻击它看不见——这是 plan 4.1 里写明的盲区，也正是 T 档要检验的地方。适配层不做任何平滑或补偿，原样保留这个特性。
