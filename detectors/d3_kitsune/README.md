# D3: Kitsune 适配层

这个目录不实现 Kitsune，只负责三件事：按 1:10 抽样、把 RMSE 对齐到时间轴、把每秒的最大 RMSE 变成统一格式的判决记录。模型训练与打分交给 `lab/images/d3/run_kitsune.py`。

## 为什么把上游调用收在一个文件里

Kitsune-py 的入口在版本之间挪过位置，构造函数参数也不稳定。这层适配如果直接 `import kitsune`，上游一变，报错会散落在适配层各处。现在的做法是：适配层只认一个命令契约

```
run_kitsune.py --pcap <抽样后的 pcap> --model <模型目录> [--train]
```

标准输出一行一个 RMSE，一行一个包。上游的 API 假设全部集中在 `run_kitsune.py` 里，镜像构建时会跑 `--selftest`，导入失败或方法名对不上会让镜像构建直接失败，改那一个文件即可。

## 抽样与对齐

Python 实现在全量包上跑不动（见 [detector-selection.md](../../detector-selection.md)），评测按 1:10 抽样。抽样由适配层完成：先按帧读出 pcap，每 10 帧留 1 帧写成新的 pcap，同时记下这些帧的时间戳。上游返回的 RMSE 按顺序与这些时间戳配对。数量对不上时截断到较短的一边并在 stderr 报警。

## 训练与校准

- 训练：`--train benign-*.pcap --model /models/d3`。只用良性流量，按 plan 4.4 的协议，训练数据是 30 分钟良性实验流量。
- 校准：`--calibrate benign-*.pcap --model /models/d3 --out ../../data/calibration/d3_kitsune.json`，阈值取良性窗口分数的 99 分位。
- 检测：`--pcap run.pcap --calib ... --out d3.jsonl`。

## 已知不确定项

`run_kitsune.py` 里的三处假设需要在上游 pin 的 commit 上确认：类名与构造参数、`process_pcap` 的输出格式（现在是按 "RMSE" 关键字抓最后一列数字）、模型保存与加载的方法名。镜像构建的 selftest 会把实际的构造签名和前几个方法是否存在打印出来。
