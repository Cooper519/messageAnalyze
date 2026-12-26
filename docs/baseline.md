# 读懂基线与多点校时

如果 AP 抓到同一包的时间比控制器晚 125 ms，以控制器为参照时，AP 的 `offset_ms` 应为 −125。报告保留各文件原始 Unix 秒数，对齐时间为原时间加 `offset_ms / 1000`。这是一项偏移估算；网络传播时间也会包含在测量中。

## 哪些文件可以一起看

三端抓包（STA ↔ AP ↔ Controller）时，如果 STA 与 Controller 没有直接共享的包，但都与 AP 共享，优先把 AP 的文件排在第一位。若要保留原顺序，可以手动指定 AP 相对首份文件的已知偏移，让它也成为参照。自动估算的偏移不会沿链路传递。

- `reference` 是第一份文件；手动覆盖的文件标为 `manual`，包括明确指定 0 ms。两者都可以用作其他文件的参照。
- 使用共同的 DNS 事务、TCP SYN 或 SYN/ACK、ARP、IEEE 1905.1 消息作为锚点。指纹除了事务标识，还包含对应地址、方向或类型。每文件最多抽取 8,192 个候选；文件内重复的指纹不参与估算。
- 只比较与参照文件直接共享的锚点。先求时差中位数，保留与它相差不超过 50 ms 的多数，再取中位数。多个参照选保留锚点最多的一个。报告中的 `anchors` 表示最终使用的数量。
- 1 个锚点标 `low`；2 个以上标 `medium`；至少 5 个且时差极差不超过 10 ms 标 `high`。缺少匹配或没有一致多数时标 `none`，保留原时间，不参与跨文件关联。

## 指标怎么算

`protocols` 按每层协议计数，同一协议在同一帧内只算一次。比如 `eth:ip:tcp:tls` 对 4 个协议各贡献 1 帧，因此各层帧数相加可能超过总数。`stacks` 按整条协议栈计数。最多分列 8,192 种协议与 1,024 种协议栈；超量或超过 256 字节的名称归入 `(other)`。

| 指标 | 含义 |
| --- | --- |
| `packets`、`bytes` | 观测帧数与原始帧长之和，多个位置看到的同一帧分别计数 |
| `duration_s`、`throughput_bps` | 对齐后最早至最晚的跨度；非零时用总字节数 × 8 除以跨度。若有未校时文件，优先看单文件吞吐 |
| `length_{min,avg,max}_bytes` | 按帧统计的最小、平均、最大长度 |
| `gap_{min,avg,max}_ms` | 各文件内部相邻帧的非负间隔。倒退次数单列在 `timestamp_reversals` |
| `peak_pps`、`burst_seconds` | 文件内按原始时间的整秒分别计数。汇总取各文件最高包速率，累计各文件超阈值的秒数 |
| `expert.error`、`expert.warn`、`expert.note` | Wireshark Expert Info 各级别的条目数，同一帧中有多项时逐项计数 |
| `baseline.unknown`、`baseline.truncated` | 未解析的数据帧、抓取长度小于原始长度的帧数。每文件每类最多展示 5 条样本 |

在规则配置的 `thresholds` 里设置 `baseline.burst_pps`（默认 10,000），每秒首次超过该值时产生 `baseline.burst`。其他摘录包括 `baseline.http`（4xx、5xx）、`baseline.icmp`、`baseline.icmpv6` 和 `baseline.malformed`。用 `disabled` 关闭对应规则的事件，基础计数仍保留。

同一秒的帧即使分散在不同分片或与其他秒交错，也会接续计数。每个文件最多保留 4,096 个不同秒的计数，超限时淘汰时间较早的 2,048 个。正常向前读取不影响峰值或突刺总数。若时间戳退回淘汰区间，报告会提示突刺事件可能不全，并省略该文件和汇总的 `peak_pps`、`burst_seconds`。其他文件的指标、总帧数与倒退次数仍正常统计。

每条 Expert 事件都记录文件、分片、原始帧号和 `frame.number` 过滤器。若一帧有多条消息，且消息内的逗号使条目无法可靠对应，则保留该帧的合并摘要。详情超过 512 字节时可用帧号回查原包。

字段参考：[Wireshark Expert Info](https://www.wireshark.org/docs/dfref/_/_ws.expert.html)、[严重度定义](https://www.wireshark.org/docs/wsar_html/proto_8h_source.html)、[帧字段](https://www.wireshark.org/docs/dfref/f/frame.html)。
