# DNS 与 TCP 排障

查慢解析时，先看 `dns.rtt_p95_ms` 和 `dns.timeouts`。前者只覆盖能测得耗时的响应；请求没有应答时，P95 可以很低。按 `dns.timeout` 找到请求，在对应原文件中粘贴事件的 `filter` 查看证据。过滤器使用原文件帧号，不受临时分片清理影响。

例如，把慢查询阈值调为 300 ms，只列最慢的 5 条；保留地址变化统计，关闭它的事件，并在超时率大于 1% 时拒绝通过：

```yaml
thresholds:
  dns.slow_ms: 300
  dns.slow_top: 5
disabled: [dns.ip_change]
limits:
  dns.timeout_rate: 0.01
```

`disabled` 接受单个规则 ID 和 `dns.*`、`tcp.*`。它控制事件，不会清除指标。下表给出 `thresholds` 的键名及默认值。

## DNS：哪些查询没有按时返回？

| 规则 ID | 阈值 | 如何判断 |
| --- | --- | --- |
| `dns.timeout` | `dns.timeout_ms: 2000` | 时限内未见匹配响应；迟到响应同时记录请求和响应两帧。 |
| `dns.unanswered` | 同上 | 抓包结束或 ID 被复用时，剩余时间不足以确认超时，低置信。 |
| `dns.slow` | `dns.slow_ms: 250`、`dns.slow_top: 10` | 响应达到阈值。每文件保留最慢的 N 条证据（N 限于 1 至 100），`dns.slow_count` 统计全部。 |
| `dns.storm` | `dns.storm_count: 10`、`dns.storm_ms: 1000` | 从首次请求起，按客户端、解析器、域名和类型计数，每窗首次达到阈值时报告。 |
| `dns.truncated`、`dns.tcp_fallback` | `dns.fallback_ms: 5000` | 先记录 TC=1，再匹配同一客户端向同一解析器发起的同名同类型 TCP 查询。只有截断标志不能证明发生回退。 |
| `dns.cname_long` | `dns.cname_max: 5` | 单次回答中从问题名开始的连续别名跳数超过上限。 |
| `dns.ip_change` | `dns.ip_change_ms: 30000` | 同一问题相邻两次回答的地址集合变化；忽略排序，跳过超过 64 个地址的回答。CDN 轮转也会触发，低置信。 |
| `dns.nxdomain`、`dns.servfail`、`dns.refused` | 固定协议值 | `dns.flags.rcode` 分别为 3、2、5。 |

`dns.queries` 按查询帧计。匹配使用传输协议、客户端和解析器的地址端口、事务号，响应带问题时再核对域名与类型。期限内重发同一查询合并为一个事务，超时后复用 ID 新开事务。缺 ID 的查询计入 `dns.no_id`，不据此判超时。

- `dns.timeout_rate` = `dns.timeouts` / `dns.transactions`。未满观察窗的无应答计入 `dns.unanswered`，不计为超时。
- `dns.nxdomain_rate`、`dns.servfail_rate`、`dns.refused_rate` 的分母是含有效响应码的响应数 `dns.rcodes`。
- `dns.rtt_p50_ms`、`dns.rtt_p95_ms`、`dns.rtt_p99_ms` 优先使用 `dns.time`，不可用时用匹配帧的时间差。超时从首次请求计，发生重发时两个耗时可能不同。

## TCP：连接何时停顿？

| 规则 ID | 阈值 | 如何判断 |
| --- | --- | --- |
| `tcp.syn_failed`、`tcp.syn_incomplete` | `tcp.syn_timeout_ms: 3000` | 握手期间见 RST 或观察满时限仍未见完整握手，计为失败。观察时间不足单列为 incomplete。单向抓包也会缺少握手帧。 |
| `tcp.handshake` | `tcp.handshake_ms: 500` | SYN 到第三次 ACK 的时间达到阈值；原始序号可用时核对 ACK。 |
| `tcp.rst`、`tcp.zero_window`、`tcp.window_scale` | 固定协议值 | RST、Wireshark 零窗口标记、窗口缩放移位数大于 14。 |
| `tcp.retransmission`、`tcp.fast_retransmission`、`tcp.out_of_order`、`tcp.duplicate_ack` | Wireshark 分析标记 | 快速重传单列，重传总数中每帧仅计一次。以对应 ID 加 `_rate` 查看占全部 `tcp.packets` 的比例。 |
| `tcp.rtt`、`tcp.jitter` | `tcp.rtt_ms: 200`、`tcp.jitter_ms: 100` | ACK RTT 或同连接同方向相邻两次 RTT 差的绝对值达到阈值。 |
| `tcp.throughput_drop` | `tcp.drop_min_bytes: 65536`、`tcp.drop_fraction: 0.7` | 同一连接相邻两个完整一秒窗，前窗至少 64 KiB，后窗下降至少 70%。不跨空窗推断，业务停止发送也可能触发。 |
| `tcp.idle` | `tcp.idle_ms: 30000` | 同一连接相邻报文间隔达到阈值后恢复活动，不推断应用已断开。 |
| `tcp.ecn` | ECN 标志 | 非 SYN 帧出现 ECE 或 CWR。 |

`tcp.rtt_p95_ms` 取自 `tcp.analysis.ack_rtt`；`tcp.handshake_p95_ms` 仅统计完整握手。二者也给出 P50、P99。抖动均值为 `tcp.jitter_ms`。吞吐 `tcp.throughput_bps` 按 `tcp.len` 总和乘 8 除以首尾 TCP 报文间隔计算，含重传。 `tcp.sack` 统计包含 SACK 块的帧数；`tcp.ecn` 含 SYN 协商，`tcp.ecn_feedback` 仅含后续反馈。

## 采样与容量

以上定义针对单个输入文件。比例为 0 至 1，无分母或无耗时样本时不输出对应指标。分位数是全量样本按对数桶分组后的最近秩上界，每倍区间 128 桶，在毫秒量级相对误差小于 0.8%。

每个文件分别保留最近使用的 8192 个 DNS 待答事务、8192 个 DNS 问题和 8192 条 TCP 连接。若 `dns.evictions` 或 `tcp.evictions` 非零，部分请求匹配、握手或跨帧变化可能漏计。TCP 优先按双向地址端口四元组跨分片关联；缺端点时只在同片内用 `tcp.stream`。分片后 Wireshark 的序号分析可能缺少上片上下文。单帧多组封装或多个 DNS 问题只分析首组；缺少 RR 类型时使用扁平的 CNAME、A、AAAA 字段，可能包含附加记录。

字段名可查 Wireshark 的 [DNS](https://www.wireshark.org/docs/dfref/d/dns.html)、[TCP](https://www.wireshark.org/docs/dfref/t/tcp.html) 与 [UDP](https://www.wireshark.org/docs/dfref/u/udp.html) 参考表。
