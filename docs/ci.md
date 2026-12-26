# 用抓包报告拦截回归

把相同场景的已知良好报告保存为 `gold/report.json`，用新报告检查 TCP 是否退化：

```sh
packetlab diff gold/report.json run/report.json
packetlab check --rules tcp --baseline gold/report.json --junit run/tcp.xml run/report.json
```

`check` 把精简 Markdown 写到标准输出，日志写到标准错误。任一上限超标返回 **1**，全部通过返回 **0**。报告损坏、缺测、规则配置错误或 JUnit 写入失败返回 **2**。用 `--lang en` 输出英文摘要。选项写在报告路径前；`--junit` 只新建 XML，不覆盖已有文件，每次运行使用新的路径。

## 选择场景

| `--rules` | 通过条件 |
|---|---|
| `default`（省略时使用） | Expert Error 为 0 |
| `dns` | 超时率 ≤ 1%，SERVFAIL 次数为 0 |
| `tcp` | 重传率 ≤ 2%，SYN 失败数为 0 |
| `wifi` | 认证与关联失败数均为 0，Retry 比例 ≤ 10% |
| `mesh` | 未见 CMDU 超时、信道选择拒绝、引导失败或 WSC 失败 |

这些场景各自独立。例如，`--rules tcp` 只检查表内的 TCP 条件。要同时检查 Expert Error，可在文件中增加上限。检查只读取报告，不能重算已经提取过的字段；要调整慢查询等事件的触发条件，分析和检查应使用同一份配置。

## 用 YAML 或 JSON 覆盖阈值

把下面内容保存为 `ci.yaml`。这份配置把 DNS 超时率上限调到 2%，保留内置的 SERVFAIL 约束，同时限制慢查询次数与 Expert Error。

```yaml
extends: dns
disabled: [wifi.*, tcp.idle]
thresholds:
  dns.slow_ms: 300
limits:
  dns.timeout_rate: 0.02
  dns.slow_count: 5
  expert.error: 0
```

`disabled` 可按单条规则或整个前缀关闭事件。分析时使用 `thresholds`，门禁时使用 `limits`。不写 `extends` 时，门禁只执行文件里的上限，至少需要一条。比率用 0 到 1 的小数表示。JSON 和 YAML 使用同样的键，例如：

```json
{"extends":"tcp","limits":{"tcp.retransmission_rate":0.01,"tcp.rtt_p95_ms":100}}
```

普通上限使用 `report.json` 的 `metrics` 键；`count.<rule_id>`（如 `count.tcp.rst`）使用 `counts` 中的事件数。禁用规则不能参与计数断言。只有内置规则未命中时才按 0 次处理。像慢查询这样只为 Top N 生成事件的规则，应使用 `dns.slow_count` 检查总数。优先使用需要分母的比率门禁，防止误选抓包。报告的字段缺失警告仍需检查。

## 黄金基线如何判定

`diff` 显示变更指标，差值为当前减去基线；比较成功返回 0。用 `diff --json` 取得所有指标，单侧未测时 `missing` 为 `base` 或 `current`，此时忽略对应一侧的值和 `delta`。

`check --baseline` 在所选场景之外，对以下质量指标执行严格的“不高于基线”判定。基线没有该项时跳过；基线有而当前缺失时返回 2。成功与失败的断言都会写入 JUnit。

- Expert Error、Warn 次数；
- DNS 超时、NXDOMAIN、SERVFAIL、REFUSED 比例及 RTT P95、P99；
- TCP 重传、快速重传、乱序、Dup ACK 比例，SYN 失败、RST、RTT P95、握手 P95 及抖动；
- Wi-Fi 认证失败、关联失败、Retry 比例、FCS 错误、最长漫游耗时和 Mesh CMDU 超时。

包数、字节数等变化只展示差值。比较时保持采集位置、测试负载、时长、规则和解析工具一致；仅采集时间变长就可能让累计错误数增加。
