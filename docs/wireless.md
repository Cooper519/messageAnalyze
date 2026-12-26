# 从无线事件定位异常

先打开报告中的 `wifi.deauth`、`wifi.roam` 或 `mesh.steering_failed`，复制过滤器到对应原文件。引导失败的过滤器会同时选中能按 STA 地址配对的 Request、BTM 和 Report。若只采到了回程报文，报告里可能没有 BTM 空口帧。

下面的配置把 FT 漫游告警线调到 80 ms，把低信号提醒调到 −80 dBm，并按 [Wi-Fi 门禁](ci.md) 拦截回归：

```yaml
extends: wifi
disabled: [mesh.vendor_tlv]
thresholds:
  wifi.ft_ms: 80
  wifi.rssi_dbm: -80
limits:
  wifi.roam_max_ms: 200
```

`disabled` 关闭指定事件的输出，原始计数仍保留。下面是单个文件内的规则和默认阈值；不同采集点不共用握手、时钟或重传状态。

## 802.11

| 事件 ID | 条件与证据 |
| --- | --- |
| `wifi.auth_failed`、`wifi.assoc_failed` | 认证或（重）关联响应返回非零 `wlan.fixed.status_code`。SAE 中间状态 76、126、127 除外。 |
| `wifi.handshake_failed`、`wifi.handshake_timeout` | Reason 15 是明确的四次握手超时。对同一对设备，收到新的 EAPOL M1 时重新计算握手耗时和截止时间，已超时的记录保留。最新 M1 后 `wifi.handshake_ms: 3000` 内未见 M4，仅报中置信提示。 |
| `wifi.deauth`、`wifi.disassoc`、`wifi.storm` | 显示 Reason Code；同一 BSSID 从首个事件起 `wifi.storm_window_ms: 1000` 内两类累计达到 `wifi.storm_count: 5` 时再报风暴。 |
| `wifi.roam` | STA 切换 AP 时，从目标 AP 的首个认证或关联请求量到关联成功，超过 10 秒不配对。认证算法 2 或 FT 信息元素按 `wifi.ft_ms: 50`，其余按 `wifi.roam_ms: 150`。超出阈值为警告，未超出为记录。该耗时不含恢复业务流量的时间。 |
| `wifi.high_retry`、`wifi.fcs` | 每个 BSSID 每 `wifi.retry_samples: 20` 个有 Retry 字段的帧为一组，比率超过 `wifi.retry_rate: 0.2` 时提示。Radiotap 标坏或 FCS 校验失败时逐帧定位。 |
| `wifi.low_rssi`、`wifi.low_rate`、`wifi.channel_busy` | RSSI 低于 `wifi.rssi_dbm: -75`、数据帧 PHY 速率低于 `wifi.rate_mbps: 12`、QBSS 信道利用率高于 `wifi.channel_pct: 80`。每类每个 BSSID 每秒最多留一条事件，统计覆盖全部样本。 |
| `wifi.beacon_gap` | 相邻同 BSSID Beacon 的间隔超过公告周期的 `wifi.beacon_factor: 1.5` 倍。1 TU = 1.024 ms。漏采、切信道也可能造成间隔过长。 |
| `wifi.btm` | 可解析的 BSS Transition Management 请求或响应，响应非零状态标为警告。 |

指标可在报告 `sources[].metrics` 中读取：

- `wifi.retry_rate` 为 Retry 置位数除以有该字段的帧数（0 至 1），`wifi.channel_utilization_pct` 为 QBSS CU 样本均值除以 255 后的百分比。分母缺失时不写比率。
- `wifi.auth_failures`、`wifi.assoc_failures`、`wifi.fcs_errors`、`wifi.handshake_timeouts` 为次数；`wifi.beacons_missing_est` 按实测间隔除以公告周期取整后减一累加。最长漫游耗时和其中 FT 的最长耗时分别是 `wifi.roam_max_ms`、`wifi.ft_max_ms`。
- `wifi.rssi_*` 按 −80、−65 dBm 分三档，`wifi.rate_*` 按 12、54 Mb/s 分三档，分界值归入较高一档；`wifi.mcs_N` 是 MCS 索引 N 的采样数。多值无线电字段取首个样本。

## 1905.1 / EasyMesh

| 事件 ID | 条件与证据 |
| --- | --- |
| `mesh.topology`、`mesh.topology_gap`、`mesh.topology_notification_gap` | 按发送方记录 Notification 及 Discovery 的间隔，包含至采集尾部的等待。该设备首次出现或上次 Discovery 后超过 `mesh.discovery_s: 65` 秒无 Discovery 时提示。Notification 是事件驱动的，`mesh.notification_s: 0` 默认不要求周期，仅在明确配置正数时检查。 |
| `mesh.cmdu_timeout`、`mesh.retransmission`、`mesh.mid_reuse` | 按地址、MID 和预期类型配对常见查询与回复，等待 `mesh.cmdu_ms: 3000`。相同方向、MID、分片号在 `mesh.mid_window_ms: 5000` 内再次出现，同类型提示疑似重传，异类型提示 MID 复用。重复采集也可能命中。 |
| `mesh.wsc_failed`、`mesh.wsc_timeout` | WSC NACK 或非零配置错误；M1 后 `mesh.wsc_ms: 5000` 内未见反向 M2。 |
| `mesh.steering`、`mesh.steering_report`、`mesh.steering_failed`、`mesh.steering_timeout` | 按 STA 关联 Request、空口 BTM 与 Report。非零 Report 状态提示拒绝；指定了终端但在 `mesh.steering_ms: 10000` 内未见 Report 时提示缺测。 |
| `mesh.steering_completed`、`mesh.steering_backhaul` | 记录 Steering Completed 或 Backhaul Steering 请求和响应。 |
| `mesh.link_drop`、`mesh.low_rate` | 同发送方、邻居列表及样本序号下，PHY 速率、MAC 容量或链路可用性较上次下降至少 `mesh.link_drop: 0.4`，或 PHY 速率低于 `mesh.rate_mbps: 24`。 |
| `mesh.channel`、`mesh.channel_rejected`、`mesh.cac`、`mesh.cac_failed` | 记录信道选择、工作信道、CAC 请求、终止与完成状态；选择响应或 CAC 完成状态非零时警告。 |
| `mesh.vendor_tlv`、`mesh.unknown_tlv` | 摘录 OUI、类型与长度，标出未解析数据、额外数据或过短 TLV。原始值留在原包中。 |

`mesh.cmdu_timeouts`、`mesh.wsc_completed`、`mesh.steering_chains` 分别记录超时请求、匹配 M1/M2、完整三段引导链数量。抓包结束时，未等满观察窗的请求不计超时。每类状态表最多保留 4096 个键，按进入顺序淘汰；提前移出的未完成请求计入 `wireless.pending_evictions`，此时可能低估超时数。

字段依据：[Wireshark 1905.1a](https://www.wireshark.org/docs/dfref/i/ieee1905.html)、[802.11](https://www.wireshark.org/docs/dfref/w/wlan.html)、[Radio](https://www.wireshark.org/docs/dfref/w/wlan_radio.html)、[Radiotap](https://www.wireshark.org/docs/dfref/r/radiotap.html)、[EAPOL](https://www.wireshark.org/docs/dfref/w/wlan_rsna_eapol.html)、[WPS](https://www.wireshark.org/docs/dfref/w/wps.html)。抓包缺少管理帧、无线电元数据，或本机版本无相应字段时，依赖这些值的规则无法完整判断。
