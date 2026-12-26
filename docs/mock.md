# 没有 Wireshark 时复现多点故障

首次使用请先按 [README](../README.md#从源码构建) 构建 `bin/packetlab.exe`。在项目根目录打开一个新的 PowerShell 窗口。以下命令给样本、任务缓存和报告创建独立目录，不会混入日常任务。已有 `bin/mockshark.exe` 时可跳过第一行。

```powershell
go build -o bin/mockshark.exe ./cmd/mockshark
$demo = ".tmp/replay-$([guid]::NewGuid().ToString('N'))"
./bin/mockshark.exe generate "$demo/input"
$mock = (Resolve-Path ./bin/mockshark.exe).Path
$env:TSHARK_PATH = $mock
$env:CAPINFOS_PATH = $mock
$env:EDITCAP_PATH = $mock
$env:PACKETLAB_CACHE = "$demo/tasks"
./bin/packetlab.exe doctor
./bin/packetlab.exe analyze --roles lan,ap --out "$demo/report" "$demo/input/lan.pcap" "$demo/input/ap.pcap"
./bin/packetlab.exe
```

`doctor` 的版本行应包含 `MockShark 4.4.0 (PacketLab 合成样本)`。在工作台「最近任务」打开刚生成的报告，进入「只读查询」。分析其他抓包前退出这次服务，回到未设置上述变量的终端。

- LAN 有 2,722 帧，AP 有 399 帧。AP 的时钟快 120 ms，同一批 DNS 请求和响应可用于估算偏移，校正值应为 −120 ms。
- 查看对齐后第 42 秒：Steering Request、Deauth（reason 15）、TCP 重传和拓扑通知相继出现。第 44 秒的 DNS 请求未见响应。原始帧可用 `/frame 1 3` 回读，或用 `/filter 2 wlan.fixed.reason_code == 15` 查找断开事件。
- 按 32 秒分片后再分析，帧总数仍应为 3,121。分片内编号从 1 开始，报告证据中的帧号对应原文件。

样本采用[经典 pcap 文件结构](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-07.html#section-4)，USER0 载荷保存预设字段。mock 分片沿用同一容器，即使临时扩展名为 `.pcapng`。过滤仅模拟协议名、字段存在、`==` 和 `&&`。这些样本验证程序如何处理字段和证据，真实协议解析、解密、Lua、实际 Wireshark 字段兼容性和大包性能仍需安装工具后另测。
