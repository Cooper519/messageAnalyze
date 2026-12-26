# 从异常回查原始抓包

打开当前任务的追问框，或将分析结束时打印的任务 ID 传给 `packetlab ask <任务ID>`。先输入 `/stats` 查看文件和分片编号。下例检查文件 1 的 TCP 复位，再读原始文件的第 201 帧，并校验它属于分片 2：

```text
/stats
/stats wifi.deauth
/filter 1 tcp.flags.reset == 1
/filter 2 wlan.ssid == "Lab 5G"
/filter 2 wlan.ssid == ""
/frame 1 201 2
/group 1 stream
/group 1 txid 0x1234
/group 1 bssid de:ad:be:ef:00:01
/group 1 cmdu_mid 32
```

- `/stats 规则名` 从任务 SQLite 读取该规则的证据。即使规则命中未进入 HTML 摘录，也能查询。
- `/frame 文件ID 原始帧号 [分片ID]` 显示字段树。帧号按原始文件连续计数，不能从分片起点重新编号。
- `/filter 文件ID [分片ID] 表达式` 显示时间、长度、协议栈、地址、流号和 DNS 等字段。支持字段存在性、数字、IP、MAC 比较及括号、与或非；`dns.qry.name`、`tls.handshake.extensions_server_name` 和 `http.host` 支持双引号内的常规主机名。`wlan.ssid` 另支持双引号内的中文、空格和常用标点，最多 32 字节；用 `wlan.ssid == ""` 筛选空 SSID。不能传入转义、换行、内嵌引号、命令行选项、路径、宏、函数或正则。
- `/group 文件ID 维度 [值]` 按 `tcp.stream`、`dns.id`、`wlan.bssid` 或 `ieee1905.message_id` 计数。省略值可看多个分组。多值字段只取首次出现的值。
- 斜杠命令始终留在本机。未配置模型时，输入 `dns.timeout`、协议名或地址可检索报告中的事件节选。报告和 `/stats` 不要求安装 tshark。

查询只接受当前任务索引里的文件 ID，不能输入文件路径。打开抓包时核对真实路径、大小和修改时间。Web 上传的临时副本随服务退出而清理，重启后仍可看缓存报告，但点查需要重新上传分析。

**回查已保留的分片**：分析时加 `--keep-chunks` 并实际生成分片后，`/frame 2 176 2` 会在第 2 片中定位原文件第 176 帧，字段树保留片内编号。`/filter 2 2 frame.number == 1` 只读取第 2 片，条件使用片内编号，返回的帧号列换回原文件编号。缺少分片清单时，`/frame` 校验分片范围后照常读取原包，`/filter` 请省略分片编号。指定的已登记分片发生变化时会拒绝读取，仍可省略分片编号查原包。

工具将只读句柄交给本机 tshark，不接受额外配置、写出参数或 Lua 脚本。分片清理后仍可查询原包；回查不复用分析时传入的私有解密参数或自定义 dissector，结果可能不同。请使用受信任的本机 tshark 及插件。

每次最多返回 200 个匹配帧、64 KiB，超时 15 秒。达到上限时，分组数只代表本次样本。可缩小过滤范围，例如 `tcp.stream == 3 && frame.number > 200`。抓包过大时，扫描到目标帧之前也可能超时。

## 可选模型

用 `--base-url` 或 `PACKETLAB_BASE_URL` 指向兼容服务，例如 `http://127.0.0.1:11434/v1`。用 `--model` 或 `PACKETLAB_MODEL` 指定模型名。需要认证时通过环境变量 `PACKETLAB_API_KEY` 提供密钥。客户端调用 [Chat Completions](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create)。远程服务请使用 HTTPS。

交互下钻需要模型服务支持函数调用。每轮最多调用 8 次查询工具；用完预算后，仅再发一次不带工具的请求，要求模型根据已有观测回答并指出缺口。模型 JSON 响应上限为 512 KiB，工具结果仍限 64 KiB。`analyze --summary` 只读取报告，不允许工具调用；返回文字不参与规则计算或门禁判定。

默认发送统计、至多 80 项事件与 20 组关联的节选。文件名、IP、MAC、SSID、域名、SNI、载荷及无法判定内容的字段都替换成占位符。相同会话中，相同类型的原值复用别名。映射只在内存中保存；超过 65,536 个值或 8 MiB 后，新增值用不可逆的 `[REDACTED]` 代替。`--restore` 在本地将回复中的占位符替换为真实值；分享报告前请检查内容。

自然语言问题会发给配置的模型。地址、域名及明确标记的值（如 `SSID: "Office 9"`、`payload: "示例"`）会被替换。不要把密钥、完整报文或客户说明粘贴到问题中；未标记的自由文本无法可靠识别。显式使用 `--no-redact` 后，报告节选、问题和工具结果可能包含原文。

过滤器的字段输出与分组含义见 [TShark 手册](https://www.wireshark.org/docs/man-pages/tshark.html) 和 [IEEE 1905.1 字段表](https://www.wireshark.org/docs/dfref/i/ieee1905.html)。
