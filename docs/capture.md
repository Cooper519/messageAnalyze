# 抓包工具与分片

先运行 `packetlab doctor`。检查三个工具的路径、版本及缺失字段；Windows 上未配置 PATH 时也会查找常规的 Wireshark 安装目录。可分别设置 `TSHARK_PATH`、`CAPINFOS_PATH`、`EDITCAP_PATH`，指定可信的可执行文件。后两个工具默认优先从 tshark 所在目录查找。

- **版本与字段**：推荐 Wireshark 4.2/4.4。3.x 进入兼容模式。实际用 `tshark -G fields` 核对字段；缺少帧序、时间、长度或协议栈字段时中止。其他缺项列在探测结果中。字段缺失时，相关规则没有告警不能证明该问题不存在。
- **快速核对**：用 [capinfos](https://www.wireshark.org/docs/man-pages/capinfos.html) 的表格模式读取包数。预检失败或报告帧数不符会中止分析。未安装 capinfos 时会告警；此时可不分片或按时间分片，无法按大小估算。
- **分片**：[editcap](https://www.wireshark.org/docs/man-pages/editcap.html) 按时间或帧数切分。指定正秒数优先按时间切，大小目标按平均每帧占用估算，单位 MiB，不能保证每片字节数相等。两项设为 0 就使用原文件。每个文件在任务内使用独立临时目录，只有成功且显式选择保留分片时才留下副本。原文件不会被改写。
- **单遍提取**：每片调用一次 [tshark](https://www.wireshark.org/docs/man-pages/tshark.html) 的 `-T fields`，关闭名称解析、HTTP 正文重组与解压。字段用制表符分隔，带引号的字段可跨行，同字段多值用逗号分隔。分片局部帧号累加为原文件帧号，流编号仍属于当前分片。tshark 在分片边界重新建立状态；若需核对跨片握手、TCP 序号、重组或会话解密，关闭分片再查。

如果预检、分片或提取失败，先查看退出码后的 `stderr` 摘要。程序最多附加 2 KiB 的尾部提示，遮蔽常见密钥和本地路径；成功时忽略这些输出。转发错误前仍应核对是否含自定义脚本打印的敏感内容。

## 用已授权的密钥分析本地抓包

分析阶段只传递下列明确选项。参数不会写入分析日志；命令行中的密钥仍可能被本机进程查看工具或命令历史记录。共享机器优先选择受权限保护的 Wireshark profile。

| 输入 | 传递方式与限制 |
| --- | --- |
| WPA PSK / PMK | 64 或 96 位十六进制字符串，可加 `wpa-psk:` 前缀。WPA3-Personal 需要对应会话的 PMK，单有密码不足以解密。 |
| WPA/WPA2-Personal 口令 | `wpa-pwd:口令:SSID`；口令 8–63 字节，SSID 1–32 字节。值内的冒号写成 `%3A`、百分号写成 `%25`。详见 [Wireshark WLAN 密钥说明](https://www.wireshark.org/docs/wsug_html_chunked/Ch80211Keys.html)。 |
| TLS / QUIC | 提供本机现有的 SSLKEYLOGFILE 路径，传给 `tls.keylog_file`。 |
| Wireshark profile | 用已有的配置名，不接受路径。 |
| Lua dissector | 仅使用可信的本地 `.lua` 文件。该脚本由 tshark 以调用者权限执行；不要加载随未知抓包附带的脚本。 |

运行 `go test -bench=Decode -benchmem ./internal/capture` 可在无 Wireshark 的机器上验证命令边界、分片回收及字段解析。基准以 10,000 行合成 TSV 为一批，仅度量解析，不代表真实协议解码或 SQLite 端到端吞吐。
