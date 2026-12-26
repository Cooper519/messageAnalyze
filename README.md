# PacketLab · 离线抓包分析

PacketLab 将多个采集点的 `.pcap`、`.pcapng` 对齐到同一条时间线，方便对照无线断连、TCP 重传和 DNS 超时。可在本地工作台查看证据，也可用命令行生成离线报告并在 CI 中检查回归。

从仓库下载后，先[从源码构建](#从源码构建)。在 Windows 上双击 `bin/packetlab.exe`，把 Wireshark 或 tcpdump 保存的抓包拖进工作台。

没有抓包或 Wireshark？可以[生成合成样本报告](docs/mock.md)，在时间轴上选中 **41–45 秒**，查看 AP 第 176 帧的 Deauth 和 LAN 的 TCP 重传。时间接近并不能证明前者导致了后者。

## 第一次使用

- 阅读已生成的 HTML 或在工作台打开已有 `report.json`，无需安装 Wireshark 或配置模型。
- 分析新文件、查询原帧需要本机的 **tshark**。建议安装 Wireshark 4.2/4.4，勾选 TShark，并保留 capinfos 和 editcap。Windows 常规安装目录会自动探测，也可以设置 `TSHARK_PATH`。打开 PowerShell，在项目根目录运行：

```powershell
.\bin\packetlab.exe doctor
.\bin\packetlab.exe
```

`doctor` 输出工具路径、版本、可用字段和缺项。3.x 会警告并仅使用可用字段；缺关键帧字段直接停止。没有 Wireshark 的开发环境可用[独立 mock 和合成样本](docs/mock.md)复现完整流程。正常程序不会自动切换到 mock。

工作台默认仅监听回环地址，自动选择端口并打开浏览器。页面每 15 秒发一次心跳，回到前台时立即补发。服务空闲且距最后一次心跳已满 105 秒时自动退出；若有任务在运行，从任务结束后重新计时。点右上角「本地服务」可查看 Go 堆用量、保持常驻或退出。需要无头运行时：

```powershell
.\bin\packetlab.exe serve --no-browser --listen 127.0.0.1:8787
```

`--keep-alive` 会打开浏览器并常驻；`--no-browser` 不打开浏览器，也会常驻。两者都可以直接放在程序名后面。手动常驻时可用「退出服务」结束进程。

## 一次分析，三份报告

以下用 `packetlab` 表示应用程序路径，选项放在文件名前。命令行适合大文件：直接读取原文件，不先复制一份到上传目录。

```sh
packetlab analyze --out run trace.pcapng
packetlab analyze --out roam --roles lan,ap --profile balanced lan.pcap ap.pcapng
```

打开 `roam/report.html`，在「文件与指标」核对采集点和时钟，再从「事件时间线」选中异常，复制 display filter 到**对应原文件**的 Wireshark。若你已知 AP 快 120 ms，可以加 `--offsets "auto,-120"` 指定校正量。首份文件默认为参照；自动估算会标注锚点数与置信度。没有可靠锚点时保留各自原时间，跳过跨文件关联。

| 文件 | 用途 |
| --- | --- |
| `report.json` | schema 1.0 的事实快照。含原始时间、对齐时间、统计、规则命中、时间线摘录和共现证据，不含模型输出。 |
| `report.md` | 直接贴进 Issue、PR 或 Obsidian，含关键帧、时间、过滤器和可选摘要。 |
| `report.html` | 内嵌 React、样式、字体和报告数据，可离线分享。查看全量事件、回查原包和追问需回到工作台。 |

默认写入 `output`。再次指定相同目录会替换三份同名报告，请给黄金基线单独留一个目录。加 `--lang en` 输出英文报告。**默认脱敏仅作用于发给模型的内容**，本地报告包含实际地址、域名和帧证据，分享前请检查。

### 看指标时先核对采集点

- [全协议基线与校时](docs/baseline.md)：层次、协议栈、Top 会话与端点、吞吐、包长间隔、突刺、Expert Info。多个位置观察到同一帧时分别计数。
- [DNS 与 TCP](docs/transport.md)：DNS 时延分位数、超时、错误码、回退与解析变化，TCP 握手、重传、窗口与断流。
- [802.11 与 EasyMesh](docs/wireless.md)：认证、握手、漫游、射频质量，1905 拓扑、引导、回程和厂商 TLV。
- 专项计数跨文件求和，比例、分位数、时延及专项吞吐取各文件最大值，避免一个采集点的异常被平均掉。它们不是把多份抓包去重、拼成一条流后重算的值。比率使用 0–1，带 `_pct` 的值使用 0–100。

跨层默认观察 2 秒内的事件，可用 `thresholds.cross.window_ms` 调整，在 YAML 中写作 `thresholds: {cross.window_ms: 2000}`。对每个事件，从每类最近 64 条候选里优先找共享 IP/MAC 的证据。Expert Error/Warn 需共享标识。全程扫描后，优先保留高置信标识关联，其次是受低置信校时影响的中置信标识关联，最后是低置信时间共现。最多展示 120 组，按共现时刻排序。报告另摘录最多 200 条事件，优先展示严重事件；工作台从 SQLite 分页读取完整事件索引。部分高频规则只发出代表性事件，统计口径见上方说明。

### 大包与缓存

| 选项 | 作用 |
| --- | --- |
| `--profile eco` | 只用一个分析工作线程，解析子进程降优先级；不限制 Web 服务的 Go 调度。 |
| `--profile balanced` | 默认，每次最多并行 `min(4, max(1, CPU/2))` 个文件；同一文件的分片按顺序处理。 |
| `--profile fast` | 最多按 CPU 核数并行，适合专用测试机。 |
| `--chunk-mb 512` | 默认超过 512 MiB 时按平均帧长估算分片；设为 0 关闭大小分片。 |
| `--chunk-seconds 60` | 按时间分片，优先于大小目标。 |
| `--keep-chunks` | 在任务目录保留分片，指定分片时可直接回查，需自行管理保留的副本。默认分析完即清理。 |

三种档位均只跨文件并行，单文件按分片保序，每片只开一条 `tshark -T fields` 管道。分片边界会重置 tshark 的会话状态。怀疑跨片重组、握手、解密或序号分析失真时，去掉时间分片并用 `--chunk-mb 0` 复查。授权解密、Wireshark 配置与可信 Lua 仅在 CLI 分析阶段提供，见[工具与分片](docs/capture.md)：`--wpa` 或 `PACKETLAB_WPA`、`--keylog` 或 `SSLKEYLOGFILE`、`--wireshark-profile`、`--lua`。

默认任务目录是系统用户缓存下的 `PacketLab/tasks`，可通过 `--cache` 或 `PACKETLAB_CACHE` 指定。使用同一个目录，CLI 任务也会出现在工作台「最近任务」。每次成功分析后按最近访问时间回收超过 30 天、最近 20 项或 2 GiB 预算的缓存；单个新任务已超预算时保留并提示。不会清理用户指定的报告目录或原始文件。空闲时无周期扫描。

- CLI 在本机任务清单中记录原文件和显式保留分片的路径、大小及修改时间，回查时核对这些信息。原文件移动后仍可阅读报告。
- 浏览器上传每次最多 64 个文件、请求总量 64 GiB。浏览器不提供原路径，服务用系统临时目录中的上传副本回查，计入缓存预算；任务被淘汰或服务正常退出后回收。重启后旧报告可读，查看原帧需重新导入。大文件上传和分片都需要临时磁盘空间。

## 接入 CI

```sh
packetlab analyze --rules tcp --out run test.pcap
packetlab diff gold/report.json run/report.json
packetlab check --rules tcp --baseline gold/report.json --junit run/ci.xml run/report.json
```

`diff` 显示差异，`check` 才决定门禁：**0 通过、1 断言失败、2 输入或运行错误**。标准输出是精简 Markdown，日志写到标准错误。JUnit 只新建 XML。用 `--rules default|dns|tcp|wifi|mesh` 选择内置场景，或传 YAML/JSON 文件；[门禁指南](docs/ci.md)列出了所有默认上限与缺测处理。

工作台的「规则与 AI 摘要」提供相同的五种内置规则集。上传自定义规则文件时以文件为准。内置场景的上限用于 `check`，工作台分析不执行 CI 门禁。

## 离线查询与模型追问

复制分析结束时打印的任务 ID，替换下面的 `TASK_ID`。不带问题进入交互，输入 `/quit` 退出。

```sh
packetlab ask TASK_ID /stats
packetlab ask TASK_ID "/stats wifi.deauth"
packetlab ask TASK_ID "/filter 1 tcp.flags.reset == 1"
packetlab ask TASK_ID "/frame 2 176"
packetlab ask TASK_ID
```

不配置模型也能检索本地报告、查帧和分组。工具仅能读取任务授权文件，每次最多 200 个匹配帧、64 KiB、15 秒；每轮最多 8 次。字段树回查不会执行分析阶段的自定义 Lua。详见[工具语法及隐私边界](docs/assistant.md)。

要使用本地 Ollama、vLLM 或云端兼容接口，设置 `PACKETLAB_BASE_URL`（例如 `http://127.0.0.1:11434/v1`）、`PACKETLAB_MODEL` 和服务要求的 `PACKETLAB_API_KEY`。只有 `analyze --summary`、工作台勾选摘要或提交自然语言问题时才请求模型。默认使用会话内可逆占位符；`--restore` 在本地还原回复，`--no-redact` 明确关闭发送前脱敏。回复不参与门禁。

## 从源码构建

需要 Go 1.25+ 和 Node.js 22.12+（本次使用 Go 1.27.1、Node.js 24）。先构建前端，Go 编译时内嵌 `web/dist/index.html`。运行成品不需要 Node.js。

```sh
npm --prefix web ci
npm --prefix web run typecheck
npm --prefix web run build
go vet ./...
go test ./...
go test -race ./...
go build -trimpath -ldflags="-s -w" -o bin/packetlab.exe .
```

跨平台构建（Bash）。发布版用 `-ldflags="-s -w"` 去掉符号表和调试信息；需要调试时省略该参数。

```sh
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/packetlab.exe .
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/packetlab-linux-amd64 .
```

运行 `-race` 需启用 CGO 并准备平台支持的 C 编译器。常规构建使用纯 Go SQLite，不依赖该编译器。

### Docker

```sh
docker build -t packetlab .
docker run --rm -p 127.0.0.1:8787:8787 packetlab
```

打开 [本地工作台](http://127.0.0.1:8787/)。容器内以普通用户运行，无需抓包特权。只把端口发布到本机。容器删除前先下载报告。

## 许可证

本项目采用 [MITNC-1.0（MIT + NO CLAUDE）](LICENSE)，属于源码可用许可。第 2 条明确排除 Anthropic, PBC 及其关联方等主体。第三方依赖和[内嵌字体](web/OFL.txt)保留各自的许可。
