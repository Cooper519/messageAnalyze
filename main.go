// PacketLab 只分析离线文件。CLI、工作台和独立报告使用同一套提取与索引。
package main

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"packetlab/internal/analysis"
	"packetlab/internal/assistant"
	"packetlab/internal/gate"
	"packetlab/internal/model"
	"packetlab/internal/render"
	"packetlab/internal/server"
	"packetlab/internal/task"
)

//go:embed web/dist/index.html
var page []byte

const usage = `PacketLab · 离线抓包分析

  packetlab                             启动本地工作台
  packetlab analyze [选项] 文件...      输出 JSON、Markdown 和独立 HTML
  packetlab check [选项] report.json    CI 门禁（0 通过，1 未通过，2 运行错误）
  packetlab diff [--json] 基线 当前     比较两份报告
  packetlab ask 任务ID [问题]           查询本机任务，省略问题进入交互
  packetlab serve [--no-browser]        显式启动服务
  packetlab doctor                      检查 Wireshark 工具与字段
`

func main() {
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}
func run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		args = []string{"serve"}
	}
	if args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
		fmt.Print(usage)
		return 0
	}
	if strings.HasPrefix(args[0], "-") {
		args = append([]string{"serve"}, args...)
	}
	cmd, args := args[0], args[1:]
	switch cmd {
	case "check", "diff":
		return gate.Run(cmd, args, os.Stdout, os.Stderr)
	case "doctor":
		if len(args) > 0 {
			fmt.Fprint(os.Stderr, usage)
			return 2
		}
		t, err := analysis.Probe(ctx)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if enc.Encode(t) != nil || err != nil {
			return 2
		}
		return 0
	case "serve", "ask", "analyze":
	default:
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	if err := execute(ctx, cmd, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		log.Printf("%v", err)
		return 2
	}
	return 0
}

func execute(ctx context.Context, cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	var a app
	cache := fs.String("cache", os.Getenv("PACKETLAB_CACHE"), "本地任务目录")
	fs.StringVar(&a.ai.Model, "model", os.Getenv("PACKETLAB_MODEL"), "OpenAI 兼容模型名")
	fs.StringVar(&a.ai.BaseURL, "base-url", os.Getenv("PACKETLAB_BASE_URL"), "含 /v1 的服务地址")
	fs.BoolVar(&a.ai.Restore, "restore", false, "在本地还原摘要中的占位符")
	fs.BoolVar(&a.ai.NoRedact, "no-redact", false, "明确允许将未脱敏内容发给配置的模型")
	a.ai.APIKey = os.Getenv("PACKETLAB_API_KEY")
	var noBrowser, keep, summary bool
	var addr, out, rules, roles, offsets string
	var o analysis.Options
	switch cmd {
	case "serve":
		fs.BoolVar(&noBrowser, "no-browser", false, "不打开浏览器并常驻")
		fs.BoolVar(&keep, "keep-alive", false, "关闭页面后保持运行")
		fs.StringVar(&addr, "listen", "127.0.0.1:0", "本地监听地址，默认自动选端口")
	case "analyze":
		fs.StringVar(&out, "out", "output", "三份报告的输出目录")
		fs.StringVar(&o.Profile, "profile", "balanced", "eco | balanced | fast")
		fs.StringVar(&o.Lang, "lang", "zh", "zh | en")
		fs.StringVar(&rules, "rules", "default", "场景名或 YAML/JSON 文件")
		fs.StringVar(&roles, "roles", "", "按输入顺序用逗号分隔采集角色")
		fs.StringVar(&offsets, "offsets", "", "按输入顺序用逗号分隔校正量（毫秒），空项自动估计")
		fs.BoolVar(&summary, "summary", false, "使用配置的模型生成摘要")
		fs.IntVar(&o.Capture.ChunkMB, "chunk-mb", 512, "分片目标 MiB，0 禁用")
		fs.IntVar(&o.Capture.ChunkSeconds, "chunk-seconds", 0, "优先按秒分片")
		fs.BoolVar(&o.Capture.KeepChunks, "keep-chunks", false, "保留生成的分片")
		fs.StringVar(&o.Capture.Profile, "wireshark-profile", "", "本地 Wireshark 配置名")
		// flag 会在帮助及参数错误时打印默认值；注册后再读取环境，不能回显密钥。
		fs.StringVar(&o.Capture.KeyLog, "keylog", "", "TLS/QUIC 密钥日志路径")
		fs.StringVar(&o.Capture.WPA, "wpa", "", "WPA 密钥，推荐用 PACKETLAB_WPA")
		o.Capture.KeyLog = os.Getenv("SSLKEYLOGFILE")
		o.Capture.WPA = os.Getenv("PACKETLAB_WPA")
		fs.StringVar(&o.Capture.Lua, "lua", "", "本地受信任的 Lua dissector")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cache == "" {
		path, err := os.UserCacheDir()
		if err != nil {
			return err
		}
		*cache = filepath.Join(path, "PacketLab", "tasks")
	}
	a.cache = task.New(*cache)
	switch cmd {
	case "serve":
		if fs.NArg() != 0 {
			return errors.New("serve 不接收文件参数")
		}
		return a.serve(ctx, addr, noBrowser, keep)
	case "ask":
		if fs.NArg() == 0 {
			return errors.New("ask 需要本机任务 ID")
		}
		t, err := a.cache.Load(fs.Arg(0))
		if err != nil {
			return err
		}
		a.tools, _ = analysis.Probe(ctx)
		return chat(ctx, a.session(t), fs.Args()[1:])
	}
	if fs.NArg() == 0 {
		return errors.New("analyze 需要 .pcap 或 .pcapng 文件")
	}
	var err error
	if o.Rules, err = gate.Load(rules); err != nil {
		return err
	}
	if a.tools, err = analysis.Probe(ctx); err != nil {
		return err
	}
	t, err := a.process(ctx, fs.Args(), nil, strings.Split(roles, ","), strings.Split(offsets, ","), o, summary)
	if err != nil {
		return err
	}
	if err = render.Write(out, page, t.Report, t.Summary); err != nil {
		return err
	}
	fmt.Printf("任务 %s\n%s\n", t.ID, filepath.Join(out, "report.html"))
	if o.Capture.KeepChunks {
		fmt.Println(t.Dir)
	}
	return nil
}

func chat(ctx context.Context, s *assistant.Session, args []string) error {
	if len(args) > 0 {
		text, err := s.Ask(ctx, strings.Join(args, " "))
		if err == nil {
			fmt.Println(text)
		}
		return err
	}
	fmt.Println("输入问题、/stats 或 /frame 1 1，输入 /quit 退出。")
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		if sc.Text() == "/quit" {
			break
		}
		answer, err := s.Ask(ctx, sc.Text())
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
		} else {
			fmt.Println(answer)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return sc.Err()
}

func (a *app) serve(ctx context.Context, addr string, noBrowser, keep bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host != "127.0.0.1" && host != "localhost" && host != "::1" && !(host == "0.0.0.0" && os.Getenv("PACKETLAB_CONTAINER") == "1" && noBrowser) {
		return errors.New("请使用 127.0.0.1 或 localhost")
	}
	a.tools, a.probeErr = analysis.Probe(ctx)
	if a.probeErr != nil {
		log.Printf("%v", a.probeErr)
	}
	defer a.clearUploads()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	url := "http://" + ln.Addr().String() + "/"
	log.Printf("工作台 %s", url)
	if !noBrowser {
		var open *exec.Cmd
		switch runtime.GOOS {
		case "windows":
			open = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", url)
		case "darwin":
			open = exec.Command("open", url)
		default:
			open = exec.Command("xdg-open", url)
		}
		go func() {
			if err := open.Run(); err != nil {
				log.Printf("请在浏览器中打开 %s：%v", url, err)
			}
		}()
	}
	return server.Serve(ctx, ln, page, a, keep || noBrowser)
}

func parseOffsets(values []string) (map[int]float64, error) {
	out := map[int]float64{}
	for i, v := range values {
		if v == "" || v == "auto" {
			continue
		}
		n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || math.Abs(n) > 1e14 {
			return nil, fmt.Errorf("第 %d 项时间偏移无效", i+1)
		}
		out[i+1] = n
	}
	return out, nil
}

// process 是 CLI 与浏览器的共同入口。真实路径留在任务清单，对外报告只有显示名。
func (a *app) process(ctx context.Context, paths, names, roles, offsets []string, o analysis.Options, summary bool) (*task.Task, error) {
	if len(paths) < 1 || len(paths) > 64 || len(roles) > len(paths) || len(offsets) > len(paths) {
		return nil, errors.New("抓包数量或角色与偏移数量不匹配")
	}
	var err error
	if o.Manual, err = parseOffsets(offsets); err != nil {
		return nil, err
	}
	t, err := a.cache.Begin()
	if err != nil {
		return nil, err
	}
	published := false
	defer func() {
		if !published {
			os.RemoveAll(t.Dir)
		}
	}()
	var sources []model.Source
	for i, path := range paths {
		if !task.IsCapture(path) {
			return nil, errors.New("仅接收 .pcap 和 .pcapng")
		}
		file, err := task.SourceFile(path)
		if err != nil {
			return nil, err
		}
		t.Files[i+1] = file
		src := model.Source{ID: i + 1, Name: filepath.Base(path), Size: file.Size}
		if i < len(names) {
			src.Name = names[i]
		}
		if i < len(roles) {
			src.Role = strings.TrimSpace(roles[i])
		}
		if len(src.Role) > 80 || strings.ContainsAny(src.Role, "\n\r") {
			return nil, errors.New("采集角色无效")
		}
		sources = append(sources, src)
	}
	t.Name = sources[0].Name
	t.Uploaded = len(names) > 0
	if len(sources) > 1 {
		t.Name += fmt.Sprintf(" +%d", len(sources)-1)
	}
	if err = analysis.Run(ctx, a.tools, t, sources, o); err != nil {
		return nil, err
	}
	if len(t.Paths()) != len(t.Files) {
		return nil, errors.New("分析期间源文件发生变化，请用稳定的离线副本重新分析")
	}
	for _, msg := range t.Report.Warnings {
		log.Print(msg)
	}
	if summary {
		t.Summary, err = a.session(t).Summary(ctx)
		if err != nil {
			log.Printf("摘要未生成，保留离线结果：%v", err)
			t.Summary = "AI 摘要未生成，请检查模型配置和连接。"
			if o.Lang == "en" {
				t.Summary = "AI summary unavailable. Check model settings and connection."
			}
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err = a.cache.Publish(t); err != nil {
		return nil, err
	}
	published = true
	log.Printf("任务 %s 已保存：%.0f 帧，%d 组共现", t.ID, t.Report.Metrics["packets"], len(t.Report.Links))
	return t, nil
}
