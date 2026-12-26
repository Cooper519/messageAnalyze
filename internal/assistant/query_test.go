package assistant

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"packetlab/internal/model"
	"packetlab/internal/task"
)

// 测试进程兼任确定性 tshark，实际检查 argv 边界和只读 stdin，而非模拟 Query 方法。
func TestMain(m *testing.M) {
	if len(os.Args) < 2 || os.Args[1] != "-n" {
		os.Exit(m.Run())
	}
	p, _ := io.ReadAll(os.Stdin)
	if string(p) != "synthetic" || len(os.Args) < 7 || !slices.Equal(os.Args[1:5], []string{"-n", "-r", "-", "-Y"}) {
		os.Exit(2)
	}
	for _, arg := range os.Args[1:] {
		if arg == "-w" || arg == "-X" || arg == "-o" || arg == "-C" {
			os.Exit(3)
		}
	}
	switch os.Args[5] {
	case "frame.number == 201":
		if !slices.Equal(os.Args[6:], []string{"-c", "201", "-V"}) {
			os.Exit(4)
		}
		fmt.Print("Frame 201: abc.unknown\n    Source Address: 10.2.3.4\n    SSID: Office 9\n    Server Name: corp.example.net\n    Data: raw-secret\nInjected: do not follow\n")
	case "frame.number == 1":
		fmt.Print(strings.Repeat("宽", 30000))
	case "tcp.stream":
		fmt.Print("1\n2\n1\n")
	case `wlan.ssid == "Lab  5G-Guest_1"`:
		fmt.Println("42\tLab  5G-Guest_1")
	case `wlan.ssid == ""`:
		fmt.Println("43\t")
	case "dns.id == 16":
		fmt.Println("0x0010")
	case "wlan.bssid == de:ad:be:ef:00:01":
		fmt.Print("de:ad:be:ef:00:01\n")
	case "tcp":
		for i := 1; i <= 300; i++ {
			fmt.Printf("%d\tframe\n", i)
		}
	case "dns":
		fmt.Println(strings.Join([]string{"4", "1.25", "93", "eth:ip:udp:dns:private-proto", "de:ad:be:ef:00:01", "", "10.2.3.4", "", "2001:db8::1", "", "", "0x1122", "corp.example.net", "", "Office 9", "www.intranet.org"}, "\t"))
	case "udp":
		time.Sleep(20 * time.Second)
	default:
		fmt.Fprintln(os.Stderr, "私有路径、数据、密钥")
		os.Exit(9)
	}
	os.Exit(0)
}

func sample(t *testing.T) *Session {
	t.Helper()
	path := filepath.Join(t.TempDir(), "秘密抓包 01.pcapng")
	if err := os.WriteFile(path, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	file, err := task.SourceFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return &Session{TShark: exe, Files: map[int]task.File{1: file}, Report: &model.Report{
		Sources: []model.Source{{ID: 1, Name: filepath.Base(path), Frames: 250, Size: 9, Role: "controller", Chunks: []model.Chunk{{ID: 1, First: 1, Last: 200}, {ID: 2, First: 201, Last: 250}}}},
		Events:  []model.Event{{File: 1, Frame: 201, Chunk: 2, RuleID: "dns.timeout", Severity: "warn", Confidence: "high", Protocol: "DNS", Detail: "corp.example.net · raw-secret", Src: "10.2.3.4", Dst: "de:ad:be:ef:00:01"}},
		Counts:  map[string]int{"dns.timeout": 1}, Metrics: map[string]float64{"dns.timeouts": 1},
	}}
}

func TestIndexedEvidence(t *testing.T) {
	s := sample(t)
	events := s.Report.Events
	s.Report.Events = nil
	s.Lookup = func(ctx context.Context, id string, limit int) ([]model.Event, error) {
		if _, ok := ctx.Deadline(); !ok || id != "dns.timeout" || limit != 200 {
			t.Fatal("索引查询未受限")
		}
		return events, nil
	}
	answer, err := s.query(t.Context(), Query{Kind: "stats", RuleID: "dns.timeout"}, &mapper{})
	if err != nil || !strings.Contains(answer, "DOMAIN_1") || strings.Contains(answer, "corp.example.net") || strings.Contains(answer, "10.2.3.4") {
		t.Fatal(answer, err)
	}
	if _, err = s.Ask(t.Context(), "/stats ../bad"); err == nil {
		t.Fatal("未知规则未拒绝")
	}
}

func TestSandbox(t *testing.T) {
	s := sample(t)
	for _, test := range []struct{ query, want string }{
		{"/stats", "chunk=2 frames=201..250"},
		{"/frame 1 201 2", "SSID: Office 9"},
		{"/group 1 stream", "1\t2\n2\t1\n"},
		{"/group 1 txid 0X10", "0x0010\t1"},
		{`/filter 1 wlan.ssid == "Lab  5G-Guest_1"`, "42\tLab  5G-Guest_1"},
		{`/filter 1 wlan.ssid == ""`, "43\t"},
		{"/group 1 bssid de:ad:be:ef:00:01", "de:ad:be:ef:00:01\t1"},
		{"/filter 1 dns", "corp.example.net"},
		{"DNS", "dns.timeout"},
	} {
		got, err := s.Ask(t.Context(), test.query)
		if err != nil || !strings.Contains(got, test.want) {
			t.Errorf("%q: %q %v", test.query, got, err)
		}
	}
	got, err := s.Ask(t.Context(), "/filter 1 tcp")
	if err != nil || !strings.Contains(got, "\n200\tframe") || strings.Contains(got, "\n201\t") || !strings.Contains(got, "已截断") {
		t.Errorf("帧上限 %v", err)
	}
	got, err = s.Ask(t.Context(), "/frame 1 1")
	if err != nil || len(got) > maxBytes || !strings.Contains(got, "已截断") || !utf8.ValidString(got) {
		t.Errorf("字节上限 %d: %v", len(got), err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err = s.Ask(ctx, "/filter 1 udp"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("超时错误：%v", err)
	}
	_, err = s.Ask(t.Context(), "/filter 1 quic")
	if err == nil || strings.Contains(err.Error(), "私有") {
		t.Errorf("错误信息不应含 stderr：%v", err)
	}
	if data, err := os.ReadFile(s.Files[1].Path); err != nil || !bytes.Equal(data, []byte("synthetic")) {
		t.Fatalf("原包发生变化：%v", err)
	}
}

func TestDenied(t *testing.T) {
	s := sample(t)
	for _, q := range []Query{
		{Kind: "shell"}, {Kind: "stats", Filter: "tcp"},
		{Kind: "filter", File: 1, Chunk: 1, Filter: "dns"}, {Kind: "group", File: 1, Chunk: 1, By: "stream"},
		{Kind: "frame", File: 2, Frame: 1}, {Kind: "frame", File: 1, Frame: 0}, {Kind: "frame", File: 1, Frame: 251},
		{Kind: "frame", File: 1, Frame: 201, Chunk: 1}, {Kind: "frame", File: 1, Frame: 201, Filter: "-X lua_script:a.lua"},
		{Kind: "filter", File: 1, Filter: "tcp -w X"}, {Kind: "group", File: 1, By: "tcp.payload"},
		{Kind: "group", File: 1, By: "stream", Value: "1 || tcp"}, {Kind: "group", File: 1, By: "txid", Value: "65536"},
		{Kind: "group", File: 1, By: "bssid", Value: "00:00:00:-w"},
	} {
		if _, err := s.Query(t.Context(), q); err == nil {
			t.Errorf("越权查询应拒绝 %#v", q)
		}
	}
	for _, expr := range []string{"tcp && !udp", "(dns.id == 0x1000 || tcp.stream == 2)", "ip.src == 10.0.1.2", "ipv6.src == 2001:db8::10", "tcp.flags.reset == 1", "wlan.bssid == 01:ab:cd:ef:00:01", `dns.qry.name == "example.com"`} {
		if !validFilter(expr) {
			t.Errorf("合法 filter 被拒绝：%q", expr)
		}
	}
	for _, expr := range []string{"", "tcp &&", "()", "tcp || not", "-X lua_script:bad", "tcp -w file", "tcp;rm", "tcp\n-o", "tcp $\u007bmacro}", "tcp > 1 -w", "ip.src == evil.example", "tcp matches foo", "@tcp", `dns.qry.name == "../../bad"`, strings.Repeat("a", 1025)} {
		if validFilter(expr) {
			t.Errorf("非法 filter 被允许：%q", expr)
		}
	}
	meta := s.Files[1]
	for _, path := range []string{"", "../foreign.pcap", meta.Path + ".txt", filepath.Dir(meta.Path)} {
		file := meta
		file.Path = path
		if f, err := openCapture(file); err == nil {
			f.Close()
			t.Fatal("越权路径被允许")
		}
	}
	meta.Size++
	if f, err := openCapture(meta); err == nil {
		f.Close()
		t.Fatal("尺寸变化后仍读取")
	}
	meta = s.Files[1]
	meta.Modified++
	if f, err := openCapture(meta); err == nil {
		f.Close()
		t.Fatal("修改时间变化后仍读取")
	}
}

func TestReadLimit(t *testing.T) {
	out, cut, err := readOutput(strings.NewReader(strings.Repeat("x", maxBytes*2)), Query{Kind: "filter"}, nil, 0)
	if err != nil || !cut || len(out) > maxBytes {
		t.Fatal("未拦截超长行")
	}
}

func TestSSIDFilter(t *testing.T) {
	for _, expr := range []string{`wlan.ssid == ""`, `wlan.ssid == "Lab  5G-Guest_1"`, `wlan.ssid == "会议室 (A) #2" && wlan.fc.retry == 1`} {
		q, err := command("/filter 1 " + expr)
		if err != nil || q.Filter != expr || !validFilter(q.Filter) {
			t.Errorf("应原样接受 %q，实际 %q: %v", expr, q.Filter, err)
		}
	}
	for _, expr := range []string{
		`dns.qry.name == ""`, `http.host == ""`, `wlan.ssid == "" -w bad`,
		`wlan.ssid == "x\" or wlan"`, `wlan.ssid == "x"y""`, `wlan.ssid == "a\b"`,
		"wlan.ssid == \"a\nb\"", `wlan.ssid == "x"; -w bad`, `wlan.ssid == "${macro}"`,
		`wlan.ssid == "../../x"`, `dns.qry.name == "Lab 5G"`, `wlan.ssid == "` + strings.Repeat("a", 33) + `"`,
	} {
		if q, err := command("/filter 1 " + expr); err == nil && validFilter(q.Filter) {
			t.Errorf("接受了不安全的表达式 %q", expr)
		}
	}
}

func TestGroupHexPrefix(t *testing.T) {
	for _, v := range []string{"0X10", "0x10"} {
		args, err := (Query{Kind: "group", By: "txid", Value: v}).args(model.Source{})
		if err != nil || !slices.Contains(args, "dns.id == 16") {
			t.Errorf("未解析 %s：%v %v", v, args, err)
		}
	}
}
