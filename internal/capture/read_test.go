package capture

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"packetlab/internal/model"
)

// 子进程按实参模拟三个命令，完整经过 exec/管道/退出码，而非直接调用解析回调。
func TestMain(m *testing.M) {
	if dir := os.Getenv("PACKETLAB_CAPTURE_TEST"); dir != "" {
		os.Exit(mockTool(dir, os.Args[1:]))
	}
	os.Exit(m.Run())
}

func mockTool(dir string, a []string) int {
	log, err := os.OpenFile(filepath.Join(dir, "calls"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return 1
	}
	defer log.Close()
	fmt.Fprintln(log, strings.Join(a, " "))
	if os.Getenv("PACKETLAB_FAIL_STAGE") == a[0] {
		fmt.Fprintf(os.Stderr, "首行\nwpa-pwd:%s不完整的口令:网络名\n", strings.Repeat("x", 8192))
		fmt.Fprintln(os.Stderr, `uat:80211_keys:"wpa-pwd","uat私密口令:ssid"`)
		fmt.Fprintln(os.Stderr, `wpa-pwd:假口令:测试网络 wpa-psk:不可见`)
		fmt.Fprintln(os.Stderr, `wpa-psk:独立测试密钥`)
		fmt.Fprintln(os.Stderr, strings.Repeat("12AB", 16))
		fmt.Fprintln(os.Stderr, `C:\Users\私有目录\a b\原始.pcap: permission denied`)
		fmt.Fprintln(os.Stderr, `file "/home/个人目录/原始.pcap" is invalid`)
		fmt.Fprintln(os.Stderr, `TCP/UDP decoder: I/O error parsing http/2 header in 'C:\私有目录\a b.pcap'`)
		fmt.Fprintln(os.Stderr, `read /home/个人目录/a b.pcap: unexpected EOF`)
		fmt.Fprintln(os.Stderr, `/tmp/error.pcap wpa-pwd:同行口令:SSID`)
		if a[0] == "-n" {
			fmt.Fprintln(os.Stderr, "invalid key: SecretWord")
		}
		fmt.Fprintln(os.Stderr, "Invalid preference: tcp.bad_field")
		return 7
	}
	fmt.Fprintln(os.Stderr, "成功进程的静默警告")
	switch a[0] {
	case "--version":
		fmt.Println("Wireshark 3.6.4")
	case "-G":
		for _, f := range Fields {
			if f != os.Getenv("PACKETLAB_SKIP_FIELD") {
				fmt.Printf("F\tname\t%s\tFT_STRING\n", f)
			}
		}
	case "-T":
		fmt.Println(a[len(a)-1] + "\t4")
	case "-c", "-i":
		for _, i := range []int{1, 0} {
			path := strings.TrimSuffix(a[3], ".pcapng") + fmt.Sprintf("_%05d_20260601000000.pcapng", i)
			if err := os.WriteFile(path, []byte{byte(i)}, 0600); err != nil {
				return 1
			}
		}
	case "-n":
		if !slices.Contains(a, "fields") || slices.Contains(a, "json") || slices.Contains(a, "-w") {
			return 1
		}
		var fields []string
		for i, v := range a {
			if v == "-e" {
				fields = append(fields, a[i+1])
			}
		}
		count, offset := 4, 0
		if file := filepath.Base(a[len(a)-1]); strings.HasPrefix(file, "part_") {
			count = 2
			if strings.HasPrefix(file, "part_00001_") {
				offset = 2
			}
		}
		w := csv.NewWriter(os.Stdout)
		w.Comma = '\t'
		for i := 1; i <= count; i++ {
			data := map[string]string{
				"frame.number":     strconv.Itoa(i),
				"frame.len":        "64",
				"frame.time_epoch": strconv.Itoa(offset+i) + ".001",
				"frame.protocols":  "eth:ip:udp:dns",
				"ip.src":           "192.0.2.1,192.0.2.2",
				"eth.src":          "aa:bb:cc:dd:ee:ff",
				"ip.dst":           "192.0.2.3",
			}
			if i == 1 {
				data["_ws.expert.message"] = "响应\t超时,\n\"DNS\""
			}
			row := make([]string, len(fields))
			for k, name := range fields {
				row[k] = data[name]
			}
			if w.Write(row) != nil {
				return 1
			}
		}
		w.Flush()
	default:
		return 1
	}
	return 0
}

func mock(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"TSHARK_PATH", "CAPINFOS_PATH", "EDITCAP_PATH"} {
		t.Setenv(name, path)
	}
	t.Setenv("PACKETLAB_CAPTURE_TEST", dir)
	return dir
}

func TestProbeCompatibility(t *testing.T) {
	mock(t)
	tools, err := Probe(context.Background(), []string{"ip.src", "optional.extra"})
	if err != nil || tools.CapinfosVersion == "" || tools.EditcapVersion == "" || len(tools.Fields) != len(Fields) || !slices.Equal(tools.Missing, []string{"optional.extra"}) || !strings.Contains(strings.Join(tools.Warnings, " "), "3.x") {
		t.Fatalf("兼容性结果错误: %+v %v", tools, err)
	}
	t.Setenv("PACKETLAB_SKIP_FIELD", "frame.number")
	if _, err := Probe(context.Background(), nil); err == nil {
		t.Fatal("缺少帧号仍然继续")
	}
	t.Setenv("TSHARK_PATH", filepath.Join(t.TempDir(), "missing"))
	if _, err := Probe(context.Background(), nil); err == nil {
		t.Fatal("忽略显式配置的无效路径")
	}
}

func TestCommandDiagnostics(t *testing.T) {
	dir := mock(t)
	path := filepath.Join(dir, "input.pcap")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	exe := os.Getenv("TSHARK_PATH")
	tools := Tools{TShark: exe, Capinfos: exe, Editcap: exe, Fields: Fields}
	for _, stage := range []string{"--version", "-G", "-T", "-i", "-n"} {
		t.Run(stage, func(t *testing.T) {
			t.Setenv("PACKETLAB_FAIL_STAGE", stage)
			ctx := context.Background()
			var err error
			if stage == "--version" || stage == "-G" {
				_, err = Probe(ctx, nil)
			} else {
				o := Options{WPA: "wpa-pwd:SecretWord:SSID"}
				if stage == "-i" {
					o.ChunkSeconds = 1
				}
				err = tools.Read(ctx, path, dir, 1, o, func(model.Frame) error { return nil })
			}
			if err == nil {
				t.Fatal("未返回进程失败")
			}
			msg := err.Error()
			if len(msg) > 2300 || !strings.Contains(msg, "exit status 7") || !strings.Contains(msg, "Invalid preference: tcp.bad_field") {
				t.Fatalf("缺少失败原因或信息过长：%s", msg)
			}
			if !strings.Contains(msg, "permission denied") || !strings.Contains(msg, "is invalid") {
				t.Errorf("路径遮蔽后应保留诊断原因: %s", msg)
			}
			if !strings.Contains(msg, "TCP/UDP decoder: I/O error parsing http/2 header in [路径]") || !strings.Contains(msg, "read [路径]: unexpected EOF") {
				t.Errorf("应只隐藏文件路径，保留含斜杠的故障提示: %s", msg)
			}
			for _, secret := range []string{"首行", "不完整", "私密", "假口令", "同行口令", "测试密钥", "12AB", "私有目录", "个人目录", "原始.pcap", "SecretWord", "静默警告"} {
				if strings.Contains(msg, secret) {
					t.Fatalf("错误诊断未脱敏：%s", msg)
				}
			}
		})
	}
}

func TestCommandCancelled(t *testing.T) {
	mock(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Probe(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("取消错误被覆盖: %v", err)
	}
}

func TestRead(t *testing.T) {
	for _, tc := range []struct {
		name  string
		o     Options
		split string
		stop  bool
	}{
		{"未分片", Options{KeepChunks: true}, "", false},
		{"按大小", Options{ChunkMB: 1, Eco: true}, "-c 2", false},
		{"按时间", Options{ChunkSeconds: 30, KeepChunks: true}, "-i 30", false},
		{"提前停止", Options{ChunkSeconds: 30, KeepChunks: true}, "-i 30", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := mock(t)
			path := filepath.Join(dir, "-w 源文件.pcapng")
			src := bytes.Repeat([]byte{1}, 2<<20)
			if err := os.WriteFile(path, src, 0600); err != nil {
				t.Fatal(err)
			}
			exe := os.Getenv("TSHARK_PATH")
			tools := Tools{TShark: exe, Capinfos: exe, Editcap: exe, Fields: Fields}
			n := 0
			seen := 0
			tc.o.OnChunk = func(id int, chunkPath string) error {
				seen++
				if seen != id || chunkPath == path || n != (id-1)*2 {
					return errors.New("分片回调顺序错误")
				}
				_, err := os.Stat(chunkPath)
				return err
			}
			stop := errors.New("消费方中断")
			err := tools.Read(context.Background(), path, dir, 7, tc.o, func(f model.Frame) error {
				n++
				chunk := 1
				if tc.split != "" && n > 2 {
					chunk = 2
				}
				if tc.stop {
					return stop
				}
				if f.File != 7 || f.Chunk != chunk || f.Number != n || f.Length != 64 || f.Time != float64(n)+0.001 || f.Src != "192.0.2.1" || f.Dst != "192.0.2.3" || f.Protocol != "dns" {
					return fmt.Errorf("帧信息错误 %+v", f)
				}
				if n == 1 && f.F["_ws.expert.message"] != "响应\t超时,\n\"DNS\"" || n == 2 && f.F["_ws.expert.message"] != "" {
					return errors.New("多行字段损坏或残留")
				}
				return nil
			})
			if tc.stop && !errors.Is(err, stop) || !tc.stop && (err != nil || n != 4) {
				t.Fatalf("帧数 %d, 错误 %v", n, err)
			}
			got, e := os.ReadFile(path)
			if e != nil || !bytes.Equal(got, src) {
				t.Fatal("原文件未保留")
			}
			dirs, _ := filepath.Glob(filepath.Join(dir, "chunks-*"))
			kept := tc.o.KeepChunks && tc.split != ""
			if (len(dirs) > 0) != (kept && !tc.stop) {
				t.Fatal("分片回收状态错误")
			}
			if kept && seen != (n+1)/2 || !kept && seen != 0 {
				t.Fatalf("回调次数错误: %d", seen)
			}
			log, e := os.ReadFile(filepath.Join(dir, "calls"))
			want := 1
			if tc.split != "" && !tc.stop {
				want = 2
			}
			if e != nil || !bytes.HasPrefix(log, []byte("-T -r -c ")) || !bytes.Contains(log, []byte(tc.split)) || bytes.Count(log, []byte("-T fields")) != want {
				t.Fatalf("进程调用异常: %s", log)
			}
		})
	}
}

func TestOnChunkFailure(t *testing.T) {
	dir := mock(t)
	path := filepath.Join(dir, "source.pcap")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	exe := os.Getenv("TSHARK_PATH")
	tools := Tools{TShark: exe, Editcap: exe, Fields: Fields}
	stop := errors.New("无法登记分片")
	o := Options{ChunkSeconds: 1, KeepChunks: true, OnChunk: func(int, string) error { return stop }}
	n := 0
	err := tools.Read(context.Background(), path, dir, 1, o, func(model.Frame) error { n++; return nil })
	dirs, _ := filepath.Glob(filepath.Join(dir, "chunks-*"))
	if !errors.Is(err, stop) || n != 0 || len(dirs) != 0 {
		t.Fatalf("登记失败后未中止或未回收: %v, %d 帧，%d 个目录", err, n, len(dirs))
	}
}

func TestExplicitOptions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "局域网测试.lua")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	o := Options{WPA: strings.Repeat("a", 64), Profile: "Wi-Fi QA", Lua: path, KeyLog: path}
	args, err := o.args(Fields)
	if err != nil || !slices.Contains(args, "lua_script:"+path) || !slices.Contains(args, "tls.keylog_file:"+path) || !slices.Contains(args, "Wi-Fi QA") || !slices.Contains(args, `uat:80211_keys:"wpa-psk","`+o.WPA+`"`) {
		t.Fatal("未正确传递独立参数")
	}
	for _, key := range []string{"wpa-pwd:testing%3A1:ssid", "wpa-psk:" + strings.Repeat("e", 96)} {
		if _, err := wpaRecord(key); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []Options{{WPA: `wpa-pwd:12345678:SSID","x`}, {WPA: "invalid"}, {Profile: "../foo"}, {Profile: "-w"}, {Lua: dir}, {KeyLog: dir}, {ChunkMB: -1}} {
		if _, err := bad.args(nil); err == nil {
			t.Fatal("放行了不合规参数")
		}
	}
}

func TestBrokenRow(t *testing.T) {
	for _, bad := range []string{"1\t10\t64", "1\tNaN\t64\teth", "2\t1\t64\teth", "1\t1\t-1\teth"} {
		_, err := decode(strings.NewReader(bad), Fields[:4], 1, 1, 0, func(model.Frame) error { return nil })
		if err == nil {
			t.Fatalf("未识别损坏字段 %q", bad)
		}
	}
}

func BenchmarkDecode(b *testing.B) {
	const frames = 10000
	var buf strings.Builder
	for i := 1; i <= frames; i++ {
		fmt.Fprintf(&buf, "%d\t1700000000.001\t64\teth:ip:udp:dns%s\n", i, strings.Repeat("\t", len(Fields)-4))
	}
	data := buf.String()
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n, err := decode(strings.NewReader(data), Fields, 1, 1, 0, func(model.Frame) error { return nil })
		if err != nil || n != frames {
			b.Fatalf("帧数 %d: %v", n, err)
		}
	}
	b.ReportMetric(float64(frames*b.N)/b.Elapsed().Seconds(), "帧/秒")
}
