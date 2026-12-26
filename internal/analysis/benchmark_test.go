package analysis

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"packetlab/internal/baseline"
	"packetlab/internal/capture"
	"packetlab/internal/model"
	"packetlab/internal/task"
	"packetlab/internal/transport"
	"packetlab/internal/wireless"
)

// 专门测量从已解码字段到报告的开销。子进程按提取器传入的列顺序逐行产生合成 TCP 流。
const benchFrames = 1_000_000

func TestMain(m *testing.M) {
	if os.Getenv("PACKETLAB_BENCH_FIELDS") == "1" && len(os.Args) > 1 && os.Args[1] == "-n" {
		values := map[string]string{
			"frame.len": "1200", "frame.protocols": "eth:ip:tcp", "ip.src": "192.0.2.10", "ip.dst": "198.51.100.1",
			"tcp.srcport": "42000", "tcp.dstport": "443", "tcp.stream": "1", "tcp.len": "1146",
		}
		var row []string
		for i, arg := range os.Args {
			if arg == "-e" {
				row = append(row, values[os.Args[i+1]])
			}
		}
		tail := strings.Join(row[2:], "\t")
		w := bufio.NewWriterSize(os.Stdout, 256<<10)
		for i := 1; i <= benchFrames; i++ {
			fmt.Fprintf(w, "%d\t%d.%04d\t%s\n", i, 1700000000+i/10000, i%10000, tail)
		}
		if w.Flush() != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func BenchmarkPipeline(b *testing.B) {
	b.Setenv("PACKETLAB_BENCH_FIELDS", "1")
	exe, err := os.Executable()
	if err != nil {
		b.Fatal(err)
	}
	var fields []string
	for _, name := range slices.Concat(capture.Fields, baseline.Fields, transport.Fields, wireless.Fields) {
		if !slices.Contains(fields, name) {
			fields = append(fields, name)
		}
	}
	tools := capture.Tools{TShark: exe, Fields: fields}
	cache := task.New(b.TempDir())
	path := filepath.Join(cache.Root, "bench.pcap")
	if err = os.WriteFile(path, nil, 0600); err != nil {
		b.Fatal(err)
	}
	opts := Options{Lang: "zh", Profile: "balanced"}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		t, err := cache.Begin()
		if err != nil {
			b.Fatal(err)
		}
		t.Files[1] = task.File{Path: path}
		if err = Run(b.Context(), tools, t, []model.Source{{ID: 1, Name: "bench.pcap"}}, opts); err != nil {
			b.Fatal(err)
		}
		if t.Report.Metrics["packets"] != benchFrames || t.Report.Metrics["bytes"] != 1200*benchFrames {
			b.Fatal("合成帧计量不符")
		}
	}
	b.ReportMetric(float64(benchFrames*b.N)/b.Elapsed().Seconds(), "帧/秒")
}
