package index

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"packetlab/internal/model"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newIndex(t testing.TB) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "任务 #% 索引.sqlite")
	s, err := Open(path)
	must(t, err)
	t.Cleanup(func() { s.Close() })
	return s, path
}

func TestConcurrentBatchesAndAlignment(t *testing.T) {
	s, path := newIndex(t)
	const n = batchSize + 101
	r := model.Report{Start: 100, End: 100 + float64(n-1)/1000}
	var wg sync.WaitGroup
	for id := 1; id <= 2; id++ {
		source := model.Source{ID: id, OffsetMS: float64(id-1) * 250, Frames: n, Chunks: []model.Chunk{{ID: 1, First: 1, Last: n - 1}, {ID: 2, First: n, Last: n}}}
		r.Sources = append(r.Sources, source)
		wg.Add(1)
		go func() {
			defer wg.Done()
			f := model.Frame{File: id, Chunk: 1, Src: "a", Dst: "b", Length: 120, F: map[string]string{"tcp.stream": "0"}}
			if id == 2 {
				f.Src, f.Dst = f.Dst, f.Src
			}
			for i := 0; i < n; i++ {
				f.Time = 100 + float64(i)/1000 - source.OffsetMS/1000
				f.Number = i + 1
				if i == n-1 {
					f.Chunk = 2
				}
				if err := s.AddFrame(f); err != nil {
					t.Error(err)
					return
				}
				if i%10 == 0 {
					sev := "note"
					if i+10 >= n {
						sev = "error"
					}
					err := s.AddEvent(model.Event{File: id, Chunk: f.Chunk, Frame: f.Number, Time: f.Time, Src: f.Src, Dst: f.Dst, IDs: "a b", RuleID: "tcp.test", Severity: sev, Protocol: "TCP", Title: "测试", Confidence: "high", Filter: "tcp"})
					if err != nil {
						t.Error(err)
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	must(t, s.Finalize(&r))
	if len(r.Conversations) != 1 || r.Conversations[0] != (model.Counter{Name: "a ↔ b", Packets: 2 * n, Bytes: 2 * n * 120}) {
		t.Fatal(r.Conversations)
	}
	if len(r.Endpoints) != 2 || r.Endpoints[0].Packets != 2*n {
		t.Fatal(r.Endpoints)
	}
	if len(r.Traffic) != 240 {
		t.Fatal(len(r.Traffic))
	}
	var packets, bytes int64
	for _, p := range r.Traffic {
		packets += p.Packets
		bytes += p.Bytes
	}
	if packets != 2*n || bytes != 2*n*120 {
		t.Fatalf("流量计数不守恒：%d/%d", packets, bytes)
	}
	if r.Counts["tcp.test"] != 2*((n-1)/10+1) || len(r.Events) != 200 || r.Events[199].Severity != "error" {
		t.Fatalf("全量规则计数或严重度摘录不正确：%v，%d", r.Counts, len(r.Events))
	}
	var streams, chunks, total int
	must(t, s.db.QueryRow("SELECT COUNT(*),sum(packets) FROM streams").Scan(&streams, &total))
	must(t, s.db.QueryRow("SELECT COUNT(*) FROM chunks").Scan(&chunks))
	if streams != 4 || chunks != 4 || total != 2*n {
		t.Fatal(streams, chunks, total)
	}
	prev := 0.0
	seen := 0
	must(t, s.Walk(func(e model.Event) error {
		if e.Aligned < prev || e.Time+float64(e.File-1)*0.25 != e.Aligned || e.IDs != "a b" {
			t.Fatalf("校时或事件还原失败：%+v", e)
		}
		prev = e.Aligned
		seen++
		return nil
	}))
	if seen != r.Counts["tcp.test"] {
		t.Fatal(seen)
	}
	must(t, s.SaveLinks([]model.Link{{A: r.Events[0], B: r.Events[1], Confidence: "high", Kind: "identity"}}))
	must(t, s.Close())
	ro, err := Load(path)
	must(t, err)
	defer ro.Close()
	var links int
	must(t, ro.db.QueryRow("SELECT COUNT(*) FROM links").Scan(&links))
	if links != 1 {
		t.Fatal(links)
	}
	if err = ro.SaveLinks(nil); err == nil {
		t.Fatal("只读任务允许清空关联")
	}
	if err = ro.AddFrame(model.Frame{}); err == nil {
		t.Fatal("只读任务允许添加帧")
	}
	q := Query{From: 100, To: 100.02, File: 2, Limit: 1, Offset: 1, Protocol: "tcp", Conversation: r.Conversations[0].Name, RuleID: "tcp.test", Severity: "note"}
	got, err := ro.Query(q)
	must(t, err)
	if len(got) != 1 || got[0].Frame != 11 || got[0].File != 2 || got[0].Aligned != 100.01 {
		t.Fatalf("分页结果不匹配：%+v", got)
	}
	q.Conversation = "' OR 1=1 --"
	got, err = ro.Query(q)
	must(t, err)
	if len(got) != 0 {
		t.Fatal("错误解释查询内容")
	}
	got, err = ro.Query(Query{Limit: 10000})
	must(t, err)
	if len(got) != maxPage {
		t.Fatal(len(got))
	}
	got, err = ro.Query(Query{})
	must(t, err)
	if len(got) != 50 || got[0].File != 1 || got[1].File != 2 {
		t.Fatalf("默认分页数量或顺序不正确：%d", len(got))
	}
	stop := errors.New("已中断")
	if err = ro.Walk(func(model.Event) error { return stop }); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	for _, q := range []Query{{File: -1}, {Offset: -1}, {Limit: -1}, {From: 4, To: 2}, {From: math.NaN()}} {
		if _, err = ro.Query(q); err == nil {
			t.Fatalf("接受无效查询：%+v", q)
		}
	}
}

func TestLoadNeverCreatesOrOverwrites(t *testing.T) {
	s, path := newIndex(t)
	if _, err := Open(path); err == nil {
		t.Fatal("误覆盖已有文件")
	}
	missing := filepath.Join(t.TempDir(), "missing.sqlite")
	if _, err := Load(missing); err == nil {
		t.Fatal("误创建索引")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	must(t, s.AddEvent(model.Event{File: 3}))
	if err := s.Finalize(&model.Report{}); err == nil {
		t.Fatal("缺失校时记录时错误提交")
	}
	must(t, s.Close())
	if _, err := Load(path); err == nil {
		t.Fatal("未完成索引可读")
	}
}

func TestEmptyAndSparse(t *testing.T) {
	s, _ := newIndex(t)
	r := model.Report{}
	must(t, s.Finalize(&r))
	if len(r.Traffic)+len(r.Events)+len(r.Counts) != 0 {
		t.Fatal(r)
	}
	s, _ = newIndex(t)
	for i := 0; i < 101; i++ {
		must(t, s.AddFrame(model.Frame{File: 1, Time: 42, Length: i, Src: "client", Dst: fmt.Sprint(i)}))
	}
	r = model.Report{Start: 42, End: 42, Sources: []model.Source{{ID: 1}}}
	must(t, s.Finalize(&r))
	if len(r.Traffic) != 1 || r.Traffic[0].Packets != 101 || r.Traffic[0].Time != 42 || len(r.Endpoints) != 20 || len(r.Conversations) != 20 || r.Conversations[0].Bytes != 100 {
		t.Fatal(r)
	}
}

func TestTrafficSparseOffsets(t *testing.T) {
	h := &histogram{}
	for i := 0; i < 1025; i++ {
		h.add(float64(i), 64)
	}
	if len(h.bins) > 1024 {
		t.Fatal("稀疏样本超过内存桶预算")
	}
	files := map[int]*histogram{1: h}
	if _, err := mergeTraffic(&model.Report{}, files); err == nil {
		t.Fatal("漏报无事件帧的校时缺失")
	}
	r := model.Report{Start: 0, End: 2048, Sources: []model.Source{{ID: 1, OffsetMS: 1024000}}}
	traffic, err := mergeTraffic(&r, files)
	must(t, err)
	var packets int64
	for _, p := range traffic {
		if p.Time < 1024 && p.Packets != 0 {
			t.Fatal("校时偏移未用于流量桶")
		}
		packets += p.Packets
	}
	if packets != 1025 {
		t.Fatal("稀疏样本丢包")
	}
}

func BenchmarkIndex(b *testing.B) {
	s, _ := newIndex(b)
	f := model.Frame{File: 1, Chunk: 1, Length: 1200, Src: "10.0.0.1", Dst: "192.0.2.10", F: map[string]string{"tcp.stream": "1"}}
	b.ReportAllocs()
	b.SetBytes(int64(f.Length))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f.Time = 1700000000 + float64(i)*1e-4
		f.Number = i + 1
		if err := s.AddFrame(f); err != nil {
			b.Fatal(err)
		}
		if i%1000 == 0 {
			if err := s.AddEvent(model.Event{File: 1, Chunk: 1, Time: f.Time, Frame: f.Number, RuleID: "tcp.reset", Severity: "warn"}); err != nil {
				b.Fatal(err)
			}
		}
	}
	must(b, s.Finalize(&model.Report{Start: 1700000000, End: f.Time, Sources: []model.Source{{ID: 1}}}))
}
