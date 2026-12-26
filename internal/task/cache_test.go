package task

import (
	"os"
	"packetlab/internal/model"
	"path/filepath"
	"testing"
	"time"
)

func add(t *testing.T, c *Cache) *Task {
	t.Helper()
	x, err := c.Begin()
	if err != nil {
		t.Fatal(err)
	}
	x.Report = &model.Report{ID: x.ID}
	if err = x.Freeze(); err != nil {
		t.Fatal(err)
	}
	if err = c.Publish(x); err != nil {
		t.Fatal(err)
	}
	return x
}
func TestLRU(t *testing.T) {
	c := New(t.TempDir())
	c.Max = 2
	a := add(t, c)
	b := add(t, c)
	old := time.Now().Add(-time.Hour)
	os.Chtimes(filepath.Join(b.Dir, manifest), old, old)
	path := filepath.Join(b.Dir, "用户.pcap")
	os.WriteFile(path, []byte("原包"), 0600)
	if _, err := c.Load(a.ID); err != nil {
		t.Fatal(err)
	}
	add(t, c)
	if _, err := c.Load(b.ID); err == nil || len(c.List()) != 2 {
		t.Fatal("最近使用顺序错误")
	}
	if data, _ := os.ReadFile(path); string(data) != "原包" {
		t.Fatal("改写原包")
	}
	c.Bytes = 1
	add(t, c)
	if len(c.List()) != 1 {
		t.Fatal("字节预算失效")
	}
	c.Bytes = 2 << 30
	c.TTL = time.Nanosecond
	add(t, c)
	if len(c.List()) != 1 {
		t.Fatal("过期任务仍可见")
	}
	if _, err := c.Load("../outside"); err == nil {
		t.Fatal("越权访问")
	}
}

func TestKeptChunkBoundary(t *testing.T) {
	x := add(t, New(t.TempDir()))
	if f, err := x.KeptChunk(1, 1); err != nil || f.Path != "" {
		t.Fatal("未保留分片应使用原包")
	}
	// 即使出现跨任务的清单记录，也不能把它作为当前任务的分片打开。
	x.Chunks = [][]File{{{Path: filepath.Join(filepath.Dir(x.Dir), "other", "part.pcapng")}}}
	for _, pair := range [][2]int{{1, 1}, {2, 1}, {1, 2}, {0, 1}, {1, 0}} {
		if _, err := x.KeptChunk(pair[0], pair[1]); err == nil {
			t.Fatal("分片授权越界", pair)
		}
	}
}
