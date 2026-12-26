package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmptySSID(t *testing.T) {
	match, err := predicate(`wlan.ssid == ""`)
	if err != nil {
		t.Fatal(err)
	}
	if !match(map[string]string{"wlan.ssid": ""}) || match(nil) || match(map[string]string{"wlan.ssid": "Lab"}) {
		t.Fatal("空 SSID 不应匹配缺失字段或有名称的网络")
	}
}

func TestReplay(t *testing.T) {
	dir := t.TempDir()
	call := func(src io.Reader, args ...string) string {
		t.Helper()
		var buf bytes.Buffer
		if err := run(args, src, &buf); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return buf.String()
	}
	call(nil, "generate", dir)
	if !strings.Contains(call(nil, "--version"), "MockShark") {
		t.Fatal("未标记模拟引擎")
	}
	caps := call(nil, "-G", "fields")
	for _, field := range []string{"frame.number", "dns.id", "wlan.bssid", "ieee1905.message_id", "tcp.stream"} {
		if !strings.Contains(caps, "\t"+field+"\t") {
			t.Fatalf("未声明字段 %s", field)
		}
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	lan, ap := filepath.Join(dir, "lan.pcap"), filepath.Join(dir, "ap.pcap")
	original := read(lan)
	if run([]string{"generate", dir}, nil, io.Discard) == nil || !bytes.Equal(original, read(lan)) {
		t.Fatal("不能覆盖已有抓包")
	}
	if run([]string{"-r", "-", "-V"}, bytes.NewReader(original[:60]), io.Discard) == nil {
		t.Fatal("截断的记录不可接受")
	}
	for p, clock := range map[string]string{lan: "000000", ap: "120000"} {
		rows := call(nil, "-n", "-r", p, "-T", "fields", "-Y", "dns && dns.id == 4096", "-e", "frame.number", "-e", "frame.time_epoch", "-e", "dns.qry.name")
		if !strings.HasPrefix(rows, "1\t1767225600."+clock+"\tedge.example\n") || strings.Count(rows, "\n") != 2 {
			t.Fatalf("DNS 锚点错误 %q", rows)
		}
	}
	tree := call(bytes.NewReader(original), "-n", "-r", "-", "-Y", "frame.number == 3", "-c", "3", "-V")
	if !strings.Contains(tree, "tcp.flags.syn: 1") || strings.Count(tree, "Frame ") != 1 {
		t.Fatal(tree)
	}
	if rows := call(nil, "-r", ap, "-T", "fields", "-Y", "wlan.fixed.reason_code == 15", "-e", "frame.time_epoch"); rows != "1767225642.370000\n" {
		t.Fatal(rows)
	}
	// 缺少重试标志的帧不计入分母，正常帧也须明确标记为 0。
	flags := call(nil, "-r", ap, "-T", "fields", "-Y", "wlan", "-e", "wlan.fc.retry")
	if normal, retry := strings.Count(flags, "0\n"), strings.Count(flags, "1\n"); normal != 376 || retry != 9 {
		t.Fatalf("无线样本应含 376 个正常帧和 9 个重试帧，实际为 %d、%d", normal, retry)
	}

	// 两种分片方式都应保留原文件的帧序和内容，并从 1 重新编帧。
	rows := func(path string) string {
		return call(nil, "-r", path, "-T", "fields", "-e", "frame.time_epoch", "-e", "frame.protocols")
	}
	all := rows(ap)
	if count := call(nil, "-T", "-r", "-c", ap); count != fmt.Sprintf("%s\t%d\n", ap, strings.Count(all, "\n")) {
		t.Fatal(count)
	}
	for _, kind := range []string{"-c", "-i"} {
		dst := t.TempDir()
		call(nil, kind, "32", ap, filepath.Join(dst, "part.pcapng"))
		parts, err := filepath.Glob(filepath.Join(dst, "part_*.pcapng"))
		if err != nil || len(parts) < 2 {
			t.Fatalf("分片失败：%v %v", err, parts)
		}
		var got strings.Builder
		for _, p := range parts {
			if first := call(nil, "-r", p, "-T", "fields", "-e", "frame.number", "-c", "1"); first != "1\n" {
				t.Fatal(first)
			}
			got.WriteString(rows(p))
		}
		if got.String() != all {
			t.Fatalf("%s 分片丢失或乱序", kind)
		}
	}
}
