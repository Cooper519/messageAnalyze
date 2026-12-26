// Package capture 探测本机 Wireshark 工具，并将离线抓包按原始帧序流式交给分析器。
package capture

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Fields 的前四项是校验帧序、时钟、字节数和协议分布所必需的字段。
var Fields = []string{
	"frame.number", "frame.time_epoch", "frame.len", "frame.protocols",
	"_ws.expert.severity", "_ws.expert.message", "_ws.expert.group", "_ws.malformed",
	"eth.src", "eth.dst", "eth.type", "ip.src", "ip.dst", "ip.id", "ipv6.src", "ipv6.dst",
	"arp.opcode", "arp.src.proto_ipv4", "arp.dst.proto_ipv4", "wlan.sa", "wlan.da", "wlan.bssid",
	"tcp.srcport", "tcp.dstport", "tcp.seq_raw", "tcp.ack_raw", "tcp.flags.syn", "tcp.flags.ack", "tcp.stream",
	"udp.srcport", "udp.dstport", "udp.stream", "dns.id", "dns.flags.response", "dns.qry.name",
	"ieee1905.message_id", "ieee1905.message_type", "http.response.code",
	"icmp.type", "icmp.code", "icmpv6.type", "icmpv6.code", "tls.alert_message.desc",
}

type Tools struct {
	TShark          string   `json:"tshark"`
	Capinfos        string   `json:"capinfos"`
	Editcap         string   `json:"editcap"`
	Version         string   `json:"version"`
	CapinfosVersion string   `json:"capinfos_version"`
	EditcapVersion  string   `json:"editcap_version"`
	Fields          []string `json:"fields"`
	Missing         []string `json:"missing"`
	Warnings        []string `json:"warnings"`
}

func locate(name, dir string) (string, error) {
	if p := os.Getenv(strings.ToUpper(name) + "_PATH"); p != "" {
		return exec.LookPath(p)
	}
	if dir != "" {
		if p, err := exec.LookPath(filepath.Join(dir, name)); err == nil {
			return p, nil
		}
	}
	p, err := exec.LookPath(name)
	if err != nil && runtime.GOOS == "windows" && os.Getenv("ProgramFiles") != "" {
		return exec.LookPath(filepath.Join(os.Getenv("ProgramFiles"), "Wireshark", name))
	}
	return p, err
}

var versionRE = regexp.MustCompile(`\b([0-9]+)\.[0-9]+(?:\.[0-9]+)?`)

func version(ctx context.Context, path string) (string, error) {
	var out strings.Builder
	if err := run(ctx, command(ctx, false, path, "--version"), &out); err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(out.String(), "\n")
	if !versionRE.MatchString(line) {
		return "", errors.New("无法识别版本")
	}
	return strings.TrimSpace(line), nil
}

// Probe 只保留本次提取所需的字段，避免常驻整份 Wireshark 字段词典。
func Probe(ctx context.Context, fields []string) (Tools, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var t Tools
	var probeErr error
	dir := ""
	for _, tool := range []struct {
		name          string
		path, version *string
	}{
		{"tshark", &t.TShark, &t.Version},
		{"capinfos", &t.Capinfos, &t.CapinfosVersion},
		{"editcap", &t.Editcap, &t.EditcapVersion},
	} {
		p, err := locate(tool.name, dir)
		if err == nil {
			*tool.version, err = version(ctx, p)
		}
		if ctx.Err() != nil {
			return t, ctx.Err()
		}
		if err != nil {
			msg := fmt.Sprintf("%s 不可用: %v", tool.name, err)
			t.Warnings = append(t.Warnings, msg)
			if tool.name == "tshark" {
				probeErr = fmt.Errorf("tshark 不可用: %w；请安装 Wireshark 或设置 TSHARK_PATH", err)
			}
			continue
		}
		*tool.path = p
		if tool.name == "tshark" {
			dir = filepath.Dir(p)
		}
	}
	if probeErr != nil {
		return t, probeErr
	}
	major, _ := strconv.Atoi(versionRE.FindStringSubmatch(t.Version)[1])
	if major < 3 {
		return t, fmt.Errorf("不支持 tshark %d.x", major)
	}
	if major != 4 {
		t.Warnings = append(t.Warnings, fmt.Sprintf("tshark %d.x：兼容模式，仅分析已探测到的字段；推荐 4.2/4.4", major))
	}
	found := make(map[string]bool, len(fields)+len(Fields))
	requested := append(append([]string{}, Fields...), fields...)
	for _, field := range requested {
		found[field] = false
	}
	err := stream(command(ctx, false, t.TShark, "-G", "fields"), func(r io.Reader) error {
		s := bufio.NewScanner(r)
		s.Buffer(make([]byte, 64<<10), 1<<20)
		for s.Scan() {
			kind, line, _ := strings.Cut(s.Text(), "\t")
			if kind != "F" && kind != "P" {
				continue
			}
			_, line, _ = strings.Cut(line, "\t")
			name, _, _ := strings.Cut(line, "\t")
			if _, ok := found[name]; ok {
				found[name] = true
			}
		}
		return s.Err()
	})
	if ctx.Err() != nil {
		return t, ctx.Err()
	}
	if err != nil {
		return t, fmt.Errorf("tshark 字段探测失败: %w", err)
	}
	for i, name := range requested {
		if present, known := found[name]; known {
			delete(found, name)
			if present {
				t.Fields = append(t.Fields, name)
				continue
			}
			t.Missing = append(t.Missing, name)
			if i < 4 {
				probeErr = errors.New("tshark 缺少必要的 frame 字段")
			}
		}
	}
	if len(t.Missing) > 0 {
		t.Warnings = append(t.Warnings, "tshark 不支持以下字段，相关指标可能不完整: "+strings.Join(t.Missing, ", "))
	}
	log.Printf("Wireshark 探测：%s，支持 %d 项，缺少 %d 项", t.Version, len(t.Fields), len(t.Missing))
	return t, probeErr
}

// stream 使用管道施加背压。消费方提前失败时保留原始错误，不附加主动终止子进程产生的诊断。
func stream(cmd *exec.Cmd, read func(io.Reader) error) error {
	var tail stderrTail
	cmd.Stderr = &tail
	r, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	if err = read(r); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return err
	}
	return tail.failure(cmd, cmd.Wait())
}
