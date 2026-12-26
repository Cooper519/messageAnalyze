package capture

import (
	"context"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"packetlab/internal/model"
)

// Options 仅供分析阶段使用；不向交互工具提供任何自定义脚本或命令行入口。
type Options struct {
	KeepChunks, Eco           bool
	ChunkMB, ChunkSeconds     int
	KeyLog, WPA, Profile, Lua string
	// OnChunk 仅在保留 editcap 分片时调用，供任务清单登记实际路径。
	OnChunk func(chunk int, path string) error
}

var profileRE = regexp.MustCompile(`^[\pL\pN_][\pL\pN_. -]{0,127}$`)

func regular(name string) (string, int64, error) {
	p, err := filepath.Abs(name)
	if err != nil {
		return "", 0, err
	}
	st, err := os.Stat(p)
	if err != nil {
		return "", 0, err
	}
	if !st.Mode().IsRegular() {
		return "", 0, fmt.Errorf("%s 不是普通文件", name)
	}
	return p, st.Size(), nil
}

// wpaRecord 只允许一条 UAT 记录，不接受任意 UAT 内容或额外参数。
func wpaRecord(s string) (string, error) {
	if strings.HasPrefix(s, "wpa-pwd:") {
		pair := strings.TrimPrefix(s, "wpa-pwd:")
		pw, ssid, ok := strings.Cut(pair, ":")
		pass, e1 := url.PathUnescape(pw)
		name, e2 := url.PathUnescape(ssid)
		if !ok || e1 != nil || e2 != nil || strings.ContainsAny(pair, "\"\\,\n\r\x00") || strings.Contains(ssid, ":") || len(pass) < 8 || len(pass) > 63 || len(name) < 1 || len(name) > 32 {
			return "", errors.New("WPA 口令应为 wpa-pwd:口令:SSID，特殊字符请使用百分号转义")
		}
		return `uat:80211_keys:"wpa-pwd","` + pair + `"`, nil
	}
	key := strings.TrimPrefix(s, "wpa-psk:")
	if len(key) == 64 || len(key) == 96 {
		if _, err := hex.DecodeString(key); err == nil {
			return `uat:80211_keys:"wpa-psk","` + key + `"`, nil
		}
	}
	return "", errors.New("WPA PSK/PMK 应为 64 或 96 位十六进制字符串")
}

func (o Options) args(fields []string) ([]string, error) {
	if o.ChunkMB < 0 || int64(o.ChunkMB) > math.MaxInt64>>20 || o.ChunkSeconds < 0 {
		return nil, errors.New("分片参数超出范围")
	}
	args := []string{"-n", "-T", "fields", "-E", "separator=/t", "-E", "quote=d", "-E", "occurrence=a", "-E", "aggregator=,"}
	if o.Profile != "" {
		if !profileRE.MatchString(o.Profile) {
			return nil, errors.New("Wireshark profile 必须是配置名称而非路径")
		}
		args = append(args, "-C", o.Profile)
	}
	if o.Lua != "" {
		p, _, err := regular(o.Lua)
		if err != nil || !strings.EqualFold(filepath.Ext(p), ".lua") {
			return nil, errors.New("Lua dissector 必须是现有 .lua 文件")
		}
		args = append(args, "-X", "lua_script:"+p)
	}
	if o.KeyLog != "" {
		p, _, err := regular(o.KeyLog)
		if err != nil {
			return nil, errors.New("TLS 密钥日志文件不可用")
		}
		args = append(args, "-o", "tls.keylog_file:"+p)
	}
	if o.WPA != "" {
		record, err := wpaRecord(o.WPA)
		if err != nil {
			return nil, err
		}
		args = append(args, "-o", "wlan.enable_decryption:TRUE", "-o", record)
	}
	// 保留 TCP 序号分析与 DNS/TLS 重组，仅关闭无关的 HTTP 正文重组与解压。
	args = append(args, "-o", "http.desegment_body:FALSE", "-o", "http.decompress_body:FALSE")
	for _, name := range fields {
		args = append(args, "-e", name)
	}
	return args, nil
}

// Read 每个分片只启动一个字段提取器。前一片累计帧数用于把局部 frame.number 转为原文件编号。
func (t Tools) Read(ctx context.Context, path, tmpDir string, id int, o Options, consume func(model.Frame) error) (err error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".pcap", ".pcapng":
	default:
		return errors.New("输入文件须为 .pcap 或 .pcapng")
	}
	path, size, err := regular(path)
	if err != nil {
		return err
	}
	args, err := o.args(t.Fields)
	if err != nil {
		return err
	}
	count := -1
	if t.Capinfos != "" {
		var out strings.Builder
		e := run(ctx, command(ctx, o.Eco, t.Capinfos, "-T", "-r", "-c", path), &out)
		if e != nil {
			return fmt.Errorf("capinfos 预检失败: %w", e)
		}
		line := strings.TrimSpace(out.String())
		count, e = strconv.Atoi(line[strings.LastIndexByte(line, '\t')+1:])
		if e != nil || count < 0 {
			return errors.New("capinfos 未返回有效帧数")
		}
	}
	files := []string{path}
	limit := int64(o.ChunkMB) << 20
	if o.ChunkSeconds > 0 || limit > 0 && size > limit {
		if t.Editcap == "" {
			return errors.New("分片需要 editcap，请安装或禁用分片")
		}
		mode, n := "-i", o.ChunkSeconds
		if n == 0 {
			if count < 1 {
				return errors.New("按大小分片需要 capinfos 返回正帧数")
			}
			// editcap 只按帧数或时间分片，按全文件平均字节数估算每片帧数。
			mode, n = "-c", max(1, int(float64(count)*float64(limit)/float64(size)))
		}
		if tmpDir == "" {
			return errors.New("缺少任务临时目录")
		}
		dir, e := os.MkdirTemp(tmpDir, "chunks-")
		if e != nil {
			return e
		}
		defer func() {
			if !o.KeepChunks || err != nil {
				err = errors.Join(err, os.RemoveAll(dir))
			}
		}()
		log.Printf("文件 %d：editcap 分片 %s %d", id, mode, n)
		e = run(ctx, command(ctx, o.Eco, t.Editcap, mode, strconv.Itoa(n), path, filepath.Join(dir, "part.pcapng")), nil)
		if e != nil {
			return fmt.Errorf("editcap 分片失败: %w", e)
		}
		items, e := os.ReadDir(dir)
		if e != nil {
			return e
		}
		files = nil
		for _, entry := range items {
			if entry.Type().IsRegular() && strings.HasSuffix(entry.Name(), ".pcapng") {
				files = append(files, filepath.Join(dir, entry.Name()))
			}
		}
		if len(files) == 0 {
			return errors.New("editcap 未生成分片")
		}
	}
	total := 0
	for i, file := range files {
		if o.KeepChunks && file != path && o.OnChunk != nil {
			if err := o.OnChunk(i+1, file); err != nil {
				return fmt.Errorf("文件 %d 分片 %d 登记失败: %w", id, i+1, err)
			}
		}
		cmd := command(ctx, o.Eco, t.TShark, append(args, "-r", file)...)
		err = stream(cmd, func(r io.Reader) error {
			var e error
			total, e = decode(r, t.Fields, id, i+1, total, consume)
			return e
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return fmt.Errorf("文件 %d 分片 %d 提取失败: %w", id, i+1, err)
		}
	}
	if count >= 0 && total != count {
		return fmt.Errorf("文件 %d 帧数不符：capinfos %d，实际提取 %d", id, count, total)
	}
	log.Printf("文件 %d：%d 个分片共提取 %d 帧", id, len(files), total)
	return nil
}

// decode 按 TSV 的引号规则读取，字段可含制表符和换行。仅复用当前一行和稀疏字段表。
func decode(r io.Reader, fields []string, file, chunk, base int, consume func(model.Frame) error) (int, error) {
	in := csv.NewReader(r)
	in.Comma = '\t'
	in.ReuseRecord = true
	in.FieldsPerRecord = len(fields)
	f := model.Frame{File: file, Chunk: chunk, F: make(map[string]string)}
	total := base
	for {
		row, err := in.Read()
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, fmt.Errorf("第 %d 帧字段无效: %w", total+1, err)
		}
		clear(f.F)
		for i, v := range row {
			if v != "" {
				f.F[fields[i]] = v
			}
		}
		number, numErr := strconv.Atoi(f.F["frame.number"])
		f.Time, err = strconv.ParseFloat(f.F["frame.time_epoch"], 64)
		length, lenErr := strconv.Atoi(f.F["frame.len"])
		if numErr != nil || number != total-base+1 || err != nil || math.IsNaN(f.Time) || math.IsInf(f.Time, 0) || lenErr != nil || length < 0 {
			return total, fmt.Errorf("第 %d 帧的编号、时间或长度无效", total+1)
		}
		total++
		f.Number, f.Length = total, length
		f.Src, _, _ = strings.Cut(f.Get("ip.src", "ipv6.src", "wlan.sa", "eth.src", "arp.src.proto_ipv4"), ",")
		f.Dst, _, _ = strings.Cut(f.Get("ip.dst", "ipv6.dst", "wlan.da", "eth.dst", "arp.dst.proto_ipv4"), ",")
		stack := f.F["frame.protocols"]
		f.Protocol = stack[strings.LastIndexByte(stack, ':')+1:]
		if f.Protocol == "" {
			f.Protocol = "unknown"
		}
		if err := consume(f); err != nil {
			return total, err
		}
	}
}
