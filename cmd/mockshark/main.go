// mockshark 是单独构建的测试工具；仅解释本仓库合成的 USER0 样本。
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"packetlab/internal/baseline"
	"packetlab/internal/capture"
	"packetlab/internal/fixture"
	"packetlab/internal/transport"
	"packetlab/internal/wireless"
)

func main() {
	out := bufio.NewWriter(os.Stdout)
	err := run(os.Args[1:], os.Stdin, out)
	if err = errors.Join(err, out.Flush()); err != nil {
		log.Fatal(err)
	}
}

// 三个工具可指向同一个程序。版本行明确标注模拟，避免误作真实 Wireshark 验收。
func run(args []string, in io.Reader, out io.Writer) error {
	switch {
	case len(args) == 2 && args[0] == "generate":
		return fixture.Generate(args[1])
	case slices.Equal(args, []string{"--version"}):
		_, err := fmt.Fprintln(out, "MockShark 4.4.0 (PacketLab 合成样本)")
		return err
	case slices.Equal(args, []string{"-G", "fields"}):
		names := slices.Concat(capture.Fields, baseline.Fields, wireless.Fields, transport.Fields)
		slices.Sort(names)
		for _, name := range slices.Compact(names) {
			if _, err := fmt.Fprintf(out, "F\t%s\t%s\tFT_STRING\n", name, name); err != nil {
				return err
			}
		}
		return nil
	case len(args) == 4 && slices.Equal(args[:3], []string{"-T", "-r", "-c"}):
		n, err := fixture.Count(args[3])
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "%s\t%d\n", args[3], n)
		return err
	case len(args) == 4 && (args[0] == "-c" || args[0] == "-i"):
		n, err := strconv.Atoi(args[1])
		if err != nil || n <= 0 {
			return errors.New("分片参数无效")
		}
		return fixture.Split(args[2], args[0], n, args[3])
	}
	fs := flag.NewFlagSet("mockshark", flag.ContinueOnError)
	path := fs.String("r", "", "")
	format := fs.String("T", "", "")
	limit := fs.Int("c", 0, "")
	verbose := fs.Bool("V", false, "")
	filter := fs.String("Y", "", "")
	fs.Bool("n", false, "")
	for _, k := range []string{"E", "o", "C", "X"} {
		fs.String(k, "", "")
	}
	var columns []string
	fs.Func("e", "", func(name string) error { columns = append(columns, name); return nil })
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" || *limit < 0 || fs.NArg() != 0 || !*verbose && (*format != "fields" || len(columns) == 0) {
		return errors.New("请用 mockshark generate <空目录> 创建测试抓包")
	}
	if *path != "-" {
		file, err := os.Open(*path)
		if err != nil {
			return err
		}
		defer file.Close()
		in = file
	}
	match, err := predicate(*filter)
	if err != nil {
		return err
	}
	return fixture.Read(in, *limit, func(f map[string]string) error {
		if !match(f) {
			return nil
		}
		if *verbose {
			if _, err := fmt.Fprintf(out, "Frame %s (PacketLab 合成帧)\n", f["frame.number"]); err != nil {
				return err
			}
			for _, k := range slices.Sorted(maps.Keys(f)) {
				if _, err := fmt.Fprintf(out, "    %s: %s\n", k, f[k]); err != nil {
					return err
				}
			}
			return nil
		}
		row := make([]string, len(columns))
		for i, k := range columns {
			row[i] = f[k]
		}
		_, err := fmt.Fprintln(out, strings.Join(row, "\t"))
		return err
	})
}

var condition = regexp.MustCompile(`^\s*([\w.]+)(?:\s*==\s*(?:"?([\w.:-]+)"?|("")))?\s*$`)

// 只模拟实际测试使用的协议、字段存在性和等值条件；其他表达式显式报错。
func predicate(expr string) (func(map[string]string) bool, error) {
	var tests [][]string
	if expr != "" {
		for _, part := range strings.Split(expr, "&&") {
			m := condition.FindStringSubmatch(part)
			if m == nil {
				return nil, errors.New("mock 仅支持字段存在、== 和 &&")
			}
			tests = append(tests, m)
		}
	}
	return func(f map[string]string) bool {
		for _, m := range tests {
			value, present := f[m[1]]
			// 空字符串比较要求字段存在，不能把未携带 SSID 的帧当成隐藏网络。
			if m[3] != "" {
				if !present || value != "" {
					return false
				}
				continue
			}
			want := m[2]
			if want == "" && slices.Contains(strings.Split(f["frame.protocols"], ":"), m[1]) {
				continue
			}
			if value == "" {
				return false
			}
			if want != "" && value != want {
				a, ea := strconv.ParseUint(value, 0, 64)
				b, eb := strconv.ParseUint(want, 0, 64)
				if ea != nil || eb != nil || a != b {
					return false
				}
			}
		}
		return true
	}, nil
}
