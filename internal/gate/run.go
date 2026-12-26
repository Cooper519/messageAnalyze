package gate

import (
	"encoding/json"
	"encoding/xml"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"

	"packetlab/internal/model"
)

// Run 将断言失败和命令运行错误分开；日志只写 stderr，便于重定向标准输出。
func Run(command string, args []string, out, errOut io.Writer) int {
	logger := log.New(errOut, "", log.LstdFlags)
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(errOut)
	lang := fs.String("lang", "", "输出语言 zh 或 en，默认沿用报告")
	var rulesName, baseline, junit string
	var asJSON bool
	if command == "check" {
		fs.StringVar(&rulesName, "rules", "default", "default、dns、tcp、wifi、mesh 或 YAML/JSON 文件")
		fs.StringVar(&baseline, "baseline", "", "黄金基线 report.json")
		fs.StringVar(&junit, "junit", "", "新建 JUnit XML 文件")
		fs.Usage = func() { fmt.Fprintln(errOut, "check [选项] report.json"); fs.PrintDefaults() }
	} else if command == "diff" {
		fs.BoolVar(&asJSON, "json", false, "输出全部指标的 JSON 数组")
		fs.Usage = func() { fmt.Fprintln(errOut, "diff [选项] 基线.json 当前.json"); fs.PrintDefaults() }
	} else {
		logger.Printf("未知命令 %q", command)
		return 2
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if command == "diff" && fs.NArg() != 2 || command == "check" && fs.NArg() != 1 || *lang != "" && *lang != "en" && *lang != "zh" {
		fs.Usage()
		return 2
	}
	fail := func(err error) int { logger.Print(err); return 2 }
	current, err := report(fs.Arg(fs.NArg() - 1))
	if err != nil {
		return fail(err)
	}
	en := *lang == "en" || *lang == "" && current.Lang == "en"
	logger.Printf("%s：读取 %.0f 帧的报告", command, current.Metrics["packets"])
	if command == "diff" {
		baseline = fs.Arg(0)
	}
	var base *model.Report
	if command == "diff" || baseline != "" {
		base, err = report(baseline)
		if err != nil {
			return fail(err)
		}
		if command == "diff" {
			changes := Diff(base, current)
			if asJSON {
				err = json.NewEncoder(out).Encode(changes)
			} else {
				_, err = io.WriteString(out, diffMD(changes, en))
			}
			if err != nil {
				return fail(err)
			}
			return 0
		}
	}
	rules, err := Load(rulesName)
	if err != nil {
		return fail(err)
	}
	rows, err := evaluate(current, rules, base)
	if err != nil {
		return fail(err)
	}
	code, err := check(rows, junit, out, en)
	if err != nil {
		return fail(err)
	}
	return code
}

func diffMD(changes []Delta, en bool) string {
	title, warn, empty := "指标 | 基线 | 当前 | 差值 | 结果", "退化", "所有指标相同。"
	if en {
		title, warn, empty = "Metric | Base | Current | Delta | Result", "Regression", "No changes."
	}
	var b strings.Builder
	for _, row := range changes {
		if row.Delta == 0 && row.Missing == "" {
			continue
		}
		if b.Len() == 0 {
			fmt.Fprintf(&b, "| %s |\n|---|---:|---:|---:|---|\n", title)
		}
		a, c, d := fmt.Sprint(row.Base), fmt.Sprint(row.Current), fmt.Sprintf("%+.6g", row.Delta)
		status := ""
		if row.Regression {
			status = warn
		}
		if row.Missing == "base" {
			a, d = "—", "—"
		}
		if row.Missing == "current" {
			c, d = "—", "—"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", row.Metric, a, c, d, status)
	}
	if b.Len() == 0 {
		return empty + "\n"
	}
	return b.String()
}

type testCase struct {
	Name    string  `xml:"name,attr"`
	Failure *string `xml:"failure,omitempty"`
}

type suite struct {
	XMLName  xml.Name   `xml:"testsuite"`
	Name     string     `xml:"name,attr"`
	Tests    int        `xml:"tests,attr"`
	Failures int        `xml:"failures,attr"`
	Cases    []testCase `xml:"testcase"`
}

// 即使用户把输出路径指向原抓包的硬链接或符号链接，也不截断已有文件。
func writeJUnit(path string, s suite) error {
	if !strings.EqualFold(filepath.Ext(path), ".xml") {
		return fmt.Errorf("--junit 需要新的 .xml 文件路径")
	}
	raw, err := xml.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func check(rows []assertion, junit string, out io.Writer, en bool) (int, error) {
	var reasons strings.Builder
	tests := suite{Name: "PacketLab", Tests: len(rows)}
	for _, row := range rows {
		tc := testCase{Name: row.name}
		if row.got > row.limit {
			tests.Failures++
			message := fmt.Sprintf("%g > %g", row.got, row.limit)
			tc.Failure = &message
			fmt.Fprintf(&reasons, "- %s: %s\n", row.name, message)
		}
		tests.Cases = append(tests.Cases, tc)
	}
	if junit != "" {
		if err := writeJUnit(junit, tests); err != nil {
			return 2, err
		}
	}
	status, code := "PASS", 0
	if tests.Failures > 0 {
		status, code = "FAIL", 1
	}
	label := "项通过"
	if en {
		label = "passed"
	}
	_, err := fmt.Fprintf(out, "## %s · %d/%d %s\n\n%s", status, tests.Tests-tests.Failures, tests.Tests, label, reasons.String())
	return code, err
}
