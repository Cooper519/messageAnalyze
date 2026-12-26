package capture

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
)

const diagnosticLimit = 2048

// stderrTail 只保留末尾两倍预算的原文。头部截断时必须整行丢弃，
// 否则可能仅留下密钥后半段，丢失识别它所需的 wpa-pwd 等前缀。
type stderrTail struct {
	data    []byte
	clipped bool
}

func (s *stderrTail) Write(p []byte) (int, error) {
	n := len(p)
	if extra := len(s.data) + n - 2*diagnosticLimit; extra > 0 {
		s.clipped = true
		skip := min(extra, len(s.data))
		s.data = s.data[skip:]
		p = p[extra-skip:]
	}
	s.data = append(s.data, p...)
	return n, nil
}

var sensitive = regexp.MustCompile(`(?i)(?:wpa-(?:pwd|psk)|uat[ \t]*:|80211_keys|tls\.keylog_file|sslkeylogfile|lua_script)[^\r\n]*|[a-z0-9+_=-]{32,}`)

// 未加引号的 Unix 绝对路径不能从单词内部开始，避免把 TCP/UDP、I/O 等当作路径。
var localPath = regexp.MustCompile(`(?i)"(?:[a-z]:)?[/\\][^"\r\n]*"|'(?:[a-z]:)?[/\\][^'\r\n]*'|(?:[a-z]:[/\\]|\\|\B/)[^:\r\n]*`)

// 工具可能原样回显选项，或只打印未加前缀的密钥值。先脱敏，再裁剪显示长度。
func (s *stderrTail) failure(cmd *exec.Cmd, err error) error {
	if err == nil || len(s.data) == 0 {
		return err
	}
	msg := string(s.data)
	if s.clipped {
		_, msg, _ = strings.Cut(msg, "\n")
	}
	for _, arg := range cmd.Args {
		if strings.HasPrefix(arg, "uat:80211_keys:") {
			_, value, _ := strings.Cut(arg, `","`)
			key, _, _ := strings.Cut(strings.TrimSuffix(value, `"`), ":")
			if key != "" {
				msg = strings.ReplaceAll(msg, key, "[已隐藏]")
				if plain, e := url.PathUnescape(key); e == nil && plain != key {
					msg = strings.ReplaceAll(msg, plain, "[已隐藏]")
				}
			}
		}
	}
	// 先处理密钥，避免同一行的路径匹配吞掉后续密钥的标记。
	msg = sensitive.ReplaceAllString(msg, "[已隐藏]")
	msg = localPath.ReplaceAllString(msg, "[路径]")
	msg = strings.Join(strings.Fields(msg), " ")
	if len(msg) > diagnosticLimit {
		msg = msg[len(msg)-diagnosticLimit:]
	}
	msg = strings.ToValidUTF8(msg, "")
	if msg == "" {
		return err
	}
	return fmt.Errorf("%w；stderr: %s", err, msg)
}

// run 供探测、预检与分片共用；成功时忽略 stderr，取消时保留上下文错误。
func run(ctx context.Context, cmd *exec.Cmd, out io.Writer) error {
	var tail stderrTail
	cmd.Stdout, cmd.Stderr = out, &tail
	err := cmd.Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return tail.failure(cmd, err)
}
