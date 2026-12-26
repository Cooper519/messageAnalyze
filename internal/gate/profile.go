// Package gate 读取分析规则，并对已生成的事实报告执行 CI 断言。
package gate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
	"packetlab/internal/model"
)

// 场景下的比率均为 0–1。缺少分母时不能用 0 代替未测量。
var profiles = map[string]map[string]float64{
	"default": {"expert.error": 0},
	"dns":     {"dns.timeout_rate": .01, "dns.servfail": 0},
	"tcp":     {"tcp.retransmission_rate": .02, "tcp.syn_failed": 0},
	"wifi":    {"wifi.auth_failures": 0, "wifi.assoc_failures": 0, "wifi.retry_rate": .10},
	"mesh":    {"mesh.cmdu_timeouts": 0, "count.mesh.channel_rejected": 0, "count.mesh.steering_failed": 0, "count.mesh.wsc_failed": 0},
}

var key = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)

// 文件输入仅限小型配置或报告，误传抓包时不读入整份文件。
func readFile(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > max {
		return nil, fmt.Errorf("%q 需为不超过 %d 字节的普通文件", path, max)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || int64(len(data)) > max {
		return nil, fmt.Errorf("%q 大小无效", path)
	}
	return data, nil
}

// Load 支持独立规则文件，或以 extends 选择内置场景后覆盖其中的上限。
func Load(nameOrPath string) (model.Rules, error) {
	var rules model.Rules
	if nameOrPath == "" {
		nameOrPath = "default"
	}
	if builtIn, ok := profiles[nameOrPath]; ok {
		rules.Limits = maps.Clone(builtIn)
		return rules, nil
	}
	data, err := readFile(nameOrPath, 1<<20)
	if err != nil {
		return rules, err
	}
	if strings.EqualFold(filepath.Ext(nameOrPath), ".json") && !json.Valid(data) {
		return rules, fmt.Errorf("JSON 规则文件无效：%s", nameOrPath)
	}
	// 使用指针区分 null 和数值 0，避免空值被不小心用作阈值。
	var raw struct {
		Extends    string              `yaml:"extends"`
		Disabled   []string            `yaml:"disabled"`
		Thresholds map[string]*float64 `yaml:"thresholds"`
		Limits     map[string]*float64 `yaml:"limits"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err = dec.Decode(&raw); err != nil {
		return rules, fmt.Errorf("规则解析失败：%w", err)
	}
	if dec.Decode(new(any)) != io.EOF {
		return rules, fmt.Errorf("仅支持单文档规则文件")
	}
	if raw.Extends == "" && len(raw.Disabled)+len(raw.Thresholds)+len(raw.Limits) == 0 {
		return rules, fmt.Errorf("规则文件为空")
	}
	limits := make(map[string]float64)
	if raw.Extends != "" {
		base, ok := profiles[raw.Extends]
		if !ok {
			return rules, fmt.Errorf("未知内置场景 %q", raw.Extends)
		}
		maps.Copy(limits, base)
	}
	rules = model.Rules{Disabled: raw.Disabled, Thresholds: make(map[string]float64), Limits: limits}
	for _, id := range rules.Disabled {
		if !key.MatchString(strings.TrimSuffix(id, ".*")) {
			return rules, fmt.Errorf("规则标识无效：%q", id)
		}
	}
	for k, v := range raw.Thresholds {
		if !validMetric(k, v) || (*v < 0 && !strings.HasSuffix(k, "_dbm")) {
			return rules, fmt.Errorf("分析阈值无效：%q", k)
		}
		rules.Thresholds[k] = *v
	}
	for k, v := range raw.Limits {
		if !validMetric(k, v) {
			return rules, fmt.Errorf("门禁上限无效：%q", k)
		}
		limits[k] = *v
	}
	for k, n := range limits {
		if id, ok := strings.CutPrefix(k, "count."); ok && (!key.MatchString(id) || !rules.Enabled(id) || n < 0 || math.Trunc(n) != n) {
			return rules, fmt.Errorf("规则计数上限无效或该规则已禁用：%q", k)
		}
	}
	return rules, nil
}

func validMetric(k string, v *float64) bool {
	if !key.MatchString(k) || v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) {
		return false
	}
	if !strings.HasPrefix(k, "count.") && strings.HasSuffix(k, "_rate") {
		return *v >= 0 && *v <= 1
	}
	return true
}
