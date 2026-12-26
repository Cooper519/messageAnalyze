// Package model 定义单遍提取、索引与离线报告共用的事实契约。时间戳单位为 Unix 秒，偏移为毫秒。
package model

import "strings"

// Frame 只在流式回调中有效；F 的键是原始 Wireshark 字段名，多值以逗号分隔。
type Frame struct {
	File, Chunk, Number, Length int
	Time                        float64
	Src, Dst, Protocol          string
	F                           map[string]string
}

func (f Frame) Get(keys ...string) string {
	for _, k := range keys {
		if v := f.F[k]; v != "" {
			return v
		}
	}
	return ""
}
func (f Frame) IDs() string {
	return strings.Join([]string{f.Src, f.Dst, f.Get("eth.src"), f.Get("eth.dst"), f.Get("wlan.sa"), f.Get("wlan.da"), f.Get("wlan.bssid")}, " ")
}

type Event struct {
	File       int     `json:"file"`
	Chunk      int     `json:"chunk"`
	Frame      int     `json:"frame"`
	Time       float64 `json:"time"`
	Aligned    float64 `json:"aligned"`
	RuleID     string  `json:"rule_id"`
	Severity   string  `json:"severity"`
	Confidence string  `json:"confidence"`
	Title      string  `json:"title"`
	Detail     string  `json:"detail"`
	Filter     string  `json:"filter"`
	Protocol   string  `json:"protocol"`
	Src        string  `json:"src"`
	Dst        string  `json:"dst"`
	IDs        string  `json:"ids,omitempty"`
}
type Emit func(Event)
type Rules struct {
	Disabled   []string           `json:"disabled" yaml:"disabled"`
	Thresholds map[string]float64 `json:"thresholds" yaml:"thresholds"`
	Limits     map[string]float64 `json:"limits" yaml:"limits"`
}

func (r Rules) Enabled(id string) bool {
	for _, s := range r.Disabled {
		if id == s || strings.HasSuffix(s, ".*") && strings.HasPrefix(id, strings.TrimSuffix(s, "*")) {
			return false
		}
	}
	return true
}
func (r Rules) Threshold(id string, d float64) float64 {
	if v, ok := r.Thresholds[id]; ok {
		return v
	}
	return d
}

type Source struct {
	ID         int                `json:"id"`
	Name       string             `json:"name"`
	Role       string             `json:"role"`
	Size       int64              `json:"size"`
	Frames     int                `json:"frames"`
	Start      float64            `json:"start"`
	End        float64            `json:"end"`
	OffsetMS   float64            `json:"offset_ms"`
	Confidence string             `json:"confidence"`
	Anchors    int                `json:"anchors"`
	Chunks     []Chunk            `json:"chunks"`
	Metrics    map[string]float64 `json:"metrics"`
}
type Chunk struct {
	ID    int `json:"id"`
	First int `json:"first"`
	Last  int `json:"last"`
}
type Counter struct {
	Name    string `json:"name"`
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
}
type Point struct {
	Time    float64 `json:"time"`
	Packets int64   `json:"packets"`
	Bytes   int64   `json:"bytes"`
}
type Link struct {
	A          Event  `json:"a"`
	B          Event  `json:"b"`
	Confidence string `json:"confidence"`
	Kind       string `json:"kind"`
}
type Report struct {
	Disabled      []string           `json:"disabled,omitempty"`
	Stacks        []Counter          `json:"stacks"`
	Schema        string             `json:"schema"`
	ID            string             `json:"id"`
	Created       string             `json:"created"`
	Lang          string             `json:"lang"`
	Engine        string             `json:"engine"`
	Warnings      []string           `json:"warnings"`
	Sources       []Source           `json:"sources"`
	Start         float64            `json:"start"`
	End           float64            `json:"end"`
	Metrics       map[string]float64 `json:"metrics"`
	Protocols     []Counter          `json:"protocols"`
	Conversations []Counter          `json:"conversations"`
	Endpoints     []Counter          `json:"endpoints"`
	Traffic       []Point            `json:"traffic"`
	Counts        map[string]int     `json:"counts"`
	Events        []Event            `json:"events"`
	Links         []Link             `json:"links"`
}
