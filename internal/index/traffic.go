package index

import (
	"errors"
	"math"

	"packetlab/internal/model"
)

// 每文件从微秒桶起步，超出容量时合并相邻桶。只降采样时间，不丢包数和字节数。
type histogram struct {
	shift uint
	bins  map[int64]model.Point
}

func (h *histogram) add(t float64, n int) {
	if h.bins == nil {
		h.bins = make(map[int64]model.Point)
	}
	key := int64(math.Floor(t*1e6)) >> h.shift
	p := h.bins[key]
	p.Packets++
	p.Bytes += int64(n)
	h.bins[key] = p
	for len(h.bins) > 1024 {
		merged := make(map[int64]model.Point)
		for k, v := range h.bins {
			m := merged[k>>1]
			m.Packets += v.Packets
			m.Bytes += v.Bytes
			merged[k>>1] = m
		}
		h.shift++
		h.bins = merged
	}
}

// mergeTraffic 在时钟偏移确定后重采样。报告桶以对齐后的区间起点标记，空闲段补零。
func mergeTraffic(r *model.Report, files map[int]*histogram) ([]model.Point, error) {
	size := 0
	for _, h := range files {
		size += len(h.bins)
	}
	if size == 0 {
		return []model.Point{}, nil
	}
	size = min(240, size)
	if r.Start >= r.End {
		size = 1
	}
	width := (r.End - r.Start) / float64(size)
	result := make([]model.Point, size)
	for i := range result {
		result[i].Time = r.Start + float64(i)*width
	}
	remaining := len(files)
	for _, src := range r.Sources {
		h := files[src.ID]
		if h == nil {
			continue
		}
		remaining--
		step := math.Ldexp(1e-6, int(h.shift))
		for k, v := range h.bins {
			t := (float64(k)+0.5)*step + src.OffsetMS/1000
			i := 0
			if width > 0 {
				i = min(size-1, max(0, int((t-r.Start)/width)))
			}
			result[i].Packets += v.Packets
			result[i].Bytes += v.Bytes
		}
	}
	if remaining != 0 {
		return nil, errors.New("流量统计缺少对应文件的校时记录")
	}
	return result, nil
}
