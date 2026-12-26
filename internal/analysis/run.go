// Package analysis 将同一行字段交给基线与专项插件。文件之间并行，单文件按原帧顺序处理。
package analysis

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"math"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"packetlab/internal/baseline"
	"packetlab/internal/capture"
	"packetlab/internal/index"
	"packetlab/internal/model"
	"packetlab/internal/task"
	"packetlab/internal/transport"
	"packetlab/internal/wireless"
)

type Options struct {
	Profile, Lang string
	Rules         model.Rules
	Capture       capture.Options
	Manual        map[int]float64
}

func Probe(ctx context.Context) (capture.Tools, error) {
	return capture.Probe(ctx, slices.Concat(baseline.Fields, transport.Fields, wireless.Fields))
}
func workers(profile string, cpu int) int {
	switch profile {
	case "eco":
		return 1
	case "balanced":
		return min(4, max(1, cpu/2))
	case "fast":
		return max(1, cpu)
	}
	return 0
}

// Run 只发布完整索引，任意一个文件失败即取消其它提取进程。
func Run(ctx context.Context, tools capture.Tools, t *task.Task, sources []model.Source, o Options) error {
	count := min(workers(o.Profile, runtime.NumCPU()), len(sources))
	if count == 0 || len(sources) > 64 {
		return errors.New("请提供 1–64 个抓包并选择 eco、balanced 或 fast")
	}
	if o.Lang != "zh" && o.Lang != "en" {
		return errors.New("语言须为 zh 或 en")
	}
	if o.Profile == "eco" {
		o.Capture.Eco = true
	}
	r := &model.Report{Schema: "1.0", ID: t.ID, Created: t.Created, Engine: tools.Version, Lang: o.Lang, Disabled: o.Rules.Disabled, Warnings: slices.Clone(tools.Warnings), Sources: sources, Metrics: map[string]float64{}, Counts: map[string]int{}}
	db, err := index.Open(filepath.Join(t.Dir, task.DB))
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	log.Printf("任务 %s：%d 个输入，%s，%d 个工作线程", t.ID, len(sources), o.Profile, count)
	all := make([]*baseline.Analyzer, len(sources))
	if o.Capture.KeepChunks {
		t.Chunks = make([][]task.File, len(sources))
	}
	var next atomic.Int32
	var wg sync.WaitGroup
	// 只跨文件并行，同一文件按分片保序，避免重排跨片握手状态和原始帧号。
	// eco 使用一个工作线程和低优先级子进程，不改变 Web 服务的全局调度。
	for range count {
		wg.Go(func() {
			for ctx.Err() == nil {
				i := int(next.Add(1)) - 1
				if i >= len(sources) {
					return
				}
				s := &sources[i]
				path := t.Files[s.ID].Path
				opts := o
				if opts.Capture.KeepChunks {
					opts.Capture.OnChunk = func(_ int, path string) error {
						f, err := task.SourceFile(path)
						if err != nil {
							return err
						}
						t.Chunks[i] = append(t.Chunks[i], f)
						return nil
					}
				}
				a, e := readOne(ctx, db, tools, path, t.Dir, s, opts)
				if e != nil {
					cancel(fmt.Errorf("%s: %w", s.Name, e))
					return
				}
				all[i] = a
			}
		})
	}
	wg.Wait()
	if err = context.Cause(ctx); err != nil {
		return err
	}
	for _, s := range sources {
		merge(r.Metrics, s.Metrics)
	}
	baseline.Finish(all, r, o.Manual)
	if slices.ContainsFunc(sources, func(s model.Source) bool { return len(s.Chunks) > 1 }) {
		msg := "tshark 在分片边界重建协议状态。涉及握手、重组或解密时，用 --chunk-mb 0 复查。"
		if r.Lang == "en" {
			msg = "tshark resets protocol state at chunk boundaries. Recheck handshakes, reassembly or decryption with --chunk-mb 0."
		}
		r.Warnings = append(r.Warnings, msg)
	}
	if len(tools.Missing) > 0 {
		for i := range sources {
			omitMissing(sources[i].Metrics, tools.Missing)
		}
		omitMissing(r.Metrics, tools.Missing)
	}
	if err = db.Finalize(r); err != nil {
		return err
	}
	if o.Rules.Enabled("cross.window") {
		visit := correlate(r, o.Rules.Threshold("cross.window_ms", 2000)/1000)
		if err = db.Walk(func(e model.Event) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return visit(e)
		}); err != nil {
			return err
		}
		if err = db.SaveLinks(r.Links); err != nil {
			return err
		}
	}
	t.Report = r
	return t.Freeze()
}

func readOne(ctx context.Context, db *index.Store, tools capture.Tools, path, dir string, s *model.Source, o Options) (*baseline.Analyzer, error) {
	var eventErr error
	emit := func(e model.Event) {
		if eventErr != nil {
			return
		}
		// 不将超长 Expert 文本复制到几百条报告摘要里。
		if len(e.Detail) > 1024 {
			e.Detail = strings.ToValidUTF8(e.Detail[:1024], "") + "…"
		}
		eventErr = db.AddEvent(e)
	}
	base := baseline.New(o.Rules, o.Lang, emit)
	tcp := transport.New(o.Rules, o.Lang, emit)
	wifi := wireless.New(o.Rules, o.Lang, emit)
	err := tools.Read(ctx, path, dir, s.ID, o.Capture, func(f model.Frame) error {
		if s.Frames == 0 {
			s.Start = f.Time
			s.End = f.Time
		}
		s.Start = math.Min(f.Time, s.Start)
		s.End = math.Max(f.Time, s.End)
		s.Frames++
		if len(s.Chunks) < f.Chunk {
			s.Chunks = append(s.Chunks, model.Chunk{ID: f.Chunk, First: f.Number})
		}
		s.Chunks[f.Chunk-1].Last = f.Number
		if err := db.AddFrame(f); err != nil {
			return err
		}
		base.Feed(f)
		tcp.Feed(f)
		wifi.Feed(f)
		return eventErr
	})
	if err != nil {
		return nil, err
	}
	if s.Frames == 0 {
		return nil, errors.New("没有可分析的帧")
	}
	s.Metrics = tcp.Finish()
	maps.Copy(s.Metrics, wifi.Finish())
	return base, eventErr
}

// 多点抓包可能重复观察同一个包。计数是观测总数，分位数、比率和时延取各点最大值，避免平均掉局部退化。
func merge(dst, src map[string]float64) {
	for k, v := range src {
		if strings.HasSuffix(k, "_rate") || strings.HasSuffix(k, "_ms") || strings.HasSuffix(k, "_pct") || strings.HasSuffix(k, "_bps") {
			dst[k] = max(dst[k], v)
		} else {
			dst[k] += v
		}
	}
}

// 关键字段不可用时不能把缺测写成零并放行 CI。
func omitMissing(m map[string]float64, missing []string) {
	for _, field := range missing {
		switch field {
		case "_ws.expert.severity":
			delete(m, "expert.error")
			delete(m, "expert.warn")
			delete(m, "expert.note")
		case "tcp.analysis.retransmission":
			delete(m, "tcp.retransmissions")
			delete(m, "tcp.retransmission_rate")
		case "dns.flags.response", "dns.id":
			maps.DeleteFunc(m, func(k string, _ float64) bool { return strings.HasPrefix(k, "dns.") })
		case "dns.flags.rcode":
			for _, k := range []string{"dns.servfail", "dns.nxdomain", "dns.refused"} {
				delete(m, k)
				delete(m, k+"_rate")
			}
		case "wlan.fc.retry":
			delete(m, "wifi.retry_rate")
		case "wlan.fixed.status_code", "wlan.fc.type_subtype":
			delete(m, "wifi.auth_failures")
			delete(m, "wifi.assoc_failures")
		case "ieee1905.message_id", "ieee1905.message_type":
			delete(m, "mesh.cmdu_timeouts")
		}
	}
}
