package baseline

import (
	"fmt"
	"hash/crc64"
	"log"
	"math"
	"slices"
	"strings"

	"packetlab/internal/model"
)

// 固定槽位让各文件独立、确定地抽取同一批指纹。槽内只保留排序最小的候选，
// 键值相等才匹配；同一文件重复的指纹（如 SYN 重传）不用于估算偏移。
const slots = 8192

var table = crc64.MakeTable(crc64.ECMA)

type anchor struct {
	key      string
	rank     uint64
	at       float64
	repeated bool
}

func fingerprint(f model.Frame) string {
	v := f.F
	var fields []string
	switch {
	case v["dns.id"] != "" && f.Src != "" && f.Dst != "":
		fields = []string{"dns", f.Src, f.Dst, v["dns.id"], v["dns.flags.response"], v["dns.qry.name"], v["dns.qry.type"]}
	case (v["tcp.flags.syn"] == "1" || strings.EqualFold(v["tcp.flags.syn"], "true")) && f.Src != "" && f.Dst != "" && v["tcp.seq_raw"] != "":
		fields = []string{"tcp", f.Src, f.Dst, v["tcp.srcport"], v["tcp.dstport"], v["tcp.seq_raw"], v["tcp.flags.ack"]}
	case v["arp.opcode"] != "" && v["arp.src.proto_ipv4"] != "" && v["arp.dst.proto_ipv4"] != "":
		fields = []string{"arp", v["arp.opcode"], v["arp.src.hw_mac"], v["arp.src.proto_ipv4"], v["arp.dst.proto_ipv4"]}
	case v["ieee1905.message_id"] != "" && v["ieee1905.message_type"] != "" && f.Src != "":
		fields = []string{"1905", f.Src, f.Dst, v["ieee1905.message_type"], v["ieee1905.message_id"]}
	default:
		return ""
	}
	return strings.Join(fields, "\x00")
}

func (a *Analyzer) remember(f model.Frame) {
	key := fingerprint(f)
	if key == "" || len(key) > 512 {
		return
	}
	rank := crc64.Checksum([]byte(key), table)
	slot := uint16(rank % slots)
	old, ok := a.anchors[slot]
	if !ok || rank < old.rank || (rank == old.rank && key < old.key) {
		a.anchors[slot] = anchor{key: key, rank: rank, at: f.Time}
	} else if key == old.key && !old.repeated {
		old.repeated = true
		a.anchors[slot] = old
	}
}

func median(v []float64) float64 {
	return (v[len(v)/2] + v[(len(v)-1)/2]) / 2
}

// 以共享帧的中位时差抗离群；若中位数附近不存在多数，不做校时。
func (a *Analyzer) estimate(reference *Analyzer) (float64, int, string) {
	var deltas []float64
	for slot, x := range a.anchors {
		y := reference.anchors[slot]
		if x.key == y.key && !x.repeated && !y.repeated {
			deltas = append(deltas, (y.at-x.at)*1000)
		}
	}
	if len(deltas) == 0 {
		return 0, 0, "none"
	}
	slices.Sort(deltas)
	mid := median(deltas)
	close := deltas[:0]
	for _, v := range deltas {
		if math.Abs(v-mid) <= 50 {
			close = append(close, v)
		}
	}
	if len(close) <= len(deltas)/2 {
		return 0, 0, "none"
	}
	confidence := "low"
	if len(close) >= 5 && close[len(close)-1]-close[0] <= 10 {
		confidence = "high"
	} else if len(close) >= 2 {
		confidence = "medium"
	}
	// Unix 秒以 float64 存储，输出至微秒避免显示浮点尾数。
	return math.Round(median(close)*1000) / 1000, len(close), confidence
}

// 文件 1 和手工指定偏移的文件构成参考系。只用直接共享锚点，不传递估算误差。
func align(all []*Analyzer, r *model.Report, manual map[int]float64) {
	if len(all) == 0 {
		return
	}
	refs := []int{0}
	for i := range r.Sources {
		s := &r.Sources[i]
		s.OffsetMS, s.Anchors, s.Confidence = 0, 0, "none"
		if ms, ok := manual[s.ID]; ok {
			s.OffsetMS, s.Confidence = ms, "manual"
			if i != 0 {
				refs = append(refs, i)
			}
		} else if i == 0 {
			s.Confidence = "reference"
		}
	}
	for i, a := range all {
		s := &r.Sources[i]
		if s.Confidence != "none" {
			continue
		}
		for _, j := range refs {
			ms, n, confidence := a.estimate(all[j])
			if n > s.Anchors {
				s.OffsetMS, s.Anchors, s.Confidence = r.Sources[j].OffsetMS+ms, n, confidence
			}
		}
		if s.Anchors == 0 {
			msg := "文件 %d 没有可靠的共享锚点，保留原始时间，跳过跨文件关联。"
			if r.Lang == "en" {
				msg = "File %d: no reliable shared anchors; timestamps unchanged, cross-file links skipped."
			}
			r.Warnings = append(r.Warnings, fmt.Sprintf(msg, s.ID))
		}
		log.Printf("时钟对齐：文件 %d，锚点 %d，偏移 %+.3f ms，置信度 %s", s.ID, s.Anchors, s.OffsetMS, s.Confidence)
	}
}
