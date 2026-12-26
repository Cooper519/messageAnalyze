package transport

import (
	"fmt"
	"slices"
	"strings"

	"packetlab/internal/model"
)

type transaction struct {
	query       model.Event
	name, qtype string
}
type question struct {
	start      float64
	queries    int
	truncated  *model.Event
	lastAnswer float64
	addresses  string
}
type slowReply struct {
	event model.Event
	ms    float64
}
type dnsState struct {
	pending   recent[transaction]
	questions recent[question]
	rtt       latency
	slow      []slowReply
}

// 用有方向的地址、端口、传输协议和事务号匹配。域名和类型单独保留，
// 既识别 ID 复用，又允许 SERVFAIL 等缺少问题区的响应正常配对。
func (a *Analyzer) feedDNS(f model.Frame) {
	m := a.metrics
	response := flag(f.Get("dns.flags.response"))
	tcp := f.Get("tcp.srcport", "tcp.stream") != ""
	network := "udp"
	if tcp {
		network = "tcp"
	}
	client, server := f.Src, f.Dst
	cp, sp := first(f.Get(network+".srcport")), first(f.Get(network+".dstport"))
	if response {
		client, server = server, client
		cp, sp = sp, cp
	}
	txid := first(f.Get("dns.id"))
	tx := strings.Join([]string{network, client, cp, server, sp, txid}, "\x00")
	name := strings.ToLower(strings.TrimSuffix(first(f.Get("dns.qry.name")), "."))
	qtype := first(f.Get("dns.qry.type"))
	key := strings.Join([]string{client, server, name, qtype}, "\x00")
	var q *question
	if name != "" {
		q = a.dns.questions.ensure(key, func(*question) { m["dns.evictions"]++ })
	}
	if !response {
		m["dns.queries"]++
		if q != nil {
			a.query(f, q, name, tcp)
		}
		if txid == "" {
			m["dns.no_id"]++
			return
		}
		req := a.dns.pending.ensure(tx, func(t *transaction) {
			m["dns.evictions"]++
			a.noReply(t, f.Time, true)
		})
		if req.query.Frame != 0 {
			// 同一事务在期限内重发只算一次；超过时限后相同 ID 可以开启新事务。
			if req.name == name && req.qtype == qtype && (f.Time-req.query.Time)*1000 < a.rules.Threshold("dns.timeout_ms", 2000) {
				m["dns.repeated"]++
				return
			}
			a.noReply(req, f.Time, false)
		}
		m["dns.transactions"]++
		req.query = mark(f, "DNS")
		req.name = strings.Clone(name)
		req.qtype = strings.Clone(qtype)
		return
	}
	m["dns.responses"]++
	req := a.dns.pending.get(tx)
	if req != nil && (name == "" || req.name == name) && (qtype == "" || req.qtype == "" || req.qtype == qtype) {
		a.dns.pending.remove(tx)
		if name == "" {
			name = req.name
		}
	} else {
		m["dns.unmatched_responses"]++
		req = nil
	}
	ms, ok := millis(f.Get("dns.time"))
	if req != nil {
		elapsed := (f.Time - req.query.Time) * 1000
		if !ok && elapsed >= 0 {
			ms, ok = elapsed, true
		}
		if elapsed >= a.rules.Threshold("dns.timeout_ms", 2000) {
			m["dns.timeouts"]++
			e := req.query
			e.Filter += fmt.Sprintf(" || frame.number == %d", f.Number)
			a.finding(e, "dns.timeout", "warn", "high", "DNS 响应超过时限", "DNS response exceeded deadline", fmt.Sprintf("%s · %.2f ms", name, elapsed))
		}
	}
	if ok {
		a.dns.rtt.add(ms)
		if ms >= a.rules.Threshold("dns.slow_ms", 250) {
			m["dns.slow_count"]++
			a.slow(f, req, name, ms)
		}
	}
	code, valid := integer(f.Get("dns.flags.rcode"))
	if valid {
		m["dns.rcodes"]++
		status := ""
		switch code {
		case 2:
			status = "SERVFAIL"
		case 3:
			status = "NXDOMAIN"
		case 5:
			status = "REFUSED"
		}
		if status != "" {
			id := "dns." + strings.ToLower(status)
			m[id]++
			a.finding(mark(f, "DNS"), id, "warn", "high", "DNS 返回 "+status, "DNS returned "+status, fmt.Sprintf("%s · dns.flags.rcode == %d", name, code))
		}
	}
	if flag(f.Get("dns.flags.truncated")) {
		m["dns.truncated"]++
		e := mark(f, "DNS")
		if !tcp && q != nil {
			q.truncated = &e
		}
		a.finding(e, "dns.truncated", "note", "high", "DNS 响应被截断", "Truncated DNS response", name+" · dns.flags.truncated == 1")
		return
	}
	if code == 0 && q != nil {
		a.answer(f, q, name)
	}
}

func (a *Analyzer) query(f model.Frame, q *question, name string, tcp bool) {
	window := a.rules.Threshold("dns.storm_ms", 1000)
	if q.queries == 0 || f.Time < q.start || (f.Time-q.start)*1000 >= window {
		q.start, q.queries = f.Time, 0
	}
	q.queries++
	if q.queries == int(a.rules.Threshold("dns.storm_count", 10)) {
		a.metrics["dns.storm"]++
		a.finding(mark(f, "DNS"), "dns.storm", "warn", "medium", "DNS 重复查询密集", "Repeated DNS queries", fmt.Sprintf("%s · %d / %.0f ms", name, q.queries, window))
	}
	if tcp && q.truncated != nil {
		ms := (f.Time - q.truncated.Time) * 1000
		if ms >= 0 && ms <= a.rules.Threshold("dns.fallback_ms", 5000) {
			a.metrics["dns.tcp_fallback"]++
			e := mark(f, "DNS")
			e.Filter += " || " + q.truncated.Filter
			a.finding(e, "dns.tcp_fallback", "note", "medium", "截断后通过 TCP 重查", "TCP retry after truncated UDP response", fmt.Sprintf("%s · %.2f ms", name, ms))
		}
		q.truncated = nil
	}
}

// 只保留最慢的 N 条证据；总数和分位数仍覆盖所有可测响应。
func (a *Analyzer) slow(f model.Frame, req *transaction, name string, ms float64) {
	limit := max(1, min(100, int(a.rules.Threshold("dns.slow_top", 10))))
	d := &a.dns
	if len(d.slow) == limit && d.slow[limit-1].ms >= ms {
		return
	}
	e := mark(f, "DNS")
	if req != nil {
		e.Filter += " || " + req.query.Filter
	}
	e.Detail = fmt.Sprintf("%s · %.2f ms", name, ms)
	i := len(d.slow)
	for i > 0 && ms > d.slow[i-1].ms {
		i--
	}
	d.slow = slices.Insert(d.slow, i, slowReply{e, ms})
	if len(d.slow) > limit {
		d.slow = d.slow[:limit]
	}
}

// dns.a/aaaa 也可能来自附加区。按回答区 RR 的类型和属主走 CNAME 链，
// 只比较目标名字的地址集合，忽略同一集合内的顺序变化。
func (a *Analyzer) answer(f model.Frame, q *question, name string) {
	var addresses []string
	depth := 0
	if f.Get("dns.resp.type") != "" {
		types := strings.Split(f.Get("dns.resp.type"), ",")
		owners := strings.Split(f.Get("dns.resp.name"), ",")
		count, ok := integer(f.Get("dns.count.answers"))
		if !ok {
			count = len(types)
		}
		target := name
		values := map[int]string{1: f.Get("dns.a"), 28: f.Get("dns.aaaa"), 5: f.Get("dns.cname")}
		for i, t := range types[:min(len(types), count)] {
			typ, _ := integer(t)
			value, rest, _ := strings.Cut(values[typ], ",")
			values[typ] = rest
			if value == "" || i >= len(owners) || !strings.EqualFold(strings.TrimSuffix(owners[i], "."), target) {
				continue
			}
			if typ == 5 {
				depth++
				target = strings.TrimSuffix(value, ".")
			} else {
				addresses = append(addresses, value)
			}
		}
	} else {
		if cn := f.Get("dns.cname"); cn != "" {
			depth = 1 + strings.Count(cn, ",")
		}
		for _, k := range []string{"dns.a", "dns.aaaa"} {
			if v := f.Get(k); v != "" {
				addresses = append(addresses, strings.Split(v, ",")...)
			}
		}
	}
	if depth > int(a.rules.Threshold("dns.cname_max", 5)) {
		a.metrics["dns.cname_long"]++
		a.finding(mark(f, "DNS"), "dns.cname_long", "warn", "medium", "CNAME 链过长", "Long CNAME chain", fmt.Sprintf("%s · %d CNAME", name, depth))
	}
	if len(addresses) == 0 || len(addresses) > 64 {
		return
	}
	slices.Sort(addresses)
	next := strings.Join(slices.Compact(addresses), ",")
	gap := (f.Time - q.lastAnswer) * 1000
	if q.addresses != "" && next != q.addresses && gap >= 0 && gap <= a.rules.Threshold("dns.ip_change_ms", 30000) {
		a.metrics["dns.ip_change"]++
		a.finding(mark(f, "DNS"), "dns.ip_change", "note", "low", "DNS 回答地址变化", "DNS address set changed", name+" · "+q.addresses+" → "+next)
	}
	q.addresses = strings.Clone(next)
	q.lastAnswer = f.Time
}

func (a *Analyzer) noReply(req *transaction, until float64, evicted bool) {
	ms := (until - req.query.Time) * 1000
	if ms >= a.rules.Threshold("dns.timeout_ms", 2000) {
		a.metrics["dns.timeouts"]++
		a.finding(req.query, "dns.timeout", "warn", "medium", "时限内未见 DNS 响应", "No DNS response within deadline", fmt.Sprintf("%s · ≥ %.0f ms", req.name, ms))
	} else if !evicted {
		a.metrics["dns.unanswered"]++
		a.finding(req.query, "dns.unanswered", "note", "low", "未见响应，观察时间不足", "No DNS reply in partial observation window", req.name)
	}
}

func (a *Analyzer) finishDNS() {
	d := &a.dns
	m := a.metrics
	d.pending.each(func(req *transaction) { a.noReply(req, a.end, false) })
	for _, reply := range d.slow {
		a.finding(reply.event, "dns.slow", "warn", "high", "DNS 慢查询", "Slow DNS query", reply.event.Detail)
	}
	d.rtt.export(m, "dns.rtt")
	if m["dns.transactions"] > 0 {
		m["dns.timeout_rate"] = m["dns.timeouts"] / m["dns.transactions"]
	}
	if m["dns.rcodes"] > 0 {
		for _, id := range []string{"dns.nxdomain", "dns.servfail", "dns.refused"} {
			m[id+"_rate"] = m[id] / m["dns.rcodes"]
		}
	}
}
