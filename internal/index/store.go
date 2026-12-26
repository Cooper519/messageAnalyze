// Package index 将单遍提取的统计和证据写入任务 SQLite，不保存原始帧。
package index

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	_ "modernc.org/sqlite"
	"packetlab/internal/model"
)

const batchSize = 4096
const schema = `
CREATE TABLE files(id INTEGER PRIMARY KEY, name TEXT, role TEXT, frames INTEGER, offset_ms REAL, confidence TEXT, metrics BLOB);
CREATE TABLE chunks(file INTEGER, chunk INTEGER, first_frame INTEGER, last_frame INTEGER, PRIMARY KEY(file,chunk)) WITHOUT ROWID;
CREATE TABLE counters(kind TEXT, name TEXT, packets INTEGER, bytes INTEGER, PRIMARY KEY(kind,name)) WITHOUT ROWID;
CREATE TABLE streams(file INTEGER, chunk INTEGER, protocol TEXT, stream TEXT, conversation TEXT,
 start REAL, end REAL, packets INTEGER, bytes INTEGER, PRIMARY KEY(file,chunk,protocol,stream)) WITHOUT ROWID;
CREATE TABLE events(id INTEGER PRIMARY KEY, file INTEGER, chunk INTEGER, frame INTEGER, time REAL,
 aligned REAL NOT NULL DEFAULT 0, rule_id TEXT, severity TEXT, confidence TEXT, title TEXT, detail TEXT,
 filter TEXT, protocol TEXT COLLATE NOCASE, src TEXT, dst TEXT, ids TEXT, conversation TEXT);
CREATE TABLE links(a_file INTEGER,a_frame INTEGER,a_rule TEXT,b_file INTEGER,b_frame INTEGER,b_rule TEXT,
 time REAL, kind TEXT,confidence TEXT);
CREATE INDEX links_time ON links(time);
CREATE TABLE summary(name TEXT PRIMARY KEY, data BLOB) WITHOUT ROWID;
`

type counterKey struct{ kind, name string }
type streamKey struct {
	file, chunk      int
	protocol, stream string
}
type streamStats struct {
	model.Counter
	start, end float64
}

// Store 每个任务一个，多个文件可并发提交。Finalize 收齐最后一批后才允许读取。
type Store struct {
	db       *sql.DB
	mu       sync.Mutex
	sealed   bool
	err      error
	pending  int
	counters map[counterKey]model.Counter
	streams  map[streamKey]streamStats
	events   []model.Event
	traffic  map[int]*histogram
}

// 使用 file: URI 让 SQLite 识别只读模式；转义文件名中的 #、?、% 等字符。
func connect(path, mode string) (*sql.DB, error) {
	p, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	p = filepath.ToSlash(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	uri := url.URL{Scheme: "file", Path: p, RawQuery: "mode=" + mode}
	db, err := sql.Open("sqlite", uri.String())
	if err == nil {
		db.SetMaxOpenConns(1)
	}
	return db, err
}

// Open 仅创建全新索引，拒绝复用或覆盖现存文件。
func Open(path string) (*Store, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	db, err := connect(path, "rw")
	if err != nil {
		return nil, err
	}
	if _, err = db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, counters: make(map[counterKey]model.Counter), streams: make(map[streamKey]streamStats), traffic: make(map[int]*histogram)}, nil
}

// Load 只读打开已完成的任务，不创建空库，也不将未完成的分析当作有效索引。
func Load(path string) (*Store, error) {
	db, err := connect(path, "ro")
	if err != nil {
		return nil, err
	}
	var ready int
	if err = db.QueryRow("SELECT 1 FROM summary WHERE name='metrics'").Scan(&ready); err != nil {
		db.Close()
		return nil, fmt.Errorf("无法读取已完成的任务索引: %w", err)
	}
	return &Store{db: db, sealed: true}, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sealed = true
	return s.db.Close()
}

func conversation(a, b string) string {
	if a == "" || b == "" {
		return ""
	}
	if a > b {
		a, b = b, a
	}
	return a + " ↔ " + b
}

func (s *Store) count(kind, name string, length int) {
	if name == "" {
		return
	}
	k := counterKey{kind, name}
	c := s.counters[k]
	c.Packets++
	c.Bytes += int64(length)
	s.counters[k] = c
}

func (s *Store) writable() error {
	if s.err != nil {
		return s.err
	}
	if s.sealed {
		return errors.New("索引已停止接收数据")
	}
	return nil
}

// AddFrame 只保留跨批次有界的流量桶；高基数的端点、对话和流按批累加到磁盘。
func (s *Store) AddFrame(f model.Frame) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return err
	}
	h := s.traffic[f.File]
	if h == nil {
		h = &histogram{}
		s.traffic[f.File] = h
	}
	h.add(f.Time, f.Length)
	s.count("endpoint", f.Src, f.Length)
	if f.Dst != f.Src {
		s.count("endpoint", f.Dst, f.Length)
	}
	pair := conversation(f.Src, f.Dst)
	s.count("conversation", pair, f.Length)
	// 分片后 tshark 会重新编号 stream；不可把相同编号的不同流合并。
	proto, stream := "tcp", f.Get("tcp.stream")
	if stream == "" {
		proto, stream = "udp", f.Get("udp.stream")
	}
	if stream != "" {
		k := streamKey{f.File, f.Chunk, proto, stream}
		c, ok := s.streams[k]
		if !ok {
			c.start = f.Time
			c.end = f.Time
			c.Name = pair
		}
		c.start = min(c.start, f.Time)
		c.end = max(c.end, f.Time)
		c.Packets++
		c.Bytes += int64(f.Length)
		s.streams[k] = c
	}
	return s.advance()
}

func (s *Store) AddEvent(e model.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return err
	}
	s.events = append(s.events, e)
	return s.advance()
}

func (s *Store) advance() error {
	s.pending++
	if s.pending >= batchSize {
		s.err = s.flush()
	}
	return s.err
}

func (s *Store) transaction(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

const eventFields = "file,chunk,frame,time,rule_id,severity,confidence,title,detail,filter,protocol,src,dst,ids"

func (s *Store) flush() error {
	if s.pending == 0 {
		return nil
	}
	err := s.transaction(func(tx *sql.Tx) error {
		counter, err := tx.Prepare(`INSERT INTO counters VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET
 packets=packets+excluded.packets,bytes=bytes+excluded.bytes`)
		if err != nil {
			return err
		}
		defer counter.Close()
		for k, c := range s.counters {
			if _, err := counter.Exec(k.kind, k.name, c.Packets, c.Bytes); err != nil {
				return err
			}
		}
		stream, err := tx.Prepare(`INSERT INTO streams VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET
 start=min(start,excluded.start),end=max(end,excluded.end),packets=packets+excluded.packets,bytes=bytes+excluded.bytes`)
		if err != nil {
			return err
		}
		defer stream.Close()
		for k, c := range s.streams {
			if _, err := stream.Exec(k.file, k.chunk, k.protocol, k.stream, c.Name, c.start, c.end, c.Packets, c.Bytes); err != nil {
				return err
			}
		}
		event, err := tx.Prepare("INSERT INTO events (" + eventFields + ",conversation) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
		if err != nil {
			return err
		}
		defer event.Close()
		for _, e := range s.events {
			if _, err := event.Exec(e.File, e.Chunk, e.Frame, e.Time, e.RuleID, e.Severity, e.Confidence, e.Title, e.Detail, e.Filter, e.Protocol, e.Src, e.Dst, e.IDs, conversation(e.Src, e.Dst)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("写入索引批次: %w", err)
	}
	clear(s.counters)
	clear(s.streams)
	clear(s.events)
	s.events = s.events[:0]
	s.pending = 0
	return nil
}

// Finalize 在全部偏移量确定后统一对齐事件；报告只取摘要，SQLite 可回查全部证据。
func (s *Store) Finalize(r *model.Report) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return err
	}
	s.sealed = true
	if err := s.flush(); err != nil {
		return err
	}
	traffic, err := mergeTraffic(r, s.traffic)
	if err != nil {
		return err
	}
	r.Traffic = traffic
	s.traffic = nil
	err = s.transaction(func(tx *sql.Tx) error {
		for _, f := range r.Sources {
			metrics, err := json.Marshal(f.Metrics)
			if err != nil {
				return err
			}
			if _, err = tx.Exec("INSERT INTO files VALUES(?,?,?,?,?,?,?)", f.ID, f.Name, f.Role, f.Frames, f.OffsetMS, f.Confidence, metrics); err != nil {
				return err
			}
			for _, c := range f.Chunks {
				if _, err = tx.Exec("INSERT INTO chunks VALUES(?,?,?,?)", f.ID, c.ID, c.First, c.Last); err != nil {
					return err
				}
			}
		}
		// 先批量校时，再建索引，避免逐帧维护多个排序树。缺少文件元数据时 NOT NULL 会阻止提交。
		if _, err := tx.Exec(`
UPDATE events SET aligned=time+(SELECT offset_ms FROM files WHERE files.id=events.file)/1000.0;
CREATE INDEX timeline ON events(aligned,file,frame,rule_id);
CREATE INDEX by_rule ON events(rule_id,aligned);
CREATE INDEX by_protocol ON events(protocol,aligned);
CREATE INDEX by_conversation ON events(conversation,aligned);
CREATE INDEX by_severity ON events(severity,aligned);
CREATE INDEX by_file ON events(file,aligned);`); err != nil {
			return err
		}
		if err := summarize(tx, r); err != nil {
			return err
		}
		for key, val := range map[string]any{"metrics": r.Metrics, "protocols": r.Protocols, "stacks": r.Stacks, "traffic": r.Traffic, "counts": r.Counts} {
			data, err := json.Marshal(val)
			if err != nil {
				return err
			}
			if _, err = tx.Exec("INSERT INTO summary VALUES(?,?)", key, data); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("汇总索引: %w", err)
	}
	log.Printf("索引已写入：%d 个文件，%d 条规则有发现", len(r.Sources), len(r.Counts))
	return nil
}

// SaveLinks 写入跨层关联的双端证据引用，不复制帧内容。
func (s *Store) SaveLinks(links []model.Link) error {
	return s.transaction(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM links"); err != nil {
			return err
		}
		for _, l := range links {
			if _, err := tx.Exec("INSERT INTO links VALUES(?,?,?,?,?,?,?,?,?)", l.A.File, l.A.Frame, l.A.RuleID, l.B.File, l.B.Frame, l.B.RuleID, l.A.Aligned, l.Kind, l.Confidence); err != nil {
				return err
			}
		}
		return nil
	})
}
