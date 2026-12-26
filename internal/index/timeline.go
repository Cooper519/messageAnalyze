package index

import (
	"context"
	"database/sql"
	"errors"
	"math"

	"packetlab/internal/model"
)

// Query 的时间窗为对齐后的 Unix 秒，0 代表不限。Conversation 用报告中的双向名称。
type Query struct {
	From, To                                 float64
	File, Limit, Offset                      int
	Protocol, Conversation, RuleID, Severity string
}

const maxPage = 200
const eventOrder = "aligned,file,frame,rule_id,id"
const eventSelect = "SELECT " + eventFields + ",aligned FROM events"

func scanEvents(rows *sql.Rows, fn func(model.Event) error) error {
	defer rows.Close()
	for rows.Next() {
		var e model.Event
		err := rows.Scan(&e.File, &e.Chunk, &e.Frame, &e.Time, &e.RuleID, &e.Severity, &e.Confidence,
			&e.Title, &e.Detail, &e.Filter, &e.Protocol, &e.Src, &e.Dst, &e.IDs, &e.Aligned)
		if err != nil {
			return err
		}
		if err = fn(e); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Walk 按稳定的对齐时间顺序流式读取全部事件，供跨层关联使用。
// 遍历期间占用当前连接，回调不得用同一个 Store 再发起数据库查询。
func (s *Store) Walk(fn func(model.Event) error) error {
	rows, err := s.db.Query(eventSelect + " ORDER BY " + eventOrder)
	if err != nil {
		return err
	}
	return scanEvents(rows, fn)
}

func collect(rows *sql.Rows, err error) ([]model.Event, error) {
	if err != nil {
		return nil, err
	}
	result := []model.Event{}
	err = scanEvents(rows, func(e model.Event) error { result = append(result, e); return nil })
	return result, err
}

// Query 固定可筛选列及排序规则，用户输入一律通过占位符绑定。
func (s *Store) Query(q Query) ([]model.Event, error) {
	return s.QueryContext(context.Background(), q)
}

// QueryContext 让只读助手的单次超时也能取消 SQLite 读取。
func (s *Store) QueryContext(ctx context.Context, q Query) ([]model.Event, error) {
	if q.File < 0 || q.Offset < 0 || q.Limit < 0 || math.IsNaN(q.From) || math.IsNaN(q.To) || math.IsInf(q.From, 0) || math.IsInf(q.To, 0) || q.From != 0 && q.To != 0 && q.From > q.To {
		return nil, errors.New("时间范围、文件编号或分页参数无效")
	}
	if q.Limit == 0 {
		q.Limit = 50
	}
	stmt := eventSelect + " WHERE 1"
	var args []any
	add := func(condition string, v any) {
		stmt += " AND " + condition + " ?"
		args = append(args, v)
	}
	if q.From != 0 {
		add("aligned >=", q.From)
	}
	if q.To != 0 {
		add("aligned <=", q.To)
	}
	if q.File != 0 {
		add("file =", q.File)
	}
	if q.Protocol != "" {
		add("protocol =", q.Protocol)
	}
	if q.Conversation != "" {
		add("conversation =", q.Conversation)
	}
	if q.RuleID != "" {
		add("rule_id =", q.RuleID)
	}
	if q.Severity != "" {
		add("severity =", q.Severity)
	}
	stmt += " ORDER BY " + eventOrder + " LIMIT ? OFFSET ?"
	args = append(args, min(q.Limit, maxPage), q.Offset)
	return collect(s.db.QueryContext(ctx, stmt, args...))
}

func top(tx *sql.Tx, kind string) ([]model.Counter, error) {
	rows, err := tx.Query("SELECT name,packets,bytes FROM counters WHERE kind=? ORDER BY bytes DESC,packets DESC,name LIMIT 20", kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []model.Counter{}
	for rows.Next() {
		var c model.Counter
		if err = rows.Scan(&c.Name, &c.Packets, &c.Bytes); err != nil {
			return nil, err
		}
		result = append(result, c)
	}
	return result, rows.Err()
}

func summarize(tx *sql.Tx, r *model.Report) error {
	var err error
	if r.Conversations, err = top(tx, "conversation"); err != nil {
		return err
	}
	if r.Endpoints, err = top(tx, "endpoint"); err != nil {
		return err
	}
	// 先保留严重度高的证据，再按时间线展示；总数不受摘录上限影响。
	r.Events, err = collect(tx.Query(eventSelect+` WHERE id IN (
 SELECT id FROM events ORDER BY CASE severity WHEN 'error' THEN 0 WHEN 'warn' THEN 1 ELSE 2 END, `+eventOrder+" LIMIT ?) ORDER BY "+eventOrder, maxPage))
	if err != nil {
		return err
	}
	rows, err := tx.Query("SELECT rule_id,COUNT(*) FROM events GROUP BY rule_id")
	if err != nil {
		return err
	}
	defer rows.Close()
	r.Counts = make(map[string]int)
	for rows.Next() {
		var rule string
		var count int
		if err = rows.Scan(&rule, &count); err != nil {
			return err
		}
		r.Counts[rule] = count
	}
	return rows.Err()
}
