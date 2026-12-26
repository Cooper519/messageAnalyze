// Package task 保存可回查的任务。原包路径仅存于本机私有清单，不从外部报告接受路径。
package task

import (
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"packetlab/internal/model"
)

const (
	manifest = "task.json"
	archive  = "report.json.gz"
	DB       = "index.sqlite"
)

type File struct {
	Path     string
	Size     int64
	Modified int64
}

func SourceFile(path string) (File, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return File{}, err
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return File{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return File{}, err
	}
	if !info.Mode().IsRegular() {
		return File{}, fmt.Errorf("不是普通文件：%s", path)
	}
	return File{path, info.Size(), info.ModTime().UnixNano()}, nil
}

type Meta struct {
	ID, Name, Created string
	Files             map[int]File
	// 仅 --keep-chunks 实际切片时记录；两维下标分别是文件编号和分片编号减一。
	Chunks   [][]File `json:",omitempty"`
	Uploaded bool
}
type Task struct {
	Meta
	Dir     string
	Report  *model.Report
	Summary string
}

// Paths 防止源文件变化后将旧帧号指向新数据。离线报告仍可读取。
func (t *Task) Paths() map[int]string {
	paths := map[int]string{}
	for id, f := range t.Files {
		if current, err := SourceFile(f.Path); err == nil && current == f {
			paths[id] = f.Path
		}
	}
	return paths
}

// KeptChunk 只接受该任务目录中的私有记录。旧任务和未保留分片的任务仍可查原包。
func (t *Task) KeptChunk(file, chunk int) (File, error) {
	if len(t.Chunks) == 0 {
		return File{}, nil
	}
	denied := errors.New("分片不存在、已变更或未获当前任务授权")
	if file < 1 || file > len(t.Chunks) || chunk < 1 {
		return File{}, denied
	}
	row := t.Chunks[file-1]
	if len(row) == 0 {
		return File{}, nil
	}
	if chunk > len(row) {
		return File{}, denied
	}
	f := row[chunk-1]
	root, err := filepath.Abs(t.Dir)
	if err != nil {
		return File{}, denied
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return File{}, denied
	}
	rel, err := filepath.Rel(root, f.Path)
	if err != nil || !filepath.IsLocal(rel) {
		return File{}, denied
	}
	return f, nil
}

type Cache struct {
	Root  string
	Max   int
	Bytes int64
	TTL   time.Duration
	mu    sync.Mutex
}

func New(root string) *Cache {
	return &Cache{Root: root, Max: 20, Bytes: 2 << 30, TTL: 30 * 24 * time.Hour}
}
func (c *Cache) Begin() (*Task, error) {
	if err := os.MkdirAll(c.Root, 0700); err != nil {
		return nil, err
	}
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(b[:])
	dir := filepath.Join(c.Root, id)
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	return &Task{Meta: Meta{ID: id, Created: time.Now().UTC().Format(time.RFC3339), Files: map[int]File{}}, Dir: dir}, nil
}
func valid(id string) bool {
	_, err := hex.DecodeString(id)
	return len(id) == 24 && err == nil
}
func (c *Cache) meta(id string) (Meta, error) {
	var m Meta
	if !valid(id) {
		return m, os.ErrNotExist
	}
	dir := filepath.Join(c.Root, id)
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
		return m, os.ErrNotExist
	}
	b, err := os.ReadFile(filepath.Join(dir, manifest))
	if err != nil {
		return m, err
	}
	if json.Unmarshal(b, &m) != nil || m.ID != id {
		return Meta{}, errors.New("任务清单损坏")
	}
	return m, nil
}
func (c *Cache) Load(id string) (*Task, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m, err := c.meta(id)
	if err != nil {
		return nil, err
	}
	t := &Task{Meta: m, Dir: filepath.Join(c.Root, id), Report: &model.Report{}}
	f, err := os.Open(filepath.Join(t.Dir, archive))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	b, err := io.ReadAll(io.LimitReader(gz, 32<<20))
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(b, t.Report); err != nil || t.Report.ID != id {
		return nil, errors.New("报告损坏")
	}
	if b, err := os.ReadFile(filepath.Join(t.Dir, "summary.txt")); err == nil {
		t.Summary = string(b)
	}
	now := time.Now()
	_ = os.Chtimes(filepath.Join(t.Dir, manifest), now, now)
	return t, nil
}

// 分页只查任务清单与 SQLite，避免每次翻页都解压报告。
func (c *Cache) IndexPath(id string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.meta(id); err != nil {
		return "", err
	}
	dir := filepath.Join(c.Root, id)
	now := time.Now()
	_ = os.Chtimes(filepath.Join(dir, manifest), now, now)
	return filepath.Join(dir, DB), nil
}

// Freeze 必须先于可选的模型调用，后续摘要不改写事实。
func (t *Task) Freeze() error {
	f, err := os.OpenFile(filepath.Join(t.Dir, archive), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	return errors.Join(json.NewEncoder(gz).Encode(t.Report), gz.Close(), f.Close())
}

// Publish 最后才写入清单；失败和正在分析的目录不会出现在历史列表或被清理。
func (c *Cache) Publish(t *Task) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if t.Summary != "" {
		if err := os.WriteFile(filepath.Join(t.Dir, "summary.txt"), []byte(t.Summary), 0600); err != nil {
			return err
		}
	}
	b, err := json.Marshal(t.Meta)
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(t.Dir, manifest), b, 0600); err != nil {
		return err
	}
	c.prune(t.ID)
	return nil
}

type entry struct {
	Meta
	accessed time.Time
}

func (c *Cache) entries() []entry {
	dirs, err := os.ReadDir(c.Root)
	if err != nil {
		return nil
	}
	var list []entry
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		m, err := c.meta(d.Name())
		if err != nil {
			continue
		}
		st, err := os.Stat(filepath.Join(c.Root, d.Name(), manifest))
		if err != nil {
			continue
		}
		list = append(list, entry{m, st.ModTime()})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].accessed.After(list[j].accessed) })
	return list
}
func (c *Cache) List() []Meta {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Meta
	for _, e := range c.entries() {
		out = append(out, e.Meta)
	}
	return out
}

// 只在发布时执行。一个超预算的新任务保留并告警；从不遍历或删除清单引用的原包。
func (c *Cache) prune(current string) {
	var total int64
	n := 0
	items := c.entries()
	for i, e := range items {
		if e.ID == current {
			copy(items[1:i+1], items[:i])
			items[0] = e
			break
		}
	}
	for _, e := range items {
		dir := filepath.Join(c.Root, e.ID)
		var size int64
		if e.Uploaded {
			for _, f := range e.Files {
				if _, err := os.Stat(f.Path); err == nil {
					size += f.Size
				}
			}
		}
		err := filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err == nil {
				size += info.Size()
			}
			return err
		})
		if err != nil {
			log.Printf("缓存计量失败：%v", err)
			continue
		}
		if e.ID != current && (time.Since(e.accessed) > c.TTL || n >= c.Max || total+size > c.Bytes) {
			// 仅清理程序管理的文件；人工放入的抓包、子目录等均保留。
			for _, name := range []string{archive, DB, "summary.txt", manifest} {
				if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
					log.Printf("清理 %s：%v", name, err)
				}
			}
			if err := os.Remove(dir); err != nil {
				log.Printf("保留额外文件或分片：%s", dir)
			}
			continue
		}
		n++
		total += size
	}
	if total > c.Bytes {
		log.Printf("当前任务超出缓存预算：%d 字节，目录 %s", total, c.Root)
	}
}

func IsCapture(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".pcap" || ext == ".pcapng"
}
