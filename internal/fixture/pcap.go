// Package fixture 只供测试和 mockshark 使用。经典 pcap 的 USER0 载荷存放
// 带版本标记的合成字段，不依赖路径或旁路数据，便于验证上传、分片与原帧回读。
package fixture

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
)

var header = [...]uint32{0xa1b2c3d4, 0x00040002, 0, 0, 65535, 147}

const marker = "PacketLab/1\n"

type fields map[string]string

// Generate 只向空目录写入新样本；禁止截断已有文件（包括符号链接的目标）。
func Generate(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(files) != 0 {
		return errors.New("样本目录必须为空")
	}
	for _, name := range []string{"lan.pcap", "ap.pcap"} {
		path := filepath.Join(dir, name)
		n := 0
		err := create(path, func(w io.Writer) error {
			return scenario(name == "ap.pcap", func(ms int, f fields, size int) error {
				raw, err := json.Marshal(f)
				if err != nil {
					return err
				}
				data := append([]byte(marker), raw...)
				if size > len(data) {
					data = append(data, bytes.Repeat([]byte{' '}, size-len(data))...)
				}
				n++
				return write(w, 1767225600000+int64(ms), data)
			})
		})
		if err != nil {
			return err
		}
		log.Printf("合成抓包：%s，%d 帧", path, n)
	}
	return nil
}

func create(path string, body func(io.Writer) error) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(file)
	if err = binary.Write(w, binary.LittleEndian, header); err == nil {
		err = body(w)
	}
	return errors.Join(err, w.Flush(), file.Close())
}

func write(w io.Writer, ms int64, data []byte) error {
	h := [4]uint32{uint32(ms / 1000), uint32(ms % 1000 * 1000), uint32(len(data)), uint32(len(data))}
	if err := binary.Write(w, binary.LittleEndian, h); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

// walk 逐帧检查标记和长度，拒绝将用户的普通抓包当作测试字段读取。
func walk(r io.Reader, limit int, visit func(int64, []byte, fields) error) (int, error) {
	in := bufio.NewReader(r)
	var h [6]uint32
	if err := binary.Read(in, binary.LittleEndian, &h); err != nil || h != header {
		return 0, errors.New("仅支持 mockshark 合成的 pcap 样本")
	}
	n := 0
	for limit == 0 || n < limit {
		var p [4]uint32
		if err := binary.Read(in, binary.LittleEndian, &p); err != nil {
			if err == io.EOF {
				break
			}
			return n, err
		}
		if p[1] >= 1000000 || p[2] > h[4] || p[2] != p[3] {
			return n, errors.New("样本记录头无效")
		}
		data := make([]byte, p[2])
		if _, err := io.ReadFull(in, data); err != nil {
			return n, err
		}
		var f fields
		if !bytes.HasPrefix(data, []byte(marker)) || json.Unmarshal(data[len(marker):], &f) != nil || f["frame.protocols"] == "" {
			return n, errors.New("缺少合成帧字段")
		}
		n++
		f["frame.number"] = strconv.Itoa(n)
		f["frame.len"] = strconv.Itoa(len(data))
		f["frame.time_epoch"] = fmt.Sprintf("%d.%06d", p[0], p[1])
		if err := visit(int64(p[0])*1000+int64(p[1])/1000, data, f); err != nil {
			return n, err
		}
	}
	return n, nil
}

func Read(in io.Reader, limit int, visit func(map[string]string) error) error {
	_, err := walk(in, limit, func(_ int64, _ []byte, f fields) error { return visit(f) })
	return err
}

func Count(path string) (int, error) {
	in, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	return walk(in, 0, func(int64, []byte, fields) error { return nil })
}

// Split 保留原始时间戳和字段，读分片时重新从 1 编帧。写出一片即关闭。
func Split(src, by string, value int, path string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	dir, ext := filepath.Dir(path), filepath.Ext(path)
	stem := filepath.Base(path)
	stem = stem[:len(stem)-len(ext)]
	var file *os.File
	var start int64
	index, n := 0, 0
	_, err = walk(in, 0, func(ms int64, b []byte, _ fields) error {
		if file == nil || by == "-c" && n == value || by == "-i" && ms-start >= int64(value)*1000 {
			if file != nil {
				e := file.Close()
				file = nil
				if e != nil {
					return e
				}
			}
			out := filepath.Join(dir, fmt.Sprintf("%s_%05d_%d%s", stem, index, ms, ext))
			var e error
			file, e = os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if e != nil {
				return e
			}
			if e = binary.Write(file, binary.LittleEndian, header); e != nil {
				return e
			}
			start, n, index = ms, 0, index+1
		}
		n++
		return write(file, ms, b)
	})
	if file != nil {
		err = errors.Join(err, file.Close())
	}
	return err
}
