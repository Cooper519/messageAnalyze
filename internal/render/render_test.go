package render

import (
	"bytes"
	"packetlab/internal/model"
	"testing"
)

func TestRender(t *testing.T) {
	input := "</script><img src=x>"
	r := &model.Report{Lang: "en", Events: []model.Event{{Time: 1, Title: input, Filter: "frame.number == 1"}}}
	h, err := Format([]byte("<head></head>"), r, input, "html")
	if err != nil || bytes.Contains(h, []byte(input)) || bytes.Count(h, []byte("</script>")) != 1 {
		t.Fatalf("嵌入不安全：%s %v", h, err)
	}
	m, _ := Format(nil, r, input, "md")
	for _, v := range []string{"Capture analysis", "frame.number == 1", "UTC"} {
		if !bytes.Contains(m, []byte(v)) {
			t.Fatalf("缺少 %s", v)
		}
	}
	if bytes.Contains(m, []byte("<img")) {
		t.Fatal("Markdown 包含未转义标签")
	}
	j, _ := Format(nil, r, "不要传给门禁", "json")
	if bytes.Contains(j, []byte("不要传")) {
		t.Fatal("模型污染了事实源")
	}
}
