package report

import (
	"bytes"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/Autumn-27/artex/db"
)

// PDF 报告（优化 13）：零外部依赖的最小 PDF 1.4 生成器。
//
// 中文排版用 PDF 标准 CJK 字体引用（Type0 / STSong-Light / UniGB-UCS2-H，
// 文本以 UTF-16BE 编码），不内嵌字体文件——Acrobat 与主流浏览器 PDF 阅读器
// 会做字体替换渲染，文本可选中/可搜索。个别极简阅读器若缺 CJK 替换字体可能
// 显示空白，此时用 HTML 报告打印另存 PDF（模板带打印 CSS）作为兜底。
//
// 版式：A4、页边距 48pt、正文 10.5pt/行高 15、标题分级、页脚页码。
// 换行按字宽估算（CJK 全角 1em、ASCII 约 0.5em），证据块用等宽感排版
// （同一 CJK 字体、字号略小、保留原始换行）。

const (
	pdfPageW   = 595.28 // A4 pt
	pdfPageH   = 841.89
	pdfMargin  = 48.0
	pdfLineGap = 1.45
)

type pdfLine struct {
	text string
	size float64
	bold bool    // rendered larger/darker via size only; CJK standard font has one weight
	gap  float64 // extra space before the line, pt
}

type pdfDoc struct {
	pages [][]pdfLine
	cur   []pdfLine
	y     float64       // cursor from top
	used  map[rune]bool // glyphs for the ToUnicode CMap
}

func (d *pdfDoc) add(text string, size, gap float64) {
	if d.used == nil {
		d.used = map[rune]bool{}
	}
	for _, r := range text {
		d.used[r] = true
	}
	for _, wrapped := range wrapPDFText(text, size) {
		h := size*pdfLineGap + gap
		if d.y+h > pdfPageH-pdfMargin {
			d.pages = append(d.pages, d.cur)
			d.cur = nil
			d.y = pdfMargin
			gap = 0
			h = size * pdfLineGap
		}
		d.cur = append(d.cur, pdfLine{text: wrapped, size: size, gap: gap})
		d.y += h
		gap = 0
	}
}

func (d *pdfDoc) blank(size float64) { d.add("", size, 0) }

// runeWidthEm estimates glyph width in em for line wrapping.
func runeWidthEm(r rune) float64 {
	switch {
	case r == ' ':
		return 0.28
	case r < 0x1100: // ASCII + Latin + punctuation: roughly half width
		return 0.52
	default: // CJK and other wide scripts
		return 1.0
	}
}

// wrapPDFText wraps one logical line (no \n) to the text column width.
// Long unbroken tokens (URLs, hashes) are hard-wrapped by rune.
func wrapPDFText(s string, size float64) []string {
	maxEm := (pdfPageW - 2*pdfMargin) / size
	var lines []string
	var cur strings.Builder
	curEm := 0.0
	flush := func() {
		lines = append(lines, cur.String())
		cur.Reset()
		curEm = 0
	}
	for _, r := range s {
		w := runeWidthEm(r)
		if curEm+w > maxEm && cur.Len() > 0 {
			// Prefer breaking at the last space if it is not too far back.
			text := cur.String()
			if i := strings.LastIndex(text, " "); i > len(text)/2 {
				lines = append(lines, text[:i])
				rest := strings.TrimLeft(text[i+1:], " ")
				cur.Reset()
				cur.WriteString(rest)
				curEm = 0
				for _, rr := range rest {
					curEm += runeWidthEm(rr)
				}
			} else {
				flush()
			}
		}
		if r == ' ' && cur.Len() == 0 {
			continue
		}
		cur.WriteRune(r)
		curEm += w
	}
	flush()
	return lines
}

func (d *pdfDoc) addBlock(text string, size float64) {
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		d.add(line, size, 0)
	}
}

// render serializes the document to PDF bytes with a correct xref table.
func (d *pdfDoc) render() []byte {
	if len(d.cur) > 0 || len(d.pages) == 0 {
		d.pages = append(d.pages, d.cur)
	}
	// Object layout: 1 catalog, 2 pages, 3 font(Type0), 4 descendant CIDFont,
	// 5 font descriptor, 6 ToUnicode CMap, then per page: page + content.
	type obj struct{ body []byte }
	objs := []obj{{}, {}, {}, {}, {}, {}} // 1..6 filled below
	pageObjIDs := make([]int, len(d.pages))
	for i, page := range d.pages {
		content := pdfContentStream(page, i+1, len(d.pages))
		pageID := len(objs) + 1
		contentID := pageID + 1
		pageObjIDs[i] = pageID
		objs = append(objs,
			obj{[]byte(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] "+
				"/Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>", pdfPageW, pdfPageH, contentID))},
			obj{append([]byte(fmt.Sprintf("<< /Length %d >>\nstream\n", len(content))),
				append(content, []byte("\nendstream")...)...)},
		)
	}
	kids := make([]string, len(pageObjIDs))
	for i, id := range pageObjIDs {
		kids[i] = fmt.Sprintf("%d 0 R", id)
	}
	objs[0] = obj{[]byte("<< /Type /Catalog /Pages 2 0 R >>")}
	objs[1] = obj{[]byte(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>",
		strings.Join(kids, " "), len(pageObjIDs)))}
	objs[2] = obj{[]byte("<< /Type /Font /Subtype /Type0 /BaseFont /STSong-Light " +
		"/Encoding /UniGB-UCS2-H /DescendantFonts [4 0 R] /ToUnicode 6 0 R >>")}
	objs[3] = obj{[]byte("<< /Type /Font /Subtype /CIDFontType0 /BaseFont /STSong-Light " +
		"/CIDSystemInfo << /Registry (Adobe) /Ordering (GB1) /Supplement 2 >> " +
		"/FontDescriptor 5 0 R /DW 1000 >>")}
	objs[4] = obj{[]byte("<< /Type /FontDescriptor /FontName /STSong-Light /Flags 6 " +
		"/FontBBox [0 -200 1000 900] /Ascent 880 /Descent -120 /CapHeight 700 /StemV 80 >>")}

	cmap := toUnicodeCMap(d.used)
	objs[5] = obj{append([]byte(fmt.Sprintf("<< /Length %d >>\nstream\n", len(cmap))),
		append(cmap, []byte("\nendstream")...)...)}

	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, len(objs)+1)
	for i, o := range objs {
		offsets[i+1] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n", i+1)
		buf.Write(o.body)
		buf.WriteString("\nendobj\n")
	}
	xref := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for i := 1; i <= len(objs); i++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n",
		len(objs)+1, xref)
	return buf.Bytes()
}

func pdfContentStream(lines []pdfLine, page, total int) []byte {
	var b bytes.Buffer
	y := pdfPageH - pdfMargin
	for _, l := range lines {
		y -= l.gap + l.size
		if strings.TrimSpace(l.text) != "" {
			fmt.Fprintf(&b, "BT /F1 %.1f Tf %.1f %.1f Td <%s> Tj ET\n",
				l.size, pdfMargin, y, utf16BEHex(l.text))
		}
		y -= l.size * (pdfLineGap - 1)
	}
	footer := fmt.Sprintf("ARTEX 报告 · 第 %d / %d 页", page, total)
	fmt.Fprintf(&b, "BT /F1 8.0 Tf %.1f %.1f Td <%s> Tj ET\n",
		pdfMargin, pdfMargin-24, utf16BEHex(footer))
	return b.Bytes()
}

// toUnicodeCMap builds an identity ToUnicode CMap for every glyph used, so
// text extraction/search returns the original Unicode even in viewers that
// substitute a different CJK font for STSong-Light.
func toUnicodeCMap(used map[rune]bool) []byte {
	runes := make([]rune, 0, len(used))
	for r := range used {
		if r <= 0xFFFF {
			runes = append(runes, r)
		}
	}
	sort.Slice(runes, func(i, j int) bool { return runes[i] < runes[j] })
	var b bytes.Buffer
	b.WriteString("/CIDInit /ProcSet findresource begin\n12 dict begin\n" +
		"begincmap\n/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n" +
		"/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n" +
		"1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n")
	for i := 0; i < len(runes); i += 100 {
		end := min(i+100, len(runes))
		fmt.Fprintf(&b, "%d beginbfchar\n", end-i)
		for _, r := range runes[i:end] {
			fmt.Fprintf(&b, "<%04X> <%04X>\n", r, r)
		}
		b.WriteString("endbfchar\n")
	}
	b.WriteString("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend")
	return b.Bytes()
}

// utf16BEHex encodes text as UTF-16BE hex for UniGB-UCS2-H. Runes outside
// the BMP become surrogate pairs, which UCS2 viewers may drop; report text
// (titles/evidence) is effectively always BMP.
func utf16BEHex(s string) string {
	var b strings.Builder
	for _, u := range utf16.Encode([]rune(s)) {
		fmt.Fprintf(&b, "%04X", u)
	}
	return b.String()
}

// --- report entry points -------------------------------------------------

// FindingsPDF renders the aggregated findings report as PDF bytes.
func FindingsPDF(fs []*db.DBFinding, generatedAt time.Time) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)
	counts := map[string]int{}
	for _, f := range items {
		counts[f.Severity]++
	}
	d := &pdfDoc{y: pdfMargin}
	d.add("漏洞发现汇总报告", 20, 0)
	d.blank(6)
	d.add("生成时间："+generatedAt.Format("2006-01-02 15:04:05"), 10.5, 0)
	d.add(fmt.Sprintf("发现总数：%d 个", len(items)), 10.5, 0)
	d.blank(6)
	d.add("摘要", 15, 6)
	for _, row := range summaryRows(counts) {
		d.add(fmt.Sprintf("%s：%d", row.Label, row.Count), 10.5, 0)
	}
	d.add("漏洞明细", 15, 12)
	if len(items) == 0 {
		d.add("无匹配的漏洞。", 10.5, 0)
	}
	for i, f := range items {
		d.add(fmt.Sprintf("%d. [%s] %s", i+1, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f)), 13, 14)
		if f.VulnClass != "" {
			d.add("类别："+f.VulnClass, 10.5, 0)
		}
		d.add("状态："+nz(f.Status, "pending"), 10.5, 0)
		if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
			d.add("所属任务："+desc, 10.5, 0)
		}
		d.add("发现时间："+f.CreatedAt.Format("2006-01-02 15:04:05"), 10.5, 0)
		if s := strings.TrimSpace(f.Summary); s != "" {
			d.blank(4)
			d.addBlock(s, 10.5)
		}
		if rm := strings.TrimSpace(f.Remark); rm != "" {
			d.add("备注：", 11, 8)
			d.addBlock(rm, 10.5)
		}
		if e := strings.TrimSpace(f.Evidence); e != "" {
			d.add("证据：", 11, 8)
			d.addBlock(e, 9.5)
		}
		if rep := strings.TrimSpace(f.Report); rep != "" {
			d.add("详细报告：", 11, 8)
			d.addBlock(rep, 10.5)
		}
		if len(f.TrafficBindings) > 0 {
			d.add(fmt.Sprintf("关联流量证据：%d 条", len(f.TrafficBindings)), 11, 8)
			for j, bind := range f.TrafficBindings {
				d.add(fmt.Sprintf("%d. 证据 #%d · %s — %s %s，状态码 %d",
					j+1, bind.ID, bind.Role, bind.Snapshot.Method, bind.Snapshot.URL, bind.Snapshot.Status), 9.5, 0)
			}
		}
	}
	return d.render()
}

// ReportPDF renders a task report (same Input as Markdown) as PDF bytes.
func ReportPDF(in Input) []byte {
	fs := make([]findingView, 0, len(in.Findings))
	counts := map[string]int{}
	for _, n := range in.Findings {
		fv := parseFinding(n)
		fs = append(fs, fv)
		counts[fv.Severity]++
	}
	sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })

	d := &pdfDoc{y: pdfMargin}
	d.add("渗透测试报告 — "+nz(in.Title, "未命名任务"), 20, 0)
	d.blank(6)
	d.add("任务目标："+nz(in.Goal, "（未指定）"), 10.5, 0)
	d.add("生成时间："+in.GeneratedAt.Format("2006-01-02 15:04:05"), 10.5, 0)
	d.blank(6)
	d.add("摘要", 15, 6)
	d.add(fmt.Sprintf("确认发现：%d 个", len(fs)), 10.5, 0)
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	var parts []string
	for _, t := range types {
		parts = append(parts, fmt.Sprintf("%s %d", t, in.AssetCounts[t]))
	}
	if len(parts) > 0 {
		d.add("资产："+strings.Join(parts, "、"), 10.5, 0)
	}
	for _, row := range summaryRows(counts) {
		d.add(fmt.Sprintf("%s：%d", row.Label, row.Count), 10.5, 0)
	}
	d.add("发现", 15, 12)
	if len(fs) == 0 {
		d.add("本次未确认漏洞。", 10.5, 0)
	}
	for i, f := range fs {
		d.add(fmt.Sprintf("%d. [%s] %s", i+1, strings.ToUpper(nz(f.Severity, "info")),
			nz(f.Name, nz(f.VulnClass, "未分类"))), 13, 14)
		if f.Summary != "" {
			d.addBlock(f.Summary, 10.5)
		}
		if f.PoC != "" {
			d.add("PoC / 证据：", 11, 8)
			d.addBlock(f.PoC, 9.5)
		}
	}
	return d.render()
}

// WriteFindingsPDF writes FindingsPDF to w.
func WriteFindingsPDF(w io.Writer, fs []*db.DBFinding, generatedAt time.Time) error {
	_, err := w.Write(FindingsPDF(fs, generatedAt))
	return err
}
