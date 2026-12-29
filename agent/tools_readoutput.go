package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/guard"
	actool "github.com/Autumn-27/norma/tool"
)

// read_output（v0.4.92 验证层冲刺）：按行窗口回读「SDK 超长输出落盘文件」。
//
// 背景：工具输出超长时 norma 把全量落盘到 runDir/cmd-output/ 并在回显头部给绝对
// 路径指针——此前模型只能用 Bash cat/sed 回读（整段往返、易读错路径）。本工具：
// 路径限定在 cmd-output 目录内（basename + EvalSymlinks + PathPolicy 校验防越界）、
// 流式按行或字节窗口读取（避免大文件全量进内存）、自带总行数元数据。
func (t *ToolSet) readOutput() actool.CoreTool {
	return readTool(
		"read_output",
		"按行窗口回读「工具超长输出落盘文件」（工具回显头部指出的 cmd-output/ 下路径）。"+
			"大文件先看总行数与头部摘要，再用 offset/lines 翻页定位关键段（或 byte_offset/byte_limit 按字节区间流式读取）；比用 Bash cat 省 token。"+
			"文件名只需给 cmd-output/ 下的文件名（自动限定目录，防越界）。",
		obj(map[string]any{
			"file":        str("落盘文件名（如 output-1730000000-1.txt；也接受回显头部给的完整路径）"),
			"offset":      intp("起始行号（1 基），默认 1"),
			"lines":       intp("返回行数，默认 100，最大 500"),
			"byte_offset": intp("可选：按字节偏移起始位置（0 基）；设置时使用 Seek+LimitReader 流式读"),
			"byte_limit":  intp("可选：按字节读取上限（与 byte_offset 配合，默认受截断上限约束）"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				File       string `json:"file"`
				Offset     int    `json:"offset"`
				Lines      int    `json:"lines"`
				ByteOffset int64  `json:"byte_offset"`
				ByteLimit  int64  `json:"byte_limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("参数解析失败: %v", err)), nil
			}
			if strings.TrimSpace(a.File) == "" {
				return actool.Errorf("file 必填（回显头部指出的落盘文件路径或文件名）"), nil
			}
			if t.runDir == "" {
				return actool.Errorf("当前 run 没有工作目录（read_output 仅在配置了 ToolOutputDir 的 agent 可用）"), nil
			}
			// 路径夹逼：只允许 basename，落到本 run 的 cmd-output 目录内，并复核 PathPolicy 与 EvalSymlinks。
			name := filepath.Base(strings.TrimSpace(a.File))
			if name == "" || name == "." || name == ".." {
				return actool.Errorf("非法文件名"), nil
			}
			outDir := cmdOutDir(t.runDir)
			candPath := filepath.Join(outDir, name)
			if pp, ok := guard.PathPolicyFromContext(ctx); ok {
				if reason, blocked := pp.ValidatePath(candPath, t.runDir, false); blocked {
					return actool.Errorf(fmt.Sprintf("路径策略拦截（%s）：%s", name, reason)), nil
				}
			}
			realOutDir, err := filepath.EvalSymlinks(outDir)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("文件不存在或不可读（%s）：%v。注意：只回读本 run 的 cmd-output 落盘文件", name, err)), nil
			}
			realPath, err := filepath.EvalSymlinks(candPath)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("文件不存在或不可读（%s）：%v。注意：只回读本 run 的 cmd-output 落盘文件", name, err)), nil
			}
			rel, rerr := filepath.Rel(realOutDir, realPath)
			if rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
				return actool.Errorf(fmt.Sprintf("路径越界拦截（%s）：符号链接逃逸 cmd-output 目录", name)), nil
			}
			if pp, ok := guard.PathPolicyFromContext(ctx); ok {
				if reason, blocked := pp.ValidatePath(realPath, t.runDir, false); blocked {
					return actool.Errorf(fmt.Sprintf("路径策略拦截（%s）：%s", name, reason)), nil
				}
			}

			f, err := os.Open(realPath)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("文件不存在或不可读（%s）：%v。注意：只回读本 run 的 cmd-output 落盘文件", name, err)), nil
			}
			defer f.Close()

			fi, serr := f.Stat()
			if serr != nil || !fi.Mode().IsRegular() {
				return actool.Errorf(fmt.Sprintf("不可读的普通文件（%s）", name)), nil
			}
			fileSize := fi.Size()

			if a.ByteOffset > 0 || a.ByteLimit > 0 {
				byteOff := a.ByteOffset
				if byteOff < 0 {
					byteOff = 0
				}
				if byteOff >= fileSize {
					return actool.Text(fmt.Sprintf("byte_offset %d 超出文件大小 %d 字节。", byteOff, fileSize)), nil
				}
				maxByteWin := int64(max(EffectiveTruncateLimit(), 64*1024))
				byteLim := a.ByteLimit
				if byteLim <= 0 || byteLim > maxByteWin {
					byteLim = maxByteWin
				}
				if _, err := f.Seek(byteOff, io.SeekStart); err != nil {
					return actool.Errorf(fmt.Sprintf("读取定位失败: %v", err)), nil
				}
				chunk, err := io.ReadAll(io.LimitReader(f, byteLim))
				if err != nil {
					return actool.Errorf(fmt.Sprintf("读取失败: %v", err)), nil
				}
				text := truncateUTF8Bytes(string(chunk), int(byteLim))
				endByte := byteOff + int64(len(chunk))
				return actool.Text(fmt.Sprintf("文件 %s：共 %d 字节；显示字节区间 [%d, %d)。\n%s", name, fileSize, byteOff, endByte, text)), nil
			}

			offset := a.Offset
			if offset < 1 {
				offset = 1
			}
			limit := a.Lines
			if limit <= 0 {
				limit = 100
			}
			if limit > 500 {
				limit = 500
			}

			// Stream lines through a bounded reader without materializing all lines of huge logs in RAM.
			endLine := offset + limit - 1
			window := make([]string, 0, min(limit, 128))
			maxLineBytes := max(EffectiveMaxFieldBytes()*16, 256*1024)
			const maxWindowBytes = 4 * 1024 * 1024
			windowBytes := 0

			br := bufio.NewReaderSize(f, 64*1024)
			totalLines := 0
			var totalBytes int64
			for {
				lineBytes, readErr := readBoundedLine(br, maxLineBytes)
				if len(lineBytes) > 0 || readErr == nil {
					hasLF := len(lineBytes) > 0 && lineBytes[len(lineBytes)-1] == '\n'
					trimmed := bytes.TrimSuffix(lineBytes, []byte{'\n'})
					trimmed = bytes.TrimSuffix(trimmed, []byte{'\r'})
					if hasLF || len(trimmed) > 0 {
						totalLines++
						totalBytes += int64(len(trimmed)) + 1
						if totalLines >= offset && totalLines <= endLine && windowBytes < maxWindowBytes {
							s := string(trimmed)
							if rem := maxWindowBytes - windowBytes; len(s) > rem {
								s = truncateUTF8Bytes(s, rem)
							}
							windowBytes += len(s)
							window = append(window, s)
						}
					}
				}
				if readErr == io.EOF {
					break
				}
				if readErr != nil {
					return actool.Errorf(fmt.Sprintf("读取失败: %v", readErr)), nil
				}
			}
			if totalBytes == 0 && fileSize > 0 {
				totalBytes = fileSize
			}
			if offset > totalLines {
				return actool.Text(fmt.Sprintf("offset %d 超出总行数 %d（文件 %d 字节）；用 offset=%d 读尾部。", offset, totalLines, totalBytes, max(totalLines-limit+1, 1))), nil
			}
			end := min(endLine, totalLines)
			var b strings.Builder
			fmt.Fprintf(&b, "文件 %s：共 %d 行，%d 字节；显示第 %d–%d 行。\n", name, totalLines, totalBytes, offset, end)
			for i, line := range window {
				fmt.Fprintf(&b, "%d: %s\n", offset+i, line)
			}
			if end < totalLines {
				fmt.Fprintf(&b, "（还有 %d 行未显示；用 offset=%d 翻下一页）", totalLines-end, end+1)
			}
			return actool.Text(b.String()), nil
		})
}

func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, error) {
	var out []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(frag) > 0 {
			if len(out) < maxBytes {
				take := min(len(frag), maxBytes-len(out))
				out = append(out, frag[:take]...)
			}
		}
		if err != bufio.ErrBufferFull {
			return out, err
		}
	}
}
