package next

import (
	"fmt"
	"io"
)

// maxResponseDrainBytes 只用于这样的响应：结论仅依赖状态码或认证头，
// 正文读取只是为了复用连接。限量读取即可，不能因对端持续发数据而无限等待。
const maxResponseDrainBytes int64 = 2 << 20

// readHTTPBodyLimited 只保留至多 limit 字节，并额外读取一个字节判断截断。
// 响应来自被扫描目标，不能信任 Content-Length，也不能把有限缓冲误报为完整正文。
func readHTTPBodyLimited(body io.Reader, limit int64) ([]byte, bool, error) {
	if limit <= 0 {
		return nil, false, fmt.Errorf("next: invalid HTTP body limit %d", limit)
	}
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return data[:limit], true, nil
	}
	return data, false, nil
}
