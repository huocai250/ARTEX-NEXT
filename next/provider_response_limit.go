package next

import (
	"errors"
	"fmt"
	"io"
)

// maxProviderResponseBytes 限制单次非流式响应（包括错误体）的读取量。
// 成功响应超限时拒绝解析，避免把截断的 JSON 当作供应商的完整答复。
var maxProviderResponseBytes int64 = 64 << 20

func readProviderResponse(body io.Reader) ([]byte, bool, error) {
	return readHTTPBodyLimited(body, maxProviderResponseBytes)
}

func providerResponseTooLargeError(provider string) error {
	return fmt.Errorf("next: provider %s 响应超过 %d 字节上限，已拒绝解析", provider, maxProviderResponseBytes)
}

// providerErrorBody 保留脱敏后的前缀；若超限，显式追加截断标记。
func providerErrorBody(data []byte, truncated bool) []byte {
	if !truncated {
		return data
	}
	return append(data, []byte("\n[next: provider error body truncated at configured limit]")...)
}

// maxProviderStreamResponseBytes 限制单次流式响应的总读取量：即使供应商
// 持续输出合法小事件，累计正文、工具参数与事件缓冲也不得无限增长。
var maxProviderStreamResponseBytes int64 = 128 << 20

var errProviderStreamTooLarge = errors.New("next: provider stream exceeds configured byte limit")

type boundedProviderStream struct {
	r         io.Reader
	remaining int64
}

func (b *boundedProviderStream) Read(p []byte) (int, error) {
	if b.remaining == 0 {
		var probe [1]byte
		n, err := b.r.Read(probe[:])
		if n > 0 {
			return 0, errProviderStreamTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.r.Read(p)
	b.remaining -= int64(n)
	return n, err
}

func newBoundedProviderStream(r io.Reader) io.Reader {
	return &boundedProviderStream{r: r, remaining: maxProviderStreamResponseBytes}
}

func providerStreamTooLargeError(provider string) error {
	return fmt.Errorf("next: provider %s 流式响应超过 %d 字节上限，已停止读取", provider, maxProviderStreamResponseBytes)
}
