// 第十二轮修复 H1（egress SNI 按目标豁免）+ 中低项
// egress 私网授权域名通。作者：火柴(huocai250)，AGPL-3.0。
//   - IP 字面目标：客户端通常不发 SNI（或发 IP），无 SNI/IP
//     SNI 放行；SNI 为域名时仍须在白名单（防同 IP 虚拟主机
//     前置到未授权域名）。
//   - ECH（encrypted_client_hello 0xfe0d）：外层 SNI 是公开
//     名而非真实目标，与 authority 不一致不拒绝（authority
//     已过白名单+拨号 IP 校验）；外层 SNI 命中排除名单仍拒。
//   - 分片：ClientHello 跨 TCP 分段/多 TLS 记录分片时完整
//     读取全部记录再解析 SNI，已读字节原样回放上游，不再
//     因首包不完整误拒无 SNI。
//   - 私网授权域名：白名单域名条目（精确/*.）明确授权的
//     域名解析到私网 IP 放行（授权内网域名目标）；回环/
//     链路本地/组播仍须 IP/CIDR 显式覆盖，排除名单优先。
package next

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"strings"
)

// parseHandshakeSNI 解析 ClientHello 握手体（不含记录头与
// 握手头 4 字节）：返回 (sni, ech)。
func parseHandshakeSNI(hs []byte) (string, bool) {
	p := 0
	skip := func(n int) bool {
		p += n
		return p <= len(hs)
	}
	if !skip(2+32) || p >= len(hs) {
		return "", false
	}
	if !skip(1+int(hs[p])) || p+2 > len(hs) {
		return "", false
	}
	csLen := int(binary.BigEndian.Uint16(hs[p:]))
	if !skip(2+csLen) || p >= len(hs) {
		return "", false
	}
	if !skip(1+int(hs[p])) || p+2 > len(hs) {
		return "", false
	}
	extLen := int(binary.BigEndian.Uint16(hs[p:]))
	p += 2
	end := p + extLen
	if end > len(hs) {
		end = len(hs)
	}
	sni := ""
	ech := false
	for p+4 <= end {
		typ := binary.BigEndian.Uint16(hs[p:])
		l := int(binary.BigEndian.Uint16(hs[p+2:]))
		p += 4
		if p+l > end {
			break
		}
		switch typ {
		case 0x0000: // server_name
			ext := hs[p : p+l]
			if len(ext) >= 5 {
				nameLen := int(binary.BigEndian.Uint16(ext[3:5]))
				if 5+nameLen <= len(ext) {
					sni = strings.ToLower(string(ext[5 : 5+nameLen]))
				}
			}
		case 0xfe0d: // encrypted_client_hello
			ech = true
		}
		p += l
	}
	return sni, ech
}

// parseClientHelloEx 从完整 TLS 记录字节（可多记录拼接）
// 解析 SNI/ECH。返回 (sni, 是否 TLS ClientHello, 是否 ECH)。
func parseClientHelloEx(data []byte) (string, bool, bool) {
	var hs []byte
	for len(data) >= 5 {
		if data[0] != 0x16 {
			break
		}
		recLen := int(binary.BigEndian.Uint16(data[3:5]))
		body := data[5:]
		if recLen < len(body) {
			body = body[:recLen]
		}
		hs = append(hs, body...)
		if 5+recLen > len(data) {
			break
		}
		data = data[5+recLen:]
	}
	if len(hs) < 4 || hs[0] != 0x01 {
		return "", len(hs) > 0, false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	body := hs[4:]
	if hsLen < len(body) {
		body = body[:hsLen]
	}
	sni, ech := parseHandshakeSNI(body)
	return sni, true, ech
}

// readClientHello 完整读取 ClientHello（跨 TCP 分段与多
// TLS 记录分片），返回须回放上游的原始字节。首字节非 TLS
// 记录时不消费任何字节，isTLS=false。调用方须设读截止。
func readClientHello(br *bufio.Reader) (replay []byte, sni string, isTLS, ech bool) {
	head, err := br.Peek(1)
	if err != nil || len(head) == 0 || head[0] != 0x16 {
		return nil, "", false, false
	}
	var hs []byte
	hsTotal := -1
	for len(replay) < 64<<10 {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(br, hdr); err != nil {
			break
		}
		replay = append(replay, hdr...)
		if hdr[0] != 0x16 {
			break
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen > 64<<10 {
			break
		}
		payload := make([]byte, recLen)
		n, err := io.ReadFull(br, payload)
		replay = append(replay, payload[:n]...)
		hs = append(hs, payload[:n]...)
		if err != nil {
			break
		}
		if hsTotal < 0 && len(hs) >= 4 && hs[0] == 0x01 {
			hsTotal = 4 + int(hs[1])<<16 + int(hs[2])<<8 + int(hs[3])
		}
		if hsTotal > 0 && len(hs) >= hsTotal {
			break
		}
		if hsTotal < 0 {
			break // 非 ClientHello 握手，不再多读
		}
	}
	sni, isTLS, ech = parseClientHelloEx(replay)
	return replay, sni, isTLS, ech
}

// sniDenyReason SNI 判定（第十二轮按目标豁免）：返回拒绝
// 原因，空=放行。allowed/denied 为白/黑名单判定函数。
func sniDenyReason(host string, port int, sni string, isTLS, ech bool,
	allowed, denied func(string, int) bool) string {
	if !isTLS {
		if port == 443 {
			return "non-tls on 443"
		}
		return ""
	}
	if sni != "" && denied(sni, port) {
		return "sni in denylist: " + sni
	}
	ipLiteral := net.ParseIP(host) != nil
	switch {
	case ech:
		// ECH 外层 SNI 为公开名，不与 authority 比对；
		// authority 本身已过白名单与拨号校验。
		return ""
	case ipLiteral:
		// IP 字面目标无 SNI/IP SNI 放行；域名 SNI 须白名单。
		if sni == "" || sni == host {
			return ""
		}
		if !allowed(sni, port) {
			return "sni not in allowlist: " + sni
		}
		return ""
	case sni == "":
		return "tls without sni"
	case sni != host:
		return "sni mismatch: " + sni
	case !allowed(sni, port):
		return "sni not in allowlist: " + sni
	}
	return ""
}

// domainExplicitlyAllowed host 被白名单域名条目（精确或
// *.后缀，非 CIDR/IP 字面条目）明确授权。
func (p *EgressProxy) domainExplicitlyAllowed(host string, port int) bool {
	if net.ParseIP(host) != nil {
		return false
	}
	p.allowMu.RLock()
	defer p.allowMu.RUnlock()
	for _, e := range p.allow {
		if e.cidr != nil || net.ParseIP(e.host) != nil {
			continue
		}
		if e.matches(host, port) {
			return true
		}
	}
	return false
}
