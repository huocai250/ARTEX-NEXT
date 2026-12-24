// 横向受控验证默认执行器（第二轮修复 H3：不再是桩）。
// 作者：火柴(huocai250)，AGPL-3.0。
// 受控验证动作（授权+审批+Scope 已在 SessionManager/ToolSystem 层
// 校验后才调用）：对目标做 TCP 可达性验证与服务横幅读取，判定
// 横向路径是否真实可达。不尝试认证、不使用凭据、不发攻击载荷；
// 证据（开放端口/服务/横幅）完整返回，仅凭据值脱敏。
package next

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// LateralProbePorts 横向可达性验证的常规服务端口集。
var LateralProbePorts = []int{22, 88, 389, 445, 636, 1433, 3306, 3389, 5432, 5985, 5986}

// DefaultLateralExecutor 生产默认横向验证执行器。
func DefaultLateralExecutor(ctx context.Context, plan LateralValidationPlan) (*LateralValidationResult, error) {
	target := strings.TrimSpace(plan.Target)
	if target == "" {
		return nil, fmt.Errorf("%w: 横向验证目标为空", ErrInvalidSessionReq)
	}
	host := hostOf(target)
	ports := LateralProbePorts
	if _, portStr, err := net.SplitHostPort(target); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil && p > 0 {
			ports = []int{p}
		}
	}
	if host == "" {
		return nil, fmt.Errorf("%w: 横向验证目标无效 %q", ErrInvalidSessionReq, target)
	}
	scope := plan.Scope
	if scope.Empty() {
		var err error
		if scope, err = scopeOrErr(ctx, "lateral"); err != nil {
			return nil, err
		}
	}
	if !scope.Allows(target) {
		return nil, fmt.Errorf("%w: 横向目标 %s", ErrOutOfScope, target)
	}
	dial := SafeDialContext(scope, 3*time.Second)
	var evidence []string
	var open []string
	for _, port := range ports {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		conn, err := dial(ctx, "tcp", addr)
		if err != nil {
			evidence = append(evidence, fmt.Sprintf("tcp %s 不可达: %v", addr, err))
			continue
		}
		name, _ := WellKnownService(port)
		banner := ""
		_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		buf := make([]byte, 512)
		if n, rerr := conn.Read(buf); rerr == nil && n > 0 {
			banner = Redact(strings.TrimSpace(string(buf[:n])))
		}
		_ = conn.Close()
		open = append(open, fmt.Sprintf("%d/%s", port, name))
		ev := fmt.Sprintf("tcp %s 可达 service=%s", addr, name)
		if banner != "" {
			ev += " banner=" + banner
		}
		evidence = append(evidence, ev)
	}
	// 第十一轮 M2：计划带专用测试账户时补认证验证（授权内，
	// 凭据引用解析不入证据）；认证结论并入状态/详情。
	authStatus := ""
	if plan.TestAccount != nil {
		av, aerr := VerifyTestAccountAuth(ctx, scope, target, plan.TestAccount)
		if aerr != nil {
			return nil, aerr
		}
		authStatus = av.Status
		evidence = append(evidence, "test-account-auth "+av.Protocol+" "+
			av.Username+" "+av.Status+": "+av.Detail)
	}
	res := &LateralValidationResult{
		Target:       target,
		EvidenceRefs: append(append([]string{}, plan.EvidenceRefs...), evidence...),
		ExecutedAt:   time.Now(),
	}
	if authStatus == "auth_validated" {
		res.Status = "validated"
		res.Detail = fmt.Sprintf("横向路径可达且专用测试账户认证通过：%s 开放 %s",
			host, strings.Join(open, ","))
	} else if len(open) > 0 {
		res.Status = "validated"
		res.Detail = fmt.Sprintf("横向路径可达：%s 开放 %s（可达性+横幅验证%s）",
			host, strings.Join(open, ","),
			map[bool]string{true: "，测试账户认证未通过: " + authStatus,
				false: "，未尝试认证"}[authStatus != ""])
	} else {
		res.Status = "not_validated"
		res.Detail = fmt.Sprintf("横向路径不可达：%s 探测端口 %v 全部不可达", host, ports)
	}
	return res, nil
}
