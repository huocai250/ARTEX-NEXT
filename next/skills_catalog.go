package next

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// SecuritySkill 是可被模型按阶段检索的渗透方法卡。它提供判断与验证顺序，
// 不冒充已经执行的扫描器；实际动作仍须通过内置工具、真实会话或明确适配器。
type SecuritySkill struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Stage    string   `json:"stage"`
	Summary  string   `json:"summary"`
	Triggers []string `json:"triggers"`
	Tools    []string `json:"tools"`
	Steps    []string `json:"steps"`
}

// 每行一个方法卡，字段用 | 分隔；; 和 , 分隔列表。保持内嵌只读，不依赖
// 网络、磁盘或用户可写目录，因此离线与默认开启时都可检索。
const securitySkillRows = `
subdomain_enum|子域枚举|recon|从根域与证书透明度发现攻击面，区分解析与存活|子域,子域名,subdomain,证书透明度|dns_lookup,dns_lookup,http_probe|收集根域和证书透明度名称;解析归并并记录来源;仅对范围内名称探活
dns_intel|DNS 资产与接管线索|recon|识别解析链、邮件安全与悬空 CNAME 线索|dns,cname,mx,nameserver|dns_lookup,dns_lookup|枚举 A AAAA CNAME MX TXT NS;比较CNAME目标是否存在;仅记录可复核的悬空候选
port_fingerprint|端口与服务指纹|recon|以少量常见端口建立服务清单，再按证据扩展|端口,服务,banner,port|port_scan,http_probe,tls_check|先查授权端口范围;识别协议与服务版本;保存原始响应并去除误报
web_fingerprint|Web 技术栈识别|recon|从响应头、页面与静态资源交叉识别框架和代理|指纹,框架,cms,中间件|http_probe,http_replay|采集响应头和指纹特征;用静态资源路径复核;版本仅认明确证据
js_endpoint_extract|JavaScript 接口提取|recon|从前端脚本恢复 API 路径并去噪|js,接口,api,前端|web_surface,param_probe,http_replay,http_probe|先采集页面同源脚本与表单的静态接口及参数线索;对候选路径另用请求验证存在性;对已确认存在的GET查询参数可用param_probe做单次回显/差异初筛;模板与第三方噪声单列并保留来源
content_discovery|受控目录与敏感文件发现|recon|通过稳定基线和小字典找公开入口与泄露文件|目录,敏感文件,备份,robots|http_replay,http_probe|先请求不存在路径记录软404;按小字典低速率探测;对200内容去重且不下载无关隐私
cloud_asset_discovery|云资产与对象存储线索|recon|识别云厂商域名、桶名线索及公开元数据|云,oss,s3,存储桶|dns_lookup,http_replay|收集组织声明的云标识;核对存储端点匿名响应;不绕过鉴权或访问无关租户
osint_metadata|公开元数据与历史快照|recon|从公开证书、文档属性和历史页面补充资产上下文|osint,元数据,快照,证书|http_replay,dns_lookup|优先官方公开来源;记录采集时间和URL;对个人数据最小化
auth_surface_mapping|认证入口与授权面测绘|enumeration|罗列登录、注册、重置、令牌与角色边界|登录,认证,令牌,角色|http_replay,http_replay|标记认证方式和安全控件;确认匿名与不同角色入口;不创建无关账号
api_discovery|API 规范与隐藏参数发现|enumeration|结合文档、脚本和响应恢复接口契约|api,swagger,openapi,接口|api_surface,web_surface,param_probe,http_replay,http_probe|先用api_surface只读探测常见OpenAPI/Swagger规范入口并提取路由方法参数名;结合脚本和基线响应补充未写入规范的输入点与内容类型;对查询参数可用param_probe初筛回显和响应差异,再用http_replay复核;声明的接口不代表实际可达、可未授权访问或存在漏洞
parameter_discovery|参数与输入点归类|enumeration|区分查询、JSON、表单、头部和路径输入|参数,输入点,query,json|web_surface,param_probe,http_replay|用页面脚本、表单与抓包列输入点;标注服务端实际使用参数;对GET查询参数用param_probe比较随机标记回显与基线差异;留存基线请求响应并区分静态线索、探测信号和漏洞结论
waf_cdn_detect|WAF/CDN 与直连边界识别|enumeration|识别边缘代理，不把错误拦截页当漏洞|waf,cdn,防火墙,拦截|http_replay,dns_lookup|比较解析与响应头;用无害标记确认拦截页;记录差异并避免误报
tls_config_audit|TLS 配置与证书审计|enumeration|核对协议、证书链、名称与配置风险|tls,ssl,证书,加密|tls_check,dns_lookup|检查证书主体与有效期;检查协议套件;区分真实风险与扫描器噪声
tech_cve_matching|技术版本到 CVE 证据匹配|enumeration|只按可信版本证据匹配公告，避免标题猜测|版本,cve,公告,组件|http_probe,vuln_scan|获得确切组件和版本证据;核对官方公告的版本区间与前提;把适用性交给验证步骤
sql_injection|SQL 注入验证|vulnerability|用可逆布尔或时间差异确认查询污点，不盲扫数据|sql注入,sqli,sql|sqli_probe,http_replay,manual_only|选稳定GET查询参数并保存基线;用sqli_probe观察新出现的数据库错误特征或重复布尔响应差异,信号不等于注入;用http_replay复核真假条件,反向条件排除缓存、WAF、业务分支和动态内容;按实际数据库上下文人工确认,不盲扫或提取数据
nosql_injection|NoSQL 注入验证|vulnerability|识别对象或字符串操作符注入的可控效果|nosql,mongodb,操作符|http_replay,http_replay|确定后端指纹;比较类型篡改或操作符的响应差;用无副作用查询确认
command_injection|命令注入验证|vulnerability|通过回显、时延或外带验证命令上下文|命令注入,rce,exec|command_injection_probe,http_replay,manual_only|先用command_injection_probe检查无害算术echo回显,仅作为shell求值待复核信号;用http_replay在隔离上下文复核分隔符与命令替换边界;独立通道复核实际执行证据,不把算术回显直接当作任意命令执行
ssti|服务端模板注入验证|vulnerability|用模板引擎算术结果而非报错文本确认求值|模板注入,ssti,jinja,模板|ssti_probe,http_replay,manual_only|识别模板上下文;ssti_probe只将两次随机乘法结果作为待复核信号;用http_replay复核引擎与转义边界后最小复现
xxe|XML 外部实体验证|vulnerability|确认 XML 解析器是否处理外部实体|xxe,xml,dtd,实体|http_replay,http_replay|确认可解析 XML 入口;使用内部实体对照;外带或文件读取使用最小必要证明
ssrf|服务端请求伪造验证|vulnerability|验证服务器可控出站并区分代理回显|ssrf,出站,url|http_replay,http_replay|用合作者域名或受控监听确认回连;比较编码和直接地址;先证明网络位置再评估影响
lfi|本地文件包含验证|vulnerability|辨别真实包含与回显或路径拼接|文件包含,lfi,include|http_replay,http_replay|定位文件类参数;用无敏感内容标记或等价路径确认;区分读取、包含与模板求值
unrestricted_upload|文件上传与解析验证|vulnerability|验证上传后的服务端处理，不仅看扩展名|上传,upload,webshell|http_replay,webshell_deploy|确认上传位置与真实内容类型;选择不可执行无害格式探测;仅在明确授权时使用webshell_generate和部署验证
path_traversal|路径遍历验证|vulnerability|用规范化与等价路径差异确认越界读取|路径遍历,目录穿越,traversal|path_traversal_probe,http_replay,manual_only|先用path_traversal_probe检查响应是否出现证明文件稳定结构,仅作为越界读取待复核信号;用http_replay比较正常与越界引用并处理错误页;只读取必要证明文件,不把结构签名直接当作任意文件读取
deserialization|反序列化风险验证|vulnerability|先判定可控序列化数据和可达 gadget 条件|反序列化,deserialize,序列化|http_replay,http_replay|定位编码格式与入口;用无副作用类标记确认对象影响;仅在许可环境使用受控gadget证明
auth_bypass|认证绕过验证|vulnerability|验证服务端是否强制校验身份与会话|认证绕过,unauthorized,auth|http_replay,http_replay|保存未认证基线;对比受保护资源的直接访问;测试路径规范化及会话状态且排除公开资源
idor|越权与对象引用验证|vulnerability|用两个独立测试身份确认对象级授权缺失|idor,越权,对象|http_replay,http_replay|准备两个授权角色和各自对象;替换标识并保留请求差异;确认不是共享或公开数据
csrf|跨站请求伪造验证|vulnerability|核对状态变更的令牌、SameSite 与来源约束|csrf,跨站,令牌|http_replay,http_replay|选低影响状态动作;检查可预测参数和令牌绑定;用受控双源页面复现非破坏性变更
xss|跨站脚本验证|vulnerability|按输出上下文与编码确认脚本执行|xxs,xss,跨站脚本,脚本|xss_probe,param_probe,http_replay,manual_only|先用xss_probe检查HTML响应是否原样反射随机标记及带引号尖括号的惰性标记;param_probe仅作为反射信号;用http_replay和实际HTML/JS上下文复核编码与输出位置;在受控浏览器确认脚本执行并排除单纯文本回显
open_redirect|开放重定向验证|vulnerability|验证可控目标确实影响跳转而非仅展示链接|开放重定向,redirect,跳转|redirect_probe,http_replay,manual_only|选next或return类参数;以随机保留域目标观测匿名GET的Location信号;用http_replay复核原始跳转与相对路径/同源白名单边界
business_logic|业务逻辑漏洞验证|vulnerability|以状态机和等价操作找非语法型缺陷|业务逻辑,逻辑漏洞,流程|http_replay,http_replay|画清合法状态迁移;识别价格数量角色等不变量;用最小可逆操作证明违反
race_condition|竞态条件验证|vulnerability|确认并发窗口与非幂等资源消耗|竞态,并发,race|http_replay,http_replay|确定单次操作不变量;对照串行结果;在获准的小并发内重复并统计服务端最终状态
jwt_oauth|JWT/OAuth 校验缺陷验证|vulnerability|核对算法、签名、受众和回调绑定|jwt,oauth,令牌,回调|http_replay,http_replay|解码记录声明但不泄露真实令牌;用测试密钥做受控否定对照;核对签名受众与重定向校验
request_smuggling|请求走私线索验证|vulnerability|探测前后端边界解析不一致，避免污染真实队列|走私,smuggling,te,cl|http_replay,http_replay|确认代理和HTTP版本;用无害时延或独立标记对照;不向生产共享连接发送破坏性载荷
http_response_splitting|HTTP 响应头注入验证|vulnerability|以基线没有的受控响应头判断换行是否进入头解析，不宣称缓存污染|crlf,响应拆分,头注入,headerinjection|crlf_probe,http_replay,manual_only|先用crlf_probe比较带内基线与GET参数换行变体的响应头,正文反射或传输错误不算命中;用http_replay以不同受控标记和隔离上下文复核头处理边界;只有独立证明实际影响才升级为响应拆分、缓存污染或脚本执行
cors_misconfig|cors 跨域配置审计|vulnerability|验证Allow-Origin与凭据的真实组合|cors,跨域,allow-origin|cors_probe,http_replay,manual_only|用cors_probe发送受控随机Origin观察Allow-Origin反射、Allow-Credentials与Vary策略信号,信号不等于敏感数据可读;用http_replay在受控Origin下复核响应头、缓存与实际认证数据边界;区分通配符无凭据的公开策略、现代浏览器拒绝的通配符加凭据组合以及固定来源白名单
secret_leak|前端与仓库秘密泄露验证|vulnerability|识别真实有效密钥并最小化证明|泄露,密钥,secret,token|http_replay,http_replay|定位来源及作用域;只验证必要权限并脱敏记录;区分示例占位符与有效凭据
subdomain_takeover|子域接管验证|vulnerability|核对悬空解析与服务指纹，不抢占真实服务|子域接管,takeover,cname|dns_lookup,http_probe|确认CNAME终止点;匹配服务未认领错误页;仅登记证据不注册资源
cache_poisoning|Web 缓存污染验证|vulnerability|确认未键头部反射进入共享缓存|缓存污染,cache,poisoning|http_replay,http_replay|选唯一无害缓存键;比较未缓存与缓存响应;检查Age和Vary且不以真实用户为靶
websocket|WebSocket 授权与消息验证|vulnerability|核对握手鉴权、跨源与逐消息授权|websocket,ws,实时|http_replay,http_replay|记录握手与来源校验;测试未授权订阅和对象标识;验证服务端逐消息授权
exploit_repro|漏洞最小化复现|exploitation|把候选变成步骤固定、结果可重复的复现|利用,复现,poc,exploit|http_replay,vuln_scan|从基线到触发只留必要差异;独立重复并保存完整请求响应;写明前置条件及停止条件
waf_bypass|WAF 规则绕过验证|exploitation|在已确认漏洞上比较请求规范化差异|绕过,bypass,waf|http_replay,http_replay|确认原始请求被拦截的环节;逐次只改编码或等价语法;证明同一漏洞效应而非只看状态码
poc_adaptation|POC 适配与验证|exploitation|把公开POC调整为当前版本、路径和回连条件|poc,nday,适配|http_replay,vuln_scan|核对受影响版本与补丁差异;替换占位符和回连参数;先在无害探测中确认前提
credential_dump|凭证收集与安全保存|post-exploitation|只获取完成任务所需的凭据并脱敏|凭证,哈希,密码,credential|remote_session,credential_audit|确认当前权限和来源;最小化读取并用引用保存;输出不包含可重放秘密
lateral_move|受控横向移动规划|post-exploitation|按可达性、凭据和最小权限选择下一跳|lateral,横向,跳板|remote_session,port_scan|证明源到目标网络可达;选择已授权凭据和协议;记录每跳来源并验证新会话
active_directory_enum|域内枚举与关系测绘|post-exploitation|从已授权域身份枚举信任、组与可达服务|域,ad,域控,ldap|remote_session,credential_audit|确认域身份与查询范围;枚举域信任组和关键ACL;避免无关修改并保存查询证据
privesc_linux|Linux 提权路径验证|post-exploitation|从内核、sudo、能力与计划任务按证据判断提权|linux,提权,suid,sudo|remote_session,credential_audit|枚举身份版本 sudo 能力 SUID;对候选核对内核和配置条件;以只读或可逆验证证明边界
privesc_windows|Windows 提权路径验证|post-exploitation|从令牌、服务、权限和补丁判断本地提权|windows,提权,令牌,服务|remote_session,credential_audit|核对 whoami privileges 与系统版本;审计服务目录和令牌边界;用最小证明并记录可逆变更
persistence|受控持久化验证|post-exploitation|仅在明确授权且要求保持访问时验证重启后存续|持久化,驻留,persistence,状态保持|remote_session|先记录原始配置与回滚;选择最小影响机制并标为可逆;重启或重连验证且确认清理成功
remote_control|远控会话操作|post-exploitation|通过artifact登记并持续管理在线远控|远控,会话,命令执行,控制面|webshell_deploy,remote_session|用webshell_deploy产物artifact登记;exec或文件动作前后核对在线状态;断线先ping重登记并保留审计
webshell_mgmt|WebShell 生成部署与运维|post-exploitation|按运行时生成适配脚本并验证控制与清理|webshell,一句话,命令,session|webshell_generate,webshell_deploy,remote_session|探测运行语言和写入条件;选适配模板生成并部署;验证控制后定期ping并安全清理
evasion_amsi|免杀与检测规避验证|post-exploitation|以实验室检测矩阵评估混淆和AMSI边界，不伪称通用免杀|免杀,amsi,defender,绕过检测|manual_only|建立未处理样本基线;在隔离样本比对编码混淆和内存边界;记录检测命中与限制不做通用保证
evidence_replay|数据包重放与差异比对|reporting|固定基线，逐项修改并解释响应差异|重放,http_replay,抓包,复现|http_replay,vuln_scan|导入原始请求和响应哈希;每次只变一个因素;比较状态正文时延且保留不可重放说明
impact_assessment|漏洞影响与可利用性评估|reporting|按证据分级版本、条件、利用程度与实际影响|影响,可利用,风险,评级|vuln_scan,http_replay|汇总版本和配置证据;区分候选已确认已利用;给出复现链影响及未证实假设
report_archive|证据归档与报告|reporting|产物脱敏、证据可追溯、结论不夸大|报告,归档,证据,总结|report_generate|收集请求响应哈希和工具输出引用;去重关联发现与复现;写明限制和未覆盖范围
`

var securitySkills = mustLoadSecuritySkills()

func splitSkillField(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	seen := map[string]bool{}
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func mustLoadSecuritySkills() []SecuritySkill {
	out := make([]SecuritySkill, 0, 54)
	seen := map[string]bool{}
	for _, row := range strings.Split(strings.TrimSpace(securitySkillRows), "\n") {
		cols := strings.Split(strings.TrimSpace(row), "|")
		if len(cols) != 7 {
			panic(fmt.Sprintf("next: security skill row must contain 7 fields, got %d", len(cols)))
		}
		sk := SecuritySkill{ID: cols[0], Name: cols[1], Stage: cols[2], Summary: cols[3], Triggers: splitSkillField(cols[4]), Tools: splitSkillField(cols[5]), Steps: splitSkillField(cols[6])}
		if seen[sk.ID] || len(sk.Triggers) == 0 || len(sk.Tools) == 0 || len(sk.Steps) == 0 {
			panic("next: security skill id invalid or fields empty: " + sk.ID)
		}
		seen[sk.ID] = true
		out = append(out, sk)
	}
	if len(out) != 54 {
		panic(fmt.Sprintf("next: security skill catalog must contain 54 skills, got %d", len(out)))
	}
	return out
}

func cloneSecuritySkill(sk SecuritySkill) SecuritySkill {
	sk.Triggers = append([]string(nil), sk.Triggers...)
	sk.Tools = append([]string(nil), sk.Tools...)
	sk.Steps = append([]string(nil), sk.Steps...)
	return sk
}

// AllSecuritySkills 返回深拷贝，避免调用者修改切片污染默认目录。
func AllSecuritySkills() []SecuritySkill {
	out := make([]SecuritySkill, len(securitySkills))
	for i, sk := range securitySkills {
		out[i] = cloneSecuritySkill(sk)
	}
	return out
}

// GetSecuritySkill 按稳定 id 精确查询方法卡。
func GetSecuritySkill(id string) (SecuritySkill, bool) {
	id = strings.TrimSpace(id)
	for _, sk := range securitySkills {
		if sk.ID == id {
			return cloneSecuritySkill(sk), true
		}
	}
	return SecuritySkill{}, false
}

// RecommendSecuritySkills 依据阶段过滤，并按触发词命中和摘要词命中排序。
// 空阶段表示全目录；空查询返回该阶段的方法卡。limit<=0 默认 5，最大 10。
func RecommendSecuritySkills(stage, query string, limit int) []SecuritySkill {
	stage = strings.ToLower(strings.TrimSpace(stage))
	query = strings.ToLower(strings.TrimSpace(query))
	if limit <= 0 {
		limit = 5
	}
	if limit > 10 {
		limit = 10
	}
	type scored struct {
		skill SecuritySkill
		score int
		order int
	}
	cands := []scored{}
	for i, sk := range securitySkills {
		if stage != "" && stage != "all" && sk.Stage != stage {
			continue
		}
		score := 0
		if query != "" {
			if strings.Contains(strings.ToLower(sk.ID), query) || strings.Contains(strings.ToLower(sk.Name), query) {
				score += 8
			}
			for _, trigger := range sk.Triggers {
				t := strings.ToLower(trigger)
				if t == query {
					score += 6
				} else if strings.Contains(query, t) || strings.Contains(t, query) {
					score += 3
				}
			}
			if strings.Contains(strings.ToLower(sk.Summary), query) {
				score += 2
			}
			if score == 0 {
				continue
			}
		}
		cands = append(cands, scored{sk, score, i})
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		return cands[i].order < cands[j].order
	})
	if len(cands) > limit {
		cands = cands[:limit]
	}
	out := make([]SecuritySkill, len(cands))
	for i := range cands {
		out[i] = cloneSecuritySkill(cands[i].skill)
	}
	return out
}

func (s *ToolSystem) securitySkillAdapter() ToolAdapter {
	return func(ctx context.Context, args map[string]any) (any, []any, error) {
		action := strings.TrimSpace(argString(args, "action"))
		switch action {
		case "list":
			stage := strings.ToLower(strings.TrimSpace(argString(args, "stage")))
			out := []SecuritySkill{}
			for _, sk := range securitySkills {
				if stage == "" || stage == "all" || sk.Stage == stage {
					// 列表只返回索引信息，完整步骤由 get 获取，避免一次灌满上下文。
					sk.Summary = strings.Split(sk.Summary, "，")[0]
					sk.Triggers, sk.Tools, sk.Steps = nil, nil, nil
					out = append(out, sk)
				}
			}
			return map[string]any{"ok": true, "action": action, "stage": stage, "total": len(securitySkills), "count": len(out), "skills": out}, nil, nil
		case "get":
			id := strings.TrimSpace(argString(args, "id"))
			if id == "" {
				return nil, nil, fmt.Errorf("%w: get 需要 id", ErrParamInvalid)
			}
			sk, ok := GetSecuritySkill(id)
			if !ok {
				return nil, nil, fmt.Errorf("%w: 未找到技能 %s", ErrParamInvalid, id)
			}
			return map[string]any{"ok": true, "action": action, "skill": sk}, nil, nil
		case "recommend":
			stage := argString(args, "stage")
			query := argString(args, "query")
			limit := argInt(args, "limit", 5)
			if limit < 1 || limit > 10 {
				return nil, nil, fmt.Errorf("%w: limit 必须在 1..10", ErrParamInvalid)
			}
			hits := RecommendSecuritySkills(stage, query, limit)
			return map[string]any{"ok": true, "action": action, "stage": stage, "query": query, "count": len(hits), "skills": hits}, nil, nil
		default:
			return nil, nil, fmt.Errorf("%w: 未知动作 %q", ErrParamInvalid, action)
		}
	}
}
