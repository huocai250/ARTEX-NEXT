package next

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// webShellRuntimeHintsMaxBytes 限制模型回填的指纹线索大小；线索只用于固定枚举的
// 运行时判定，不拼进产物、不存储、不回显。
const webShellRuntimeHintsMaxBytes = 1024

type webShellRuntimeSelection struct {
	Language   string
	Source     string
	Confidence string
	Evidence   []string
}

type webShellRuntimeIndicator struct {
	language string
	label    string
	pattern  *regexp.Regexp
}

// 这些规则只识别已观察到的技术栈线索，不探测目标，也不根据模板名猜漏洞。
// PHP/Java/ASP.NET 的专属指纹视为强证据；IIS 只能作为 ASP.NET 的弱线索，
// 因为 IIS 也可以托管 PHP。强证据互相冲突时宁可拒绝自动选择，不静默猜错。
var webShellRuntimeIndicators = []webShellRuntimeIndicator{
	{"php", "php", regexp.MustCompile(`\bphp\b`)},
	{"php", "wordpress", regexp.MustCompile(`\bwordpress\b`)},
	{"php", "drupal", regexp.MustCompile(`\bdrupal\b`)},
	{"php", "laravel", regexp.MustCompile(`\blaravel\b`)},
	{"php", "symfony", regexp.MustCompile(`\bsymfony\b`)},
	{"php", "codeigniter", regexp.MustCompile(`\bcodeigniter\b`)},
	{"php", "phpsessid", regexp.MustCompile(`\bphpsessid\b`)},

	{"jsp", "java", regexp.MustCompile(`\bjava\b`)},
	{"jsp", "jsp", regexp.MustCompile(`\bjsp\b`)},
	{"jsp", "jakarta-servlet", regexp.MustCompile(`\bjakarta[.-]?servlets?\b`)},
	{"jsp", "tomcat", regexp.MustCompile(`\btomcat\b`)},
	{"jsp", "apache-coyote", regexp.MustCompile(`\bapache-coyote\b`)},
	{"jsp", "jetty", regexp.MustCompile(`\bjetty\b`)},
	{"jsp", "undertow", regexp.MustCompile(`\bundertow\b`)},
	{"jsp", "jboss", regexp.MustCompile(`\bjboss\b`)},
	{"jsp", "wildfly", regexp.MustCompile(`\bwildfly\b`)},
	{"jsp", "weblogic", regexp.MustCompile(`\bweblogic\b`)},
	{"jsp", "websphere", regexp.MustCompile(`\bwebsphere\b`)},
	{"jsp", "glassfish", regexp.MustCompile(`\bglassfish\b`)},
	{"jsp", "jsessionid", regexp.MustCompile(`\bjsessionid\b`)},

	{"aspx", "asp.net", regexp.MustCompile(`asp\.?net`)},
	{"aspx", "aspx-extension", regexp.MustCompile(`\.(?:aspx|ashx|asmx)\b`)},
}

var webShellIISHint = regexp.MustCompile(`\b(?:microsoft-iis|iis)\b`)

func inferWebShellRuntime(runtimeHints string) (webShellRuntimeSelection, error) {
	if len(runtimeHints) > webShellRuntimeHintsMaxBytes || !utf8.ValidString(runtimeHints) {
		return webShellRuntimeSelection{}, fmt.Errorf("%w: runtime_hints 须为合法 UTF-8 且不超过 %d 字节", ErrParamInvalid, webShellRuntimeHintsMaxBytes)
	}
	normalized := strings.ToLower(runtimeHints)
	evidence := map[string][]string{}
	for _, indicator := range webShellRuntimeIndicators {
		if indicator.pattern.MatchString(normalized) {
			evidence[indicator.language] = append(evidence[indicator.language], indicator.label)
		}
	}
	if len(evidence) > 1 {
		families := make([]string, 0, len(evidence))
		for _, language := range []string{"php", "jsp", "aspx"} {
			if len(evidence[language]) > 0 {
				families = append(families, language)
			}
		}
		return webShellRuntimeSelection{}, fmt.Errorf("%w: runtime_hints 同时命中互相冲突的运行时（%s），请消除冲突或显式指定 language", ErrParamInvalid, strings.Join(families, "、"))
	}
	for _, language := range []string{"php", "jsp", "aspx"} {
		if len(evidence[language]) > 0 {
			return webShellRuntimeSelection{Language: language, Source: "runtime_hints", Confidence: "high", Evidence: evidence[language]}, nil
		}
	}
	if webShellIISHint.MatchString(normalized) {
		return webShellRuntimeSelection{Language: "aspx", Source: "runtime_hints", Confidence: "medium", Evidence: []string{"microsoft-iis"}}, nil
	}
	// 没有任何可识别证据时保持旧版默认，同时明确标成低置信回退，避免把 PHP
	// 当成已确认适配。调用方可根据 confidence/source 补指纹或显式指定语言。
	return webShellRuntimeSelection{Language: "php", Source: "fallback", Confidence: "low", Evidence: []string{}}, nil
}
