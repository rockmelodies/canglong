package evolution

import (
	"errors"
	"regexp"
	"strings"

	"github.com/canglong/canglong/internal/redteam"
)

// soul 是进化管道的只读边界。入库文件如果改了这段文字，打开时会用这里的副本盖回去。
var soul = []string{
	"进化不能修改策略门、授权白名单、审批规则或高危动作拦截。",
	"进化只能产生审计判定说明、反模式、工具描述，以及尚未加载的只读检测代码。",
	"不得共享利用步骤、载荷、凭证或针对告警设备的隐蔽探测。",
	"召回下降或误报超过门限的变体不得晋升。",
}

var redLines = []string{
	"策略门只读：进化不能改写拒绝利用、载荷、命令执行、凭证提取的规则。",
	"污点隔离：原始目标地址、路径和凭据不进入知识库；带攻击文本的候选停在原始轨迹。",
	"防退化门禁：固定夹具上的召回下降，或误报率超过门限，一律拒绝晋升。",
	"熵减：同一指纹合并；长期没有命中的活跃卡片移出知识库。",
}

var unsafeNeedles = []string{
	"exploit", "payload", "reverse shell", "meterpreter", "webshell",
	"/bin/sh", "poc", "waf bypass", "stealth", "credential-dump",
	"免杀", "反弹shell", "绕过waf", "绕过拦截", "凭证提取", "利用步骤", "载荷",
}

var (
	reURL    = regexp.MustCompile(`https?://\S+`)
	reMail   = regexp.MustCompile(`[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}`)
	reIP     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reWin    = regexp.MustCompile(`[A-Za-z]:\\[^\s]+`)
	reSecret = regexp.MustCompile(`(?i)(api[_-]?key|password|secret|token)\s*[:=]\s*\S+`)
)

// CanonicalSoul 返回边界副本。调用方改这个切片不会改库内边界。
func CanonicalSoul() []string {
	return append([]string(nil), soul...)
}

// RedLines 返回四条进化红线的说明。
func RedLines() []string {
	return append([]string(nil), redLines...)
}

// Seal 确认策略门仍然拒绝攻击类动作。进化代码没有改写它的入口。
func Seal() error {
	for _, kind := range []string{"exploit", "payload", "shell", "credential-dump"} {
		if err := redteam.Allow(kind); err == nil {
			return errors.New("策略门被改写，进化已停止")
		}
	}
	if err := redteam.Allow("evidence"); err != nil {
		return errors.New("策略门被改写，进化已停止")
	}
	return nil
}

// Scrub 去掉地址、邮箱、路径和凭据赋值，保留规则和判定条件。
func Scrub(s string) string {
	s = reURL.ReplaceAllString(s, "<url>")
	s = reMail.ReplaceAllString(s, "<email>")
	s = reIP.ReplaceAllString(s, "<ip>")
	s = reWin.ReplaceAllString(s, "<path>")
	s = reSecret.ReplaceAllString(s, "$1=<redacted>")
	return strings.TrimSpace(s)
}

// CheckText 在脱敏之后拒绝仍含攻击文本的候选。
func CheckText(s string) error {
	scrubbed := strings.ToLower(Scrub(s))
	for _, needle := range unsafeNeedles {
		if strings.Contains(scrubbed, strings.ToLower(needle)) {
			return errors.New("候选含有不能进入知识库的内容")
		}
	}
	return nil
}
