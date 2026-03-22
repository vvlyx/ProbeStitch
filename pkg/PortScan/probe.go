// probe.go
package PortScan

import (
	"fmt"
	"regexp"
	"strings"
)

// Probe 探针定义
type Probe struct {
	Name     string   `yaml:"name"`    // 探针名称
	Rarity   int      `yaml:"rarity"`  // 权重值，越小越优先
	Network  []string `yaml:"network"` // 传输层协议列表 ["tcp", "tls"]
	Ports    []int    `yaml:"-"`       // 解析后的端口列表
	PortsStr string   `yaml:"ports"`   // 原始端口字符串
	Data     []byte   `yaml:"-"`       // 发送的数据包（字节）
	DataStr  string   `yaml:"data"`    // 原始数据字符串
}

// ProtocolFingerprint 协议指纹
type ProtocolFingerprint struct {
	Protocol string `yaml:"protocol"` // 协议名称
	TLS      string `yaml:"tls"`      // TLS 时的协议名称
	Bind     string `yaml:"bind"`     // 绑定的探针名称
	Rules    []Rule `yaml:"rules"`    // 匹配规则
}

// Rule 匹配规则
type Rule struct {
	Regular string         `yaml:"regular"` // 正则表达式
	regex   *regexp.Regexp // 编译后的正则
}

// ProtocolInfo 协议识别结果
type ProtocolInfo struct {
	Protocol string // 识别出的协议
	Network  string // 传输层协议: tcp 或 tls
	Probe    string // 使用的探针名称
	Banner   []byte // 匹配到的 banner
}

// ProbeMatcher 探针匹配器
type ProbeMatcher struct {
	Probes    []*Probe               // 所有探针（按 Rarity 排序）
	Protocols []*ProtocolFingerprint // 所有协议指纹（按优先级排序，可选）
}

// CompileRules 编译正则表达式
func (pf *ProtocolFingerprint) CompileRules() error {
	for i := range pf.Rules {
		regex, err := regexp.Compile(pf.Rules[i].Regular)
		if err != nil {
			return fmt.Errorf("编译规则失败 %s: %v", pf.Rules[i].Regular, err)
		}
		pf.Rules[i].regex = regex
	}
	return nil
}

// Match 匹配 banner
func (pf *ProtocolFingerprint) Match(banner string, probeName string) bool {

	// 如果绑定了探针，检查是否匹配
	if pf.Bind != "" && pf.Bind != probeName {
		return false
	}
	// 尝试所有规则
	for _, rule := range pf.Rules {
		if rule.regex.MatchString(banner) {
			return true
		}
	}
	return false
}

// parseNetwork 解析 network 字符串为列表
// 支持格式: "tcp|tls", "tcp,tls", ["tcp", "tls"]
func parseNetwork(network interface{}) []string {
	switch v := network.(type) {
	case []string:
		return v
	case string:
		// 替换 | 为 , 然后分割
		v = strings.ReplaceAll(v, "|", ",")
		parts := strings.Split(v, ",")
		var result []string
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				result = append(result, p)
			}
		}
		return result
	default:
		return []string{"tcp"}
	}
}

// renderProbeData 渲染探针数据（替换变量）
func renderProbeData(data []byte, host string, port int) []byte {
	// 将字节转为字符串进行替换
	s := string(data)
	s = strings.ReplaceAll(s, "${host}", host)
	s = strings.ReplaceAll(s, "${port}", fmt.Sprintf("%d", port))
	return []byte(s)
}

// matchNetwork 检查网络类型是否匹配
// network: 当前连接类型 "tcp" 或 "tls"
// probeNetworks: 探针支持的网络列表
func matchNetwork(probeNetworks []string, network string) bool {
	network = strings.ToLower(network)
	for _, n := range probeNetworks {
		n = strings.ToLower(n)
		// 完全匹配
		if n == network {
			return true
		}
		// 探针支持 tcp|tls，当前是 tcp 或 tls 都匹配
		if n == "tcp|tls" || n == "tcp,tls" {
			if network == "tcp" || network == "tls" {
				return true
			}
		}
	}
	return false
}

// getProbeByPort 根据端口获取匹配的探针列表
// 返回该端口应该优先发送的探针（按 Rarity 排序）
func (pm *ProbeMatcher) getProbeByPort(port int) []*Probe {
	var matched []*Probe
	for _, probe := range pm.Probes {
		// 如果探针没有指定端口，或者端口匹配
		if len(probe.Ports) == 0 {
			// 没有指定端口的探针作为通用探针，在后面发送
			continue
		}
		for _, p := range probe.Ports {
			if p == port {
				matched = append(matched, probe)
				break
			}
		}
	}
	return matched
}
