// yaml_loader.go
package PortScan

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// LoadProbeMatcher 加载探针和协议指纹
// 加载所有探针并按 Rarity 排序，加载所有协议指纹
func LoadProbeMatcher(probeFile, protocolFile string) (*ProbeMatcher, error) {
	matcher := &ProbeMatcher{}

	// 加载探针
	probes, err := loadProbes(probeFile)
	if err != nil {
		return nil, fmt.Errorf("加载探针失败: %v", err)
	}

	// 按 Rarity 排序（权重小的优先）
	sort.Slice(probes, func(i, j int) bool {
		return probes[i].Rarity < probes[j].Rarity
	})

	matcher.Probes = probes

	// 加载协议指纹
	protocols, err := loadProtocols(protocolFile)
	if err != nil {
		return nil, fmt.Errorf("加载协议指纹失败: %v", err)
	}

	matcher.Protocols = protocols

	return matcher, nil
}

// loadProbes 从文件加载探针
func loadProbes(filename string) ([]*Probe, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	// 使用 map 切片解析，处理 network 字段的多类型问题
	var raw []map[string]interface{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}

	var probes []*Probe

	for _, raw := range raw {
		probe := &Probe{
			Name:     getString(raw, "name"),
			Rarity:   getInt(raw, "rarity"),
			PortsStr: getString(raw, "ports"),
			DataStr:  getString(raw, "data"),
		}

		// 解析 network 字段（支持字符串或列表）
		if network, ok := raw["network"]; ok {
			probe.Network = parseNetwork(network)
		} else {
			probe.Network = []string{"tcp"}
		}

		// 解析端口
		if probe.PortsStr != "" {
			ports := ParsePortString(probe.PortsStr)
			probe.Ports = ports
		}

		d := raw["data"].(string)
		for _, b := range d {
			probe.Data = append(probe.Data, byte(b))
		}

		probes = append(probes, probe)
	}

	return probes, nil
}

// loadProtocols 从文件加载协议指纹
func loadProtocols(filename string) ([]*ProtocolFingerprint, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	var protocols []*ProtocolFingerprint
	if err := yaml.Unmarshal(data, &protocols); err != nil {
		return nil, err
	}

	// 编译所有规则的正则表达式
	for _, pf := range protocols {
		if err := pf.CompileRules(); err != nil {
			return nil, fmt.Errorf("协议 %s 规则编译失败: %v", pf.Protocol, err)
		}
	}

	return protocols, nil
}

// getString 从 map 获取字符串
func getString(m map[string]interface{}, key string) string {

	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}



// getInt 从 map 获取整数
func getInt(m map[string]interface{}, key string) int {
	if v, ok := m[key]; ok {
		switch i := v.(type) {
		case int:
			return i
		case int64:
			return int(i)
		case float64:
			return int(i)
		}
	}
	return 0
}

// bytesToHexString 将字节数组转换为字符串
// 可打印字符（32-126）直接显示，其他转为 \xNN 格式
func bytesToHexString(data []byte, maxLen int) string {
	if len(data) == 0 {
		return ""
	}

	// 限制长度
	if len(data) > maxLen {
		data = data[:maxLen]
	}

	var result strings.Builder
	for _, b := range data {
		// 可打印 ASCII 字符（不包括 DEL 127）
		if b >= 32 && b <= 126 {
			// 反斜杠需要转义
			if b == '\\' {
				result.WriteString("\\\\")
			} else {
				result.WriteByte(b)
			}
		} else {
			// 不可打印字符转 \xNN
			result.WriteString(fmt.Sprintf("\\x%02x", b))
		}
	}

	// 如果截断了，添加提示
	if len(data) > maxLen {
		result.WriteString("...")
	}

	return result.String()
}
