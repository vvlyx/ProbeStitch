// utils.go
package PortScan

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// parsePortString 解析端口字符串
func ParsePortString(portStr string) []int {
	seen := make(map[int]bool)
	var ports []int
	parts := strings.Split(portStr, ",")

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if strings.Contains(part, "-") {
			rangeParts := strings.Split(part, "-")
			if len(rangeParts) != 2 {
				continue
				// return nil, fmt.Errorf("无效的端口范围: %s", part)
			}

			start, err := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
			if err != nil {
				continue
				// return nil, fmt.Errorf("无效的起始端口: %s", rangeParts[0])
			}

			end, err := strconv.Atoi(strings.TrimSpace(rangeParts[1]))
			if err != nil {
				continue
				// return nil, fmt.Errorf("无效的结束端口: %s", rangeParts[1])
			}

			if start < 1 || end > 65535 || start > end {
				continue
				// return nil, fmt.Errorf("端口范围无效: %d-%d", start, end)
			}

			for i := start; i <= end; i++ {
				if !seen[i] {
					seen[i] = true
					ports = append(ports, i)
				}
			}
		} else {
			port, err := strconv.Atoi(part)
			if err != nil {
				continue
				// return nil, fmt.Errorf("无效的端口号: %s", part)
			}
			if port < 1 || port > 65535 {
				continue
				// return nil, fmt.Errorf("端口号超出范围: %d", port)
			}
			if !seen[port] {
				seen[port] = true
				ports = append(ports, port)
			}
		}
	}

	return ports
}

// parseTarget 解析目标地址，返回IP、端口列表、版本号
// 支持格式: 127.0.0.1, 127.0.0.1:8080, baidu.com, baidu.com:80, [::1], [::1]:443
// 如果是DNS解析，只返回第一个IP
func parseTarget(target string) (string, net.IP, []int, IPVersion, error) {
	// 1. 先尝试解析带端口的情况
	host, ports, err := splitHostPort(target)
	if err != nil {
		return target, nil, nil, 0, err
	}

	// 2. 解析IP（优先直接解析）
	ip := net.ParseIP(host)
	if ip != nil {
		if ip.To4() != nil {
			return host, ip, ports, IPVersion4, nil
		}
		return host, ip, ports, IPVersion6, nil
	}

	// 3. DNS解析，只取第一个
	ips, err := net.LookupIP(host)
	if err != nil {
		return host, nil, nil, 0, fmt.Errorf("DNS解析失败 %s: %v", host, err)
	}

	if len(ips) == 0 {
		return host, nil, nil, 0, fmt.Errorf("未找到有效的IP地址: %s", host)
	}

	// 取第一个IP并判断版本
	firstIP := ips[0]
	if firstIP.To4() != nil {
		return host, firstIP, ports, IPVersion4, nil
	}
	return host, firstIP, ports, IPVersion6, nil
}

// splitHostPort 分离主机和端口
// 返回: 主机地址, 端口列表（可能为空）, 错误
func splitHostPort(target string) (string, []int, error) {
	// 检查是否为 IPv6 带端口格式 [IPv6]:port
	if strings.HasPrefix(target, "[") {
		// 查找 ]: 的位置
		idx := strings.LastIndex(target, "]:")
		if idx != -1 && idx+2 < len(target) {
			host := target[1:idx] // 去掉方括号
			portStr := target[idx+2:]
			port, err := strconv.Atoi(portStr)
			if err != nil || port < 1 || port > 65535 {
				return "", nil, fmt.Errorf("无效的端口: %s", portStr)
			}
			return host, []int{port}, nil
		}
		// 没有端口，是纯 IPv6 [IPv6]
		if strings.HasSuffix(target, "]") {
			return target[1 : len(target)-1], nil, nil
		}
		return target, nil, nil
	}

	// IPv4 或域名带端口
	if strings.Contains(target, ":") {
		// 从最后一个 : 分割
		idx := strings.LastIndex(target, ":")
		if idx > 0 {
			host := target[:idx]
			portStr := target[idx+1:]

			// 检查 portStr 是否全为数字
			port, err := strconv.Atoi(portStr)
			if err == nil && port >= 1 && port <= 65535 {
				// 验证 host 部分不是 IPv6（不含多个冒号）
				if !strings.Contains(host, ":") {
					return host, []int{port}, nil
				}
			}
		}
	}

	// 没有端口
	return target, nil, nil
}
