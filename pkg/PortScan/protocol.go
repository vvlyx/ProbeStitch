// protocol.go
package PortScan

import (
	"fmt"
	"net"
	"time"
)

// ProtocolRecognizer 协议识别器
type ProtocolRecognizer struct {
	matcher     *ProbeMatcher
	timeout     time.Duration
	connManager *ConnManager
}

// NewProtocolRecognizer 创建协议识别器
func NewProtocolRecognizer(matcher *ProbeMatcher, timeout time.Duration, connManager *ConnManager) *ProtocolRecognizer {
	return &ProtocolRecognizer{
		matcher:     matcher,
		timeout:     timeout,
		connManager: connManager,
	}
}

// Recognize 识别协议
// 参数 network: 传输层协议 "tcp" 或 "tls"
// 根据 network 发送对应的探针进行识别
func (pr *ProtocolRecognizer) Recognize(conn net.Conn, host string, port int, network string, address string) (*ProtocolInfo, error) {

	result := &ProtocolInfo{Protocol: "unknown", Network: network, Banner: []byte{}}

	// 检查连接是否为空
	if conn == nil {
		return result, fmt.Errorf("连接为空")
	}
	// 第一步：被动读取 banner
	banner, err := pr.readBanner(conn, pr.timeout)
	// fmt.Printf("banner数据: %s\n", string(banner))
	// fmt.Println(err)
	if err == nil && len(banner) > 0 {
		// 尝试匹配协议
		info := pr.matchBanner(banner, "", network)
		result.Banner = banner
		if info != nil {
			// fmt.Printf("匹配到协议: %s, 探针: %s\n", info.Protocol, info.Probe)
			// fmt.Printf("banner数据: %s\n", string(banner))
			result.Protocol = info.Protocol
			result.Probe = info.Probe
			return result, nil
		}
		// 有 banner 但没匹配到协议
		return result, nil
	}

	defer func() {
		if network == "tcp" {
			// 2.3 如果是tcp，再尝试升级tls连接
			tlsConn, tlsErr := pr.connManager.UpgradeTLS(conn, host)
			if tlsErr == nil {
				// TLS 成功
				// fmt.Printf("TLS 升级成功，协议识别中...\n")
				result.Network = "tls"
				info, _ := pr.Recognize(tlsConn, host, port, "tls", address)
				if len(info.Banner) > 0 {
					// fmt.Printf("TLS banner数据: %s\n", string(info.Banner))
					result.Protocol = info.Protocol
					result.Probe = info.Probe
					result.Banner = info.Banner
				}
			}
			// else {
			// 	fmt.Printf("TLS 升级失败，继续使用 TCP 识别...\n")
			// 	fmt.Printf("错误: %s\n", tlsErr)
			// }
		}
	}()

	// 第二步：关闭连接，主动探测
	conn.Close()
	sentProbes := make(map[string]bool)

	// 2.1 先发送端口特定探针（按 rarity 排序）
	portProbes := pr.matcher.getProbeByPort(port)
	for _, probe := range portProbes {
		// 检查网络类型是否匹配
		if !matchNetwork(probe.Network, network) {
			continue
		}
		sentProbes[probe.Name] = true
		newBanner, info := pr.sendProbeAndMatch(host, port, probe, network, address)
		if len(newBanner) > 0 {
			result.Banner = newBanner
			result.Protocol = info.Protocol
			result.Probe = probe.Name
			// fmt.Printf("2.1端口特定探针 %s 匹配到协议: %s\n", probe.Name, info.Protocol)
			return result, nil
		}
	}

	// 2.2 发送剩下的探针（未匹配该端口的，按 rarity 排序）
	for _, probe := range pr.matcher.Probes {
		// 跳过已发送的
		if sentProbes[probe.Name] {
			continue
		}
		// 检查网络类型是否匹配
		if !matchNetwork(probe.Network, network) {
			continue
		}
		sentProbes[probe.Name] = true
		newBanner, info := pr.sendProbeAndMatch(host, port, probe, network, address)
		if len(newBanner) > 0 {
			result.Banner = newBanner
			result.Protocol = info.Protocol
			result.Probe = probe.Name
			// fmt.Printf("2.2通用探针 %s 匹配到协议: %s\n", probe.Name, info.Protocol)
			return result, nil
		}
	}

	// 没有任何 banner
	return result, nil
}

// 根据 network 发送对应的探针进行识别
func (pr *ProtocolRecognizer) UDPRecognize(host string, port int, network string, address string) ([]byte, *ProtocolInfo, error) {

	// 第二步：主动探测
	sentProbes := make(map[string]bool)

	// 2.1 先发送端口特定探针（按 rarity 排序）
	portProbes := pr.matcher.getProbeByPort(port)
	for _, probe := range portProbes {
		// 检查网络类型是否匹配
		if !matchNetwork(probe.Network, network) {
			continue
		}
		sentProbes[probe.Name] = true
		banner, info := pr.sendProbeAndMatch(host, port, probe, network, address)
		if len(banner) > 0 {
			return banner, info, nil
		}
	}
	// 没有任何 banner
	return nil, &ProtocolInfo{Protocol: "unknown", Network: network}, nil
}

// sendProbeAndMatch 发送探针并匹配结果
func (pr *ProtocolRecognizer) sendProbeAndMatch(host string, port int, probe *Probe, network string, address string) ([]byte, *ProtocolInfo) {

	// 每次发送探针都要新建立连接
	conn, err := pr.reconnect(address, network, host)
	if err != nil {
		return nil, nil
	}
	// 第一次尝试
	banner, info, sendErr := pr.trySendProbe(conn, host, port, probe, network)
	// 如果发送成功（包括读取成功或失败），直接返回结果
	if sendErr == nil {
		return banner, info
	}
	// 重新建立连接
	newConn, err := pr.reconnect(address, network, host)
	if err != nil {
		return nil, nil
	}
	// 第二次尝试（使用新连接）
	banner, info, _ = pr.trySendProbe(newConn, host, port, probe, network)
	// 返回时关闭旧连接
	defer func() {
		conn.Close()
		newConn.Close()
	}()

	// 无论第二次成功与否，都返回结果和新连接
	return banner, info
}

// trySendProbe 尝试发送探针（单次）
func (pr *ProtocolRecognizer) trySendProbe(conn net.Conn, host string, port int, probe *Probe, network string) ([]byte, *ProtocolInfo, error) {
	if conn == nil {
		return nil, nil, fmt.Errorf("连接为空")
	}
	// 发送探针数据
	data := renderProbeData(probe.Data, host, port)
	conn.SetWriteDeadline(time.Now().Add(pr.timeout))
	_, err := conn.Write(data)
	if err != nil {
		return nil, nil, err
	}

	// 读取响应
	banner, err := pr.readBanner(conn, pr.timeout)
	if err != nil || len(banner) == 0 {
		return nil, nil, nil
	}

	// 尝试匹配协议
	info := pr.matchBanner(banner, probe.Name, network)
	if info != nil {
		return banner, info, nil
	}
	return banner, &ProtocolInfo{Protocol: "unknown", Network: network, Probe: probe.Name}, nil
}

// reconnect 重新建立连接
func (pr *ProtocolRecognizer) reconnect(address, network, host string) (net.Conn, error) {
	if pr.connManager == nil {
		return nil, fmt.Errorf("连接管理器为空")
	}
	if network == "udp" {
		return pr.connManager.DialUDP(address)
	}
	if network == "tls" {
		return pr.connManager.DialTLS(address, host)
	}
	return pr.connManager.DialTCP(address)
}

// readBanner 读取 banner
func (pr *ProtocolRecognizer) readBanner(conn net.Conn, timeout time.Duration) ([]byte, error) {
	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func convResponse(s1 string) string {
	//为了适配go语言的沙雕正则，只能把二进制强行转换成UTF-8
	b1 := []byte(s1)
	var r1 []rune
	for _, i := range b1 {
		r1 = append(r1, rune(i))
	}
	s2 := string(r1)
	return s2
}

// matchBanner 匹配 banner 到协议
func (pr *ProtocolRecognizer) matchBanner(banner []byte, probeName string, network string) *ProtocolInfo {
	bannerString := convResponse(string(banner))
	for _, pf := range pr.matcher.Protocols {
		if pf.Match(bannerString, probeName) {
			protocol := pf.Protocol
			// 如果是 TLS 且协议有 TLS 别名，使用别名
			if network == "tls" && pf.TLS != "" {
				protocol = pf.TLS
			}
			return &ProtocolInfo{
				Protocol: protocol,
				Network:  network,
				Probe:    probeName,
			}
		}
	}
	return nil
}
