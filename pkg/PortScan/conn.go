// conn.go
package PortScan

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// ConnManager 连接管理器
type ConnManager struct {
	timeout     time.Duration
	proxyDialer *ProxyDialer
	ctx         context.Context
}

// NewConnManager 创建连接管理器
func NewConnManager(timeout time.Duration, proxyDialer *ProxyDialer, ctx context.Context) *ConnManager {
	return &ConnManager{
		timeout:     timeout,
		proxyDialer: proxyDialer,
		ctx:         ctx,
	}
}

// DialTCP 建立 TCP 连接
func (cm *ConnManager) DialTCP(address string) (net.Conn, error) {
	if cm.proxyDialer != nil {
		return cm.proxyDialer.DialTimeout("tcp", address, cm.timeout)
	}
	dialer := &net.Dialer{
		Timeout: cm.timeout,
	}
	return dialer.DialContext(cm.ctx, "tcp", address)
}

// DialUDP 建立 UDP 连接
func (cm *ConnManager) DialUDP(address string) (net.Conn, error) {
	if cm.proxyDialer != nil {
		// SOCKS5 支持 UDP，但这里简化处理
		return nil, fmt.Errorf("UDP 代理暂不支持")
	}

	dialer := &net.Dialer{
		Timeout: cm.timeout,
	}
	return dialer.DialContext(cm.ctx, "udp", address)
}

// DialTLS 建立 TLS 连接（直接连接并升级）
func (cm *ConnManager) DialTLS(address string, host string) (net.Conn, error) {
	// 先建立 TCP 连接
	tcpConn, err := cm.DialTCP(address)
	if err != nil {
		return nil, fmt.Errorf("TCP 连接失败: %v", err)
	}

	// 升级为 TLS
	tlsConn, err := cm.UpgradeTLS(tcpConn, host)
	if err != nil {
		tcpConn.Close()
		return nil, err
	}

	return tlsConn, nil
}

// UpgradeTLS 将现有 TCP 连接升级为 TLS
func (cm *ConnManager) UpgradeTLS(conn net.Conn, host string) (net.Conn, error) {
	if conn == nil {
		return nil, fmt.Errorf("连接为空")
	}

	// 尝试多种 TLS 配置
	configs := cm.getTLSConfigs(host)

	var lastErr error
	for i, config := range configs {
		var tlsConn *tls.Conn

		if i == 0 {
			// 第一次使用现有连接
			tlsConn = tls.Client(conn, config)
		} else {
			// 后续尝试需要新建连接
			conn.Close()
			newConn, err := cm.redial(conn.RemoteAddr().String())
			if err != nil {
				continue
			}
			tlsConn = tls.Client(newConn, config)
			conn = newConn
		}

		tlsConn.SetDeadline(time.Now().Add(cm.timeout))
		err := tlsConn.Handshake()
		if err == nil {
			// 握手成功，恢复正常的读写超时
			tlsConn.SetDeadline(time.Time{})
			return tlsConn, nil
		}

		lastErr = err
		tlsConn.Close()
	}

	return nil, fmt.Errorf("TLS 握手失败: %v", lastErr)
}

// getTLSConfigs 获取多种 TLS 配置（用于兼容性）
func (cm *ConnManager) getTLSConfigs(host string) []*tls.Config {
	serverName := cm.getServerName(host)

	return []*tls.Config{
		// 配置1：现代标准（TLS 1.2+）
		{
			InsecureSkipVerify: true,
			ServerName:         serverName,
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         tls.VersionTLS13,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			},
		},
		// 配置2：兼容旧服务器（TLS 1.0+）
		{
			InsecureSkipVerify: true,
			ServerName:         serverName,
			MinVersion:         tls.VersionTLS10,
			MaxVersion:         tls.VersionTLS12,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
			},
		},
		// 配置3：最宽松（所有版本和套件）
		{
			InsecureSkipVerify: true,
			ServerName:         serverName,
			MinVersion:         tls.VersionSSL30,
			MaxVersion:         tls.VersionTLS13,
			CipherSuites:       nil, // 使用所有内置套件
		},
	}
}

// getServerName 获取 SNI 服务器名称
func (cm *ConnManager) getServerName(host string) string {
	// 如果是 IP 地址，尝试反向解析
	if net.ParseIP(host) != nil {
		names, err := net.LookupAddr(host)
		if err == nil && len(names) > 0 {
			return strings.TrimSuffix(names[0], ".")
		}
		// 无法解析，返回空（某些服务器接受无 SNI）
		return ""
	}
	// 是域名，直接使用
	return host
}

// redial 重新建立连接（用于 TLS 重试）
func (cm *ConnManager) redial(address string) (net.Conn, error) {
	return cm.DialTCP(address)
}

// GetAddress 根据 IP 版本和端口构建地址字符串
func (cm *ConnManager) GetAddress(ip net.IP, port int, version IPVersion) string {
	if version == IPVersion6 {
		return fmt.Sprintf("[%s]:%d", ip.String(), port)
	}
	return fmt.Sprintf("%s:%d", ip.String(), port)
}

// IsHostAlive 使用 ICMP 检测目标主机是否存活
func (cm *ConnManager) IsHostAlive(host string) bool {
	// 解析主机地址
	dst, err := net.ResolveIPAddr("ip", host)
	if err != nil {
		return false
	}

	// 根据IP版本选择协议
	var network string
	if dst.IP.To4() != nil {
		network = "ip4:icmp"
	} else {
		network = "ip6:ipv6-icmp"
	}

	// 创建 ICMP 连接
	conn, err := icmp.ListenPacket(network, "")
	if err != nil {
		return false
	}
	defer conn.Close()

	// 创建 ICMP 报文
	var typ icmp.Type
	if dst.IP.To4() != nil {
		typ = ipv4.ICMPTypeEcho
	} else {
		typ = ipv6.ICMPTypeEchoRequest
	}

	// 生成标识符和序列号
	id := uint16(1)
	seq := uint16(1)

	// 创建 ICMP 报文
	msg := &icmp.Message{
		Type: typ,
		Code: 0,
		Body: &icmp.Echo{
			ID:   int(id),
			Seq:  int(seq),
			Data: []byte("ping"),
		},
	}

	// 编码报文
	data, err := msg.Marshal(nil)
	if err != nil {
		return false
	}

	// 设置超时
	conn.SetDeadline(time.Now().Add(cm.timeout))

	// 发送报文
	_, err = conn.WriteTo(data, dst)
	if err != nil {
		return false
	}

	// 接收回复
	reply := make([]byte, 1500)
	n, _, err := conn.ReadFrom(reply)
	if err != nil {
		return false
	}

	// 解析回复
	var replyMsg *icmp.Message
	if dst.IP.To4() != nil {
		replyMsg, err = icmp.ParseMessage(ipv4.ICMPTypeEchoReply.Protocol(), reply[:n])
	} else {
		replyMsg, err = icmp.ParseMessage(ipv6.ICMPTypeEchoReply.Protocol(), reply[:n])
	}
	if err != nil {
		return false
	}

	// 检查是否是回显应答
	if dst.IP.To4() != nil {
		return replyMsg.Type == ipv4.ICMPTypeEchoReply
	} else {
		return replyMsg.Type == ipv6.ICMPTypeEchoReply
	}
}
