package PortScan

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"time"

	"golang.org/x/net/proxy"
)

// ProxyDialer 代理拨号器
type ProxyDialer struct {
	dialer proxy.Dialer
}

// NewProxyDialer 创建代理拨号器
func NewProxyDialer(proxyURL string) (*ProxyDialer, error) {
	if proxyURL == "" {
		return nil, nil
	}

	u, err := url.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("解析代理地址失败: %v", err)
	}

	var dialer proxy.Dialer

	switch u.Scheme {
	case "socks5", "socks5h":
		auth := &proxy.Auth{}
		if u.User != nil {
			auth.User = u.User.Username()
			if password, ok := u.User.Password(); ok {
				auth.Password = password
			}
		} else {
			auth = nil
		}

		dialer, err = proxy.SOCKS5("tcp", u.Host, auth, proxy.Direct)
		if err != nil {
			return nil, fmt.Errorf("创建SOCKS5代理失败: %v", err)
		}

	case "http", "https":
		// HTTP代理需要使用其他库如 github.com/elazarl/goproxy
		// 这里简化处理，实际项目中可能需要额外实现
		return nil, fmt.Errorf("HTTP代理暂不支持，请使用SOCKS5")

	default:
		return nil, fmt.Errorf("不支持的代理协议: %s", u.Scheme)
	}

	return &ProxyDialer{dialer: dialer}, nil
}

// DialTimeout 通过代理建立连接
func (p *ProxyDialer) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	if p == nil || p.dialer == nil {
		return net.DialTimeout(network, address, timeout)
	}

	// 使用context实现超时控制
	_, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	conn, err := p.dialer.Dial(network, address)
	if err != nil {
		return nil, err
	}

	// 设置读写超时
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		tcpConn.SetDeadline(time.Now().Add(timeout))
	}

	return conn, nil
}
