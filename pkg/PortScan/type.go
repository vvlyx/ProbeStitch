package PortScan

import (
	"net"
	"time"
)

// IPVersion IP协议版本
type IPVersion int

const (
	IPVersion4 IPVersion = 4
	IPVersion6 IPVersion = 6
)

// PortState 表示端口状态
type PortState string

const (
	StateOpen     PortState = "open"
	StateClosed   PortState = "closed"
	StateFiltered PortState = "filtered"
)

// ScanResult 扫描结果
type ScanResult struct {
	URL      string    `json:"url"`
	Target   string    `json:"target"`
	IP       string    `json:"ip"`
	Port     int       `json:"port"`
	State    PortState `json:"state"`
	Banner   []byte    `json:"banner,omitempty"`
	Protocol string    `json:"protocol,omitempty"`
	Network  string    `json:"network,omitempty"` // tcp 或 tls
	Probe    string    `json:"probe,omitempty"`
}

// ScanConfig 扫描配置
type ScanConfig struct {
	Targets      []string      // 目标IP/域名列表（支持IPv4和IPv6）
	Ports        []int         // 要扫描的端口列表
	Timeout      time.Duration // 超时时间
	Concurrent   int           // 并发数
	ProxyAddr    string        // 代理地址
	ProbeFile    string        // 探针文件路径
	ProtocolFile string        // 协议指纹文件路径
	HostAlive    bool          // 是否进行主机存活检测
}

// ScanType 扫描类型
type ScanType int

const (
	ScanTypeSYN     ScanType = iota // SYN半连接扫描
	ScanTypeConnect                 // TCP Connect扫描
	ScanTypeProxy                   // 通过代理扫描
)

// NewScanConfig 创建默认配置
func NewScanConfig() *ScanConfig {
	return &ScanConfig{
		Timeout:    3 * time.Second,
		Concurrent: 800,
	}
}

// IsIPv6 检查字符串是否为IPv6地址
func IsIPv6(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && ip.To4() == nil && ip.To16() != nil
}

// IsIPv4 检查字符串是否为IPv4地址
func IsIPv4(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && ip.To4() != nil
}
