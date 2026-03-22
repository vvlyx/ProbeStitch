---
name: "portscan-usage"
description: "提供PortScan端口扫描包的完整使用指南。当用户需要端口扫描功能、配置或实现方面的帮助时调用。"
---

# PortScan 端口扫描包使用指南

本技能提供使用 `pkg/PortScan` 包进行网络端口扫描操作的详细指导。

## 包概述

PortScan 包提供了全面的端口扫描解决方案，具有以下关键特性：
- 支持可配置并发数的 TCP Connect 扫描
- 主机存活检测（ICMP），默认盲扫模式，可通过 `-alive` 参数开启
- 协议识别和横幅抓取功能
- TLS 升级支持
- 通过代理服务器进行扫描的代理支持
- 多种输出格式（控制台、JSON、CSV、TXT）
- 自定义端口范围和目标规格

## 核心组件

### 1. 配置结构

```go
type ScanConfig struct {
    Targets      []string      // 目标地址（IP:端口格式）
    Ports        []int         // 要扫描的端口号
    Concurrent   int           // 并发连接数（默认值：1000）
    Timeout      time.Duration // 连接超时时间（默认值：3秒）
    ProxyAddr    string        // 代理服务器地址（可选）
    ProbeFile    string        // 协议探针配置文件
    ProtocolFile string        // 协议指纹文件
    HostAlive    bool          // 是否进行主机存活检测（默认false，盲扫模式）
}
```

### 2. 主扫描器类型

```go
type PortScanner struct {
    // 内部字段 - 使用 NewPortScanner() 创建
}
```

### 3. 扫描结果结构

```go
type ScanResult struct {
    Target   string // 原始目标地址
    IP       string // 解析后的IP地址
    Port     int    // 端口号
    State    PortState // 端口状态（开放/关闭/过滤）
    Protocol string // 检测到的协议
    Probe    string // 使用的探针名称
    Banner   []byte // 横幅/响应数据
    URL      string // 服务URL
    Network  string // 网络类型（tcp/tls）
}
```

### 4. 主机存活检测

PortScan 包默认使用盲扫模式（不检测主机存活），可以通过设置 `HostAlive: true` 来启用主机存活检测功能：

```go
config := &PortScan.ScanConfig{
    Targets:    []string{"192.168.1.1", "192.168.1.2"},
    HostAlive:  true, // 启用主机存活检测
    Timeout:    2 * time.Second,
}
```

当启用主机存活检测时：
- 扫描前会使用 ICMP 协议检测目标主机是否存活
- 只对有响应的主机进行端口扫描
- 可以显著提高扫描效率，避免对不存活主机的无效扫描
- 使用标准 ICMP Echo Request/Reply 机制

## 基本使用示例

### 1. 简单端口扫描（默认盲扫模式）

```go
import "synscan/pkg/PortScan"

// 创建配置（默认盲扫模式，不检测主机存活）
config := &PortScan.ScanConfig{
    Targets: []string{"192.168.1.1"},
    Ports:   PortScan.ParsePortString("1-1000"), // 解析端口范围
    Concurrent: 100,
    Timeout: 2 * time.Second,
}

// 创建扫描器
scanner, err := PortScan.NewPortScanner(config)
if err != nil {
    log.Fatal(err)
}

// 执行扫描（默认盲扫模式，直接扫描所有目标）
results := scanner.Scan()

// 处理结果
for _, result := range results {
    if result.State == PortScan.StateOpen {
        fmt.Printf("端口 %d 开放: %s\n", result.Port, result.Protocol)
    }
}
```

### 2. 实时结果扫描

```go
scanner.SetResultCallback(func(result PortScan.ScanResult) {
    if result.State == PortScan.StateOpen {
        fmt.Printf("[+] %s:%d - %s\n", result.IP, result.Port, result.Protocol)
    }
})

scanner.Scan()
```

### 3. 带协议识别的高级配置

```go
config := &PortScan.ScanConfig{
    Targets:      []string{"scanme.nmap.org:22,80,443"},
    Concurrent:   500,
    Timeout:      3 * time.Second,
    ProbeFile:    "Probe.yaml",
    ProtocolFile: "Protocol.yaml",
    ProxyAddr:    "socks5://127.0.0.1:1080", // 可选代理
}

scanner, _ := PortScan.NewPortScanner(config)
results := scanner.Scan()
```

## 关键函数和方法

### PortScan.ParsePortString(portString string) []int
解析端口规格字符串：
- `"80"` → [80]
- `"1-1000"` → [1, 2, 3, ..., 1000]
- `"21,22,80,443"` → [21, 22, 80, 443]
- `"1-100,8080,9000-9100"` → 组合范围

### NewPortScanner(config *ScanConfig) (*PortScanner, error)
使用给定配置创建新的端口扫描器实例。

### SetResultCallback(callback func(ScanResult))
设置回调函数，将为每个扫描结果实时调用。

### Scan() []ScanResult
执行端口扫描并返回所有结果。如果配置了回调，结果也会发送到回调。

### Stop()
停止正在进行的扫描操作。

### IsHostAlive(host string) bool
使用 ICMP 协议检测目标主机是否存活，返回布尔值。

## 目标格式规范

目标可以用以下几种格式指定：

1. **简单IP/主机名**： `"192.168.1.1"`
2. **带特定端口**： `"192.168.1.1:22,80,443"`
3. **带端口范围**： `"192.168.1.1:1-1000"`
4. **IPv6**： `"[::1]:80"`
5. **混合格式**： `"scanme.nmap.org:22-25,80,443"`

## 端口状态

- `PortScan.StateOpen`：端口可访问
- `PortScan.StateClosed`：端口不可访问（连接被拒绝）
- `PortScan.StateFiltered`：端口被过滤/阻止

## 错误处理

```go
scanner, err := PortScan.NewPortScanner(config)
if err != nil {
    switch {
    case strings.Contains(err.Error(), "proxy"):
        log.Fatal("代理配置错误:", err)
    case strings.Contains(err.Error(), "probe"):
        log.Fatal("协议配置错误:", err)
    default:
        log.Fatal("扫描器创建失败:", err)
    }
}
```

## 性能考虑

1. **并发数**：默认1000个并发连接。根据网络容量调整。
2. **超时时间**：默认2秒。在可靠网络上减少以加快扫描。
3. **内存**：大端口范围和高并发消耗更多内存。
4. **网络**：考虑速率限制和网络策略。

## 集成示例

### 示例1：基本扫描（盲扫模式）
```go
package main

import (
    "fmt"
    "log"
    "synscan/pkg/PortScan"
    "time"
)

func main() {
    // 配置扫描（默认盲扫模式）
    config := &PortScan.ScanConfig{
        Targets:    []string{"scanme.nmap.org"},
        Ports:      PortScan.ParsePortString("1-1000"),
        Concurrent: 200,
        Timeout:    2 * time.Second,
    }
    
    // 创建并运行扫描器
    scanner, err := PortScan.NewPortScanner(config)
    if err != nil {
        log.Fatal(err)
    }
    
    // 设置实时结果
    openPorts := 0
    scanner.SetResultCallback(func(result PortScan.ScanResult) {
        if result.State == PortScan.StateOpen {
            openPorts++
            fmt.Printf("发现开放端口: %d (%s)\n", result.Port, result.Protocol)
        }
    })
    
    // 执行扫描
    fmt.Println("开始端口扫描...")
    results := scanner.Scan()
    
    fmt.Printf("扫描完成。在 %d 个总结果中发现 %d 个开放端口\n", len(results), openPorts)
}
```

### 示例2：带主机存活检测的扫描
```go
package main

import (
    "fmt"
    "log"
    "synscan/pkg/PortScan"
    "time"
)

func main() {
    // 配置扫描（启用主机存活检测）
    config := &PortScan.ScanConfig{
        Targets:    []string{"192.168.1.1", "192.168.1.2", "192.168.1.3"},
        Ports:      PortScan.ParsePortString("1-1000"),
        Concurrent: 200,
        Timeout:    2 * time.Second,
        HostAlive:  true, // 启用主机存活检测
    }
    
    // 创建并运行扫描器
    scanner, err := PortScan.NewPortScanner(config)
    if err != nil {
        log.Fatal(err)
    }
    
    // 设置实时结果
    openPorts := 0
    scanner.SetResultCallback(func(result PortScan.ScanResult) {
        if result.State == PortScan.StateOpen {
            openPorts++
            fmt.Printf("发现开放端口: %d (%s)\n", result.Port, result.Protocol)
        }
    })
    
    // 执行扫描
    fmt.Println("开始端口扫描...")
    results := scanner.Scan()
    
    fmt.Printf("扫描完成。在 %d 个总结果中发现 %d 个开放端口\n", len(results), openPorts)
}
```

## 常见用例

1. **网络发现**：扫描IP范围以发现活动主机（建议启用主机存活检测）
2. **服务枚举**：识别开放端口上运行的服务
3. **安全评估**：检查意外的开放端口
4. **监控**：定期扫描以检测配置更改
5. **研究**：协议和服务指纹识别

## 扫描模式选择

- **盲扫模式（默认）**：不检测主机存活，直接扫描所有目标，适用于小规模或已知存活的目标
- **存活检测模式**：先检测主机存活，只对存活主机进行扫描，适用于大规模网络扫描，可显著提高效率

当用户需要端口扫描实现、配置、故障排除或使用PortScan包优化方面的帮助时，应调用此技能。