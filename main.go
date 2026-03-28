package main

import (
	"ProbeStitch/pkg/PortScan"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	defaultProtocol = `
- protocol: http
  tls: https
  rules: 
    - regular: ^HTTP/[1|2]\.?\d? \d+ (.*)\r?\n
- protocol: ssh
  rules: 
    - regular: ^SSH-([\d.]+)-([\d.]+)
    - regular: ^SSH-(\d[\d.]+)
    - regular: ^sshd\x3a SSH Secure Shell
    - regular: ^SSH-([\d.]+)-OpenSSH_
- protocol: rdp
  rules:
    - regular: ^\x03\x00.{2}\x0e\xd0\x00\x00.{2}\x00\x03\x00\x08\x00

`

	defaultProbe = `
- name: HTTP
  rarity: 1
  network: tcp,tls
  ports: 80,443,8080-8090,8443,5001,50001,4433,7547,4567
  data: "GET / HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36 Edg/146.0.0.0\r\nAccept-Language: zh-CN,zh;q=0.8,zh-TW;q=0.7,zh-HK;q=0.5,en-US;q=0.3,en;q=0.2\r\nAccept: */*\r\n\r\n"

- name: RDP
  rarity: 4
  network: tcp
  ports: 3389,3390,33890,3388,9999,443
  data: "\x03\0\0*%{e0\0\0\0\0\0Cookie: mstshash=port\r\n\x01\0\x08\0\x03\0\0\0"
`
)

func init() {
	// 检查并创建rules目录
	rulesDir := "rules"
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		log.Printf("创建rules目录失败: %v", err)
		return
	}

	// 检查并创建Probe.yaml文件
	probeFile := filepath.Join(rulesDir, "Probe.yaml")
	if _, err := os.Stat(probeFile); os.IsNotExist(err) {
		if err := os.WriteFile(probeFile, []byte(strings.TrimSpace(defaultProbe)), 0644); err != nil {
			log.Printf("创建Probe.yaml文件失败: %v", err)
		} else {
			log.Printf("已创建默认Probe.yaml文件: %s", probeFile)
		}
	}

	// 检查并创建Protocol.yaml文件
	protocolFile := filepath.Join(rulesDir, "Protocol.yaml")
	if _, err := os.Stat(protocolFile); os.IsNotExist(err) {
		if err := os.WriteFile(protocolFile, []byte(strings.TrimSpace(defaultProtocol)), 0644); err != nil {
			log.Printf("创建Protocol.yaml文件失败: %v", err)
		} else {
			log.Printf("已创建默认Protocol.yaml文件: %s", protocolFile)
		}
	}
}

type Config struct {
	Targets      []string
	Ports        []int
	Concurrent   int
	Timeout      int
	ProxyAddr    string
	ProbeFile    string
	ProtocolFile string
	OutputFile   string
	OutputFormat string
}

func main() {
	var (
		targets      = flag.String("t", "", "目标地址，多个用逗号分隔")
		portStr      = flag.String("p", "", "扫描端口")
		concurrent   = flag.Int("c", 1000, "并发数，默认为1000")
		timeout      = flag.Int("timeout", 2, "超时时间(秒)")
		proxy        = flag.String("proxy", "", "代理地址")
		probeFile    = flag.String("probe", "rules/Probe.yaml", "探针文件路径")
		protocolFile = flag.String("protocol", "rules/Protocol.yaml", "协议指纹文件路径")
		targetFile   = flag.String("l", "", "以文件形式进行输入目标，一行一个")
		outputFile   = flag.String("o", "", "把结果输出到文件中，可以json文件也可以csv文件，如果是txt文件，直接把回调输出的内容写入即可")
		hostAlive    = flag.Bool("alive", false, "扫描前先检测主机存活(使用ping)")
	)

	flag.Parse()

	// 解析目标地址
	targetList, err := parseTargets(*targets, *targetFile)
	if err != nil {
		log.Fatalf("解析目标地址失败: %v", err)
	}
	if len(targetList) == 0 {
		flag.Usage()
		log.Fatal("错误: 必须指定目标地址 (-t 或 -l)")
	}

	// 解析端口
	var portList []int
	if *portStr != "" {
		portList = PortScan.ParsePortString(*portStr)
	}

	// 确定输出格式
	outputFormat := "console"
	if *outputFile != "" {
		ext := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(*outputFile, "."), "."))
		switch {
		case strings.HasSuffix(ext, "json"):
			outputFormat = "json"
		case strings.HasSuffix(ext, "csv"):
			outputFormat = "csv"
		case strings.HasSuffix(ext, "txt"):
			outputFormat = "txt"
		default:
			outputFormat = "txt"
		}
	}

	config := &PortScan.ScanConfig{
		Targets:      targetList,
		Ports:        portList,
		Concurrent:   *concurrent,
		Timeout:      time.Duration(*timeout) * time.Second,
		ProxyAddr:    *proxy,
		ProbeFile:    *probeFile,
		ProtocolFile: *protocolFile,
		HostAlive:    *hostAlive,
	}

	s, err := PortScan.NewPortScanner(config)
	if err != nil {
		log.Fatalf("创建扫描器失败: %v", err)
	}

	// 准备输出文件
	var outputWriter *os.File
	if *outputFile != "" {
		outputWriter, err = os.Create(*outputFile)
		if err != nil {
			log.Fatalf("创建输出文件失败: %v", err)
		}
		defer outputWriter.Close()
	}

	startTime := time.Now()
	completed := 0
	openCount := 0

	var results []PortScan.ScanResult
	var csvWriter *csv.Writer
	if outputFormat == "csv" {
		csvWriter = csv.NewWriter(outputWriter)
		defer csvWriter.Flush()
		csvWriter.Write([]string{"Target", "IP", "Port", "Protocol", "Probe", "Banner", "URL", "State", "Network"})
	}

	s.SetResultCallback(func(result PortScan.ScanResult) {
		completed++
		results = append(results, result)

		if result.State == PortScan.StateOpen {
			openCount++
		} else {
			return
		}

		// 处理输出
		switch outputFormat {
		case "json":
			jsonData, _ := json.Marshal(result)
			fmt.Fprintln(outputWriter, string(jsonData))
		case "csv":
			bannerStr := formatBanner(result.Banner, 50)
			csvWriter.Write([]string{
				result.Target,
				result.IP,
				fmt.Sprintf("%d", result.Port),
				result.Protocol,
				result.Probe,
				bannerStr,
				result.URL,
				string(result.State),
				result.Network,
			})
		case "txt":
			outputStr := formatResultForTxt(result)
			fmt.Fprintln(outputWriter, outputStr)
		default:
			// 控制台输出
			outputStr := formatResultForConsole(result)
			fmt.Println(outputStr)
		}
	})

	fmt.Printf("[*] 开始扫描...\n")
	fmt.Println(strings.Repeat("-", 50))

	s.Scan()

	duration := time.Since(startTime)
	fmt.Printf("\n%s\n", strings.Repeat("-", 50))
	fmt.Printf("[*] 完成: %d 开放 / %d 总结果, 耗时 %v\n", openCount, len(results), duration)

	if *outputFile != "" {
		fmt.Printf("[*] 结果已保存到: %s\n", *outputFile)
	}
}

func parseTargets(targets string, targetFile string) ([]string, error) {
	var targetList []string

	// 处理命令行参数中的目标
	if targets != "" {
		targetList = strings.Split(targets, ",")
		for i, t := range targetList {
			targetList[i] = strings.TrimSpace(t)
		}
	}

	// 处理文件中的目标
	if targetFile != "" {
		content, err := os.ReadFile(targetFile)
		if err != nil {
			return nil, fmt.Errorf("读取目标文件失败: %v", err)
		}
		lines := strings.Split(string(content), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				targetList = append(targetList, line)
			}
		}
	}

	return targetList, nil
}

func formatBanner(banner []byte, maxLen int) string {
	if len(banner) == 0 {
		return ""
	}

	// 限制长度
	if len(banner) > maxLen {
		banner = banner[:maxLen]
	}

	var result strings.Builder
	for _, b := range banner {
		// 可打印 ASCII 字符（32-126）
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
	if len(banner) == maxLen && len(banner) > 0 {
		result.WriteString("...")
	}

	return result.String()
}

func formatResultForConsole(result PortScan.ScanResult) string {
	var output strings.Builder

	if result.State == PortScan.StateOpen {
		output.WriteString(fmt.Sprintf("[+] %s ", result.URL))
		if result.Protocol != "" {
			output.WriteString(fmt.Sprintf("\t [%s] \t", result.Protocol))
		}
		if result.Probe != "" {
			output.WriteString(fmt.Sprintf(" %s", result.Probe))
		} else {
			output.WriteString(" NULL")
		}
		if len(result.Banner) > 0 {
			bannerStr := formatBanner(result.Banner, 15)
			output.WriteString(fmt.Sprintf(" | %s", bannerStr))
		}
	}
	return output.String()
}

func formatResultForTxt(result PortScan.ScanResult) string {
	return formatResultForConsole(result)
}
