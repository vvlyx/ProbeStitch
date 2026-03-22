# ProbeStitch 端口扫描工具

一个基于 Go 开发的高性能网络端口扫描器，支持并发扫描、协议识别、代理扫描和多种输出格式，支持自定义探针和协议指纹文件。

## 功能特性

- **高性能并发扫描**: 支持自定义并发数，默认1000并发连接
- **多种扫描方式**: TCP Connect 扫描，支持TLS升级
- **主机存活检测**: 支持使用ICMP进行主机存活检测，默认盲扫模式，使用`-alive`参数开启存活检测
- **协议识别**: 通过探针文件和协议指纹文件识别服务协议
- **代理支持**: 支持通过代理服务器进行扫描
- **灵活的目标输入**: 支持命令行参数和文件输入
- **多种输出格式**: 支持控制台、JSON、CSV、TXT输出
- **实时结果**: 扫描过程中实时显示开放端口
- **智能端口解析**: 支持端口范围、列表等多种格式

## 安装

```bash
go mod download
go build -o portscan
```

## 使用方法

### 基本用法

```bash
# 扫描单个主机的常用端口
./ProbeStitch -t 192.168.1.1

# 扫描指定端口范围
./ProbeStitch -t 192.168.1.1 -p 1-1000

# 扫描多个目标
./ProbeStitch -t 192.168.1.1,192.168.1.2 -p 22,80,443
```

### 高级用法

```bash
# 使用文件输入目标列表
./ProbeStitch -l targets.txt -p 1-65535

# 设置并发数和超时时间
./ProbeStitch -t 192.168.1.1 -p 1-1000 -c 500 -timeout 3

# 使用代理扫描
./ProbeStitch -t target.com -p 80,443 -proxy socks5://127.0.0.1:1080

# 启用协议识别
./ProbeStitch -t target.com -p 1-1000 -probe Probe.yaml -protocol Protocol.yaml

# 输出到文件
./ProbeStitch -t target.com -p 1-1000 -o results.json
./ProbeStitch -t target.com -p 1-1000 -o results.csv
./ProbeStitch -t target.com -p 1-1000 -o results.txt
```

## 命令行参数

| 参数          | 说明                    | 默认值           |
| ----------- | --------------------- | ------------- |
| `-t`        | 目标地址，多个用逗号分隔          | 无             |
| `-p`        | 扫描端口（如：80,443,1-1000） | 默认端口列表        |
| `-c`        | 并发数                   | 1000          |
| `-timeout`  | 超时时间（秒）               | 2             |
| `-proxy`    | 代理地址                  | 无             |
| `-probe`    | 探针文件路径                | Probe.yaml    |
| `-protocol` | 协议指纹文件路径              | Protocol.yaml |
| `-l`        | 目标列表文件（每行一个）          | 无             |
| `-o`        | 输出文件路径                | 控制台输出         |
| `-alive`    | 扫描前先检测主机存活(ICMP)       | false         |

## 目标格式

### 命令行目标

```bash
# 单个IP
./ProbeStitch -t 192.168.1.1

# 多个IP
./ProbeStitch -t 192.168.1.1,192.168.1.2,192.168.1.3

# 带端口的目标
./ProbeStitch -t scanme.nmap.org:22,80,443

# 端口范围
./ProbeStitch -t target.com:1-1000
```

### 文件输入

创建 `targets.txt` 文件：

```
192.168.1.1
192.168.1.2:22,80,443
target.com:1-1000
[::1]:80
# 注释行会被忽略
```

然后使用：

```bash
./ProbeStitch -l targets.txt
```

## 端口格式

支持多种端口指定方式：

```bash
# 单个端口
./ProbeStitch -t target.com -p 80

# 端口列表
./ProbeStitch -t target.com -p 21,22,23,25,80,443

# 端口范围
./ProbeStitch -t target.com -p 1-1000

# 组合格式
./ProbeStitch -t target.com -p 1-100,8080,9000-9100
```

## 输出格式

### 控制台输出（默认）

```
[*] 开始扫描...
--------------------------------------------------
[+] tcp://target.com:22  [ssh]   SSH-2.0-OpenSSH_7.4
[+] tcp://target.com:80  [http]  HTTP/1.1 200 OK
[+] tcp://target.com:443 [https] HTTP/1.1 200 OK
--------------------------------------------------
[*] 完成: 3 开放 / 3 总结果, 耗时 1.234s
```

### JSON 输出

```json
{
  "Target": "target.com",
  "IP": "93.184.216.34",
  "Port": 80,
  "Protocol": "http",
  "Probe": "GetRequest",
  "Banner": "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0",
  "URL": "http://target.com:80",
  "State": "open",
  "Network": "tcp"
}
```

### CSV 输出

```csv
Target,IP,Port,Protocol,Probe,Banner,URL,State,Network
target.com,93.184.216.34,80,http,GetRequest,HTTP/1.1 200 OK,http://target.com:80,open,tcp
```

### TXT 输出

与控制台输出格式相同，保存到文件。

## 性能优化

### 并发设置

- 默认并发数为1000，可根据网络环境调整
- 局域网扫描可设置更高并发（2000-5000）
- 公网扫描建议使用较低并发（100-500）避免被封

```bash
# 高并发（局域网）
./ProbeStitch -t 192.168.1.0/24 -p 1-1000 -c 2000

# 低并发（公网）
./ProbeStitch -t target.com -p 1-1000 -c 100
```

### 超时设置

- 默认2秒超时，可根据网络质量调整
- 网络质量差时可增加超时时间
- 快速扫描可减少超时时间

```bash
# 网络质量差
./ProbeStitch -t target.com -p 1-1000 -timeout 5

# 快速扫描
./ProbeStitch -t target.com -p 1-1000 -timeout 1
```

## 协议识别

通过加载探针文件和协议指纹文件，可以识别服务协议：

```bash
# 使用内置协议识别
./ProbeStitch -t target.com -p 1-1000 -probe Probe.yaml -protocol Protocol.yaml
```

协议识别可以检测：

- Web服务（HTTP、HTTPS）
- 数据库（MySQL、PostgreSQL、MongoDB）
- 远程连接（SSH、Telnet、RDP）
- 邮件服务（SMTP、POP3、IMAP）
- 其他常见服务

## 自定义探针和协议规则

### 探针文件 (Probe.yaml)

探针文件定义了发送给目标端口的探测数据，默认位于同目录下的 `Probe.yaml`：

```yaml
- name: HTTP  # 探针名称
  rarity: 1 # 权重，越小就越优先发送
  network: tcp,tls  # 网络协议，tcp或tls，也可以是UDP
  ports: 80,8080,8081,8089-8090 # 端口范围，逗号分隔
  # data 发送的数据，${host}会被替换为目标主机的IP地址,${port}会被替换为目标端口
  data: "GET / HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: Mozilla/5.0...\r\n\r\n"

- name: SMTP
  rarity: 1
  network: tcp,tls
  ports: 25,587,465
  data: "EHLO test\r\n"
```

**探针规则说明：**

- `name`: 探针名称，用于标识不同的探测方式
- `rarity`: 权重值，数值越小优先级越高，会优先发送
- `network`: 支持的网络协议（tcp/tls/udp）
- `ports`: 关联的端口范围，发现这些端口会优先使用该探针
- `data`: 发送的探测数据，支持变量替换
  - `${host}`: 替换为目标主机的IP地址
  - `${port}`: 替换为目标端口号

### 协议识别规则 (Protocol.yaml)

协议识别规则定义了如何根据返回的数据识别服务协议，默认位于同目录下的 `Protocol.yaml`：

```yaml
- protocol: http  # 协议名称
  tls: https  # 如果是tls连接，协议名称会改变成https
  rules: 
    - regular: ^HTTP/[1|2]\.?\d? \d+ (.*)\r?\n
- protocol: ssh
  rules: # 匹配协议的正则表达式，可以是多个
    - regular: ^SSH-([\d.]+)-([\d.]+)
    - regular: ^SSH-(\d[\d.]+)
    - regular: ^SSH-([\d.]+)-OpenSSH_([\w._-]+)

- protocol: smtp
  tls: smtps
  rules: 
    - regular: ^220 (E?)SMTP
    - regular: ^220 ESMTP MAIL Server\x0d\x0a

- protocol: oracle
  rules:
    - regular: ^\0.\0\0[\x02\x04]\0\0\0.*TNSLSNR for ([-.+/ \w]{2,24})\x3a Version ([-\d.]+) - Production
```

**协议规则说明：**

- `protocol`: 基础协议名称
- `tls`: TLS连接时的协议名称（可选）
- `rules`: 正则表达式规则列表，用于匹配协议特征
  - 支持多个正则表达式，只要匹配任意一个即可识别
  - 使用标准正则表达式语法
  - 支持十六进制表示（如 `\x0d\x0a` 表示回车换行）

### 自定义规则示例

#### 自定义Web服务探针

```yaml
# 在 Probe.yaml 中添加
- name: CUSTOM_WEB
  rarity: 2
  network: tcp,tls
  ports: 3000,5000,8000,8888
  data: "GET /api/health HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: CustomScanner/1.0\r\n\r\n"

# 在 Protocol.yaml 中添加对应的识别规则
- protocol: custom-web
  tls: custom-https
  rules:
    - regular: "CustomAPI Server v([\\d.]+)"
    - regular: "X-Custom-Header:"
```

#### 自定义数据库服务识别

```yaml
# 在 Probe.yaml 中添加
- name: CUSTOM_DB
  rarity: 3
  network: tcp
  ports: 5432,6379,27017
  data: "\\x00\\x00\\x00\\x08\\x04\\x00\\x00\\x00\\x00"

# 在 Protocol.yaml 中添加
- protocol: custom-db
  rules:
    - regular: "CustomDB Protocol v([\\d.]+)"
    - regular: "\\x00\\x00\\x00\\x0c\\x04\\x00\\x00\\x00"
```

### 使用自定义规则

```bash
# 使用自定义探针和协议文件
./ProbeStitch -t target.com -p 1-1000 -probe my_probes.yaml -protocol my_protocols.yaml

# 同时使用多个自定义文件
./ProbeStitch -t target.com -p 3000,5000,8000 -probe custom_probes.yaml -protocol custom_protocols.yaml
```

**提示：**

- 可以基于现有的 Probe.yaml 和 Protocol.yaml 文件进行修改
- 建议先备份原始文件，再创建自定义版本
- 正则表达式应该具有足够的特异性，避免误识别
- 探针数据应该符合目标服务的协议规范
- 权重值（rarity）越小，该探针越优先发送

## 代理支持

支持通过代理服务器进行扫描：

```bash
# SOCKS5代理
./ProbeStitch -t target.com -p 80,443 -proxy socks5://127.0.0.1:1080

# HTTP代理
./ProbeStitch -t target.com -p 80,443 -proxy http://proxy.example.com:8080
```

## 使用示例

### 示例0：主机存活检测

```bash
# 默认盲扫模式（不检测主机存活）
./ProbeStitch -t 192.168.1.0/24 -p 1-1000

# 扫描前先进行主机存活检测（使用ICMP）
./ProbeStitch -t 192.168.1.0/24 -p 1-1000 -alive

# 组合使用：存活检测 + 协议识别
./ProbeStitch -t target.com -p 1-1000 -alive -probe Probe.yaml -protocol Protocol.yaml
```

### 示例1：基本网络扫描

```bash
# 扫描本地网络
./portscan -t 192.168.1.0/24 -p 1-1000

# 扫描常用端口
./portscan -t target.com -p 21,22,23,25,53,80,110,443,445,3306,3389,8080
```

### 示例2：全面端口扫描

```bash
# 全端口扫描（1-65535）
./ProbeStitch -t target.com -p 1-65535 -c 500 -timeout 3 -o full_scan.json
```

### 示例3：批量扫描

```bash
# 从文件读取目标列表
./ProbeStitch -l targets.txt -p 1-1000 -o results.csv
```

### 示例4：安全评估

```bash
# 扫描高风险端口
./ProbeStitch -t target.com -p 135,139,445,1433,1521,3306,3389,5432,6379,9200,11211 -probe Probe.yaml
```

## 扫描模式说明

- **盲扫模式（默认）**：不检测主机存活，直接扫描所有目标，适用于小规模或已知存活的目标
- **存活检测模式**：使用 `-alive` 参数开启，先检测主机存活，只对存活主机进行扫描，适用于大规模网络扫描，可显著提高效率

## 注意事项

1. **合法性**：请确保您有权限扫描目标主机
2. **网络影响**：高并发扫描可能影响网络性能
3. **防火墙**：某些网络可能有IDS/IPS防护
4. **扫描时间**：大范围扫描需要较长时间
5. **资源消耗**：高并发扫描消耗较多系统资源

## 编译和运行

### 编译

```bash
go mod tidy
go build -o ProbeStitch
```

### 运行

```bash
# Linux/Mac
./ProbeStitch -t target.com

# Windows
ProbeStitch.exe -t target.com
```

## 依赖说明

本项目依赖以下Go包：

- 标准库：`encoding/csv`, `encoding/json`, `flag`, `fmt`, `log`, `os`, `strings`, `time`
- 自定义包：`synscan/pkg/PortScan`

## 贡献

欢迎提交Issue和Pull Request来改进这个端口扫描工具。
