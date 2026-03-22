// scanner.go
package PortScan

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// 默认端口范围 1-1000
var defaultPorts = ParsePortString("1,7-8,20-23,25,53,60,65-66,69-70,73,77,79-100,103,106,108,110-111,113-114,122-123,132-133,135,137,139,143,161,171,180,188,200,206,208,211,223,235,268,270,280,299,302,308-309,321,333,381,389,403,421,423,436,442-445,447,465,497,500,505,511-515,517,520,522,540,548,554,560,587,591,602,610,620,631,666,688,701,733,770,778,783,800-806,808-809,811-812,866,873,877,880,888-889,898,900-901,925,955,968,983,993,995,999-1002,1004-1005,1010,1020,1024-1026,1039,1042,1046,1080,1085,1088,1100,1104,1107-1108,1122-1123,1128,1158,1180,1182,1200,1212-1214,1220,1234,1300-1301,1311,1313-1314,1344,1356,1389,1433,1443,1500,1503,1521,1550,1554,1600,1610-1611,1666,1680,1700-1701,1717,1722-1723,1790,1800,1818,1830,1863,1883,1900,1933,1949,1979-1980,1982,2000-2002,2005-2015,2020,2030,2046,2051,2060,2064,2070,2080,2082-2083,2086-2087,2093,2095-2096,2100,2110,2125,2160,2181,2222,2301,2306,2348,2375,2382,2396,2424,2480,2490,2517,2521,2524-2525,2585,2601,2604,2663,2715,2808,2869,2886,2901,3000,3002,3010,3012-3013,3030,3050,3052,3080,3094,3128,3133,3216,3220,3280,3306,3312,3333,3372,3377,3380,3388-3389,3398,3443,3456,3465,3503,3505,3531,3535,3580,3588,3600,3606,3668,3689-3690,3721,3737,3872,3880,3938,4000-4001,4016,4040,4180,4300,4389,4430,4433,4440,4443-4444,4503,4567,4660,4711,4848,4850,5000-5003,5010,5013,5050,5060-5061,5080-5081,5098,5100,5155-5156,5200-5201,5203,5222,5233,5255-5256,5269,5280,5357,5427,5432,5501,5544,5552,5555,5560-5561,5600-5601,5632,5644,5655-5656,5672,5678,5757,5800-5803,5811,5881,5887-5888,5898,5900-5902,5966,5984-5986,6000-6003,6006,6010,6060,6080,6088,6090,6100-6101,6103,6118,6170,6180,6198,6226,6259,6346,6365,6372,6379,6388,6443,6510,6543-6544,6546,6565,6587,6600,6602-6603,6606,6611,6666,6677,6680,6688,6699,6778,6789,6800-6801,6842,6868-6869,6879,6886,6888-6890,6920,6969,6988,7000-7012,7017-7018,7020-7023,7028,7031,7041,7048,7050,7060,7070-7081,7083-7084,7086,7088,7090,7094,7100-7102,7108,7111,7117,7123,7129,7140,7170-7171,7180,7200-7202,7215,7272,7288,7321,7330,7380,7402,7443,7500,7547,7567,7700,7702-7703,7709,7711,7713,7742,7776-7778,7788,7791,7801,7856,7888,7890,7899-7900,7909,7915,7921,7925,7942-7943,7979,7999-8016,8018-8033,8035-8045,8050-8051,8053-8058,8060-8062,8064-8067,8069-8071,8073,8077-8100,8102-8104,8111-8112,8118-8119,8122-8123,8130,8133,8136,8144,8153,8161,8168,8176,8180-8184,8186,8188-8193,8196-8197,8200-8202,8213,8220,8222,8250,8260,8280-8283,8288,8291,8298,8300,8308,8322,8333,8341,8343,8360,8380-8384,8390-8391,8399-8402,8443,8445,8465,8477,8480-8481,8484,8488,8500,8512,8530-8531,8548,8554,8567,8580,8582,8585,8600-8601,8610,8649,8660,8666,8680,8686,8688,8700,8710,8720,8735,8777,8780-8781,8787-8788,8799-8802,8806,8808-8810,8813,8822,8839,8844,8848,8860,8864,8866,8868,8877,8879-8893,8895,8898-8902,8905,8910,8912-8913,8955-8956,8972,8980,8983,8987-8991,8997,8999-9015,9019-9020,9022,9025,9030-9031,9036,9038-9039,9043,9050,9053,9060-9061,9070,9080-9086,9088-9093,9095-9096,9098-9101,9105,9110-9113,9119,9131,9180,9182,9188,9190-9191,9198,9200-9201,9212,9231,9300-9302,9418,9437,9443,9494,9500,9504,9507,9512,9517,9527,9530,9541-9542,9595,9666,9696,9704,9800-9801,9845,9876,9888-9889,9898,9900-9901,9909-9910,9912,9914,9918-9919,9980-9981,9988,9990-9992,9995,9997-10005,10007,10009-10010,10016-10017,10021,10024-10025,10038,10040,10050-10051,10056-10057,10060,10066,10068-10070,10078,10080,10082,10086-10089,10098-10099,10118,10154,10200,10333,10443,10777,11000-11001,11080,11158,11211,11324,11347,11362,11366,11371-11372,11381,11660,12001,12333,12345,12881,13013,13333,13382,13389,13666,13722,13988,14007,14443,14534,15000,15004,15018,15400,15580,15672,15693,15698,15801,15888,16080,16580,16788,17000,17003,17095,17173,17777,17988,18000-18002,18060,18080-18082,18085,18090,18103,18264,18801,18803,18880-18881,18888,19010,19045,19080,19101,19244,20000-20001,20021-20022,20046,20052,20140,20151,20153,20806,20808,21080,21245,22080,22222,22343,22580,23352,23389,23454,23458,25006,25024,27000,27017-27018,27779,28017,28080,28099,28214,28280,28780,30000-30001,30005,30015,30030,30058,30082,30088,30551,31188,31337,31945,32766,33389,34440,34899,37006,38000,38080,38086,38443,38501,38517,38888,40000-40001,40069,40080,40193,40310,41516,42424,43389,43651,44401,44443,44445,45149,45177,45692,47001,47078,47088,47583,48080,49152-49154,49166,49705,49960,50000-50001,50030,50045,50060,50070,50075,50080,50090,50100,50240,50805,50995,51005,51106,53389,55070,55351,55858,57880,58000,58031,58060,58080,58603,58898,59009,59777,59999-60000,60010,60022,60101,60465,61081,61613,61999,63389,65000-65001,65055,65486,65493,65533")

// PortScanner 端口扫描器
type PortScanner struct {
	config      *ScanConfig
	proxyDialer *ProxyDialer
	results     chan ScanResult
	connManager *ConnManager
	recognizer  *ProtocolRecognizer
	onResult    func(ScanResult)
	ctx         context.Context
	cancel      context.CancelFunc
}

// NewPortScanner 创建扫描器
func NewPortScanner(config *ScanConfig) (*PortScanner, error) {
	if config.Concurrent <= 0 {
		config.Concurrent = 1000
	}
	if config.Timeout <= 0 {
		config.Timeout = 2 * time.Second
	}

	// 初始化代理（如果配置了）
	var proxyDialer *ProxyDialer
	var err error
	if config.ProxyAddr != "" {
		proxyDialer, err = NewProxyDialer(config.ProxyAddr)
		if err != nil {
			return nil, err
		}
	}
	// 创建可取消的 context
	ctx, cancel := context.WithCancel(context.Background())

	// 创建连接管理器
	connManager := NewConnManager(config.Timeout, proxyDialer, ctx)

	// 加载协议识别配置
	var recognizer *ProtocolRecognizer

	if config.ProbeFile != "" && config.ProtocolFile != "" {
		matcher, err := LoadProbeMatcher(config.ProbeFile, config.ProtocolFile)
		if err != nil {
			recognizer = nil
			// return nil, fmt.Errorf("加载协议识别配置失败: %v", err)
		} else {
			recognizer = NewProtocolRecognizer(matcher, config.Timeout, connManager)
		}
	}

	return &PortScanner{
		config:      config,
		proxyDialer: proxyDialer,
		connManager: connManager,
		results:     make(chan ScanResult, 1000),
		recognizer:  recognizer,
		ctx:         ctx,
		cancel:      cancel,
	}, nil
}

// SetResultCallback 设置结果回调
func (ps *PortScanner) SetResultCallback(callback func(ScanResult)) {
	ps.onResult = callback
}

// Stop 停止扫描
func (ps *PortScanner) Stop() {
	ps.cancel()
}

// Scan 执行扫描
func (ps *PortScanner) Scan() []ScanResult {
	var allResults []ScanResult
	var mu sync.Mutex
	var wg sync.WaitGroup

	// 结果收集器
	done := make(chan bool)
	go func() {
		for {
			select {
			case result, ok := <-ps.results:
				if !ok {
					done <- true
					return
				}
				mu.Lock()
				allResults = append(allResults, result)
				mu.Unlock()

				if ps.onResult != nil {
					ps.onResult(result)
				}
			case <-ps.ctx.Done():
				done <- true
				return
			}
		}
	}()

	// 单层并发：使用配置的并发数
	semaphore := make(chan struct{}, ps.config.Concurrent)

	// 双层 for 循环直接扫描
scanLoop:
	for _, target := range ps.config.Targets {
		// 解析目标，获取IP和端口
		hostname, ip, targetPorts, version, err := parseTarget(target)
		if err != nil {
			continue
		}

		// 主机存活检测
		if ps.config.HostAlive {
			alive := ps.connManager.IsHostAlive(ip.String())
			if !alive {
				continue
			}
		}

		// 合并端口列表：目标中的端口 + 配置中的端口（配置端口去重判断）
		mergedPorts := mergePorts(targetPorts, ps.config.Ports)

		// 如果最终端口列表为空，使用默认端口范围 1-1000
		if len(mergedPorts) == 0 {
			mergedPorts = defaultPorts
		}

		// 遍历端口进行扫描
		for _, port := range mergedPorts {
			// 检查是否被取消
			select {
			case <-ps.ctx.Done():
				break scanLoop
			default:
			}

			wg.Add(1)

			// 获取执行许可
			select {
			case semaphore <- struct{}{}:
			case <-ps.ctx.Done():
				wg.Done()
				break scanLoop
			}

			go func(t string, ipAddr net.IP, p int, ver IPVersion) {
				defer wg.Done()
				defer func() { <-semaphore }()

				// 再次检查 context
				select {
				case <-ps.ctx.Done():
					return
				default:
				}
				// 进行扫描
				result := ps.connectScan(t, ipAddr, p, ver)

				// 尝试发送结果
				select {
				case ps.results <- result:
				case <-ps.ctx.Done():
					return
				}
			}(hostname, ip, port, version)
		}
	}

	// 等待所有扫描完成
	go func() {
		wg.Wait()
		close(ps.results)
	}()

	// 等待结果收集完成或 context 取消
	<-done

	return allResults
}

// mergePorts 合并端口列表
// 只需检查 configPorts 中的端口是否已存在于 targetPorts 中
func mergePorts(targetPorts, configPorts []int) []int {
	// 如果 targetPorts 为空，直接返回 configPorts
	if len(targetPorts) == 0 {
		return configPorts
	}

	// 如果 configPorts 为空，直接返回 targetPorts
	if len(configPorts) == 0 {
		return targetPorts
	}

	// 将 targetPorts 转换为 map 用于快速查找
	seen := make(map[int]bool, len(targetPorts))
	for _, p := range targetPorts {
		seen[p] = true
	}

	// 合并：targetPorts + configPorts 中不重复的部分
	result := make([]int, len(targetPorts))
	copy(result, targetPorts)

	for _, p := range configPorts {
		if !seen[p] {
			result = append(result, p)
		}
	}

	return result
}

// connectScan TCP Connect 扫描
func (ps *PortScanner) connectScan(hostname string, ip net.IP, port int, version IPVersion) ScanResult {
	result := ScanResult{
		Target: hostname,
		IP:     ip.String(),
		Port:   port,
		State:  StateClosed,
	}

	// 检查 context
	select {
	case <-ps.ctx.Done():
		result.State = StateFiltered
		return result
	default:
	}
	// 构建地址
	address := ps.connManager.GetAddress(ip, port, version)
	// 建立 TCP 连接
	conn, err := ps.connManager.DialTCP(address)

	if err != nil {
		if ps.ctx.Err() != nil {
			result.State = StateFiltered
			return result
		}
		errStr := err.Error()
		if strings.Contains(errStr, "refused") ||
			strings.Contains(errStr, "reset") ||
			strings.Contains(errStr, "connection refused") {
			result.State = StateClosed
		} else {
			result.State = StateFiltered
		}

		// 端口关闭的情况下，这里尝试UDP扫描
		if ps.recognizer != nil {
			udp_banner, udp_info, _ := ps.recognizer.UDPRecognize(hostname, port, "udp", address)
			if len(udp_banner) > 0 {
				result.Banner = udp_banner
				result.Network = "udp"

				result.State = StateOpen
				result.Protocol = udp_info.Protocol
				result.Probe = udp_info.Probe
				url_host := fmt.Sprintf("%s", hostname)
				if version == IPVersion6 {
					url_host = fmt.Sprintf("[%s]", hostname)
				}
				if udp_info.Protocol != "unknown" {
					result.URL = fmt.Sprintf("%s://%s:%d", udp_info.Protocol, url_host, port)
				} else {
					result.URL = fmt.Sprintf("%s://%s:%d", "udp", url_host, port)
				}
				return result
			}
		}

		return result
	}

	// 检查连接是否有效
	if conn == nil {
		result.State = StateFiltered
		return result
	}
	// 端口开放
	result.State = StateOpen

	// 尝试 TLS 升级
	var network string = "tcp"
	// conn, tlsErr := ps.connManager.UpgradeTLS(conn, hostname)
	// if tlsErr == nil {
	// 	// TLS 成功
	// 	network = "tls"
	// } else {
	// 	// TLS 失败，继续使用 TCP 进行重新连接
	// 	conn, _ = ps.connManager.DialTCP(address)
	// 	network = "tcp"
	// }

	// 协议识别
	if ps.recognizer != nil {
		info, _ := ps.recognizer.Recognize(conn, hostname, port, network, address)

		if len(info.Banner) == 0 { // banner 为空，尝试 UDP 扫描
			udp_banner, udp_info, _ := ps.recognizer.UDPRecognize(hostname, port, "udp", address)
			if len(udp_banner) > 0 {
				result.Banner = udp_banner
				result.Network = "udp"

				result.State = StateOpen
				result.Protocol = udp_info.Protocol
				result.Probe = udp_info.Probe
				url_host := fmt.Sprintf("%s", hostname)
				if version == IPVersion6 {
					url_host = fmt.Sprintf("[%s]", hostname)
				}
				if udp_info.Protocol != "unknown" {
					result.URL = fmt.Sprintf("%s://%s:%d", udp_info.Protocol, url_host, port)
				} else {
					result.URL = fmt.Sprintf("%s://%s:%d", "udp", url_host, port)
				}
				return result
			}
		}

		// fmt.Printf("协议识别结果: %s, %s, %s\n", info.Protocol, info.Probe, info.Network)
		// fmt.Printf("banner: %s\n", string(info.Banner))
		result.Banner = info.Banner
		result.Network = info.Network
		result.Protocol = info.Protocol
		result.Probe = info.Probe
		url_host := fmt.Sprintf("%s", hostname)
		if version == IPVersion6 {
			url_host = fmt.Sprintf("[%s]", hostname)
		}
		if info.Protocol != "unknown" {
			result.URL = fmt.Sprintf("%s://%s:%d", info.Protocol, url_host, port)
		} else {
			result.URL = fmt.Sprintf("%s://%s:%d", info.Network, url_host, port)
		}
		// }

	} else {
		// 简单的 banner 抓取（兼容旧模式）
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		if n > 0 {
			result.Banner = buf[:n]
		}
	}

	return result
}
