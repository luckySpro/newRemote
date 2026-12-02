package main

// rdesk-server：单文件服务端。
//   ./rdesk-server -addr :8080 -agent-token xxx -admin-user admin -admin-pass yyy
// 管理后台：http://host:8080/   Agent 连接：ws://host:8080/ws/agent

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web
var webFS embed.FS

type Device struct {
	ID       string    `json:"id"`
	Domain   string    `json:"domain"` // 所属域；空表示用全局令牌接入（仅系统管理员可见）
	Name     string    `json:"name"`
	OS       string    `json:"os"`
	Arch     string    `json:"arch"`
	Version  string    `json:"version"`
	Desktop  bool      `json:"desktop"` // 有桌面：可远程桌面
	Shell    bool      `json:"shell"`   // 支持远程 Shell
	Online   bool      `json:"online"`
	LastSeen time.Time `json:"last_seen"`
	Viewers  int       `json:"viewers"`

	conn    *WSConn
	viewers map[*viewer]struct{}
}

type viewer struct {
	conn   *WSConn
	frames chan []byte // 容量 1：慢客户端只保留最新帧
	ctrl   chan []byte
}

type Hub struct {
	mu       sync.Mutex
	devices  map[string]*Device
	turnPort int
}

func NewHub() *Hub { return &Hub{devices: map[string]*Device{}} }

// deviceKey 设备在 Hub 中的键：不同域可以有同名设备 ID，互不冲突。
func deviceKey(domain, id string) string { return domain + "/" + id }

// list 返回登录者可见的设备：系统管理员看全部，域成员只看本域。
func (h *Hub) list(who Identity) []Device {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Device, 0, len(h.devices))
	for _, d := range h.devices {
		if !who.CanSee(d.Domain) {
			continue
		}
		c := *d
		c.Viewers = len(d.viewers)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// countByDomain 每个域的 [设备数, 在线数]。
func (h *Hub) countByDomain() map[string][2]int {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string][2]int{}
	for _, d := range h.devices {
		c := out[d.Domain]
		c[0]++
		if d.Online {
			c[1]++
		}
		out[d.Domain] = c
	}
	return out
}

// dropDomain 域被删除：断开该域所有设备并移出列表。
func (h *Hub) dropDomain(domain string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, d := range h.devices {
		if d.Domain != domain {
			continue
		}
		if d.conn != nil {
			d.conn.Close()
		}
		for v := range d.viewers {
			v.conn.Close()
		}
		delete(h.devices, k)
	}
}

func (h *Hub) broadcast(d *Device, v any) {
	b, _ := json.Marshal(v)
	h.mu.Lock()
	defer h.mu.Unlock()
	for vw := range d.viewers {
		select {
		case vw.ctrl <- b:
		default:
		}
	}
}

func sendJSON(c *WSConn, v any) {
	b, _ := json.Marshal(v)
	_ = c.WriteText(b)
}

// agentDomain 校验 Agent 令牌：全局令牌 → 不属于任何域；域设备注册令牌 → 归入该域。
func agentDomain(tok, global string, store *DomainStore) (string, bool) {
	if global != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(global)) == 1 {
		return "", true
	}
	if store != nil {
		return store.DomainForEnrollToken(tok)
	}
	return "", false
}

func (h *Hub) handleAgent(w http.ResponseWriter, r *http.Request, token string, store *DomainStore) {
	q := r.URL.Query()
	domain, ok := agentDomain(q.Get("token"), token, store)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id := q.Get("id")
	if id == "" {
		http.Error(w, "id required", http.StatusBadRequest)
		return
	}
	c, err := Upgrade(w, r)
	if err != nil {
		return
	}

	h.mu.Lock()
	d, ok := h.devices[deviceKey(domain, id)]
	if !ok {
		d = &Device{ID: id, Domain: domain, viewers: map[*viewer]struct{}{}}
		h.devices[deviceKey(domain, id)] = d
	}
	if d.conn != nil {
		d.conn.Close() // 同 ID 重连，踢掉旧连接
	}
	d.Name, d.OS, d.Online, d.LastSeen, d.conn = q.Get("name"), q.Get("os"), true, time.Now(), c
	d.Arch, d.Version = q.Get("arch"), q.Get("ver")
	// 旧版 Agent 不带能力参数：默认视为有桌面
	d.Desktop = q.Get("desktop") != "0"
	d.Shell = q.Get("shell") == "1"
	h.mu.Unlock()
	log.Printf("agent online: %s/%s (%s, %s)", domain, id, d.Name, d.OS)
	// 告诉 Agent 用哪个端口做 STUN（获取自己的公网映射地址）
	sendJSON(c, map[string]any{"type": "hello", "stun_port": h.turnPort})
	// Agent 重连后通知查看者重新协商（WebRTC 或 JPEG）
	h.broadcast(d, map[string]any{"type": "agent_reconnected"})

	for {
		op, data, err := c.ReadMessage()
		if err != nil {
			break
		}
		h.mu.Lock()
		d.LastSeen = time.Now()
		vs := make([]*viewer, 0, len(d.viewers))
		for v := range d.viewers {
			vs = append(vs, v)
		}
		h.mu.Unlock()

		for _, v := range vs {
			ch := v.ctrl
			if op == opBinary {
				ch = v.frames
				select { // 丢弃旧帧
				case <-ch:
				default:
				}
			}
			select {
			case ch <- data:
			default:
			}
		}
	}

	h.mu.Lock()
	if d.conn == c {
		d.conn, d.Online = nil, false
	}
	h.mu.Unlock()
	c.Close()
	log.Printf("agent offline: %s/%s", domain, id)
}

func (h *Hub) handleViewer(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id, domain := q.Get("id"), q.Get("domain")
	who := IdentityFrom(r)
	if !who.IsSystem() {
		domain = who.Domain // 域成员只能连本域设备，忽略客户端传入的 domain
	}
	if !who.CanSee(domain) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	c, err := Upgrade(w, r)
	if err != nil {
		return
	}
	v := &viewer{conn: c, frames: make(chan []byte, 1), ctrl: make(chan []byte, 32)}

	h.mu.Lock()
	d, ok := h.devices[deviceKey(domain, id)]
	if !ok || d.conn == nil {
		h.mu.Unlock()
		sendJSON(c, map[string]any{"type": "error", "msg": "device offline"})
		c.Close()
		return
	}
	d.viewers[v] = struct{}{}
	h.mu.Unlock()
	// 由浏览器决定传输方式：先发 webrtc_offer，失败再发 start（JPEG 兜底）

	done := make(chan struct{})
	go func() { // 下行：画面 + 控制消息
		for {
			select {
			case f := <-v.frames:
				if c.WriteBinary(f) != nil {
					return
				}
			case m := <-v.ctrl:
				if c.WriteText(m) != nil {
					return
				}
			case <-done:
				return
			}
		}
	}()

	for { // 上行：键鼠输入，原样转发给 agent
		op, data, err := c.ReadMessage()
		if err != nil {
			break
		}
		if op != opText {
			continue
		}
		h.mu.Lock()
		a := d.conn
		h.mu.Unlock()
		if a != nil {
			_ = a.WriteText(data)
		}
	}

	close(done)
	c.Close()
	h.mu.Lock()
	delete(d.viewers, v)
	last := len(d.viewers) == 0
	a := d.conn
	h.mu.Unlock()
	if last && a != nil {
		sendJSON(a, map[string]any{"type": "stop"})
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	addr := flag.String("addr", env("RDESK_ADDR", ":8080"), "HTTP 监听地址")
	agentToken := flag.String("agent-token", env("RDESK_AGENT_TOKEN", ""), "Agent 注册令牌")
	adminUser := flag.String("admin-user", env("RDESK_ADMIN_USER", "admin"), "后台用户名")
	adminPass := flag.String("admin-pass", env("RDESK_ADMIN_PASS", ""), "后台密码")
	noAuth := flag.Bool("no-auth", os.Getenv("RDESK_NO_AUTH") == "1", "关闭后台登录（仅限测试！任何能访问端口的人都能控制设备）")
	turnPort := flag.Int("turn-port", envInt("RDESK_TURN_PORT", 3478), "内置 STUN/TURN 的 UDP 端口，0 表示关闭")
	publicIP := flag.String("public-ip", env("RDESK_PUBLIC_IP", ""), "TURN 中继对外公网 IP（云主机 NAT 后面时必填）")
	relayPorts := flag.String("relay-ports", env("RDESK_RELAY_PORTS", "49160-49200"), "TURN 中继 UDP 端口范围，需在防火墙放行")
	publicHost := flag.String("public-host", env("RDESK_PUBLIC_HOST", ""), "浏览器访问 TURN 用的主机名，默认取请求的 Host")
	tlsCert := flag.String("tls-cert", env("RDESK_TLS_CERT", ""), "TLS 证书文件（可选）")
	tlsKey := flag.String("tls-key", env("RDESK_TLS_KEY", ""), "TLS 私钥文件（可选）")
	dataFile := flag.String("data", env("RDESK_DATA", "rdesk-data/domains.json"), "域与成员数据文件（JSON）")
	allowRegister := flag.Bool("allow-register", env("RDESK_ALLOW_REGISTER", "1") != "0", "允许任何人自助注册域；关闭后仅系统管理员可创建")
	flag.Parse()
	if *adminPass == "" && !*noAuth {
		log.Fatal("必须设置 -admin-pass（或环境变量 RDESK_ADMIN_PASS）")
	}
	if *agentToken == "" {
		log.Printf("未设置 -agent-token：仅接受域设备注册令牌（d.<域>.<密钥>）")
	}
	store, err := OpenDomainStore(*dataFile)
	if err != nil {
		log.Fatalf("读取域数据 %s 失败：%v", *dataFile, err)
	}
	log.Printf("域数据：%s（自助注册：%v）", *dataFile, *allowRegister)

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		log.Fatal(err)
	}
	auth := &Auth{user: *adminUser, pass: *adminPass, secret: secret, disabled: *noAuth, failures: map[string][]time.Time{},
		domains: store, allowRegister: *allowRegister}

	var turn *TurnServer
	if *turnPort > 0 {
		var ip net.IP
		if *publicIP != "" {
			if ip = net.ParseIP(*publicIP); ip == nil {
				log.Fatalf("无效的 -public-ip：%s", *publicIP)
			}
		}
		var err error
		if turn, err = NewTurnServer(fmt.Sprintf(":%d", *turnPort), ip, secret); err != nil {
			log.Fatalf("启动 TURN 失败：%v", err)
		}
		if a, b, ok := strings.Cut(*relayPorts, "-"); ok {
			turn.portMin, _ = strconv.Atoi(a)
			turn.portMax, _ = strconv.Atoi(b)
			if turn.portMin <= 0 || turn.portMax < turn.portMin || turn.portMax > 65535 {
				log.Fatalf("无效的 -relay-ports：%s", *relayPorts)
			}
		}
		log.Printf("STUN/TURN 监听 udp :%d，中继地址 %s，中继端口 %s", *turnPort, turn.publicIP, *relayPorts)
	}

	hub := NewHub()
	hub.turnPort = *turnPort
	// 浏览器的 ICE 服务器配置：每次签发 1 小时有效的临时 TURN 凭证
	ice := func(w http.ResponseWriter, r *http.Request) {
		servers := []map[string]any{}
		if turn != nil {
			host := *publicHost
			if host == "" {
				host = r.Host
				if h, _, err := net.SplitHostPort(r.Host); err == nil {
					host = h
				}
			}
			hp := net.JoinHostPort(host, strconv.Itoa(*turnPort))
			user, pass := turn.Credentials("viewer", time.Hour)
			servers = append(servers,
				map[string]any{"urls": []string{"stun:" + hp}},
				map[string]any{"urls": []string{"turn:" + hp + "?transport=udp"}, "username": user, "credential": pass})
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"iceServers": servers})
	}
	root := newRouter(hub, auth, store, *agentToken, ice)
	if *noAuth {
		log.Printf("⚠️  已关闭后台登录（-no-auth）：同一网络内任何人都能查看和控制设备，仅限测试使用")
	}

	log.Printf("rdesk-server listening on %s", *addr)
	srv := &http.Server{Addr: *addr, Handler: root, ReadHeaderTimeout: 10 * time.Second}
	if *tlsCert != "" {
		log.Fatal(srv.ListenAndServeTLS(*tlsCert, *tlsKey))
	}
	log.Fatal(srv.ListenAndServe())
}

// newRouter 组装全部路由（main 与测试共用）。
func newRouter(hub *Hub, auth *Auth, store *DomainStore, agentToken string, ice http.HandlerFunc) http.Handler {
	sub, _ := fs.Sub(webFS, "web")
	files := http.FileServer(http.FS(sub))

	admin := http.NewServeMux()
	admin.Handle("/", files)
	admin.HandleFunc("/api/devices", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(hub.list(IdentityFrom(r)))
	})
	if ice != nil {
		admin.HandleFunc("/api/ice", ice)
	}
	admin.HandleFunc("/api/logout", auth.handleLogout)
	admin.HandleFunc("/ws/view", hub.handleViewer)
	domainAPI := &DomainAPI{store: store, auth: auth, hub: hub}
	domainAPI.mountAdmin(admin)

	root := http.NewServeMux()
	root.HandleFunc("/ws/agent", func(w http.ResponseWriter, r *http.Request) { hub.handleAgent(w, r, agentToken, store) })
	root.HandleFunc("/api/login", auth.handleLogin)
	domainAPI.mountPublic(root)
	root.Handle("/login.html", files)
	root.Handle("/", auth.Require(admin))
	return root
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return def
}
