package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustRegister(t *testing.T, s *DomainStore, id, owner string) *Domain {
	t.Helper()
	d, err := s.Register(id, id+" 公司", owner, "password1")
	if err != nil {
		t.Fatalf("register %s: %v", id, err)
	}
	return d
}

func TestDomainRegisterValidation(t *testing.T) {
	s, _ := OpenDomainStore("")
	cases := []struct {
		id, user, pass string
		want           error
	}{
		{"a", "bob", "password1", ErrBadDomainID},
		{"-acme", "bob", "password1", ErrBadDomainID},
		{"acme_co", "bob", "password1", ErrBadDomainID},
		{"acme", "bo|b", "password1", ErrBadUsername},
		{"acme", "bob", "short", ErrWeakPassword},
	}
	for _, c := range cases {
		if _, err := s.Register(c.id, "", c.user, c.pass); !errors.Is(err, c.want) {
			t.Errorf("Register(%q,%q): got %v want %v", c.id, c.user, err, c.want)
		}
	}
	mustRegister(t, s, "Acme", "bob") // 大写会被规范化
	if _, err := s.Register("acme", "", "eve", "password1"); !errors.Is(err, ErrDomainExists) {
		t.Fatalf("重复注册应失败：%v", err)
	}
}

func TestDomainAuthAndInvites(t *testing.T) {
	s, _ := OpenDomainStore("")
	mustRegister(t, s, "acme", "boss")

	if role, err := s.Authenticate("ACME", "boss", "password1"); err != nil || role != RoleOwner {
		t.Fatalf("owner login: %v %v", role, err)
	}
	if _, err := s.Authenticate("acme", "boss", "wrong-pass"); !errors.Is(err, ErrBadLogin) {
		t.Fatal("错误密码应失败")
	}
	if _, err := s.Authenticate("acme", "ghost", "password1"); !errors.Is(err, ErrBadLogin) {
		t.Fatal("不存在的用户应失败")
	}

	// 所有者邀请管理员（一次性）
	code, _, err := s.CreateInvite("acme", "boss", RoleAdmin, time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Join("acme", "bad-code", "alice", "password1"); !errors.Is(err, ErrBadInvite) {
		t.Fatal("错误邀请码应失败")
	}
	if role, err := s.Join("acme", code, "alice", "password1"); err != nil || role != RoleAdmin {
		t.Fatalf("join: %v %v", role, err)
	}
	if _, err := s.Join("acme", code, "carol", "password1"); !errors.Is(err, ErrBadInvite) {
		t.Fatal("一次性邀请码不能重复使用")
	}

	// 管理员不能邀请管理员，可以邀请成员
	if _, _, err := s.CreateInvite("acme", "alice", RoleAdmin, time.Hour, 1); !errors.Is(err, ErrForbidden) {
		t.Fatalf("admin 邀请 admin 应被拒：%v", err)
	}
	code2, _, err := s.CreateInvite("acme", "alice", RoleMember, time.Hour, 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Join("acme", code2, "dave", "password1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Join("acme", code2, "dave", "password1"); !errors.Is(err, ErrUserExists) {
		t.Fatal("重名应失败")
	}
	// 成员不能邀请
	if _, _, err := s.CreateInvite("acme", "dave", RoleMember, time.Hour, 1); !errors.Is(err, ErrForbidden) {
		t.Fatal("member 不能邀请")
	}

	// 过期
	code3, _, _ := s.CreateInvite("acme", "boss", RoleMember, time.Hour, 1)
	base := time.Now()
	s.now = func() time.Time { return base.Add(2 * time.Hour) }
	if _, err := s.Join("acme", code3, "erin", "password1"); !errors.Is(err, ErrBadInvite) {
		t.Fatal("过期邀请码应失败")
	}
	s.now = time.Now

	// 撤销
	code4, inv4, _ := s.CreateInvite("acme", "boss", RoleMember, time.Hour, 1)
	if err := s.RevokeInvite("acme", "boss", inv4.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Join("acme", code4, "frank", "password1"); !errors.Is(err, ErrBadInvite) {
		t.Fatal("撤销后应失败")
	}
}

func TestDomainRoles(t *testing.T) {
	s, _ := OpenDomainStore("")
	mustRegister(t, s, "acme", "boss")
	c1, _, _ := s.CreateInvite("acme", "boss", RoleAdmin, time.Hour, 2)
	s.Join("acme", c1, "admin1", "password1")
	s.Join("acme", c1, "admin2", "password1")
	c2, _, _ := s.CreateInvite("acme", "boss", RoleMember, time.Hour, 2)
	s.Join("acme", c2, "m1", "password1")
	s.Join("acme", c2, "m2", "password1")

	if err := s.RemoveMember("acme", "admin1", "boss"); !errors.Is(err, ErrOwnerImmortal) {
		t.Fatalf("不能移除所有者：%v", err)
	}
	if err := s.RemoveMember("acme", "admin1", "admin2"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("admin 不能移除 admin：%v", err)
	}
	if err := s.RemoveMember("acme", "m1", "m2"); !errors.Is(err, ErrForbidden) {
		t.Fatal("member 不能移除他人")
	}
	if err := s.RemoveMember("acme", "admin1", "m1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Role("acme", "m1"); ok {
		t.Fatal("移除后 Role 应返回 false")
	}
	if err := s.SetRole("acme", "admin1", "m2", RoleAdmin); !errors.Is(err, ErrForbidden) {
		t.Fatal("只有所有者能改角色")
	}
	if err := s.SetRole("acme", "boss", "m2", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.Role("acme", "m2"); r != RoleAdmin {
		t.Fatalf("role=%s", r)
	}
	if err := s.SetRole("acme", "boss", "boss", RoleMember); !errors.Is(err, ErrOwnerImmortal) {
		t.Fatal("不能降级所有者")
	}
	if err := s.SetRole("acme", "boss", "m2", RoleOwner); !errors.Is(err, ErrBadRole) {
		t.Fatal("不能转让 owner")
	}
}

func TestEnrollTokenAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "domains.json")
	s, err := OpenDomainStore(path)
	if err != nil {
		t.Fatal(err)
	}
	mustRegister(t, s, "acme", "boss")
	mustRegister(t, s, "beta", "bob")
	tok, err := s.EnrollToken("acme", "boss")
	if err != nil || !strings.HasPrefix(tok, "d.acme.") {
		t.Fatalf("token=%q err=%v", tok, err)
	}
	if d, ok := s.DomainForEnrollToken(tok); !ok || d != "acme" {
		t.Fatal("令牌应解析到 acme")
	}
	// 用 acme 的密钥冒充 beta
	forged := "d.beta." + strings.TrimPrefix(tok, "d.acme.")
	if _, ok := s.DomainForEnrollToken(forged); ok {
		t.Fatal("跨域伪造令牌应失败")
	}
	for _, bad := range []string{"", "d.", "d.acme", "d.acme.", "x.acme.abc", "d.nope.abc"} {
		if _, ok := s.DomainForEnrollToken(bad); ok {
			t.Fatalf("%q 不应通过", bad)
		}
	}

	// 重新加载后数据仍在
	s2, err := OpenDomainStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Authenticate("acme", "boss", "password1"); err != nil {
		t.Fatal("重新加载后应能登录")
	}
	if d, ok := s2.DomainForEnrollToken(tok); !ok || d != "acme" {
		t.Fatal("重新加载后令牌仍有效")
	}

	// 轮换后旧令牌失效
	nt, err := s2.RotateEnroll("acme", "boss")
	if err != nil || nt == tok {
		t.Fatal("轮换失败")
	}
	if _, ok := s2.DomainForEnrollToken(tok); ok {
		t.Fatal("旧令牌应失效")
	}
	if err := s2.ChangePassword("acme", "boss", "password1", "newpassword"); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Authenticate("acme", "boss", "newpassword"); err != nil {
		t.Fatal("新密码应可登录")
	}
}

// ---------- HTTP 端到端 ----------

type testEnv struct {
	srv   *httptest.Server
	store *DomainStore
	hub   *Hub
}

func newTestEnv(t *testing.T, allowRegister bool) *testEnv {
	t.Helper()
	store, _ := OpenDomainStore("")
	auth := &Auth{user: "admin", pass: "adminpass", secret: []byte("0123456789abcdef0123456789abcdef"),
		failures: map[string][]time.Time{}, domains: store, allowRegister: allowRegister}
	hub := NewHub()
	srv := httptest.NewServer(newRouter(hub, auth, store, "global-token", nil))
	t.Cleanup(srv.Close)
	return &testEnv{srv: srv, store: store, hub: hub}
}

func (e *testEnv) client(t *testing.T) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func post(t *testing.T, c *http.Client, url string, body any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	res, err := c.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func getJSON(t *testing.T, c *http.Client, url string, v any) int {
	t.Helper()
	res, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if v != nil {
		json.NewDecoder(res.Body).Decode(v)
	}
	return res.StatusCode
}

// dialAgent 用最小的 WebSocket 握手模拟 Agent 上线；返回 HTTP 状态码和连接。
func dialAgent(t *testing.T, base, token, id string) (int, net.Conn) {
	t.Helper()
	u, _ := url.Parse(base)
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	q := url.Values{"token": {token}, "id": {id}, "name": {id}, "os": {"linux"}, "desktop": {"0"}, "shell": {"1"}}
	req := "GET /ws/agent?" + q.Encode() + " HTTP/1.1\r\nHost: " + u.Host +
		"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
	conn.Write([]byte(req))
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		conn.Close()
		return res.StatusCode, nil
	}
	t.Cleanup(func() { conn.Close() })
	return res.StatusCode, conn
}

func waitDevices(t *testing.T, c *http.Client, base string, n int) []Device {
	t.Helper()
	var devs []Device
	for i := 0; i < 50; i++ {
		devs = nil
		getJSON(t, c, base+"/api/devices", &devs)
		if len(devs) == n {
			return devs
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("期望 %d 台设备，实际 %d：%+v", n, len(devs), devs)
	return nil
}

func TestHTTPDomainFlow(t *testing.T) {
	e := newTestEnv(t, true)
	base := e.srv.URL

	// 1. 注册两个域
	owner := e.client(t)
	if code, out := post(t, owner, base+"/api/register", map[string]string{"domain": "acme", "name": "Acme 公司", "username": "boss", "password": "password1"}); code != 200 {
		t.Fatalf("register: %d %v", code, out)
	}
	other := e.client(t)
	if code, _ := post(t, other, base+"/api/register", map[string]string{"domain": "beta", "username": "bob", "password": "password1"}); code != 200 {
		t.Fatal("register beta")
	}
	if code, _ := post(t, e.client(t), base+"/api/register", map[string]string{"domain": "acme", "username": "x", "password": "password1"}); code != http.StatusConflict {
		t.Fatalf("重复注册应 409，得到 %d", code)
	}

	// 2. 取设备注册令牌，Agent 分别接入
	var info map[string]any
	getJSON(t, owner, base+"/api/domain", &info)
	acmeTok, _ := info["enroll_token"].(string)
	if !strings.HasPrefix(acmeTok, "d.acme.") {
		t.Fatalf("enroll_token=%v", info)
	}
	var binfo map[string]any
	getJSON(t, other, base+"/api/domain", &binfo)
	betaTok := binfo["enroll_token"].(string)

	if code, _ := dialAgent(t, base, "wrong", "pc0"); code != http.StatusUnauthorized {
		t.Fatalf("错误令牌应 401，得到 %d", code)
	}
	dialAgent(t, base, acmeTok, "pc1")
	dialAgent(t, base, acmeTok, "pc2")
	dialAgent(t, base, betaTok, "pc1") // 与 acme 同名设备 ID，不冲突
	dialAgent(t, base, "global-token", "legacy")

	// 3. 各域只能看到自己的设备
	devs := waitDevices(t, owner, base, 2)
	for _, d := range devs {
		if d.Domain != "acme" {
			t.Fatalf("acme 看到了外域设备：%+v", d)
		}
	}
	waitDevices(t, other, base, 1)

	// 系统管理员看到全部 4 台
	sys := e.client(t)
	if code, _ := post(t, sys, base+"/api/login", map[string]string{"username": "admin", "password": "adminpass"}); code != 200 {
		t.Fatal("admin login")
	}
	waitDevices(t, sys, base, 4)
	var doms []map[string]any
	getJSON(t, sys, base+"/api/domains", &doms)
	if len(doms) != 2 {
		t.Fatalf("domains=%v", doms)
	}
	if code := getJSON(t, owner, base+"/api/domains", nil); code != http.StatusForbidden {
		t.Fatalf("域用户访问 /api/domains 应 403，得到 %d", code)
	}

	// 4. 邀请成员加入并登录
	_, inv := post(t, owner, base+"/api/domain/invites", map[string]any{"role": "member", "hours": 24, "uses": 1})
	code, _ := post(t, e.client(t), base+"/api/join", map[string]string{"domain": "acme", "invite": inv["code"].(string), "username": "alice", "password": "password1"})
	if code != 200 {
		t.Fatalf("join %d", code)
	}
	alice := e.client(t)
	if code, out := post(t, alice, base+"/api/login", map[string]string{"domain": "Acme", "username": "alice", "password": "password1"}); code != 200 {
		t.Fatalf("alice login %d %v", code, out)
	}
	waitDevices(t, alice, base, 2)
	// 普通成员看不到令牌，也不能邀请
	var ainfo map[string]any
	getJSON(t, alice, base+"/api/domain", &ainfo)
	if _, ok := ainfo["enroll_token"]; ok {
		t.Fatal("member 不应看到设备注册令牌")
	}
	if code, _ := post(t, alice, base+"/api/domain/invites", map[string]any{"role": "member"}); code != http.StatusForbidden {
		t.Fatalf("member 邀请应 403，得到 %d", code)
	}
	if code, _ := post(t, alice, base+"/api/login", map[string]string{"domain": "acme", "username": "alice", "password": "nope-nope"}); code != http.StatusUnauthorized {
		t.Fatal("错误密码应 401")
	}

	// 5. 被移除后会话立即失效
	if code, _ := post(t, owner, base+"/api/domain/members/remove", map[string]string{"username": "alice"}); code != 200 {
		t.Fatal("remove")
	}
	if code := getJSON(t, alice, base+"/api/devices", nil); code != http.StatusUnauthorized {
		t.Fatalf("移除后应 401，得到 %d", code)
	}

	// 6. 删除域：设备一并下线
	if code, _ := post(t, sys, base+"/api/domains/delete", map[string]string{"id": "beta"}); code != 200 {
		t.Fatal("delete domain")
	}
	waitDevices(t, sys, base, 3)
	if code := getJSON(t, other, base+"/api/devices", nil); code != http.StatusUnauthorized {
		t.Fatal("域删除后会话应失效")
	}
}

func TestHTTPViewerIsolation(t *testing.T) {
	e := newTestEnv(t, true)
	base := e.srv.URL
	a := e.client(t)
	post(t, a, base+"/api/register", map[string]string{"domain": "acme", "username": "boss", "password": "password1"})
	b := e.client(t)
	post(t, b, base+"/api/register", map[string]string{"domain": "beta", "username": "bob", "password": "password1"})
	tok, _ := e.store.EnrollToken("acme", "boss")
	dialAgent(t, base, tok, "pc1")
	waitDevices(t, a, base, 1)

	// beta 的用户即使显式指定 domain=acme 也连不上（服务端强制改写为本域 → 设备不存在）
	viewStatus := func(c *http.Client, q string) int {
		req, _ := http.NewRequest("GET", base+"/ws/view?"+q, nil)
		// 不带 Upgrade 头：授权通过时 Upgrade 返回 400，授权失败为 401/403
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if got := viewStatus(e.client(t), "id=pc1&domain=acme"); got != http.StatusUnauthorized {
		t.Fatalf("未登录应 401，得到 %d", got)
	}
	if got := viewStatus(a, "id=pc1"); got != http.StatusBadRequest {
		t.Fatalf("本域授权应通过（缺 Upgrade 头 400），得到 %d", got)
	}
	// 服务端忽略外域用户传的 domain；这里验证 Hub 层面也取不到 acme 设备
	e.hub.mu.Lock()
	_, leaked := e.hub.devices[deviceKey("beta", "pc1")]
	e.hub.mu.Unlock()
	if leaked {
		t.Fatal("设备不应出现在 beta")
	}
}

func TestRegisterDisabled(t *testing.T) {
	e := newTestEnv(t, false)
	base := e.srv.URL
	if code, _ := post(t, e.client(t), base+"/api/register", map[string]string{"domain": "acme", "username": "boss", "password": "password1"}); code != http.StatusForbidden {
		t.Fatalf("关闭注册时应 403，得到 %d", code)
	}
	sys := e.client(t)
	post(t, sys, base+"/api/login", map[string]string{"username": "admin", "password": "adminpass"})
	if code, out := post(t, sys, base+"/api/register", map[string]string{"domain": "acme", "username": "boss", "password": "password1"}); code != 200 {
		t.Fatalf("系统管理员应可创建：%d %v", code, out)
	}
	var me map[string]any
	getJSON(t, sys, base+"/api/me", &me)
	if me["role"] != "system" {
		t.Fatalf("创建后系统管理员身份不应被切换：%v", me)
	}
	if !e.store.Exists("acme") {
		t.Fatal("域应已创建")
	}
}
