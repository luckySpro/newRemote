package main

// 会话认证：登录页 + HMAC 签名的 HttpOnly Cookie，手机和电脑浏览器通用。

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	cookieName = "rdesk_session"
	sessionTTL = 12 * time.Hour
)

type Auth struct {
	user, pass string
	secret     []byte
	disabled   bool
	domains    *DomainStore // 域成员登录；nil 表示未启用

	allowRegister bool // 是否允许任何人自助注册域

	mu       sync.Mutex
	failures map[string][]time.Time // 按 IP 记录失败时间，简单限速
}

func (a *Auth) sign(payload string) string {
	m := hmac.New(sha256.New, a.secret)
	m.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Identity 当前登录者。Domain 为空表示系统管理员（可见全部设备与域）。
type Identity struct {
	Domain string `json:"domain"`
	User   string `json:"user"`
	Role   string `json:"role"` // 系统管理员为 "system"，域成员为 owner/admin/member
}

func (id Identity) IsSystem() bool { return id.Domain == "" }

// CanSee 是否可查看/控制某个域的设备。
func (id Identity) CanSee(domain string) bool { return id.IsSystem() || id.Domain == domain }

// Cookie 载荷：域|用户名|过期时间（域与用户名都不含 |，注册时已校验）。
func (a *Auth) issue(domain, user string) string {
	p := base64.RawURLEncoding.EncodeToString([]byte(domain + "|" + user + "|" + strconv.FormatInt(time.Now().Add(sessionTTL).Unix(), 10)))
	return p + "." + a.sign(p)
}

// identity 解析会话；域成员每次请求都回查成员表，被移除后立即失效、角色变更立即生效。
func (a *Auth) identity(r *http.Request) (Identity, bool) {
	if a.disabled {
		return Identity{User: "anonymous", Role: "system"}, true
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return Identity{}, false
	}
	p, sig, ok := strings.Cut(c.Value, ".")
	if !ok || !hmac.Equal([]byte(sig), []byte(a.sign(p))) {
		return Identity{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		return Identity{}, false
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 3 {
		return Identity{}, false
	}
	e, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || time.Now().Unix() >= e {
		return Identity{}, false
	}
	id := Identity{Domain: parts[0], User: parts[1], Role: "system"}
	if id.Domain != "" {
		if a.domains == nil {
			return Identity{}, false
		}
		role, ok := a.domains.Role(id.Domain, id.User)
		if !ok {
			return Identity{}, false
		}
		id.Role = role
	}
	return id, true
}

type ctxKey struct{}

// IdentityFrom 取 Require 中间件放入请求上下文的登录者。
func IdentityFrom(r *http.Request) Identity {
	id, _ := r.Context().Value(ctxKey{}).(Identity)
	return id
}

func (a *Auth) setSession(w http.ResponseWriter, r *http.Request, domain, user string) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: a.issue(domain, user), Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil,
		MaxAge: int(sessionTTL / time.Second),
	})
}

func clientIP(r *http.Request) string {
	host := r.RemoteAddr
	if i := strings.LastIndex(host, ":"); i > 0 {
		host = host[:i]
	}
	return host
}

func (a *Auth) tooMany(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	cut := time.Now().Add(-10 * time.Minute)
	var keep []time.Time
	for _, t := range a.failures[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	a.failures[ip] = keep
	return len(keep) >= 10
}

func (a *Auth) fail(ip string) {
	a.mu.Lock()
	a.failures[ip] = append(a.failures[ip], time.Now())
	a.mu.Unlock()
}

func (a *Auth) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ip := clientIP(r)
	if a.tooMany(ip) {
		http.Error(w, `{"error":"失败次数过多，请 10 分钟后再试"}`, http.StatusTooManyRequests)
		return
	}
	var req struct{ Domain, Username, Password string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, `{"error":"请求格式错误"}`, http.StatusBadRequest)
		return
	}
	domain := NormalizeDomainID(req.Domain)
	if domain != "" { // 域成员登录
		if a.domains == nil {
			http.Error(w, `{"error":"未启用域功能"}`, http.StatusBadRequest)
			return
		}
		if _, err := a.domains.Authenticate(domain, req.Username, req.Password); err != nil {
			a.fail(ip)
			time.Sleep(500 * time.Millisecond)
			http.Error(w, `{"error":"域、用户名或密码错误"}`, http.StatusUnauthorized)
			return
		}
		a.setSession(w, r, domain, req.Username)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
		return
	}
	okU := subtle.ConstantTimeCompare([]byte(req.Username), []byte(a.user)) == 1
	okP := a.pass != "" && subtle.ConstantTimeCompare([]byte(req.Password), []byte(a.pass)) == 1
	if !okU || !okP {
		a.fail(ip)
		time.Sleep(500 * time.Millisecond)
		http.Error(w, `{"error":"用户名或密码错误"}`, http.StatusUnauthorized)
		return
	}
	a.setSession(w, r, "", req.Username)
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"ok":true}`))
}

func (a *Auth) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	w.Write([]byte(`{"ok":true}`))
}

// Require 保护后台：页面未登录跳转登录页，接口返回 401。
func (a *Auth) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := a.identity(r); ok {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, id)))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/ws/") {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/login.html", http.StatusFound)
	})
}
