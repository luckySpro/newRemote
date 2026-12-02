package main

// 域相关 HTTP 接口。
//
// 公开（无需登录）：
//   POST /api/register  {domain,name,username,password}      注册新域，成为所有者并直接登录
//   POST /api/join      {domain,invite,username,password}    凭邀请码加入域并直接登录
//   GET  /api/features                                       登录页用：是否开放自助注册
// 需登录：
//   GET  /api/me                                             当前身份
//   GET  /api/domain                                         本域信息、成员；管理员另含邀请码列表和设备注册令牌
//   POST /api/domain/invites         {role,hours,uses}       生成邀请码（明文只返回一次）
//   POST /api/domain/invites/revoke  {id}                    作废邀请码
//   POST /api/domain/members/remove  {username}              移除成员
//   POST /api/domain/members/role    {username,role}         调整角色（仅所有者）
//   POST /api/domain/enroll/rotate                           轮换设备注册令牌
//   POST /api/password               {old,new}               域成员修改自己的密码
//   GET  /api/domains                                        系统管理员：所有域
//   POST /api/domains/delete         {id}                    系统管理员：删除域

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// storeErr 把存储层错误映射为 HTTP 状态码。
func storeErr(w http.ResponseWriter, err error) {
	code := http.StatusBadRequest
	switch {
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrOwnerImmortal):
		code = http.StatusForbidden
	case errors.Is(err, ErrNoDomain), errors.Is(err, ErrNoUser):
		code = http.StatusNotFound
	case errors.Is(err, ErrDomainExists), errors.Is(err, ErrUserExists):
		code = http.StatusConflict
	case errors.Is(err, ErrBadDomainID), errors.Is(err, ErrBadUsername), errors.Is(err, ErrWeakPassword),
		errors.Is(err, ErrBadInvite), errors.Is(err, ErrBadRole), errors.Is(err, ErrBadLogin):
	default:
		code = http.StatusInternalServerError
		err = errors.New("服务器内部错误")
	}
	writeErr(w, code, err.Error())
}

// decodePost 只接受 POST + JSON，配合 SameSite=Strict Cookie 防 CSRF。
func decodePost(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return false
	}
	if v != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(v); err != nil {
			writeErr(w, http.StatusBadRequest, "请求格式错误")
			return false
		}
	}
	return true
}

// DomainAPI 把域接口挂到 mux 上。public 为无需登录的路由，admin 为 Require 保护的路由。
type DomainAPI struct {
	store *DomainStore
	auth  *Auth
	hub   *Hub
}

func (api *DomainAPI) mountPublic(mux *http.ServeMux) {
	mux.HandleFunc("/api/features", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"register": api.auth.allowRegister})
	})
	mux.HandleFunc("/api/register", api.handleRegister)
	mux.HandleFunc("/api/join", api.handleJoin)
}

func (api *DomainAPI) mountAdmin(mux *http.ServeMux) {
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, r *http.Request) {
		id := IdentityFrom(r)
		out := map[string]any{"domain": id.Domain, "user": id.User, "role": id.Role}
		if v, ok := api.store.View(id.Domain, false); ok {
			out["domain_name"] = v.Name
		}
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("/api/domain", api.handleDomain)
	mux.HandleFunc("/api/domain/invites", api.handleCreateInvite)
	mux.HandleFunc("/api/domain/invites/revoke", api.member(func(w http.ResponseWriter, r *http.Request, id Identity) {
		var req struct{ ID string }
		if decodePost(w, r, &req) {
			api.result(w, api.store.RevokeInvite(id.Domain, id.User, req.ID))
		}
	}))
	mux.HandleFunc("/api/domain/members/remove", api.member(func(w http.ResponseWriter, r *http.Request, id Identity) {
		var req struct{ Username string }
		if decodePost(w, r, &req) {
			api.result(w, api.store.RemoveMember(id.Domain, id.User, req.Username))
		}
	}))
	mux.HandleFunc("/api/domain/members/role", api.member(func(w http.ResponseWriter, r *http.Request, id Identity) {
		var req struct{ Username, Role string }
		if decodePost(w, r, &req) {
			api.result(w, api.store.SetRole(id.Domain, id.User, req.Username, req.Role))
		}
	}))
	mux.HandleFunc("/api/domain/enroll/rotate", api.member(func(w http.ResponseWriter, r *http.Request, id Identity) {
		if !decodePost(w, r, nil) {
			return
		}
		tok, err := api.store.RotateEnroll(id.Domain, id.User)
		if err != nil {
			storeErr(w, err)
			return
		}
		writeJSON(w, 200, map[string]string{"enroll_token": tok})
	}))
	mux.HandleFunc("/api/password", api.member(func(w http.ResponseWriter, r *http.Request, id Identity) {
		var req struct{ Old, New string }
		if !decodePost(w, r, &req) {
			return
		}
		if err := api.store.ChangePassword(id.Domain, id.User, req.Old, req.New); err != nil {
			if errors.Is(err, ErrBadLogin) {
				writeErr(w, http.StatusForbidden, "原密码错误")
				return
			}
			storeErr(w, err)
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("/api/domains", api.system(func(w http.ResponseWriter, r *http.Request) {
		list := api.store.List()
		counts := api.hub.countByDomain()
		out := make([]map[string]any, 0, len(list))
		for _, d := range list {
			c := counts[d.ID]
			out = append(out, map[string]any{"id": d.ID, "name": d.Name, "created": d.Created,
				"member_count": d.Count, "device_count": c[0], "online_count": c[1]})
		}
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("/api/domains/delete", api.system(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ ID string }
		if !decodePost(w, r, &req) {
			return
		}
		if err := api.store.Delete(req.ID); err != nil {
			storeErr(w, err)
			return
		}
		api.hub.dropDomain(req.ID)
		writeJSON(w, 200, map[string]bool{"ok": true})
	}))
}

func (api *DomainAPI) result(w http.ResponseWriter, err error) {
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// member 限定域成员调用（系统管理员不属于任何域）。
func (api *DomainAPI) member(h func(http.ResponseWriter, *http.Request, Identity)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := IdentityFrom(r)
		if id.IsSystem() {
			writeErr(w, http.StatusBadRequest, "系统管理员不属于任何域")
			return
		}
		h(w, r, id)
	}
}

func (api *DomainAPI) system(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !IdentityFrom(r).IsSystem() {
			writeErr(w, http.StatusForbidden, "仅系统管理员可用")
			return
		}
		h(w, r)
	}
}

func (api *DomainAPI) handleRegister(w http.ResponseWriter, r *http.Request) {
	// 关闭自助注册时，只有已登录的系统管理员能创建域（创建后不切换其登录身份）
	sys := false
	if id, ok := api.auth.identity(r); ok && id.IsSystem() {
		sys = true
	}
	if !api.auth.allowRegister && !sys {
		writeErr(w, http.StatusForbidden, "本服务器未开放自助注册，请联系管理员")
		return
	}
	ip := clientIP(r)
	if api.auth.tooMany("reg:" + ip) {
		writeErr(w, http.StatusTooManyRequests, "操作过于频繁，请稍后再试")
		return
	}
	var req struct{ Domain, Name, Username, Password string }
	if !decodePost(w, r, &req) {
		return
	}
	d, err := api.store.Register(req.Domain, req.Name, req.Username, req.Password)
	if err != nil {
		api.auth.fail("reg:" + ip)
		storeErr(w, err)
		return
	}
	api.auth.fail("reg:" + ip) // 成功也计数：同一 IP 10 分钟内最多注册 10 个域
	if !sys {
		api.auth.setSession(w, r, d.ID, req.Username)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "domain": d.ID})
}

func (api *DomainAPI) handleJoin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if api.auth.tooMany(ip) {
		writeErr(w, http.StatusTooManyRequests, "失败次数过多，请 10 分钟后再试")
		return
	}
	var req struct{ Domain, Invite, Username, Password string }
	if !decodePost(w, r, &req) {
		return
	}
	domain := NormalizeDomainID(req.Domain)
	if _, err := api.store.Join(domain, req.Invite, req.Username, req.Password); err != nil {
		if errors.Is(err, ErrBadInvite) {
			api.auth.fail(ip)
			time.Sleep(300 * time.Millisecond)
		}
		storeErr(w, err)
		return
	}
	api.auth.setSession(w, r, domain, req.Username)
	writeJSON(w, 200, map[string]any{"ok": true, "domain": domain})
}

func (api *DomainAPI) handleDomain(w http.ResponseWriter, r *http.Request) {
	id := IdentityFrom(r)
	if id.IsSystem() {
		writeErr(w, http.StatusBadRequest, "系统管理员不属于任何域")
		return
	}
	isAdmin := roleRank(id.Role) >= roleRank(RoleAdmin)
	v, ok := api.store.View(id.Domain, isAdmin)
	if !ok {
		writeErr(w, http.StatusNotFound, ErrNoDomain.Error())
		return
	}
	out := map[string]any{"id": v.ID, "name": v.Name, "created": v.Created, "members": v.Members, "role": id.Role}
	if isAdmin {
		out["invites"] = v.Invites
		if tok, err := api.store.EnrollToken(id.Domain, id.User); err == nil {
			out["enroll_token"] = tok
		}
	}
	writeJSON(w, 200, out)
}

func (api *DomainAPI) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	id := IdentityFrom(r)
	if id.IsSystem() {
		writeErr(w, http.StatusBadRequest, "系统管理员不属于任何域")
		return
	}
	var req struct {
		Role  string
		Hours int
		Uses  int
	}
	if !decodePost(w, r, &req) {
		return
	}
	if req.Role == "" {
		req.Role = RoleMember
	}
	code, inv, err := api.store.CreateInvite(id.Domain, id.User, req.Role, time.Duration(req.Hours)*time.Hour, req.Uses)
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"code": code, "id": inv.ID, "role": inv.Role, "expires": inv.Expires, "remaining": inv.Remaining})
}
