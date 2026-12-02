package main

// 域（公司/团队）：自助注册、成员认证、设备归属。
//
//   - 任何人可注册一个域（-allow-register=false 时仅系统管理员可创建），注册者成为域所有者。
//   - 新成员凭所有者/管理员生成的邀请码加入；成员登录时填写 域 + 用户名 + 密码。
//   - 每个域有一个“设备注册令牌”（形如 d.<域>.<随机串>），Agent 用它代替全局 -agent-token
//     连接即自动归入该域，Agent 端无需任何改动：rdesk-agent --token d.acme.xxxx。
//   - 域成员只能看到、连接本域设备；系统管理员（原 -admin-user）可看到全部设备和域。
//
// 数据以 JSON 文件持久化（原子写入，权限 0600）。密码用 PBKDF2-SHA256 加盐哈希，
// 邀请码只保存 SHA-256 摘要。零第三方依赖。

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	RoleOwner  = "owner"  // 所有者：唯一，可管理一切（含调整角色）
	RoleAdmin  = "admin"  // 管理员：邀请/移除成员、查看与轮换设备注册令牌
	RoleMember = "member" // 成员：查看并远程使用域内设备

	pbkdf2Iter    = 210000
	minPassLen    = 8
	enrollPrefix  = "d."
	maxInviteHour = 24 * 30
)

var (
	reDomainID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,31}$`)
	reUsername = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,64}$`)

	ErrDomainExists  = errors.New("该域名已被注册")
	ErrNoDomain      = errors.New("域不存在")
	ErrBadDomainID   = errors.New("域标识只能用小写字母、数字和连字符，2-32 位，且以字母或数字开头")
	ErrBadUsername   = errors.New("用户名只能用字母、数字和 _ . @ -，最长 64 位")
	ErrWeakPassword  = errors.New("密码至少 8 位")
	ErrUserExists    = errors.New("用户名已存在")
	ErrNoUser        = errors.New("用户不存在")
	ErrBadLogin      = errors.New("域、用户名或密码错误")
	ErrBadInvite     = errors.New("邀请码无效或已过期")
	ErrForbidden     = errors.New("权限不足")
	ErrBadRole       = errors.New("无效的角色")
	ErrOwnerImmortal = errors.New("不能移除域所有者或修改其角色")
)

type DomainUser struct {
	Username string    `json:"username"`
	Role     string    `json:"role"`
	Salt     string    `json:"salt"`
	Hash     string    `json:"hash"`
	Created  time.Time `json:"created"`
}

type Invite struct {
	ID        string    `json:"id"`
	CodeHash  string    `json:"code_hash"`
	Role      string    `json:"role"`
	Expires   time.Time `json:"expires"`
	Remaining int       `json:"remaining"` // 剩余可用次数
	CreatedBy string    `json:"created_by"`
	Created   time.Time `json:"created"`
}

type Domain struct {
	ID           string                 `json:"id"`
	Name         string                 `json:"name"`
	EnrollSecret string                 `json:"enroll_secret"`
	Created      time.Time              `json:"created"`
	Users        map[string]*DomainUser `json:"users"`
	Invites      []*Invite              `json:"invites"`
}

// DomainStore 线程安全；所有修改立即落盘。path 为空时仅保存在内存（测试用）。
type DomainStore struct {
	mu      sync.Mutex
	path    string
	domains map[string]*Domain
	now     func() time.Time
}

func OpenDomainStore(path string) (*DomainStore, error) {
	s := &DomainStore{path: path, domains: map[string]*Domain{}, now: time.Now}
	if path == "" {
		return s, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var file struct {
		Domains map[string]*Domain `json:"domains"`
	}
	if err := json.Unmarshal(b, &file); err != nil {
		return nil, err
	}
	if file.Domains != nil {
		s.domains = file.Domains
	}
	return s, nil
}

func (s *DomainStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	b, err := json.MarshalIndent(map[string]any{"version": 1, "domains": s.domains}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func sha256hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func hashPassword(pass, salt string) string {
	k, err := pbkdf2.Key(sha256.New, pass, []byte(salt), pbkdf2Iter, 32)
	if err != nil {
		panic(err)
	}
	return base64.RawStdEncoding.EncodeToString(k)
}

func newUser(name, role, pass string, now time.Time) *DomainUser {
	salt := randToken(16)
	return &DomainUser{Username: name, Role: role, Salt: salt, Hash: hashPassword(pass, salt), Created: now}
}

func validRole(r string) bool { return r == RoleAdmin || r == RoleMember }

// 角色权重，用于比较“谁能管谁”
func roleRank(r string) int {
	switch r {
	case RoleOwner:
		return 3
	case RoleAdmin:
		return 2
	case RoleMember:
		return 1
	}
	return 0
}

func checkCreds(user, pass string) error {
	if !reUsername.MatchString(user) {
		return ErrBadUsername
	}
	if len([]rune(pass)) < minPassLen {
		return ErrWeakPassword
	}
	return nil
}

// NormalizeDomainID 统一大小写和首尾空白，登录与注册都用它。
func NormalizeDomainID(id string) string { return strings.ToLower(strings.TrimSpace(id)) }

// Register 创建新域，注册者成为所有者。
func (s *DomainStore) Register(id, name, owner, pass string) (*Domain, error) {
	id = NormalizeDomainID(id)
	if !reDomainID.MatchString(id) {
		return nil, ErrBadDomainID
	}
	if err := checkCreds(owner, pass); err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = id
	}
	if len([]rune(name)) > 64 {
		name = string([]rune(name)[:64])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.domains[id]; ok {
		return nil, ErrDomainExists
	}
	now := s.now()
	d := &Domain{ID: id, Name: name, EnrollSecret: randToken(24), Created: now,
		Users: map[string]*DomainUser{owner: newUser(owner, RoleOwner, pass, now)}}
	s.domains[id] = d
	if err := s.saveLocked(); err != nil {
		delete(s.domains, id)
		return nil, err
	}
	return d, nil
}

// dummyHash 用于用户不存在时也做一次等价计算，避免通过耗时探测用户是否存在。
var dummySalt = randToken(16)

// Authenticate 校验域成员密码，返回其角色。
func (s *DomainStore) Authenticate(domain, user, pass string) (string, error) {
	domain = NormalizeDomainID(domain)
	s.mu.Lock()
	var u *DomainUser
	if d, ok := s.domains[domain]; ok {
		u = d.Users[user]
	}
	var salt, want, role string
	if u != nil {
		salt, want, role = u.Salt, u.Hash, u.Role
	} else {
		salt = dummySalt
	}
	s.mu.Unlock()
	got := hashPassword(pass, salt)
	if u == nil || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return "", ErrBadLogin
	}
	return role, nil
}

// Role 返回成员当前角色；用户被移除后返回 false，已签发的会话随即失效。
func (s *DomainStore) Role(domain, user string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.domains[domain]
	if !ok {
		return "", false
	}
	u, ok := d.Users[user]
	if !ok {
		return "", false
	}
	return u.Role, true
}

func (s *DomainStore) Exists(domain string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.domains[domain]
	return ok
}

// actorLocked 校验操作者存在且角色不低于 min。
func (s *DomainStore) actorLocked(domain, actor string, min string) (*Domain, *DomainUser, error) {
	d, ok := s.domains[domain]
	if !ok {
		return nil, nil, ErrNoDomain
	}
	u, ok := d.Users[actor]
	if !ok || roleRank(u.Role) < roleRank(min) {
		return nil, nil, ErrForbidden
	}
	return d, u, nil
}

// CreateInvite 生成邀请码（明文只返回这一次）。管理员只能邀请成员，所有者可邀请管理员。
func (s *DomainStore) CreateInvite(domain, actor, role string, ttl time.Duration, uses int) (string, *Invite, error) {
	if !validRole(role) {
		return "", nil, ErrBadRole
	}
	if ttl <= 0 || ttl > maxInviteHour*time.Hour {
		ttl = 7 * 24 * time.Hour
	}
	if uses <= 0 || uses > 1000 {
		uses = 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, u, err := s.actorLocked(domain, actor, RoleAdmin)
	if err != nil {
		return "", nil, err
	}
	if roleRank(role) >= roleRank(u.Role) && u.Role != RoleOwner {
		return "", nil, ErrForbidden
	}
	s.pruneInvitesLocked(d)
	code := randToken(12)
	now := s.now()
	inv := &Invite{ID: randToken(6), CodeHash: sha256hex(code), Role: role, Expires: now.Add(ttl),
		Remaining: uses, CreatedBy: actor, Created: now}
	d.Invites = append(d.Invites, inv)
	if err := s.saveLocked(); err != nil {
		d.Invites = d.Invites[:len(d.Invites)-1]
		return "", nil, err
	}
	return code, inv, nil
}

func (s *DomainStore) pruneInvitesLocked(d *Domain) {
	now := s.now()
	keep := d.Invites[:0]
	for _, inv := range d.Invites {
		if inv.Remaining > 0 && now.Before(inv.Expires) {
			keep = append(keep, inv)
		}
	}
	d.Invites = keep
}

func (s *DomainStore) RevokeInvite(domain, actor, inviteID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, _, err := s.actorLocked(domain, actor, RoleAdmin)
	if err != nil {
		return err
	}
	for i, inv := range d.Invites {
		if inv.ID == inviteID {
			d.Invites = append(d.Invites[:i], d.Invites[i+1:]...)
			return s.saveLocked()
		}
	}
	return ErrBadInvite
}

// Join 凭邀请码加入域，返回分配的角色。
func (s *DomainStore) Join(domain, code, user, pass string) (string, error) {
	domain = NormalizeDomainID(domain)
	if err := checkCreds(user, pass); err != nil {
		return "", err
	}
	h := sha256hex(strings.TrimSpace(code))
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.domains[domain]
	if !ok {
		return "", ErrBadInvite
	}
	s.pruneInvitesLocked(d)
	var inv *Invite
	for _, i := range d.Invites {
		if subtle.ConstantTimeCompare([]byte(i.CodeHash), []byte(h)) == 1 {
			inv = i
		}
	}
	if inv == nil {
		return "", ErrBadInvite
	}
	if _, ok := d.Users[user]; ok {
		return "", ErrUserExists
	}
	d.Users[user] = newUser(user, inv.Role, pass, s.now())
	inv.Remaining--
	s.pruneInvitesLocked(d)
	return inv.Role, s.saveLocked()
}

// RemoveMember 移除成员：所有者不可移除；管理员只能移除普通成员。
func (s *DomainStore) RemoveMember(domain, actor, user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, a, err := s.actorLocked(domain, actor, RoleAdmin)
	if err != nil {
		return err
	}
	u, ok := d.Users[user]
	if !ok {
		return ErrNoUser
	}
	if u.Role == RoleOwner {
		return ErrOwnerImmortal
	}
	if roleRank(u.Role) >= roleRank(a.Role) {
		return ErrForbidden
	}
	delete(d.Users, user)
	return s.saveLocked()
}

// SetRole 仅所有者可调整成员角色（admin/member）。
func (s *DomainStore) SetRole(domain, actor, user, role string) error {
	if !validRole(role) {
		return ErrBadRole
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, _, err := s.actorLocked(domain, actor, RoleOwner)
	if err != nil {
		return err
	}
	u, ok := d.Users[user]
	if !ok {
		return ErrNoUser
	}
	if u.Role == RoleOwner {
		return ErrOwnerImmortal
	}
	u.Role = role
	return s.saveLocked()
}

// ChangePassword 成员修改自己的密码。
func (s *DomainStore) ChangePassword(domain, user, oldPass, newPass string) error {
	if _, err := s.Authenticate(domain, user, oldPass); err != nil {
		return err
	}
	if err := checkCreds(user, newPass); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.domains[domain]
	if !ok {
		return ErrNoDomain
	}
	u, ok := d.Users[user]
	if !ok {
		return ErrNoUser
	}
	u.Salt = randToken(16)
	u.Hash = hashPassword(newPass, u.Salt)
	return s.saveLocked()
}

func enrollToken(d *Domain) string { return enrollPrefix + d.ID + "." + d.EnrollSecret }

// EnrollToken 返回设备注册令牌（管理员及以上可见）。
func (s *DomainStore) EnrollToken(domain, actor string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, _, err := s.actorLocked(domain, actor, RoleAdmin)
	if err != nil {
		return "", err
	}
	return enrollToken(d), nil
}

// RotateEnroll 轮换设备注册令牌：旧令牌立即失效（已在线设备不受影响，重连时需新令牌）。
func (s *DomainStore) RotateEnroll(domain, actor string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, _, err := s.actorLocked(domain, actor, RoleAdmin)
	if err != nil {
		return "", err
	}
	old := d.EnrollSecret
	d.EnrollSecret = randToken(24)
	if err := s.saveLocked(); err != nil {
		d.EnrollSecret = old
		return "", err
	}
	return enrollToken(d), nil
}

// DomainForEnrollToken 解析 Agent 提交的令牌，命中则返回所属域。
func (s *DomainStore) DomainForEnrollToken(tok string) (string, bool) {
	rest, ok := strings.CutPrefix(tok, enrollPrefix)
	if !ok {
		return "", false
	}
	id, secret, ok := strings.Cut(rest, ".")
	if !ok || secret == "" {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.domains[id]
	if !ok || subtle.ConstantTimeCompare([]byte(secret), []byte(d.EnrollSecret)) != 1 {
		return "", false
	}
	return id, true
}

// ---- 只读视图（不含密码哈希等敏感字段） ----

type MemberView struct {
	Username string    `json:"username"`
	Role     string    `json:"role"`
	Created  time.Time `json:"created"`
}

type InviteView struct {
	ID        string    `json:"id"`
	Role      string    `json:"role"`
	Expires   time.Time `json:"expires"`
	Remaining int       `json:"remaining"`
	CreatedBy string    `json:"created_by"`
}

type DomainView struct {
	ID      string       `json:"id"`
	Name    string       `json:"name"`
	Created time.Time    `json:"created"`
	Members []MemberView `json:"members,omitempty"`
	Invites []InviteView `json:"invites,omitempty"`
	Count   int          `json:"member_count"`
}

func (s *DomainStore) View(domain string, withInvites bool) (DomainView, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.domains[domain]
	if !ok {
		return DomainView{}, false
	}
	return viewLocked(s, d, true, withInvites), true
}

func viewLocked(s *DomainStore, d *Domain, members, invites bool) DomainView {
	v := DomainView{ID: d.ID, Name: d.Name, Created: d.Created, Count: len(d.Users)}
	if members {
		for _, u := range d.Users {
			v.Members = append(v.Members, MemberView{u.Username, u.Role, u.Created})
		}
		sort.Slice(v.Members, func(i, j int) bool {
			a, b := v.Members[i], v.Members[j]
			if roleRank(a.Role) != roleRank(b.Role) {
				return roleRank(a.Role) > roleRank(b.Role)
			}
			return a.Username < b.Username
		})
	}
	if invites {
		now := s.now()
		for _, i := range d.Invites {
			if i.Remaining > 0 && now.Before(i.Expires) {
				v.Invites = append(v.Invites, InviteView{i.ID, i.Role, i.Expires, i.Remaining, i.CreatedBy})
			}
		}
	}
	return v
}

// List 供系统管理员查看所有域（不含成员明细）。
func (s *DomainStore) List() []DomainView {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]DomainView, 0, len(s.domains))
	for _, d := range s.domains {
		out = append(out, viewLocked(s, d, false, false))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Delete 删除整个域（仅系统管理员）。
func (s *DomainStore) Delete(domain string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.domains[domain]
	if !ok {
		return ErrNoDomain
	}
	delete(s.domains, domain)
	if err := s.saveLocked(); err != nil {
		s.domains[domain] = d
		return err
	}
	return nil
}
