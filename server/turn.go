package main

// 内置精简 STUN/TURN 服务（RFC 5389 / RFC 5766），仅 UDP，零依赖。
// 认证采用 TURN REST API 约定的临时凭证：
//   username = "<过期unix时间>:<标签>"，password = base64(HMAC-SHA1(secret, username))
// 支持：Binding、Allocate、Refresh、CreatePermission、ChannelBind、Send/Data、ChannelData。

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	stunMagic = 0x2112A442

	mBinding    = 0x001
	mAllocate   = 0x003
	mRefresh    = 0x004
	mSend       = 0x006
	mData       = 0x007
	mCreatePerm = 0x008
	mChanBind   = 0x009

	clsRequest    = 0x0000
	clsIndication = 0x0010
	clsSuccess    = 0x0100
	clsError      = 0x0110

	aMappedAddr    = 0x0001
	aUsername      = 0x0006
	aIntegrity     = 0x0008
	aErrorCode     = 0x0009
	aChannelNumber = 0x000C
	aLifetime      = 0x000D
	aXorPeerAddr   = 0x0012
	aData          = 0x0013
	aRealm         = 0x0014
	aNonce         = 0x0015
	aXorRelayAddr  = 0x0016
	aReqTransport  = 0x0019
	aXorMappedAddr = 0x0020
	aSoftware      = 0x8022
	aFingerprint   = 0x8028

	defaultLifetime = 600 * time.Second
	maxLifetime     = 3600 * time.Second
	permLifetime    = 300 * time.Second
	chanLifetime    = 600 * time.Second
)

// ---------- 报文编解码 ----------

type stunAttr struct {
	t   uint16
	v   []byte
	off int // 属性头在原始报文中的偏移
}

type stunMsg struct {
	typ   uint16
	tid   [12]byte
	attrs []stunAttr
	raw   []byte
}

func (m *stunMsg) method() uint16 { return m.typ &^ 0x0110 }
func (m *stunMsg) class() uint16  { return m.typ & 0x0110 }

func (m *stunMsg) get(t uint16) *stunAttr {
	for i := range m.attrs {
		if m.attrs[i].t == t {
			return &m.attrs[i]
		}
	}
	return nil
}

func parseStun(b []byte) (*stunMsg, error) {
	if len(b) < 20 || b[0]&0xC0 != 0 || binary.BigEndian.Uint32(b[4:8]) != stunMagic {
		return nil, errors.New("not stun")
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if 20+n > len(b) || n%4 != 0 {
		return nil, errors.New("bad length")
	}
	m := &stunMsg{typ: binary.BigEndian.Uint16(b[0:2]), raw: b[:20+n]}
	copy(m.tid[:], b[8:20])
	for off := 20; off+4 <= 20+n; {
		t := binary.BigEndian.Uint16(b[off:])
		l := int(binary.BigEndian.Uint16(b[off+2:]))
		if off+4+l > 20+n {
			return nil, errors.New("bad attr")
		}
		m.attrs = append(m.attrs, stunAttr{t: t, v: b[off+4 : off+4+l], off: off})
		off += 4 + (l+3)&^3
	}
	return m, nil
}

type stunBuilder struct{ b []byte }

func newStun(typ uint16, tid [12]byte) *stunBuilder {
	b := make([]byte, 20, 256)
	binary.BigEndian.PutUint16(b[0:], typ)
	binary.BigEndian.PutUint32(b[4:], stunMagic)
	copy(b[8:], tid[:])
	return &stunBuilder{b}
}

func (s *stunBuilder) setLen(n int) { binary.BigEndian.PutUint16(s.b[2:], uint16(n)) }

func (s *stunBuilder) add(t uint16, v []byte) *stunBuilder {
	var h [4]byte
	binary.BigEndian.PutUint16(h[0:], t)
	binary.BigEndian.PutUint16(h[2:], uint16(len(v)))
	s.b = append(s.b, h[:]...)
	s.b = append(s.b, v...)
	for len(s.b)%4 != 0 {
		s.b = append(s.b, 0)
	}
	s.setLen(len(s.b) - 20)
	return s
}

func (s *stunBuilder) addIntegrity(key []byte) *stunBuilder {
	s.setLen(len(s.b) - 20 + 24)
	mac := hmac.New(sha1.New, key)
	mac.Write(s.b)
	return s.add(aIntegrity, mac.Sum(nil))
}

func (s *stunBuilder) addFingerprint() *stunBuilder {
	s.setLen(len(s.b) - 20 + 8)
	var v [4]byte
	binary.BigEndian.PutUint32(v[:], crc32.ChecksumIEEE(s.b)^0x5354554e)
	return s.add(aFingerprint, v[:])
}

func xorAddr(addr *net.UDPAddr, tid [12]byte) []byte {
	ip4 := addr.IP.To4()
	if ip4 != nil {
		v := make([]byte, 8)
		v[1] = 0x01
		binary.BigEndian.PutUint16(v[2:], uint16(addr.Port)^uint16(stunMagic>>16))
		binary.BigEndian.PutUint32(v[4:], binary.BigEndian.Uint32(ip4)^stunMagic)
		return v
	}
	v := make([]byte, 20)
	v[1] = 0x02
	binary.BigEndian.PutUint16(v[2:], uint16(addr.Port)^uint16(stunMagic>>16))
	var key [16]byte
	binary.BigEndian.PutUint32(key[:], stunMagic)
	copy(key[4:], tid[:])
	ip := addr.IP.To16()
	for i := 0; i < 16; i++ {
		v[4+i] = ip[i] ^ key[i]
	}
	return v
}

func parseXorAddr(v []byte, tid [12]byte) (*net.UDPAddr, error) {
	if len(v) < 8 {
		return nil, errors.New("short addr")
	}
	port := int(binary.BigEndian.Uint16(v[2:]) ^ uint16(stunMagic>>16))
	switch v[1] {
	case 0x01:
		var ip [4]byte
		binary.BigEndian.PutUint32(ip[:], binary.BigEndian.Uint32(v[4:8])^stunMagic)
		return &net.UDPAddr{IP: net.IP(ip[:]), Port: port}, nil
	case 0x02:
		if len(v) < 20 {
			return nil, errors.New("short addr6")
		}
		var key [16]byte
		binary.BigEndian.PutUint32(key[:], stunMagic)
		copy(key[4:], tid[:])
		ip := make(net.IP, 16)
		for i := 0; i < 16; i++ {
			ip[i] = v[4+i] ^ key[i]
		}
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	return nil, errors.New("bad family")
}

// ---------- 服务端 ----------

type allocation struct {
	client    *net.UDPAddr
	relay     *net.UDPConn
	username  string
	key       []byte
	expires   time.Time
	perms     map[string]time.Time // 对端 IP → 过期时间
	chanByNum map[uint16]*net.UDPAddr
	numByPeer map[string]uint16
}

type TurnServer struct {
	conn     *net.UDPConn
	realm    string
	secret   []byte
	nonce    string
	publicIP net.IP
	portMin  int // 中继端口范围（0 表示随机端口）
	portMax  int
	mu       sync.Mutex
	allocs   map[string]*allocation
}

func NewTurnServer(addr string, publicIP net.IP, secret []byte) (*TurnServer, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	nb := make([]byte, 12)
	rand.Read(nb)
	if publicIP == nil {
		publicIP = outboundIP()
	}
	t := &TurnServer{conn: c, realm: "rdesk", secret: secret, nonce: hex.EncodeToString(nb),
		publicIP: publicIP, allocs: map[string]*allocation{}}
	go t.serve()
	go t.janitor()
	return t, nil
}

func outboundIP() net.IP {
	c, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return net.IPv4(127, 0, 0, 1)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP
}

// Credentials 生成临时凭证（给浏览器用）。
func (t *TurnServer) Credentials(label string, ttl time.Duration) (string, string) {
	user := fmt.Sprintf("%d:%s", time.Now().Add(ttl).Unix(), label)
	mac := hmac.New(sha1.New, t.secret)
	mac.Write([]byte(user))
	return user, base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func (t *TurnServer) keyFor(user string) ([]byte, bool) {
	exp, err := strconv.ParseInt(strings.SplitN(user, ":", 2)[0], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return nil, false
	}
	mac := hmac.New(sha1.New, t.secret)
	mac.Write([]byte(user))
	pass := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	k := md5.Sum([]byte(user + ":" + t.realm + ":" + pass))
	return k[:], true
}

func (t *TurnServer) send(b []byte, to *net.UDPAddr) { _, _ = t.conn.WriteToUDP(b, to) }

func (t *TurnServer) sendErr(m *stunMsg, to *net.UDPAddr, code int, reason string, key []byte) {
	v := append([]byte{0, 0, byte(code / 100), byte(code % 100)}, reason...)
	b := newStun(m.method()|clsError, m.tid).add(aErrorCode, v)
	if code == 401 || code == 438 {
		b.add(aRealm, []byte(t.realm)).add(aNonce, []byte(t.nonce))
	}
	if key != nil {
		b.addIntegrity(key)
	}
	t.send(b.addFingerprint().b, to)
}

// authenticate 校验长期凭证，返回 key；失败时已回错误。
func (t *TurnServer) authenticate(m *stunMsg, from *net.UDPAddr) []byte {
	mi, un := m.get(aIntegrity), m.get(aUsername)
	if mi == nil || un == nil {
		t.sendErr(m, from, 401, "Unauthorized", nil)
		return nil
	}
	if n := m.get(aNonce); n == nil || string(n.v) != t.nonce {
		t.sendErr(m, from, 438, "Stale Nonce", nil)
		return nil
	}
	key, ok := t.keyFor(string(un.v))
	if !ok {
		t.sendErr(m, from, 401, "Unauthorized", nil)
		return nil
	}
	buf := append([]byte(nil), m.raw[:mi.off]...)
	binary.BigEndian.PutUint16(buf[2:], uint16(mi.off-20+24))
	mac := hmac.New(sha1.New, key)
	mac.Write(buf)
	if !hmac.Equal(mac.Sum(nil), mi.v) {
		t.sendErr(m, from, 401, "Unauthorized", nil)
		return nil
	}
	return key
}

func (t *TurnServer) serve() {
	buf := make([]byte, 65536)
	for {
		n, from, err := t.conn.ReadFromUDP(buf)
		if err != nil {
			log.Printf("turn: %v", err)
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		if n >= 4 && pkt[0] >= 0x40 && pkt[0] <= 0x7F {
			t.onChannelData(pkt, from)
			continue
		}
		m, err := parseStun(pkt)
		if err != nil {
			continue
		}
		t.onStun(m, from)
	}
}

func (t *TurnServer) onStun(m *stunMsg, from *net.UDPAddr) {
	key := from.String()
	switch {
	case m.typ == mBinding|clsRequest:
		t.send(newStun(mBinding|clsSuccess, m.tid).add(aXorMappedAddr, xorAddr(from, m.tid)).addFingerprint().b, from)

	case m.typ == mSend|clsIndication:
		pa, da := m.get(aXorPeerAddr), m.get(aData)
		if pa == nil || da == nil {
			return
		}
		peer, err := parseXorAddr(pa.v, m.tid)
		if err != nil {
			return
		}
		t.mu.Lock()
		a := t.allocs[key]
		ok := a != nil && a.perms[peer.IP.String()].After(time.Now())
		t.mu.Unlock()
		if ok {
			_, _ = a.relay.WriteToUDP(da.v, peer)
		}

	case m.class() == clsRequest:
		k := t.authenticate(m, from)
		if k == nil {
			return
		}
		switch m.method() {
		case mAllocate:
			t.onAllocate(m, from, k)
		case mRefresh:
			t.onRefresh(m, from, k)
		case mCreatePerm:
			t.onCreatePerm(m, from, k)
		case mChanBind:
			t.onChanBind(m, from, k)
		default:
			t.sendErr(m, from, 400, "Bad Request", k)
		}
	}
}

func lifetimeOf(m *stunMsg) time.Duration {
	if l := m.get(aLifetime); l != nil && len(l.v) == 4 {
		d := time.Duration(binary.BigEndian.Uint32(l.v)) * time.Second
		if d > maxLifetime {
			d = maxLifetime
		}
		return d
	}
	return defaultLifetime
}

func lifetimeAttr(d time.Duration) []byte {
	v := make([]byte, 4)
	binary.BigEndian.PutUint32(v, uint32(d/time.Second))
	return v
}

func (t *TurnServer) onAllocate(m *stunMsg, from *net.UDPAddr, k []byte) {
	rt := m.get(aReqTransport)
	if rt == nil || len(rt.v) < 1 || rt.v[0] != 17 {
		t.sendErr(m, from, 442, "Unsupported Transport Protocol", k)
		return
	}
	t.mu.Lock()
	a := t.allocs[from.String()]
	if a == nil {
		relay, err := t.listenRelay()
		if err != nil {
			t.mu.Unlock()
			t.sendErr(m, from, 508, "Insufficient Capacity", k)
			return
		}
		a = &allocation{client: from, relay: relay, username: string(m.get(aUsername).v), key: k,
			perms: map[string]time.Time{}, chanByNum: map[uint16]*net.UDPAddr{}, numByPeer: map[string]uint16{}}
		t.allocs[from.String()] = a
		go t.relayLoop(a)
	}
	life := lifetimeOf(m)
	a.expires = time.Now().Add(life)
	port := a.relay.LocalAddr().(*net.UDPAddr).Port
	t.mu.Unlock()

	relayAddr := &net.UDPAddr{IP: t.publicIP, Port: port}
	t.send(newStun(mAllocate|clsSuccess, m.tid).
		add(aXorRelayAddr, xorAddr(relayAddr, m.tid)).
		add(aXorMappedAddr, xorAddr(from, m.tid)).
		add(aLifetime, lifetimeAttr(life)).
		addIntegrity(k).addFingerprint().b, from)
}

func (t *TurnServer) onRefresh(m *stunMsg, from *net.UDPAddr, k []byte) {
	life := lifetimeOf(m)
	t.mu.Lock()
	a := t.allocs[from.String()]
	if a == nil {
		t.mu.Unlock()
		t.sendErr(m, from, 437, "Allocation Mismatch", k)
		return
	}
	if life == 0 {
		delete(t.allocs, from.String())
		a.relay.Close()
	} else {
		a.expires = time.Now().Add(life)
	}
	t.mu.Unlock()
	t.send(newStun(mRefresh|clsSuccess, m.tid).add(aLifetime, lifetimeAttr(life)).addIntegrity(k).addFingerprint().b, from)
}

func (t *TurnServer) onCreatePerm(m *stunMsg, from *net.UDPAddr, k []byte) {
	t.mu.Lock()
	a := t.allocs[from.String()]
	if a == nil {
		t.mu.Unlock()
		t.sendErr(m, from, 437, "Allocation Mismatch", k)
		return
	}
	n := 0
	for _, at := range m.attrs {
		if at.t != aXorPeerAddr {
			continue
		}
		if p, err := parseXorAddr(at.v, m.tid); err == nil {
			a.perms[p.IP.String()] = time.Now().Add(permLifetime)
			n++
		}
	}
	t.mu.Unlock()
	if n == 0 {
		t.sendErr(m, from, 400, "Bad Request", k)
		return
	}
	t.send(newStun(mCreatePerm|clsSuccess, m.tid).addIntegrity(k).addFingerprint().b, from)
}

func (t *TurnServer) onChanBind(m *stunMsg, from *net.UDPAddr, k []byte) {
	cn, pa := m.get(aChannelNumber), m.get(aXorPeerAddr)
	if cn == nil || pa == nil || len(cn.v) < 2 {
		t.sendErr(m, from, 400, "Bad Request", k)
		return
	}
	num := binary.BigEndian.Uint16(cn.v)
	peer, err := parseXorAddr(pa.v, m.tid)
	if err != nil || num < 0x4000 || num > 0x7FFF {
		t.sendErr(m, from, 400, "Bad Request", k)
		return
	}
	t.mu.Lock()
	a := t.allocs[from.String()]
	if a == nil {
		t.mu.Unlock()
		t.sendErr(m, from, 437, "Allocation Mismatch", k)
		return
	}
	a.chanByNum[num] = peer
	a.numByPeer[peer.String()] = num
	a.perms[peer.IP.String()] = time.Now().Add(chanLifetime)
	t.mu.Unlock()
	t.send(newStun(mChanBind|clsSuccess, m.tid).addIntegrity(k).addFingerprint().b, from)
}

func (t *TurnServer) onChannelData(pkt []byte, from *net.UDPAddr) {
	num := binary.BigEndian.Uint16(pkt[0:])
	l := int(binary.BigEndian.Uint16(pkt[2:]))
	if 4+l > len(pkt) {
		return
	}
	t.mu.Lock()
	a := t.allocs[from.String()]
	var peer *net.UDPAddr
	if a != nil {
		peer = a.chanByNum[num]
		if peer != nil && !a.perms[peer.IP.String()].After(time.Now()) {
			peer = nil
		}
	}
	t.mu.Unlock()
	if peer != nil {
		_, _ = a.relay.WriteToUDP(pkt[4:4+l], peer)
	}
}

// relayLoop：对端 → 中继端口 → 客户端（ChannelData 或 Data 指示）。
func (t *TurnServer) relayLoop(a *allocation) {
	buf := make([]byte, 65536)
	for {
		n, peer, err := a.relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		t.mu.Lock()
		allowed := a.perms[peer.IP.String()].After(time.Now())
		num, hasChan := a.numByPeer[peer.String()]
		t.mu.Unlock()
		if !allowed {
			continue
		}
		if hasChan {
			out := make([]byte, 4+(n+3)&^3)
			binary.BigEndian.PutUint16(out[0:], num)
			binary.BigEndian.PutUint16(out[2:], uint16(n))
			copy(out[4:], buf[:n])
			t.send(out, a.client)
			continue
		}
		var tid [12]byte
		rand.Read(tid[:])
		t.send(newStun(mData|clsIndication, tid).
			add(aXorPeerAddr, xorAddr(peer, tid)).
			add(aData, buf[:n]).b, a.client)
	}
}

// listenRelay 在配置的端口范围内找一个空闲端口（便于云防火墙按范围放行）。
func (t *TurnServer) listenRelay() (*net.UDPConn, error) {
	if t.portMin == 0 {
		return net.ListenUDP("udp4", &net.UDPAddr{})
	}
	n := t.portMax - t.portMin + 1
	var b [2]byte
	rand.Read(b[:])
	start := int(binary.BigEndian.Uint16(b[:])) % n
	for i := 0; i < n; i++ {
		port := t.portMin + (start+i)%n
		if c, err := net.ListenUDP("udp4", &net.UDPAddr{Port: port}); err == nil {
			return c, nil
		}
	}
	return nil, errors.New("中继端口已用尽")
}

func (t *TurnServer) janitor() {
	for range time.Tick(30 * time.Second) {
		now := time.Now()
		t.mu.Lock()
		for k, a := range t.allocs {
			if now.After(a.expires) {
				a.relay.Close()
				delete(t.allocs, k)
				continue
			}
			for ip, exp := range a.perms {
				if now.After(exp) {
					delete(a.perms, ip)
				}
			}
		}
		t.mu.Unlock()
	}
}

func (t *TurnServer) Stats() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.allocs)
}
