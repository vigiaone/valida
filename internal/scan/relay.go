// Package scan runs nuclei against one target, through a relay of its own.
//
// nuclei gets a name server that knows one name, the target's, and answers this machine's own
// address for it. Everything it sends goes to the relay here, which knows one address. So the
// real host name is used (forcing a Host header makes nuclei miss templates in silence), no host
// has to be written in a manifest, and a template that looks elsewhere finds nothing. The relay
// is also where the brake cuts.
package scan

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/valida/internal/wire"
)

// errAddress: the target's address is not one the scanner goes to.
var errAddress = errors.New("the address does not resolve to one a target may have")

type relay struct {
	host      string // the target's name
	port      string
	https     bool
	internal  bool   // an address was given
	upstream  string // ip:port, resolved once
	upTLS     bool
	roots     *x509.CertPool // tests: who signs the target's certificate
	listener  net.Listener
	dns       net.PacketConn
	conns     sync.Map
	answers   atomic.Int64 // responses seen
	refusals  atomic.Int64 // of them, 421, 429, 502, 503 and 504
	forbidden atomic.Int64 // and 403
	denied    atomic.Int64 // other names asked for
	closed    atomic.Bool
	dialLimit time.Duration
}

// lookup resolves a name; tests replace it.
type lookup func(ctx context.Context, host string) ([]netip.Addr, error)

func systemLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// usable says whether a target may be at a: never this machine, a link-local address (cloud
// metadata lives there) or a group; a private address only when it was given as internal.
func usable(a netip.Addr, internal bool) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsInterfaceLocalMulticast() {
		return false
	}
	if a.Is4() && (a.As4() == [4]byte{255, 255, 255, 255} || a.As4()[0] == 0) {
		return false
	}
	shared := netip.MustParsePrefix("100.64.0.0/10")
	return internal || !(a.IsPrivate() || shared.Contains(a))
}

// newRelay resolves the target and opens the relay and its name server on 127.0.0.1. nuclei finds
// it by the port of the URL; anyPort is for a connection test, which has no nuclei and may happen
// while a scan holds that port.
func newRelay(ctx context.Context, t wire.Target, look lookup, allowLoopback, anyPort bool, roots *x509.CertPool) (*relay, error) {
	u, err := url.Parse(t.URL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errAddress
	}
	r := &relay{host: strings.ToLower(u.Hostname()), port: u.Port(), https: u.Scheme == "https", internal: t.Address != "", roots: roots, dialLimit: 10 * time.Second}
	if _, err := netip.ParseAddr(r.host); err == nil {
		return nil, errAddress
	}
	if r.port == "" {
		r.port = map[bool]string{true: "443", false: "80"}[r.https]
	}
	host, port := r.host, r.port
	r.upTLS = r.https // to the address the world sees, as the world does
	if r.internal {
		addr, isTLS := strings.CutPrefix(t.Address, "tls:")
		r.upTLS = isTLS
		if host, port, err = net.SplitHostPort(addr); err != nil {
			return nil, errAddress
		}
	}
	ips, err := look(ctx, host)
	if err != nil {
		return nil, errAddress
	}
	for _, ip := range ips { // one bad answer spoils them all: it may be a trick with DNS
		if !usable(ip, r.internal) && !(allowLoopback && ip.IsLoopback()) {
			return nil, errAddress
		}
	}
	if len(ips) == 0 {
		return nil, errAddress
	}
	ip := ips[0].Unmap()
	for _, a := range ips {
		if a.Unmap().Is4() {
			ip = a.Unmap()
			break
		}
	}
	r.upstream = net.JoinHostPort(ip.String(), port)
	listen := r.port
	if anyPort {
		listen = "0"
	}
	if r.listener, err = net.Listen("tcp", net.JoinHostPort("127.0.0.1", listen)); err != nil {
		return nil, fmt.Errorf("relay: %w", err)
	}
	if r.https { // TLS ends here, so that the answers can be counted
		cert, err := selfSigned(r.host)
		if err != nil {
			r.listener.Close()
			return nil, err
		}
		r.listener = tls.NewListener(r.listener, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	}
	if r.dns, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
		r.listener.Close()
		return nil, fmt.Errorf("name server: %w", err)
	}
	go r.serveDNS()
	go r.serve()
	return r, nil
}

func (r *relay) resolver() string { return r.dns.LocalAddr().String() }
func (r *relay) local() string    { return r.listener.Addr().String() }

// Close cuts everything, the open connections included.
func (r *relay) Close() {
	if r.closed.Swap(true) {
		return
	}
	r.listener.Close()
	r.dns.Close()
	r.conns.Range(func(k, _ any) bool { k.(net.Conn).Close(); return true })
}

func (r *relay) serve() {
	for {
		c, err := r.listener.Accept()
		if err != nil {
			if r.closed.Load() {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go r.pipe(c)
	}
}

func (r *relay) track(c net.Conn) func() {
	r.conns.Store(c, true)
	if r.closed.Load() {
		c.Close()
	}
	return func() { r.conns.Delete(c); c.Close() }
}

func (r *relay) pipe(c net.Conn) {
	defer r.track(c)()
	d := &net.Dialer{Timeout: r.dialLimit}
	up, err := d.Dial("tcp", r.upstream)
	if err != nil {
		return
	}
	if r.upTLS {
		// a public address has to prove its name; a service inside the cluster has a certificate of
		// its own making, and the network policy and the resolved address say who it is
		up = tls.Client(up, &tls.Config{ServerName: r.host, RootCAs: r.roots, InsecureSkipVerify: r.internal, MinVersion: tls.VersionTLS12}) // #nosec G402 -- see above
	}
	defer r.track(up)()
	go func() {
		_, _ = io.Copy(up, c)
		if t, ok := up.(interface{ CloseWrite() error }); ok {
			_ = t.CloseWrite()
		}
	}()
	b := make([]byte, 32<<10)
	for {
		n, err := up.Read(b)
		if n > 0 {
			r.count(b[:n])
			if _, werr := c.Write(b[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// count notes the status of a response that starts at b.
func (r *relay) count(b []byte) {
	if len(b) < 12 || !bytes.HasPrefix(b, []byte("HTTP/1.")) {
		return
	}
	r.answers.Add(1)
	switch string(b[9:12]) {
	case "421", "429", "502", "503", "504":
		r.refusals.Add(1)
	case "403":
		r.forbidden.Add(1)
	}
}

// serveDNS answers A for the target's name with this machine and "no such name" for the rest.
func (r *relay) serveDNS() {
	b := make([]byte, 1500)
	for {
		n, from, err := r.dns.ReadFrom(b)
		if err != nil {
			if r.closed.Load() {
				return
			}
			continue
		}
		if a := r.answer(b[:n]); a != nil {
			_, _ = r.dns.WriteTo(a, from)
		}
	}
}

func (r *relay) answer(q []byte) []byte {
	if len(q) < 17 || q[2]&0x80 != 0 { // too short, or itself an answer
		return nil
	}
	i, labels := 12, []string{}
	for i < len(q) && q[i] != 0 {
		l := int(q[i])
		if l > 63 || i+1+l >= len(q) {
			return nil
		}
		labels = append(labels, string(q[i+1:i+1+l]))
		i += l + 1
	}
	if i+5 > len(q) {
		return nil
	}
	a := bytes.Clone(q[:i+5]) // the header and the question
	a[2], a[3] = 0x81, 0x80   // an answer, recursion available
	copy(a[4:12], []byte{0, 1, 0, 0, 0, 0, 0, 0})
	if strings.ToLower(strings.Join(labels, ".")) != r.host {
		r.denied.Add(1)
		a[3] = 0x83 // no such name
		return a
	}
	if binary.BigEndian.Uint16(q[i+1:]) == 1 { // A; an AAAA question gets an empty answer
		a[7] = 1
		a = append(a, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1)
	}
	return a
}

// selfSigned is the certificate the relay shows nuclei for an https name.
func selfSigned(host string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	c := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
