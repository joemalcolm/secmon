package canary

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
)

const (
	DefaultMaxUDPBytes     = 64 << 10 // 64 KiB
	DefaultMaxTCPFrame     = 16 << 10 // 16 KiB
	DefaultMaxTCPConns     = 64
	DefaultReadTimeout     = 10 * time.Second
	DefaultPerIPRatePerMin = 120
)

var canaryInLogRE = regexp.MustCompile(`secmon-canary[^\r\n]*nonce=([0-9a-f]{32})`)

// ExtractNonce extracts the 32-hex canary nonce following "secmon-canary" (§10).
// Everything else in the syslog message is ignored.
func ExtractNonce(msg []byte) (string, bool) {
	m := canaryInLogRE.FindSubmatch(msg)
	if m == nil {
		return "", false
	}
	return string(m[1]), true
}

// ParseSyslogFrame reads one syslog frame from r, supporting both RFC 6587
// octet-counting framing (`<len> <msg>`) and non-transparent LF-delimited
// framing, strictly bounded to maxBytes (§10).
func ParseSyslogFrame(r *bufio.Reader, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxTCPFrame
	}
	b, err := r.Peek(1)
	if err != nil {
		return nil, err
	}
	// RFC 6587 §3.4.1 octet-counting starts with an ASCII digit '1'..'9'.
	if b[0] >= '1' && b[0] <= '9' {
		var lenBuf [10]byte
		nDigits := 0
		for {
			c, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			if c == ' ' {
				break
			}
			if c < '0' || c > '9' || nDigits >= len(lenBuf) {
				return nil, errors.New("invalid RFC 6587 octet-count header")
			}
			lenBuf[nDigits] = c
			nDigits++
		}
		frameLen, err := strconv.Atoi(string(lenBuf[:nDigits]))
		if err != nil || frameLen <= 0 || frameLen > maxBytes {
			return nil, fmt.Errorf("RFC 6587 frame length %d out of bounds (1..%d)", frameLen, maxBytes)
		}
		frame := make([]byte, frameLen)
		if _, err := io.ReadFull(r, frame); err != nil {
			return nil, err
		}
		return frame, nil
	}

	// RFC 6587 §3.4.2 non-transparent LF-delimited framing, strictly capped.
	var out bytes.Buffer
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			if errors.Is(err, io.EOF) && out.Len() > 0 {
				return out.Bytes(), nil
			}
			return nil, err
		}
		if out.Len()+len(chunk) > maxBytes {
			return nil, fmt.Errorf("syslog line exceeds max %d bytes", maxBytes)
		}
		out.Write(chunk)
		if !isPrefix {
			return out.Bytes(), nil
		}
	}
}

// SyslogServer listens for syslog canaries over UDP (RFC 5426), TCP (RFC 6587),
// and TLS (RFC 5425) with strict framing, connection, timeout, and rate bounds (§10).
type SyslogServer struct {
	Receiver    *Receiver
	Clock       clock.Clock
	MaxUDPBytes int
	MaxTCPFrame int
	MaxTCPConns int
	ReadTimeout time.Duration
	PerIPPerMin int

	ipRL *ipRateLimiter
}

// NewSyslogServer constructs a hardened SyslogServer with safe §10 defaults.
func NewSyslogServer(rc *Receiver, clk clock.Clock) *SyslogServer {
	if clk == nil {
		clk = clock.Real{}
	}
	s := &SyslogServer{
		Receiver:    rc,
		Clock:       clk,
		MaxUDPBytes: DefaultMaxUDPBytes,
		MaxTCPFrame: DefaultMaxTCPFrame,
		MaxTCPConns: DefaultMaxTCPConns,
		ReadTimeout: DefaultReadTimeout,
		PerIPPerMin: DefaultPerIPRatePerMin,
	}
	s.ipRL = newIPRateLimiter(clk, s.PerIPPerMin, time.Minute)
	return s
}

// ServeUDP reads UDP syslog datagrams from pc until pc is closed.
func (s *SyslogServer) ServeUDP(pc net.PacketConn) error {
	maxB := s.MaxUDPBytes
	if maxB <= 0 {
		maxB = DefaultMaxUDPBytes
	}
	buf := make([]byte, maxB)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		ip := hostOnly(from.String())
		if s.ipRL != nil && !s.ipRL.Allow(ip) {
			continue
		}
		if nonce, ok := ExtractNonce(buf[:n]); ok {
			_ = s.Receiver.Observe(nonce, "syslog-udp:"+ip)
		}
	}
}

// ServeTCP accepts TCP (or TLS-wrapped) syslog connections with connection caps,
// per-read timeouts, and RFC 6587 / LF framing bounds.
func (s *SyslogServer) ServeTCP(ctx context.Context, ln net.Listener, viaPrefix string) error {
	if viaPrefix == "" {
		viaPrefix = "syslog-tcp"
	}
	maxConns := s.MaxTCPConns
	if maxConns <= 0 {
		maxConns = DefaultMaxTCPConns
	}
	sem := make(chan struct{}, maxConns)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { <-sem }()
				defer c.Close()
				s.handleTCPConn(c, viaPrefix)
			}(conn)
		default:
			// Connection cap reached: shed immediately.
			_ = conn.Close()
		}
	}
}

// ServeTLS wraps ln with tlsCfg (TLS 1.2+ AEAD / TLS 1.3 per RFC 5425) and serves frames.
func (s *SyslogServer) ServeTLS(ctx context.Context, ln net.Listener, tlsCfg *tls.Config) error {
	return s.ServeTCP(ctx, tls.NewListener(ln, tlsCfg), "syslog-tls")
}

func (s *SyslogServer) handleTCPConn(c net.Conn, viaPrefix string) {
	ip := hostOnly(c.RemoteAddr().String())
	maxFrame := s.MaxTCPFrame
	if maxFrame <= 0 {
		maxFrame = DefaultMaxTCPFrame
	}
	timeout := s.ReadTimeout
	if timeout <= 0 {
		timeout = DefaultReadTimeout
	}
	br := bufio.NewReaderSize(c, maxFrame+64)
	for {
		_ = c.SetReadDeadline(time.Now().Add(timeout))
		frame, err := ParseSyslogFrame(br, maxFrame)
		if err != nil {
			return
		}
		if s.ipRL != nil && !s.ipRL.Allow(ip) {
			continue
		}
		if nonce, ok := ExtractNonce(frame); ok {
			_ = s.Receiver.Observe(nonce, viaPrefix+":"+ip)
		}
	}
}

func hostOnly(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

type ipRateLimiter struct {
	mu      sync.Mutex
	clk     clock.Clock
	max     int
	window  time.Duration
	buckets map[string]ipBucket
}

type ipBucket struct {
	start time.Time
	count int
}

func newIPRateLimiter(clk clock.Clock, max int, window time.Duration) *ipRateLimiter {
	if max <= 0 {
		return nil
	}
	return &ipRateLimiter{clk: clk, max: max, window: window, buckets: make(map[string]ipBucket)}
}

func (rl *ipRateLimiter) Allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.clk.Now()
	// Bound map size against spoofed-IP floods.
	if len(rl.buckets) > 4096 {
		clear(rl.buckets)
	}
	b, ok := rl.buckets[ip]
	if !ok || now.Sub(b.start) >= rl.window {
		rl.buckets[ip] = ipBucket{start: now, count: 1}
		return true
	}
	if b.count >= rl.max {
		return false
	}
	b.count++
	rl.buckets[ip] = b
	return true
}
