package canary

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/store"
)

func makeTLSPair(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pool
}

func TestParseSyslogFrame(t *testing.T) {
	// RFC 6587 octet-counting.
	msg := "<13>1 2026-12-29T00:00:00Z host secmon-canary - - - nonce=0123456789abcdef0123456789abcdef"
	framed := fmt.Sprintf("%d %s", len(msg), msg)
	got, err := ParseSyslogFrame(bufio.NewReader(strings.NewReader(framed)), 4096)
	if err != nil || string(got) != msg {
		t.Fatalf("RFC 6587 frame: got=%q err=%v", string(got), err)
	}
	nonce, ok := ExtractNonce(got)
	if !ok || nonce != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("ExtractNonce = (%q, %v)", nonce, ok)
	}

	// LF-delimited fallback.
	got2, err := ParseSyslogFrame(bufio.NewReader(strings.NewReader(msg+"\n")), 4096)
	if err != nil || string(got2) != msg {
		t.Fatalf("LF frame: got=%q err=%v", string(got2), err)
	}

	// Oversized RFC 6587 frame rejected.
	if _, err := ParseSyslogFrame(bufio.NewReader(strings.NewReader("99999 abc")), 1024); err == nil {
		t.Fatal("expected error for oversized RFC 6587 frame")
	}
	// Oversized LF line rejected.
	if _, err := ParseSyslogFrame(bufio.NewReader(strings.NewReader("<13>"+strings.Repeat("a", 2000)+"\n")), 1024); err == nil {
		t.Fatal("expected error for oversized LF line")
	}
	// Bad octet-count header rejected.
	if _, err := ParseSyslogFrame(bufio.NewReader(strings.NewReader("12x abc")), 1024); err == nil {
		t.Fatal("expected error for invalid RFC 6587 header")
	}
}

func TestSyslogServer_UDPTCPTLSAndEarlyRing(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "secmon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	t0 := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(t0)
	ring := NewEarlyRing(clk, 128, 5*time.Minute)
	rec := NewReceiver(st, ring, clk)
	srv := NewSyslogServer(rec, clk)

	// Pre-insert pending canaries for UDP, TCP (RFC 6587), and TLS (RFC 5425).
	nUDP := "11111111111111111111111111111111"
	nTCP := "22222222222222222222222222222222"
	nTLS := "33333333333333333333333333333333"
	for _, n := range []string{nUDP, nTCP, nTLS} {
		if _, err := st.DB().Exec(`INSERT INTO canaries(nonce, subject, sent_at) VALUES(?, 'linux:dmi:h1', ?)`, n, t0.Unix()); err != nil {
			t.Fatal(err)
		}
	}

	// 1. UDP listener (RFC 5426).
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() { _ = srv.ServeUDP(pc) }()

	uconn, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(uconn, "<13>secmon-canary: nonce=%s\n", nUDP)
	uconn.Close()

	// 2. TCP listener (RFC 6587 octet-counting).
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() { _ = srv.ServeTCP(ctx, tcpLn, "syslog-tcp") }()

	tc, err := net.Dial("tcp", tcpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tcpMsg := fmt.Sprintf("<13>1 2026-12-29T12:00:00Z h1 secmon-canary - - - nonce=%s", nTCP)
	_, _ = fmt.Fprintf(tc, "%d %s", len(tcpMsg), tcpMsg)
	tc.Close()

	// 3. TLS listener (RFC 5425).
	tlsCert, tlsPool := makeTLSPair(t)
	tlsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	go func() {
		_ = srv.ServeTLS(ctx, tlsLn, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{tlsCert}})
	}()

	tlsc, err := tls.Dial("tcp", tlsLn.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: tlsPool})
	if err != nil {
		t.Fatal(err)
	}
	tlsMsg := fmt.Sprintf("<13>1 2026-12-29T12:00:00Z h1 secmon-canary - - - nonce=%s", nTLS)
	_, _ = fmt.Fprintf(tlsc, "%d %s", len(tlsMsg), tlsMsg)
	tlsc.Close()

	// Poll briefly for async network goroutines to mark all 3 received.
	deadline := time.Now().Add(2 * time.Second)
	for {
		var cnt int
		_ = st.DB().QueryRow(`SELECT COUNT(*) FROM canaries WHERE received_at IS NOT NULL`).Scan(&cnt)
		if cnt == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected 3 received canaries across UDP/TCP/TLS, got %d", cnt)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Early-arrival TTL eviction check: nonce arriving 6 min before snapshot expires.
	earlyNonce := "44444444444444444444444444444444"
	if err := rec.Observe(earlyNonce, "syslog-udp:127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := ring.Consume(earlyNonce, t0.Add(6*time.Minute)); ok {
		t.Fatal("expected early nonce older than 5 min TTL to be evicted on Consume")
	}
}

func TestSyslogFlood_ZeroSQLiteRowsAndBoundedRing(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "secmon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	clk := clock.NewFake(time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC))
	const ringCap = 1024
	ring := NewEarlyRing(clk, ringCap, 5*time.Minute)
	rec := NewReceiver(st, ring, clk)

	// Flood 100,000 unique valid nonces (§10 / T4 DoS test).
	for i := 0; i < 100_000; i++ {
		nonce := fmt.Sprintf("%032x", i)
		if err := rec.Observe(nonce, "syslog-udp:198.51.100.1"); err != nil {
			t.Fatalf("Observe(%d): %v", i, err)
		}
	}

	var dbCount int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM canaries`).Scan(&dbCount); err != nil {
		t.Fatal(err)
	}
	if dbCount != 0 {
		t.Fatalf("syslog flood wrote %d rows to SQLite canaries table, MUST be 0", dbCount)
	}
	if ring.Len() > ringCap {
		t.Fatalf("ring length %d exceeded cap %d", ring.Len(), ringCap)
	}
}

func FuzzParseSyslogFrame(f *testing.F) {
	f.Add([]byte("48 <13>secmon-canary nonce=0123456789abcdef0123456789abcdef"))
	f.Add([]byte("<13>secmon-canary nonce=0123456789abcdef0123456789abcdef\n"))
	f.Add([]byte("9999999999999999999999 x"))
	f.Add([]byte("0 "))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		frame, err := ParseSyslogFrame(bufio.NewReader(bytes.NewReader(data)), 4096)
		if err != nil {
			return
		}
		if len(frame) > 4096 {
			t.Fatalf("frame length %d exceeded max 4096", len(frame))
		}
		if n, ok := ExtractNonce(frame); ok && !ValidNonce(n) {
			t.Fatalf("ExtractNonce returned invalid nonce %q", n)
		}
	})
}
