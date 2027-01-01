package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// AgentIdentity holds the agent's mTLS client certificate and SPKI pin (§7.1, D35).
// New identities are generated as ECDSA P-384 (accelerated migration off Ed25519/P-256);
// existing Ed25519 keys continue loading seamlessly and can rotate via POST /v2/rotate.
// Future work: migrate key generation to ML-DSA (FIPS 204) once supported natively in Go crypto/tls.
type AgentIdentity struct {
	Cert    tls.Certificate
	SPKI    string // lowercase 64-hex SHA-256 of SubjectPublicKeyInfo
	CertPEM []byte
}

// DefaultCertLifetime is the validity period of newly generated self-signed
// Mode 1 agent certificates (2 years; pair with rotate_every = "90d", D35).
const DefaultCertLifetime = 2 * 365 * 24 * time.Hour

// LoadOrCreateIdentity loads the mTLS private key and self-signed X.509 cert from
// privateDir (creating privateDir 0700 and generating a fresh ECDSA P-384 key pair on first start).
func LoadOrCreateIdentity(privateDir string, now time.Time) (*AgentIdentity, error) {
	if err := os.MkdirAll(privateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create private dir: %w", err)
	}
	if err := os.Chmod(privateDir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod private dir: %w", err)
	}

	keyPath := filepath.Join(privateDir, "key.pem")
	certPath := filepath.Join(privateDir, "cert.pem")

	if _, err := os.Stat(keyPath); os.IsNotExist(err) {
		if err := generateSelfSignedECDSAP384(keyPath, certPath, now); err != nil {
			return nil, err
		}
	}
	return loadIdentityFiles(keyPath, certPath)
}

func loadIdentityFiles(keyPath, certPath string) (*AgentIdentity, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read key: %w", err)
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load keypair: %w", err)
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse cert: %w", err)
	}
	tlsCert.Leaf = leaf
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return &AgentIdentity{
		Cert:    tlsCert,
		SPKI:    hex.EncodeToString(sum[:]),
		CertPEM: certPEM,
	}, nil
}

// StagePendingIdentity generates (or reuses an existing) ECDSA P-384 keypair in
// privateDir/key.pending.pem & cert.pending.pem without disturbing the active key.
func StagePendingIdentity(privateDir string, now time.Time) (*AgentIdentity, error) {
	if err := os.MkdirAll(privateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create private dir: %w", err)
	}
	keyPath := filepath.Join(privateDir, "key.pending.pem")
	certPath := filepath.Join(privateDir, "cert.pending.pem")
	if _, err := os.Stat(keyPath); os.IsNotExist(err) {
		if err := generateSelfSignedECDSAP384(keyPath, certPath, now); err != nil {
			return nil, err
		}
	}
	return loadIdentityFiles(keyPath, certPath)
}

// CommitPendingIdentity atomically promotes key.pending.pem & cert.pending.pem
// to active key.pem & cert.pem after the server acknowledges POST /v2/rotate.
func CommitPendingIdentity(privateDir string) (*AgentIdentity, error) {
	pendingKey := filepath.Join(privateDir, "key.pending.pem")
	pendingCert := filepath.Join(privateDir, "cert.pending.pem")
	activeKey := filepath.Join(privateDir, "key.pem")
	activeCert := filepath.Join(privateDir, "cert.pem")
	if err := os.Rename(pendingKey, activeKey); err != nil {
		return nil, fmt.Errorf("commit rotated key: %w", err)
	}
	if err := os.Rename(pendingCert, activeCert); err != nil {
		return nil, fmt.Errorf("commit rotated cert: %w", err)
	}
	return loadIdentityFiles(activeKey, activeCert)
}

// NeedsRotation reports whether id should be rotated based on rotateEvery or
// approaching certificate expiry (within 30 days of NotAfter).
func NeedsRotation(id *AgentIdentity, rotateEvery time.Duration, now time.Time) bool {
	if id == nil || id.Cert.Leaf == nil {
		return false
	}
	if rotateEvery > 0 && now.Sub(id.Cert.Leaf.NotBefore) >= rotateEvery {
		return true
	}
	if now.Add(30 * 24 * time.Hour).After(id.Cert.Leaf.NotAfter) {
		return true
	}
	return false
}

func generateSelfSignedECDSAP384(keyPath, certPath string, now time.Time) error {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ecdsa p-384 key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fmt.Errorf("generate serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "secmon-reporter"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(DefaultCertLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return fmt.Errorf("create self-signed cert: %w", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	if err := atomicWriteFile(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	return atomicWriteFile(certPath, certPEM, 0o600)
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// nextSeq increments and persists the per-subject monotonic sequence number
// inside privateDir (outside SECMON_STATE_DIR, §5.1, §6.4).
func nextSeq(privateDir, subjectKey string) (uint64, error) {
	if err := os.MkdirAll(privateDir, 0o700); err != nil {
		return 0, err
	}
	p := filepath.Join(privateDir, "seq-"+subjectDirName(subjectKey))
	var n uint64
	if b, err := os.ReadFile(p); err == nil {
		n, _ = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	n++
	if err := atomicWriteFile(p, []byte(strconv.FormatUint(n, 10)+"\n"), 0o600); err != nil {
		return 0, err
	}
	return n, nil
}

// AckedListCache tracks list SHA-256 hashes acknowledged by the server for
// this reporter so snapshots can omit already-known lists (§6.3).
type AckedListCache struct {
	path   string
	hashes map[string]bool
}

func LoadAckedListCache(privateDir string) *AckedListCache {
	c := &AckedListCache{
		path:   filepath.Join(privateDir, "acked-lists.json"),
		hashes: make(map[string]bool),
	}
	if b, err := os.ReadFile(c.path); err == nil {
		var list []string
		if json.Unmarshal(b, &list) == nil {
			for _, h := range list {
				c.hashes[h] = true
			}
		}
	}
	return c
}

func (c *AckedListCache) Has(h string) bool { return c.hashes[h] }

func (c *AckedListCache) MarkAcked(hashes []string) error {
	for _, h := range hashes {
		c.hashes[h] = true
	}
	return c.save()
}

func (c *AckedListCache) Forget(hashes []string) error {
	for _, h := range hashes {
		delete(c.hashes, h)
	}
	return c.save()
}

func (c *AckedListCache) save() error {
	list := make([]string, 0, len(c.hashes))
	for h := range c.hashes {
		list = append(list, h)
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return err
	}
	return atomicWriteFile(c.path, b, 0o600)
}

func subjectDirName(subject string) string {
	if subject == "self" {
		return "self"
	}
	sum := sha256.Sum256([]byte(subject))
	return "sub-" + hex.EncodeToString(sum[:8])
}
