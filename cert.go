package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/http01"
	"github.com/go-acme/lego/v4/challenge/tlsalpn01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/registration"
)

func writeCert(certPEM, keyPEM []byte) error {
	os.MkdirAll(certDir, 0700)
	if err := writeFileSync(filepath.Join(certDir, "key.pem"), keyPEM, 0600); err != nil {
		return err
	}
	return writeFileSync(filepath.Join(certDir, "cert.pem"), certPEM, 0644)
}

// makeSelfSigned writes a 10-year self-signed cert for name (IP or domain).
func makeSelfSigned(name string) error {
	if name == "" {
		name = "localhost"
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(name); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	return writeCert(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}),
	)
}

type acmeUser struct {
	Email string                 `json:"email"`
	Reg   *registration.Resource `json:"reg"`
	key   crypto.PrivateKey
}

func (u *acmeUser) GetEmail() string                        { return u.Email }
func (u *acmeUser) GetRegistration() *registration.Resource { return u.Reg }
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

func loadAcmeUser(email string) (*acmeUser, error) {
	dir := filepath.Join(baseDir, "acme")
	os.MkdirAll(dir, 0700)
	u := &acmeUser{Email: email}
	kp := filepath.Join(dir, "account.key")
	if b, err := os.ReadFile(kp); err == nil {
		if k, err := certcrypto.ParsePEMPrivateKey(b); err == nil {
			u.key = k
		}
	}
	if u.key == nil {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		u.key = k
		writeFileSync(kp, certcrypto.PEMEncode(k), 0600)
		os.Remove(filepath.Join(dir, "account.json"))
	}
	if b, err := os.ReadFile(filepath.Join(dir, "account.json")); err == nil {
		var saved acmeUser
		if json.Unmarshal(b, &saved) == nil && saved.Email == email {
			u.Reg = saved.Reg
		}
	}
	return u, nil
}

// obtainCert requests a certificate from Let's Encrypt. IP addresses use the
// short-lived (about 6 days) profile, which is the only one LE offers for IPs.
func obtainCert(c CertConf) (time.Time, error) {
	if c.Identifier == "" {
		return time.Time{}, errors.New("没有可申请证书的域名或 IP")
	}
	isIP := net.ParseIP(c.Identifier) != nil
	u, err := loadAcmeUser(c.Email)
	if err != nil {
		return time.Time{}, err
	}
	cfg := lego.NewConfig(u)
	cfg.Certificate.KeyType = certcrypto.EC256
	cl, err := lego.NewClient(cfg)
	if err != nil {
		return time.Time{}, err
	}
	switch {
	case c.Challenge == "cf" && !isIP:
		cc := cloudflare.NewDefaultConfig()
		cc.AuthToken = c.CFToken
		p, err := cloudflare.NewDNSProviderConfig(cc)
		if err != nil {
			return time.Time{}, err
		}
		err = cl.Challenge.SetDNS01Provider(p)
		if err != nil {
			return time.Time{}, err
		}
	case c.Challenge == "tls":
		if err := cl.Challenge.SetTLSALPN01Provider(tlsalpn01.NewProviderServer("", "443")); err != nil {
			return time.Time{}, err
		}
	default:
		if err := cl.Challenge.SetHTTP01Provider(http01.NewProviderServer("", "80")); err != nil {
			return time.Time{}, err
		}
	}
	if u.Reg == nil {
		reg, err := cl.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return time.Time{}, fmt.Errorf("ACME 注册失败: %w", err)
		}
		u.Reg = reg
		b, _ := json.Marshal(u)
		writeFileSync(filepath.Join(baseDir, "acme", "account.json"), b, 0600)
	}
	var res *certificate.Resource
	keyPEM := []byte(nil)
	if isIP {
		// Let's Encrypt rejects a CSR with an IP in the Common Name, which lego
		// would add, so build the CSR ourselves with the IP only in the SAN.
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, err := x509.CreateCertificateRequest(rand.Reader,
			&x509.CertificateRequest{IPAddresses: []net.IP{net.ParseIP(c.Identifier)}}, key)
		if err != nil {
			return time.Time{}, err
		}
		csr, _ := x509.ParseCertificateRequest(der)
		res, err = cl.Certificate.ObtainForCSR(certificate.ObtainForCSRRequest{CSR: csr, Bundle: true, Profile: "shortlived"})
		if err != nil {
			return time.Time{}, err
		}
		keyPEM = certcrypto.PEMEncode(key)
	} else {
		res, err = cl.Certificate.Obtain(certificate.ObtainRequest{Domains: []string{c.Identifier}, Bundle: true})
		if err != nil {
			return time.Time{}, err
		}
		keyPEM = res.PrivateKey
	}
	if err := writeCert(res.Certificate, keyPEM); err != nil {
		return time.Time{}, err
	}
	certs, err := certcrypto.ParsePEMBundle(res.Certificate)
	if err != nil || len(certs) == 0 {
		return time.Time{}, errors.New("证书解析失败")
	}
	return certs[0].NotAfter, nil
}

// issueNow tries ACME and falls back to self-signed so TLS inbounds keep working.
// Caller must NOT hold stMu (it is slow); it updates st itself.
var (
	issueMu sync.Mutex
	serving bool // true inside `sbnode serve`; setup must not start sing-box itself
)

func issueNow() error {
	if !issueMu.TryLock() {
		return errors.New("已有证书申请在进行中")
	}
	defer issueMu.Unlock()
	stMu.Lock()
	c := st.Cert
	stMu.Unlock()
	if c.Mode != "acme" {
		return makeSelfSigned(c.Identifier)
	}
	na, err := obtainCert(c)
	stMu.Lock()
	defer stMu.Unlock()
	if st.Cert.Identifier != c.Identifier || st.Cert.Mode != "acme" {
		return errors.New("证书设置已变更，丢弃本次结果") // settings changed while we were waiting
	}
	st.Cert.LastTry = time.Now()
	if err != nil {
		st.Cert.LastError = err.Error()
		if !st.Cert.Issued {
			makeSelfSigned(c.Identifier)
		}
		saveState(st)
		return err
	}
	st.Cert.Issued, st.Cert.NotAfter, st.Cert.LastError = true, na, ""
	saveState(st)
	core.log("[sbnode] 证书已签发，有效期至 " + na.Format("2006-01-02 15:04"))
	if serving {
		core.Apply(st)
	}
	return nil
}

// certLoop renews ACME certs once a third of their lifetime is left.
func certLoop() {
	for {
		stMu.Lock()
		c := st.Cert
		stMu.Unlock()
		if c.Mode == "acme" && c.Issued && time.Now().After(c.NotAfter) {
			// expired: stop redirecting to HTTPS / exporting it as trusted until renewed
			stMu.Lock()
			st.Cert.Issued = false
			saveState(st)
			stMu.Unlock()
			c.Issued = false
		}
		if c.Mode == "acme" {
			due := !c.Issued
			if c.Issued {
				life := 90 * 24 * time.Hour
				if net.ParseIP(c.Identifier) != nil {
					life = 6 * 24 * time.Hour
				}
				due = time.Until(c.NotAfter) < life/3
			}
			// don't hammer the CA after a failure
			if due && time.Since(c.LastTry) > 3*time.Hour {
				if err := issueNow(); err != nil {
					core.log("[sbnode] 证书申请失败: " + err.Error())
				}
			}
		}
		time.Sleep(10 * time.Minute)
	}
}
