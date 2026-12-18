package hostpolicy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func FuzzParseCRL(f *testing.F) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err == nil {
		now := time.Now().UTC()
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "fuzz-ca"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		if derCert, cerr := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key); cerr == nil {
			if caCert, perr := x509.ParseCertificate(derCert); perr == nil {
				crlTmpl := &x509.RevocationList{
					Number:     big.NewInt(1),
					ThisUpdate: now.Add(-time.Minute),
					NextUpdate: now.Add(time.Hour),
				}
				if derCRL, rerr := x509.CreateRevocationList(rand.Reader, crlTmpl, caCert, key); rerr == nil {
					f.Add(derCRL)
					pemCRL := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: derCRL})
					f.Add(pemCRL)
				}
			}
		}
	}
	f.Add([]byte("-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n"))
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 256*1024 {
			return
		}
		lists, err := parseCRLBlocksPEMOrDER(raw)
		if err != nil {
			return
		}
		for _, rl := range lists {
			_ = checkCRLSupported(rl)
		}
	})
}
