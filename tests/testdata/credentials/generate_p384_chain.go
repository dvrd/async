// generate_p384_chain.go <directory> writes a chain shaped like Let's
// Encrypt's ECDSA chains: a P-384 root signs a P-384 intermediate and the
// intermediate signs the leaf, both with ecdsa-with-SHA384. The leaf's key is
// the public P-256 scalar 1 of p256.pem. The root and intermediate keys are
// fresh and discarded.
//
//	p384-chain.pem       leaf, intermediate
//	p384-chain-root.pem  root
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

func main() {
	notBefore := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)
	key := func() *ecdsa.PrivateKey {
		k, e := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if e != nil {
			panic(e)
		}
		return k
	}
	sign := func(t, parent *x509.Certificate, public any, signer *ecdsa.PrivateKey) []byte {
		t.SignatureAlgorithm = x509.ECDSAWithSHA384
		der, e := x509.CreateCertificate(rand.Reader, t, parent, public, signer)
		if e != nil {
			panic(e)
		}
		return der
	}
	ca := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: name},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
	}

	rootKey, intermediateKey := key(), key()
	rootTemplate := ca(384, "synthetic P-384 root")
	rootDER := sign(rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	root, e := x509.ParseCertificate(rootDER)
	if e != nil {
		panic(e)
	}
	intermediateTemplate := ca(385, "synthetic P-384 intermediate")
	intermediateTemplate.MaxPathLenZero = true
	intermediateDER := sign(intermediateTemplate, root, &intermediateKey.PublicKey, rootKey)
	intermediate, e := x509.ParseCertificate(intermediateDER)
	if e != nil {
		panic(e)
	}

	c := elliptic.P256()
	x, y := c.ScalarBaseMult(big.NewInt(1).Bytes())
	leafPublic := &ecdsa.PublicKey{Curve: c, X: x, Y: y}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(386),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost", "synthetic.invalid"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER := sign(leafTemplate, intermediate, leafPublic, intermediateKey)

	write := func(name string, ders ...[]byte) {
		var out []byte
		for _, der := range ders {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		}
		if e := os.WriteFile(filepath.Join(os.Args[1], name), out, 0644); e != nil {
			panic(e)
		}
	}
	write("p384-chain.pem", leafDER, intermediateDER)
	write("p384-chain-root.pem", rootDER)
}
