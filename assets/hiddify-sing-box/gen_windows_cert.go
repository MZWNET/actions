package main

import (
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"time"
)

const rsaExponent = 65537

type deterministicRSASigner struct {
	priv *rsa.PrivateKey
}

func (s deterministicRSASigner) Public() crypto.PublicKey {
	return &s.priv.PublicKey
}

func (s deterministicRSASigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	// Passing a nil reader disables random blinding so certificate bytes stay reproducible
	return rsa.SignPKCS1v15(nil, s.priv, opts.HashFunc(), digest)
}

func deriveBytes(seed [32]byte, label string, counter uint64, size int) []byte {
	out := make([]byte, 0, size)
	var counterBytes [8]byte
	binary.BigEndian.PutUint64(counterBytes[:], counter)
	for block := byte(0); len(out) < size; block++ {
		mac := hmac.New(sha256.New, seed[:])
		mac.Write([]byte(label))
		mac.Write(counterBytes[:])
		mac.Write([]byte{block})
		out = append(out, mac.Sum(nil)...)
	}
	return out[:size]
}

func derivePrime1024(seed [32]byte, label string) *big.Int {
	exp := big.NewInt(rsaExponent)
	one := big.NewInt(1)
	rem := new(big.Int)
	minusOne := new(big.Int)
	for counter := uint64(0); ; counter++ {
		buf := deriveBytes(seed, label, counter, 128)
		// Setting top two bits ensures p*q always yields a 2048-bit modulus
		buf[0] |= 0xC0
		buf[127] |= 0x01
		candidate := new(big.Int).SetBytes(buf)
		minusOne.Sub(candidate, one)
		if rem.Mod(minusOne, exp).Sign() == 0 {
			continue
		}
		if candidate.ProbablyPrime(32) {
			return candidate
		}
	}
}

func main() {
	certPath := flag.String("cert", "", "output PEM certificate path")
	keyPath := flag.String("key", "", "output PKCS#8 PEM private key path")
	flag.Parse()
	if *certPath == "" || *keyPath == "" {
		fmt.Fprintln(os.Stderr, "both -cert and -key are required")
		os.Exit(1)
	}
	seedEnv := os.Getenv("SIGNING_SEED")
	if seedEnv == "" {
		fmt.Fprintln(os.Stderr, "SIGNING_SEED environment variable is empty")
		os.Exit(1)
	}

	seed := sha256.Sum256([]byte("mzwnet-sfw-authenticode-rsa2048-v1:" + seedEnv))
	p := derivePrime1024(seed, "p")
	q := derivePrime1024(seed, "q")
	if p.Cmp(q) == 0 {
		q = derivePrime1024(seed, "q-alt")
	}
	if p.Cmp(q) < 0 {
		p, q = q, p
	}

	one := big.NewInt(1)
	n := new(big.Int).Mul(p, q)
	phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	d := new(big.Int).ModInverse(big.NewInt(rsaExponent), phi)
	if d == nil {
		fmt.Fprintln(os.Stderr, "failed to invert RSA public exponent")
		os.Exit(1)
	}

	priv := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: n, E: rsaExponent},
		D:         d,
		Primes:    []*big.Int{p, q},
	}
	priv.Precompute()
	if err := priv.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "invalid RSA key: %v\n", err)
		os.Exit(1)
	}

	serialBytes := deriveBytes(seed, "serial", 0, 16)
	serialBytes[0] = (serialBytes[0] & 0x7f) | 0x01
	subjectKeyHash := sha256.Sum256(x509.MarshalPKCS1PublicKey(&priv.PublicKey))

	template := x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serialBytes),
		Subject: pkix.Name{
			CommonName:   "MZWNET sing-box for Windows",
			Organization: []string{"MZWNET"},
		},
		NotBefore:             time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2055, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          subjectKeyHash[:20],
		SignatureAlgorithm:    x509.SHA256WithRSA,
	}

	certDER, err := x509.CreateCertificate(nil, &template, &template, &priv.PublicKey, deterministicRSASigner{priv: priv})
	if err != nil {
		fmt.Fprintf(os.Stderr, "create certificate: %v\n", err)
		os.Exit(1)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal private key: %v\n", err)
		os.Exit(1)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(*certPath, certPEM, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write certificate: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*keyPath, keyPEM, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write private key: %v\n", err)
		os.Exit(1)
	}
}
