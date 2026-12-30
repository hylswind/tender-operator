// Package login checks the two ways a desktop app proves who it is or what
// it may read: the seller login headers and the read token of a request.
package login

import (
	"crypto/mldsa"
	"crypto/subtle"
	"errors"

	"github.com/hylswind/tender-enclave/pkg/protocol"
)

// Request headers.
const (
	HeaderCertificate = "Tender-Certificate"
	HeaderSignature   = "Tender-Signature"
	HeaderReadToken   = "Tender-Read-Token"
)

// signatureContext separates login signatures from every other use of the user
// signing key.
const signatureContext = "tender/v1/login"

const readTokenSize = 32

// Message is what a seller signs for one HTTP request: the method, the target and
// the base64url SHA-256 hash of the body, separated by spaces. The body is empty
// for a GET.
func Message(method, target string, body []byte) []byte {
	return []byte(method + " " + target + " " + protocol.Bytes(protocol.Hash(body)).String())
}

// VerifySeller checks the two seller login header values and returns the seller
// certificate. target is the path and query exactly as on the HTTP request line,
// which is http.Request.RequestURI.
func VerifySeller(enclave *mldsa.PublicKey, certificate, signature, method, target string, body []byte) (*protocol.Certificate, error) {
	raw, err := protocol.DecodeBytes(certificate)
	if err != nil {
		return nil, err
	}
	cert, err := protocol.VerifyCertificate(enclave, raw)
	if err != nil {
		return nil, err
	}
	if cert.Role != protocol.RoleSeller {
		return nil, errors.New("not a seller certificate")
	}
	sig, err := protocol.DecodeBytes(signature)
	if err != nil {
		return nil, err
	}
	key, err := protocol.ParseSigningPublicKey(cert.SigningPublicKey)
	if err != nil {
		return nil, err
	}
	err = mldsa.Verify(key, Message(method, target, body), sig, &mldsa.Options{Context: signatureContext})
	if err != nil {
		return nil, err
	}
	return cert, nil
}

// CheckReadToken reports whether the read token header value belongs to hash.
func CheckReadToken(token string, hash []byte) bool {
	raw, err := protocol.DecodeBytes(token)
	return err == nil && len(raw) == readTokenSize &&
		subtle.ConstantTimeCompare(protocol.Hash(raw), hash) == 1
}
