package login

import (
	"encoding/json/v2"
	"os"
	"testing"

	"github.com/hylswind/tender-enclave/pkg/protocol"
)

func TestVerifySellerVector(t *testing.T) {
	b, err := os.ReadFile("testdata/login.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		EnclaveSigningPublicKey protocol.Bytes `json:"enclave_signing_public_key"`
		Certificate             string         `json:"certificate"`
		Email                   string         `json:"email"`
		Method                  string         `json:"method"`
		Target                  string         `json:"target"`
		Signature               string         `json:"signature"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	key, err := protocol.ParseSigningPublicKey(v.EnclaveSigningPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := VerifySeller(key, v.Certificate, v.Signature, v.Method, v.Target)
	if err != nil || cert.Email != v.Email {
		t.Fatalf("got %v, %v", cert, err)
	}
	if _, err := VerifySeller(key, v.Certificate, v.Signature, v.Method, v.Target+"&"); err == nil {
		t.Error("accepted another target")
	}
}
