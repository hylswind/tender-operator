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
		Calls                   []struct {
			Method    string `json:"method"`
			Target    string `json:"target"`
			Body      string `json:"body"`
			Signature string `json:"signature"`
		} `json:"calls"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	key, err := protocol.ParseSigningPublicKey(v.EnclaveSigningPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Calls) != 2 {
		t.Fatalf("%d calls, want a GET and a POST", len(v.Calls))
	}
	for _, c := range v.Calls {
		cert, err := VerifySeller(key, v.Certificate, c.Signature, c.Method, c.Target, []byte(c.Body))
		if err != nil || cert.Email != v.Email {
			t.Fatalf("%s: got %v, %v", c.Method, cert, err)
		}
		if _, err := VerifySeller(key, v.Certificate, c.Signature, c.Method, c.Target+"&", []byte(c.Body)); err == nil {
			t.Errorf("%s: accepted another target", c.Method)
		}
		if _, err := VerifySeller(key, v.Certificate, c.Signature, c.Method, c.Target, []byte(c.Body+" ")); err == nil {
			t.Errorf("%s: accepted another body", c.Method)
		}
	}
}
