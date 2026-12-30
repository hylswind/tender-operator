// Package enclave calls the enclave service.
package enclave

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/hylswind/tender-enclave/pkg/protocol"
)

// maxReply is well above the largest reply, an award of 100 tenders.
const maxReply = 8 << 20

// ErrBadSealedCall means that the enclave service could not open the sealed call.
var ErrBadSealedCall = errors.New("the enclave service cannot open the sealed call")

// PublicKeys is the content of the file that the enclave service writes.
type PublicKeys struct {
	KEM     protocol.Bytes `json:"kem_public_key"`
	Signing protocol.Bytes `json:"signing_public_key"`
}

// ReadPublicKeys reads the public key file of the enclave service.
func ReadPublicKeys(path string) (*PublicKeys, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var k PublicKeys
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &k, nil
}

type Client struct {
	url  string
	http *http.Client
}

// NewClient returns a client for the enclave service at the base URL.
func NewClient(base string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%q is not an http or https URL", base)
	}
	return &Client{url: u.JoinPath("invoke").String(), http: &http.Client{Timeout: timeout}}, nil
}

// Invoke sends one sealed call with the records it needs.
func (c *Client) Invoke(ctx context.Context, call protocol.InvokeRequest) (*protocol.InvokeReply, error) {
	body, err := json.Marshal(call)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxReply))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		var e protocol.ErrorReply
		if res.StatusCode == http.StatusBadRequest && json.Unmarshal(b, &e) == nil && e.Error == protocol.ErrBadSealedCall {
			return nil, ErrBadSealedCall
		}
		return nil, fmt.Errorf("enclave service answered %s", res.Status)
	}
	var reply protocol.InvokeReply
	if err := json.Unmarshal(b, &reply); err != nil {
		return nil, fmt.Errorf("enclave service reply: %w", err)
	}
	if len(reply.SealedResponse) == 0 {
		return nil, errors.New("enclave service reply has no sealed_response")
	}
	return &reply, nil
}
