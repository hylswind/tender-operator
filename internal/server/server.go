// Package server is the HTTP API for the desktop apps.
package server

import (
	"crypto/mldsa"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/hylswind/tender-enclave/pkg/protocol"
	"github.com/hylswind/tender-operator/internal/enclave"
	"github.com/hylswind/tender-operator/internal/login"
	"github.com/hylswind/tender-operator/internal/store"
)

// apiError is a plain error of the API.
type apiError struct {
	status int
	code   string
}

func (e *apiError) Error() string { return e.code }

var (
	errBadRequest    = &apiError{http.StatusBadRequest, "bad_request"}
	errBadSealedCall = &apiError{http.StatusBadRequest, "bad_sealed_call"}
	errUnauthorized  = &apiError{http.StatusUnauthorized, "unauthorized"}
	errNotFound      = &apiError{http.StatusNotFound, "not_found"}
	errConflict      = &apiError{http.StatusConflict, "conflict"}
	errInternal      = &apiError{http.StatusInternalServerError, "internal"}
	errUnavailable   = &apiError{http.StatusBadGateway, "unavailable"}
)

type Server struct {
	Store      *store.Store
	Enclave    *enclave.Client
	EnclaveKey *mldsa.PublicKey // Verifies certificates and records.
	Retention  time.Duration    // How long a request is served after it expires.
	PageSize   int
	Now        func() time.Time
	Log        *slog.Logger
}

// Handler returns the routes of the API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /v1/sealed", s.handle(s.sealed))
	mux.Handle("GET /v1/requests", s.handle(s.seller(s.searchRequests)))
	mux.Handle("GET /v1/requests/{request_id}", s.handle(s.seller(s.request)))
	mux.Handle("GET /v1/my/tenders", s.handle(s.seller(s.sellerTenders)))
	mux.Handle("GET /v1/requests/{request_id}/tenders", s.handle(s.buyerTenders))
	mux.Handle("/", s.handle(func(http.ResponseWriter, *http.Request) (any, error) { return nil, errNotFound }))
	return mux
}

// handler returns the success body.
type handler func(w http.ResponseWriter, r *http.Request) (any, error)

// handle writes the JSON answer and one log line per call. The line has no
// header, query or body, so it holds no read token and no search text.
func (s *Server) handle(h handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		body, err := h(w, r)
		status, attrs := http.StatusOK, []any{}
		if err != nil {
			e := toAPIError(err)
			if e == errInternal || e == errUnavailable {
				attrs = append(attrs, "error", err)
			}
			status, body = e.status, protocol.ErrorReply{Error: e.code}
		}
		b, err := json.Marshal(body)
		if err != nil {
			s.Log.Error("encode answer", "error", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		w.Write(b)
		s.Log.Info("call", append([]any{"method", r.Method, "path", r.URL.Path, "status", status,
			"duration", time.Since(start)}, attrs...)...)
	})
}

// toAPIError maps an error to the answer the caller gets. An error may wrap an
// *apiError to add a cause for the log.
func toAPIError(err error) *apiError {
	if e, ok := errors.AsType[*apiError](err); ok {
		return e
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		return errNotFound
	case errors.Is(err, store.ErrConflict):
		return errConflict
	}
	return errInternal
}

type sellerHandler func(r *http.Request, seller *protocol.Certificate) (any, error)

// seller admits only GET calls with a valid seller login.
func (s *Server) seller(h sellerHandler) handler {
	return func(_ http.ResponseWriter, r *http.Request) (any, error) {
		cert, err := s.verifySeller(r, nil)
		if err != nil {
			return nil, err
		}
		return h(r, cert)
	}
}

// verifySeller checks the seller login of a call with the given body.
func (s *Server) verifySeller(r *http.Request, body []byte) (*protocol.Certificate, error) {
	cert, err := login.VerifySeller(s.EnclaveKey, r.Header.Get(login.HeaderCertificate),
		r.Header.Get(login.HeaderSignature), r.Method, r.RequestURI, body)
	if err != nil {
		return nil, errUnauthorized
	}
	return cert, nil
}

// expiredAfter returns the expires_at up to which requests are past their
// retention end.
func (s *Server) expiredAfter() int64 { return s.Now().Add(-s.Retention).Unix() }
