package server

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/hylswind/tender-enclave/pkg/protocol"
	"github.com/hylswind/tender-operator/internal/login"
	"github.com/hylswind/tender-operator/internal/store"
)

func (s *Server) searchRequests(r *http.Request, _ *protocol.Certificate) (any, error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, errBadRequest
	}
	text, tags := query.Get("q"), query["tags"]
	if !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
		return nil, errBadRequest
	}
	if slices.ContainsFunc(tags, func(t string) bool { return !slices.Contains(protocol.Tags, t) }) {
		return nil, errBadRequest
	}
	search := store.Search{Terms: strings.Fields(text), Tags: tags, Now: s.Now().Unix(), Limit: s.PageSize}
	if c := query.Get("cursor"); c != "" {
		if search.After, err = decodeCursor(c); err != nil {
			return nil, errBadRequest
		}
	}
	records, last, err := s.Store.SearchRequests(r.Context(), search)
	if err != nil {
		return nil, err
	}
	var next *string
	if last != nil {
		next = new(encodeCursor(last))
	}
	return struct {
		Requests   []protocol.Record `json:"requests"`
		NextCursor *string           `json:"next_cursor"`
	}{records, next}, nil
}

// A cursor is the creation time and ID of the last request on a page. Both are
// public, so it needs no protection.
func encodeCursor(p *store.Position) string {
	return strconv.FormatInt(p.CreatedAt, 10) + "." + p.RequestID
}

func decodeCursor(s string) (*store.Position, error) {
	created, id, _ := strings.Cut(s, ".")
	n, err := strconv.ParseInt(created, 10, 64)
	if err != nil {
		return nil, err
	}
	return &store.Position{CreatedAt: n, RequestID: id}, protocol.ValidateID(id)
}

func (s *Server) request(r *http.Request, _ *protocol.Certificate) (any, error) {
	id := r.PathValue("request_id")
	if protocol.ValidateID(id) != nil {
		return nil, errNotFound
	}
	record, err := s.Store.Request(r.Context(), id, s.expiredAfter())
	if err != nil {
		return nil, err
	}
	return struct {
		Request *protocol.Record `json:"request"`
	}{record}, nil
}

func (s *Server) sellerTenders(r *http.Request, seller *protocol.Certificate) (any, error) {
	tenders, err := s.Store.SellerTenders(r.Context(), seller.Email, s.expiredAfter())
	if err != nil {
		return nil, err
	}
	return struct {
		Tenders []store.SellerTender `json:"tenders"`
	}{tenders}, nil
}

// buyerTenders answers not_found for every failure, so that a caller without the
// read token learns nothing.
func (s *Server) buyerTenders(_ http.ResponseWriter, r *http.Request) (any, error) {
	id := r.PathValue("request_id")
	if protocol.ValidateID(id) != nil {
		return nil, errNotFound
	}
	return s.Store.BuyerTenders(r.Context(), id, s.expiredAfter(), func(hash []byte) bool {
		return login.CheckReadToken(r.Header.Get(login.HeaderReadToken), hash)
	})
}
