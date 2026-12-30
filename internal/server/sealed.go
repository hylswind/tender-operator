package server

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/hylswind/tender-enclave/pkg/protocol"
	"github.com/hylswind/tender-operator/internal/enclave"
	"github.com/hylswind/tender-operator/internal/store"
)

// maxSealedBody is well above the largest valid call, a request or tender with
// 10000 characters that are all escaped in JSON.
const maxSealedBody = 1 << 20

const sha256Size = 32

// sealedCall is the body of POST /v1/sealed. Everything but Sealed is an outer
// field.
type sealedCall struct {
	Op            string         `json:"op"`
	RequestID     *string        `json:"request_id"`
	TenderIDs     []string       `json:"tender_ids"`
	ReadTokenHash protocol.Bytes `json:"read_token_hash"`
	Sealed        protocol.Bytes `json:"sealed"`
}

// outer checks that the call has exactly the outer fields of its operation and
// returns those that go to the enclave service. The seller email of a tender is
// not among them, because it comes from the seller login.
func (c *sealedCall) outer() (protocol.Outer, error) {
	none := protocol.Outer{}
	if len(c.Sealed) == 0 {
		return none, errors.New("missing sealed")
	}
	submit, award := c.Op == protocol.OpSubmitTender, c.Op == protocol.OpAward
	if (c.RequestID != nil) != (submit || award) || (c.TenderIDs != nil) != award ||
		(c.ReadTokenHash != nil) != (c.Op == protocol.OpCreateRequest) {
		return none, errors.New("wrong outer fields")
	}
	switch c.Op {
	case protocol.OpRegister:
		return none, nil
	case protocol.OpCreateRequest:
		if len(c.ReadTokenHash) != sha256Size {
			return none, errors.New("invalid read_token_hash")
		}
		return none, nil
	case protocol.OpSubmitTender:
		return protocol.Outer{RequestID: *c.RequestID}, protocol.ValidateID(*c.RequestID)
	case protocol.OpAward:
		p := protocol.AwardParams{RequestID: *c.RequestID, TenderIDs: c.TenderIDs}
		return protocol.Outer{RequestID: p.RequestID, TenderIDs: p.TenderIDs}, p.Validate()
	}
	return none, errors.New("unknown op")
}

// sealed forwards a sealed call to the enclave service with the records it needs,
// and stores the records that come back before it answers.
func (s *Server) sealed(w http.ResponseWriter, r *http.Request) (any, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSealedBody))
	if err != nil {
		return nil, errBadRequest
	}
	var call sealedCall
	if err := json.Unmarshal(body, &call, json.RejectUnknownMembers(true)); err != nil {
		return nil, errBadRequest
	}
	outer, err := call.outer()
	if err != nil {
		return nil, errBadRequest
	}

	ctx := r.Context()
	records := []protocol.Record{}
	switch call.Op {
	case protocol.OpSubmitTender:
		// Checked before the lookup, so that a seller can only make the service look
		// for their own tender.
		seller, loginErr := s.verifySeller(r, body)
		if loginErr != nil {
			return nil, loginErr
		}
		outer.SellerEmail = seller.Email
		records, err = s.Store.ForTender(ctx, outer.RequestID, outer.SellerEmail, s.expiredAfter())
	case protocol.OpAward:
		records, err = s.Store.ForAward(ctx, outer.RequestID, outer.TenderIDs, s.expiredAfter())
	}
	if err != nil {
		return nil, err
	}

	reply, err := s.Enclave.Invoke(ctx, protocol.InvokeRequest{Op: call.Op, Outer: outer, Sealed: call.Sealed, Records: records})
	if errors.Is(err, enclave.ErrBadSealedCall) {
		return nil, errBadSealedCall
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnavailable, err)
	}
	// No writes means a register call or a sealed error.
	if len(reply.Writes) > 0 {
		if err := s.save(ctx, &call, outer, reply.Writes); err != nil {
			return nil, err
		}
	}
	return struct {
		SealedResponse protocol.Bytes `json:"sealed_response"`
	}{reply.SealedResponse}, nil
}

// save stores the records that a call wrote, all or none. The checks catch an
// enclave service whose keys or protocol version do not match this service.
func (s *Server) save(ctx context.Context, call *sealedCall, outer protocol.Outer, writes []protocol.Record) error {
	invalid := func(err error) error { return fmt.Errorf("%w: invalid writes: %w", errUnavailable, err) }
	want := 1
	if call.Op == protocol.OpAward {
		want = len(outer.TenderIDs)
	}
	if call.Op == protocol.OpRegister || len(writes) != want {
		return invalid(fmt.Errorf("%d records for %s", len(writes), call.Op))
	}

	switch call.Op {
	case protocol.OpCreateRequest:
		p, err := protocol.VerifyRequest(s.EnclaveKey, &writes[0])
		if err != nil {
			return invalid(err)
		}
		if writes[0].SealedOwner == nil {
			return invalid(errors.New("missing sealed part"))
		}
		return s.Store.SaveRequest(ctx, &writes[0], p, call.ReadTokenHash)
	case protocol.OpSubmitTender:
		p, err := protocol.VerifyTender(s.EnclaveKey, &writes[0])
		if err != nil {
			return invalid(err)
		}
		if writes[0].SealedForBuyer == nil || writes[0].SealedForSeller == nil {
			return invalid(errors.New("missing sealed part"))
		}
		if p.RequestID != outer.RequestID || p.SellerEmail != outer.SellerEmail {
			return invalid(errors.New("tender differs from the outer header"))
		}
		return s.Store.SaveTender(ctx, &writes[0], p)
	default: // award
		awards := make([]store.Award, len(writes))
		for i := range writes {
			p, err := protocol.VerifyAward(s.EnclaveKey, &writes[i])
			if err != nil {
				return invalid(err)
			}
			if writes[i].SealedContact == nil {
				return invalid(errors.New("missing sealed part"))
			}
			if p.RequestID != outer.RequestID || p.TenderID != outer.TenderIDs[i] {
				return invalid(errors.New("award differs from the outer header"))
			}
			awards[i] = store.Award{Record: &writes[i], Public: p}
		}
		return s.Store.SaveAwards(ctx, awards)
	}
}
