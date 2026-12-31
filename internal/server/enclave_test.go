package server_test

import (
	"crypto/hpke"
	"crypto/mldsa"
	"encoding/json/v2"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/hylswind/tender-enclave/pkg/protocol"
)

// fakeEnclave is a stand-in for the enclave service, written from PROTOCOL.md.
// It takes the email of a register call from the authorization code field unchecked.
type fakeEnclave struct {
	kem        hpke.PrivateKey
	sign       *mldsa.PrivateKey
	storageKey []byte
	now        func() time.Time

	mu    sync.Mutex
	calls []protocol.InvokeRequest
	// alter, when set, changes a reply before it is sent.
	alter func(*protocol.InvokeReply)
}

func newFakeEnclave(t *testing.T, now func() time.Time) *fakeEnclave {
	kem, err := hpke.MLKEM768().GenerateKey()
	check(t, err)
	return &fakeEnclave{kem: kem, sign: newSigningKey(t), storageKey: random(32), now: now}
}

func (e *fakeEnclave) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	fail := func(code string) {
		w.WriteHeader(http.StatusBadRequest)
		json.MarshalWrite(w, protocol.ErrorReply{Error: code})
	}
	var in protocol.InvokeRequest
	if r.Method != http.MethodPost || r.URL.Path != "/invoke" ||
		json.UnmarshalRead(r.Body, &in, json.RejectUnknownMembers(true)) != nil || in.Records == nil {
		fail(protocol.ErrBadRequest)
		return
	}
	e.mu.Lock()
	e.calls = append(e.calls, in)
	alter := e.alter
	e.mu.Unlock()
	session, err := protocol.OpenCall(e.kem, in.Sealed)
	if err != nil {
		fail(protocol.ErrBadSealedCall)
		return
	}
	out := protocol.InvokeReply{Writes: []protocol.Record{}}
	result, writes, err := e.call(session, &in)
	if err != nil {
		code := protocol.ErrInternal
		if c, ok := errors.AsType[*protocol.CallError](err); ok {
			code = c.Code
		}
		out.SealedResponse, _ = session.SealError(code)
	} else {
		out.SealedResponse, _ = session.SealResult(result)
		out.Writes = append(out.Writes, writes...)
	}
	if alter != nil {
		alter(&out)
	}
	json.MarshalWrite(w, out)
}

func reject(code string) error { return &protocol.CallError{Code: code, Err: errors.New("rejected")} }

func (e *fakeEnclave) call(session *protocol.Session, in *protocol.InvokeRequest) (any, []protocol.Record, error) {
	call, cert, err := session.Verify(e.sign.PublicKey())
	if err != nil {
		return nil, nil, err
	}
	if call.Op != in.Op {
		return nil, nil, reject(protocol.ErrOuterMismatch)
	}
	now := e.now().Unix()
	switch call.Op {
	case protocol.OpRegister:
		var p protocol.RegisterParams
		if err := protocol.DecodeParams(call, &p); err != nil {
			return nil, nil, err
		}
		b, err := protocol.IssueCertificate(e.sign, protocol.Certificate{
			Role: *p.Role, IssuedAt: now, Email: p.Code, KEMPublicKey: p.KEMPublicKey, SigningPublicKey: p.SigningPublicKey,
		})
		return protocol.RegisterResult{Certificate: b}, nil, err

	case protocol.OpCreateRequest:
		var p protocol.CreateRequestParams
		if err := protocol.DecodeParams(call, &p); err != nil {
			return nil, nil, err
		}
		if p.ExpiresAt <= now {
			return nil, nil, reject(protocol.ErrExpiryOutOfRange)
		}
		r, err := protocol.NewRequestRecord(e.sign, e.storageKey, protocol.RequestPublic{
			RequestID: p.RequestID, Title: p.Title, Description: p.Description, Tags: p.Tags, CreatedAt: now, ExpiresAt: p.ExpiresAt,
		}, protocol.Owner{Email: cert.Email, KEMPublicKey: cert.KEMPublicKey, SigningPublicKey: cert.SigningPublicKey})
		if err != nil {
			return nil, nil, err
		}
		return protocol.CreateRequestResult{Request: protocol.Record{PublicBytes: r.PublicBytes, EnclaveSig: r.EnclaveSig}},
			[]protocol.Record{*r}, nil

	case protocol.OpSubmitTender:
		var p protocol.SubmitTenderParams
		if err := protocol.DecodeParams(call, &p); err != nil {
			return nil, nil, err
		}
		req, owner, tenders, err := e.records(in, p.RequestID)
		switch {
		case err != nil:
			return nil, nil, err
		case in.Outer.RequestID != p.RequestID || in.Outer.SellerEmail != cert.Email:
			return nil, nil, reject(protocol.ErrOuterMismatch)
		case now >= req.ExpiresAt:
			return nil, nil, reject(protocol.ErrRequestExpired)
		case len(tenders) > 0:
			return nil, nil, reject(protocol.ErrAlreadyTendered)
		}
		r, err := protocol.NewTenderRecord(e.sign, owner.KEMPublicKey, cert.KEMPublicKey, now, protocol.TenderContent{
			TenderID: newID(), RequestID: p.RequestID, SellerEmail: cert.Email, Price: p.Price, Currency: p.Currency, Message: p.Message,
		})
		if err != nil {
			return nil, nil, err
		}
		return protocol.SubmitTenderResult{Tender: protocol.Record{
			PublicBytes: r.PublicBytes, EnclaveSig: r.EnclaveSig, SealedForSeller: r.SealedForSeller,
		}}, []protocol.Record{*r}, nil

	case protocol.OpAward:
		var p protocol.AwardParams
		if err := protocol.DecodeParams(call, &p); err != nil {
			return nil, nil, err
		}
		_, owner, tenders, err := e.records(in, p.RequestID)
		switch {
		case err != nil:
			return nil, nil, err
		case in.Outer.RequestID != p.RequestID || !slices.Equal(in.Outer.TenderIDs, p.TenderIDs):
			return nil, nil, reject(protocol.ErrOuterMismatch)
		case !slices.Equal(owner.SigningPublicKey, cert.SigningPublicKey):
			return nil, nil, reject(protocol.ErrNotOwner)
		}
		var writes []protocol.Record
		var result protocol.AwardResult
		for _, id := range p.TenderIDs {
			tender := tenders[id]
			if tender == nil || tender.RequestID != p.RequestID {
				return nil, nil, reject(protocol.ErrTenderMismatch)
			}
			r, err := protocol.NewAwardRecord(e.sign, tender, cert.Email, now)
			if err != nil {
				return nil, nil, err
			}
			writes, result.Awards = append(writes, *r), append(result.Awards, r.PublicBytes)
		}
		return result, writes, nil
	}
	return nil, nil, reject(protocol.ErrBadCall)
}

func (e *fakeEnclave) records(in *protocol.InvokeRequest, requestID string) (*protocol.RequestPublic, *protocol.Owner, map[string]*protocol.TenderPublic, error) {
	bad := reject(protocol.ErrBadRecord)
	if len(in.Records) == 0 || in.Records[0].SealedOwner == nil {
		return nil, nil, nil, bad
	}
	req, err := protocol.VerifyRequest(e.sign.PublicKey(), &in.Records[0])
	if err != nil || req.RequestID != requestID {
		return nil, nil, nil, bad
	}
	owner, err := protocol.OpenOwner(e.storageKey, req, in.Records[0].SealedOwner)
	if err != nil {
		return nil, nil, nil, bad
	}
	tenders := map[string]*protocol.TenderPublic{}
	for _, r := range in.Records[1:] {
		p, err := protocol.VerifyTender(e.sign.PublicKey(), &r)
		if err != nil || r.SealedForBuyer == nil || r.SealedForSeller == nil {
			return nil, nil, nil, bad
		}
		tenders[p.TenderID] = p
	}
	return req, owner, tenders, nil
}
