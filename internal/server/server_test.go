package server_test

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hylswind/tender-enclave/pkg/protocol"
	"github.com/hylswind/tender-operator/internal/enclave"
	"github.com/hylswind/tender-operator/internal/login"
	"github.com/hylswind/tender-operator/internal/server"
	"github.com/hylswind/tender-operator/internal/store"
	"github.com/jackc/pgx/v5"
)

const retention = time.Hour

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func equal(t *testing.T, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func newID() string { return hex.EncodeToString(random(16)) }

func newSigningKey(t *testing.T) *mldsa.PrivateKey {
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	check(t, err)
	return k
}

// env is an operator service with its own database schema and stand-in enclave
// service.
type env struct {
	t       *testing.T
	enclave *fakeEnclave
	backend *httptest.Server
	url     string
	db      *pgx.Conn
	dbURL   string
	log     *bytes.Buffer
	clock   atomic.Int64
}

func newEnv(t *testing.T) *env {
	base := os.Getenv("TEST_DATABASE_URL")
	if base == "" {
		t.Fatal("set TEST_DATABASE_URL to the URL of an empty PostgreSQL database")
	}
	ctx := context.Background()
	u, err := url.Parse(base)
	check(t, err)
	schema := "test_" + newID()
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()

	e := &env{t: t, log: &bytes.Buffer{}, dbURL: u.String()}
	e.clock.Store(1800000000)
	now := func() time.Time { return time.Unix(e.clock.Load(), 0) }
	e.db, err = pgx.Connect(ctx, u.String())
	check(t, err)
	t.Cleanup(func() {
		e.db.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
		e.db.Close(ctx)
	})
	e.exec("CREATE SCHEMA " + schema)
	db, err := store.Open(ctx, u.String())
	check(t, err)
	t.Cleanup(db.Close)
	// A restart finds the tables in place.
	again, err := store.Open(ctx, u.String())
	check(t, err)
	again.Close()

	e.enclave = newFakeEnclave(t, now)
	e.backend = httptest.NewServer(e.enclave)
	t.Cleanup(e.backend.Close)
	client, err := enclave.NewClient(e.backend.URL, 10*time.Second)
	check(t, err)
	api := &server.Server{
		Store: db, Enclave: client, EnclaveKey: e.enclave.sign.PublicKey(),
		Retention: retention, PageSize: 2, Now: now, Log: slog.New(slog.NewTextHandler(e.log, nil)),
	}
	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)
	e.url = srv.URL
	return e
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	_, err := e.db.Exec(context.Background(), sql, args...)
	check(e.t, err)
}

func (e *env) count(table string) (n int) {
	e.t.Helper()
	check(e.t, e.db.QueryRow(context.Background(), "SELECT count(*) FROM "+table).Scan(&n))
	return n
}

func (e *env) send(method, target string, header map[string]string, body []byte) (int, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(method, e.url+target, bytes.NewReader(body))
	check(e.t, err)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	check(e.t, err)
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	check(e.t, err)
	return res.StatusCode, b
}

// expect decodes a success body, or checks the plain error code when code is
// not empty.
func (e *env) expect(status int, body []byte, wantStatus int, code string, out any) {
	e.t.Helper()
	if status != wantStatus {
		e.t.Fatalf("status %d %s, want %d", status, body, wantStatus)
	}
	if code != "" {
		equal(e.t, string(body), fmt.Sprintf(`{"error":%q}`, code))
		return
	}
	check(e.t, json.Unmarshal(body, out, json.RejectUnknownMembers(true)))
}

type user struct {
	e     *env
	email string
	kem   hpke.PrivateKey
	sign  *mldsa.PrivateKey
	cert  protocol.Bytes
}

type outer map[string]any

// seal builds the body of POST /v1/sealed.
func (u *user) seal(op string, out outer, params any) ([]byte, *protocol.ClientCall) {
	u.e.t.Helper()
	call, err := protocol.SealCall(u.e.enclave.kem.PublicKey(), op, newID(), params, u.sign, u.cert)
	check(u.e.t, err)
	body := map[string]any{"op": op, "sealed": call.Sealed}
	for k, v := range out {
		body[k] = v
	}
	b, err := json.Marshal(body)
	check(u.e.t, err)
	return b, call
}

func (e *env) post(body []byte, status int, code string) protocol.Bytes {
	e.t.Helper()
	return e.postWith(nil, body, status, code)
}

func (e *env) postWith(header map[string]string, body []byte, status int, code string) protocol.Bytes {
	e.t.Helper()
	var out struct {
		SealedResponse protocol.Bytes `json:"sealed_response"`
	}
	s, b := e.send("POST", "/v1/sealed", header, body)
	e.expect(s, b, status, code, &out)
	return out.SealedResponse
}

// call sends a sealed call and opens the response. sealedCode is the error
// expected inside it, or empty.
func (u *user) call(op string, out outer, params any, sealedCode string, result any) {
	u.e.t.Helper()
	body, call := u.seal(op, out, params)
	r, err := call.OpenResponse(u.e.postWith(u.sealedHeaders(op, body), body, 200, ""))
	check(u.e.t, err)
	equal(u.e.t, r.Error, sealedCode)
	if sealedCode == "" {
		check(u.e.t, json.Unmarshal(r.Result, result))
	}
}

func (e *env) register(role protocol.Role, email string) *user {
	e.t.Helper()
	kem, err := hpke.MLKEM768().GenerateKey()
	check(e.t, err)
	u := &user{e: e, email: email, kem: kem, sign: newSigningKey(e.t)}
	var out protocol.RegisterResult
	u.call("register", nil, protocol.RegisterParams{
		Role: &role, Code: email, CodeVerifier: strings.Repeat("v", 43), RedirectURI: "http://127.0.0.1:50000",
		KEMPublicKey: kem.PublicKey().Bytes(), SigningPublicKey: u.sign.PublicKey().Bytes(),
	}, "", &out)
	u.cert = out.Certificate
	return u
}

type request struct {
	id    string
	token []byte
}

func (u *user) createBody(r request, title, description string, lifetime time.Duration, tags ...string) ([]byte, *protocol.ClientCall) {
	u.e.t.Helper()
	return u.seal("create_request", outer{"read_token_hash": protocol.Hash(r.token)}, protocol.CreateRequestParams{
		RequestID: r.id, Title: title, Description: description, Tags: tags, ExpiresAt: u.e.clock.Load() + int64(lifetime.Seconds()),
	})
}

func (u *user) create(title, description string, lifetime time.Duration, tags ...string) request {
	u.e.t.Helper()
	r := request{newID(), random(32)}
	body, call := u.createBody(r, title, description, lifetime, tags...)
	res, err := call.OpenResponse(u.e.post(body, 200, ""))
	check(u.e.t, err)
	equal(u.e.t, res.OK, true)
	return r
}

func (u *user) tenderParams(requestID string) (outer, protocol.SubmitTenderParams) {
	return outer{"request_id": requestID},
		protocol.SubmitTenderParams{RequestID: requestID, Price: "98765.4321", Currency: "TWD", Message: "secret-message"}
}

func (u *user) submit(requestID string) (tenderID string) {
	u.e.t.Helper()
	out, params := u.tenderParams(requestID)
	var res protocol.SubmitTenderResult
	u.call("submit_tender", out, params, "", &res)
	p, err := protocol.VerifyTender(u.e.enclave.sign.PublicKey(), &res.Tender)
	check(u.e.t, err)
	return p.TenderID
}

func awardArgs(requestID string, tenderIDs ...string) (outer, protocol.AwardParams) {
	return outer{"request_id": requestID, "tender_ids": tenderIDs},
		protocol.AwardParams{RequestID: requestID, TenderIDs: tenderIDs}
}

func (u *user) award(requestID string, tenderIDs ...string) {
	u.e.t.Helper()
	out, params := awardArgs(requestID, tenderIDs...)
	var res protocol.AwardResult
	u.call("award", out, params, "", &res)
	equal(u.e.t, len(res.Awards), len(tenderIDs))
}

// sealedHeaders returns the headers of POST /v1/sealed. Only submit_tender has a
// login.
func (u *user) sealedHeaders(op string, body []byte) map[string]string {
	if op != "submit_tender" {
		return nil
	}
	return u.loginHeaders("POST", "/v1/sealed", body)
}

func (u *user) loginHeaders(method, target string, body []byte) map[string]string {
	sig, err := u.sign.Sign(nil, login.Message(method, target, body), &mldsa.Options{Context: "tender/v1/login"})
	check(u.e.t, err)
	return map[string]string{login.HeaderCertificate: u.cert.String(), login.HeaderSignature: protocol.Bytes(sig).String()}
}

func (u *user) get(target string, status int, code string, out any) {
	u.e.t.Helper()
	s, b := u.e.send("GET", target, u.loginHeaders("GET", target, nil), nil)
	u.e.expect(s, b, status, code, out)
}

type page struct {
	Requests   []protocol.Record `json:"requests"`
	NextCursor *string           `json:"next_cursor"`
}

type single struct {
	Request protocol.Record `json:"request"`
}

// search returns the titles found on one page.
func (u *user) search(q url.Values) ([]string, *string) {
	u.e.t.Helper()
	var p page
	u.get("/v1/requests?"+q.Encode(), 200, "", &p)
	titles := []string{}
	for _, r := range p.Requests {
		onlySealed(u.e.t, r)
		pub, err := protocol.VerifyRequest(u.e.enclave.sign.PublicKey(), &r)
		check(u.e.t, err)
		titles = append(titles, pub.Title)
	}
	return titles, p.NextCursor
}

func (e *env) read(id string, token []byte, status int, code string) store.BuyerTenders {
	e.t.Helper()
	var out store.BuyerTenders
	s, b := e.send("GET", "/v1/requests/"+id+"/tenders", map[string]string{login.HeaderReadToken: protocol.Bytes(token).String()}, nil)
	e.expect(s, b, status, code, &out)
	return out
}

// onlySealed checks that a returned record has its signed part and exactly the
// named sealed parts.
func onlySealed(t *testing.T, r protocol.Record, want ...string) {
	t.Helper()
	got := []string{}
	for name, b := range map[string]protocol.Bytes{"owner": r.SealedOwner, "buyer": r.SealedForBuyer, "seller": r.SealedForSeller, "contact": r.SealedContact} {
		if b != nil {
			got = append(got, name)
		}
	}
	if r.Type != "" || r.PublicBytes == nil || r.EnclaveSig == nil || !slices.Equal(got, append([]string{}, want...)) {
		t.Fatalf("record %s has sealed parts %v, want %v", r.PublicBytes, got, want)
	}
}

func TestFullFlow(t *testing.T) {
	e := newEnv(t)
	key := e.enclave.sign.PublicKey()
	buyer := e.register(protocol.RoleBuyer, "secret-buyer@example.com")
	s1 := e.register(protocol.RoleSeller, "s1@example.com")
	s2 := e.register(protocol.RoleSeller, "s2@example.com")
	r := buyer.create("新網站", "description", time.Hour, "Legal")

	empty := e.read(r.id, r.token, 200, "")
	equal(t, len(empty.Tenders)+len(empty.Awards), 0)
	t1, t2 := s1.submit(r.id), s2.submit(r.id)
	buyer.award(r.id, t2)

	// The buyer sees both tenders and which one is chosen.
	calls := len(e.enclave.calls)
	got := e.read(r.id, r.token, 200, "")
	equal(t, len(e.enclave.calls), calls)
	onlySealed(t, got.Request)
	equal(t, len(got.Tenders), 2)
	for _, rec := range got.Tenders {
		onlySealed(t, rec, "buyer")
		_, err := protocol.VerifyTender(key, &rec)
		check(t, err)
		pt, err := protocol.HPKEOpen(buyer.kem, protocol.InfoSealedForBuyer, rec.SealedForBuyer)
		check(t, err)
		equal(t, bytes.Contains(pt, []byte("secret-message")), true)
	}
	equal(t, len(got.Awards), 1)
	onlySealed(t, got.Awards[0])
	award, err := protocol.VerifyAward(key, &got.Awards[0])
	check(t, err)
	equal(t, award.TenderID, t2)

	// Each seller sees only their own tender, and only the chosen one an award.
	for _, c := range []struct {
		seller *user
		tender string
		chosen bool
	}{{s1, t1, false}, {s2, t2, true}} {
		var mine struct {
			Tenders []store.SellerTender `json:"tenders"`
		}
		c.seller.get("/v1/my/tenders", 200, "", &mine)
		equal(t, len(mine.Tenders), 1)
		m := mine.Tenders[0]
		onlySealed(t, m.Request)
		onlySealed(t, m.Tender, "seller")
		p, err := protocol.VerifyTender(key, &m.Tender)
		check(t, err)
		equal(t, p.TenderID, c.tender)
		equal(t, m.Award != nil, c.chosen)
		if c.chosen {
			onlySealed(t, *m.Award, "contact")
			_, err := protocol.VerifyAward(key, m.Award)
			check(t, err)
			pt, err := protocol.HPKEOpen(c.seller.kem, protocol.InfoSealedContact, m.Award.SealedContact)
			check(t, err)
			email, err := protocol.DecodeEmail(pt)
			check(t, err)
			equal(t, email, buyer.email)
		}
	}
	var one single
	s1.get("/v1/requests/"+r.id, 200, "", &one)
	onlySealed(t, one.Request)

	// A later pick on the same request works.
	buyer.award(r.id, t1)
	equal(t, len(e.read(r.id, r.token, 200, "").Awards), 2)

	// Nothing confidential in the database, the log or the calls to the enclave
	// service.
	var dump strings.Builder
	for _, table := range []string{"requests", "tenders", "awards"} {
		rows, err := e.db.Query(context.Background(), "SELECT * FROM "+table)
		check(t, err)
		for rows.Next() {
			values, err := rows.Values()
			check(t, err)
			for _, v := range values {
				if b, ok := v.([]byte); ok {
					v = string(b)
				}
				fmt.Fprintln(&dump, v)
			}
		}
		check(t, rows.Err())
	}
	invoked, err := json.Marshal(e.enclave.calls)
	check(t, err)
	for where, text := range map[string]string{"database": dump.String(), "log": e.log.String(), "calls": string(invoked)} {
		for what, secret := range map[string]string{
			"buyer email": buyer.email, "price": "98765.4321", "message": "secret-message",
			"buyer KEM key": string(buyer.kem.PublicKey().Bytes()), "buyer signing key": string(buyer.sign.PublicKey().Bytes()),
			"encoded buyer KEM key":     protocol.Bytes(buyer.kem.PublicKey().Bytes()).String(),
			"encoded buyer signing key": protocol.Bytes(buyer.sign.PublicKey().Bytes()).String(),
			"read token":                protocol.Bytes(r.token).String(),
		} {
			if strings.Contains(text, secret) {
				t.Errorf("%s holds the %s", where, what)
			}
		}
		if hash := protocol.Hash(r.token); where != "database" && strings.Contains(text, hash.String()) {
			t.Errorf("%s holds the read token hash", where)
		}
	}
}

func TestConflicts(t *testing.T) {
	e := newEnv(t)
	buyer := e.register(protocol.RoleBuyer, "b@example.com")
	s1 := e.register(protocol.RoleSeller, "s1@example.com")
	s2 := e.register(protocol.RoleSeller, "s2@example.com")

	// Resending a create_request, even with another hash, changes nothing.
	r := request{newID(), random(32)}
	body, _ := buyer.createBody(r, "title", "text", time.Hour, "Legal")
	e.post(body, 200, "")
	e.post(body, 409, "conflict")
	other := random(32)
	e.post(bytes.Replace(body, []byte(protocol.Hash(r.token).String()), []byte(protocol.Hash(other).String()), 1), 409, "conflict")
	e.read(r.id, r.token, 200, "")
	e.read(r.id, other, 404, "not_found")

	// Two submissions at the same time store one tender. The loser gets a
	// conflict, or a sealed error when it started late enough to see the winner.
	out, params := s1.tenderParams(r.id)
	bodies := [2][]byte{}
	for i := range bodies {
		bodies[i], _ = s1.seal("submit_tender", out, params)
	}
	var wg sync.WaitGroup
	for _, b := range bodies {
		wg.Go(func() {
			if s, _ := e.send("POST", "/v1/sealed", s1.sealedHeaders("submit_tender", b), b); s != 200 && s != 409 {
				t.Errorf("status %d", s)
			}
		})
	}
	wg.Wait()
	equal(t, e.count("tenders"), 1)
	s1.call("submit_tender", out, params, protocol.ErrAlreadyTendered, nil)

	// An award that names a chosen tender fails as a whole.
	t2 := s2.submit(r.id)
	var t1 string
	check(t, e.db.QueryRow(context.Background(), "SELECT tender_id FROM tenders WHERE seller_email = $1", s1.email).Scan(&t1))
	buyer.award(r.id, t1)
	for _, ids := range [][]string{{t1}, {t2, t1}} {
		out, params := awardArgs(r.id, ids...)
		body, _ := buyer.seal("award", out, params)
		e.post(body, 409, "conflict")
	}
	equal(t, e.count("awards"), 1)
}

// myTenders returns the IDs of the tenders that the service lists for a seller.
func (u *user) myTenders() []string {
	u.e.t.Helper()
	var mine struct {
		Tenders []store.SellerTender `json:"tenders"`
	}
	u.get("/v1/my/tenders", 200, "", &mine)
	ids := []string{}
	for _, m := range mine.Tenders {
		p, err := protocol.VerifyTender(u.e.enclave.sign.PublicKey(), &m.Tender)
		check(u.e.t, err)
		ids = append(ids, p.TenderID)
	}
	return ids
}

// A seller who signs in again has new keys and is a new seller, while the buyer
// sees and can choose the tenders of both.
func TestSameEmailWithNewKeys(t *testing.T) {
	e := newEnv(t)
	buyer := e.register(protocol.RoleBuyer, "b@example.com")
	before := e.register(protocol.RoleSeller, "s@example.com")
	after := e.register(protocol.RoleSeller, "s@example.com")
	r := buyer.create("title", "text", time.Hour, "Legal")
	first := before.submit(r.id)
	equal(t, after.myTenders(), []string{})
	second := after.submit(r.id)
	equal(t, before.myTenders(), []string{first})
	equal(t, after.myTenders(), []string{second})
	for _, u := range []*user{before, after} {
		out, params := u.tenderParams(r.id)
		u.call("submit_tender", out, params, protocol.ErrAlreadyTendered, nil)
	}

	// A login with other keys than the sealed call does not get around the rule.
	fresh := e.register(protocol.RoleSeller, "s@example.com")
	out, params := after.tenderParams(r.id)
	body, _ := after.seal("submit_tender", out, params)
	e.postWith(fresh.loginHeaders("POST", "/v1/sealed", body), body, 409, "conflict")

	// Another email that registers the same KEM key is not the same seller.
	role := protocol.RoleSeller
	thief := &user{e: e, email: "thief@example.com", kem: before.kem, sign: newSigningKey(t)}
	var res protocol.RegisterResult
	thief.call("register", nil, protocol.RegisterParams{
		Role: &role, Code: thief.email, CodeVerifier: strings.Repeat("v", 43), RedirectURI: "http://127.0.0.1:50000",
		KEMPublicKey: thief.kem.PublicKey().Bytes(), SigningPublicKey: thief.sign.PublicKey().Bytes(),
	}, "", &res)
	thief.cert = res.Certificate
	equal(t, thief.myTenders(), []string{})

	equal(t, len(e.read(r.id, r.token, 200, "").Tenders), 2)
	buyer.award(r.id, first, second)
	equal(t, len(e.read(r.id, r.token, 200, "").Awards), 2)
}

// A database from before sellers were told apart by their key keeps its tenders,
// each with the keys that submitted it.
func TestUpgrade(t *testing.T) {
	e := newEnv(t)
	buyer := e.register(protocol.RoleBuyer, "b@example.com")
	s1 := e.register(protocol.RoleSeller, "s1@example.com")
	s2 := e.register(protocol.RoleSeller, "s2@example.com")
	r := buyer.create("title", "text", time.Hour, "Legal")
	t1, t2 := s1.submit(r.id), s2.submit(r.id)
	buyer.award(r.id, t2)

	// Dropping the column also drops the index on it.
	e.exec("ALTER TABLE tenders DROP COLUMN seller_key_hash, ADD UNIQUE (request_id, seller_email)")
	db, err := store.Open(context.Background(), e.dbURL)
	check(t, err)
	db.Close()

	equal(t, s1.myTenders(), []string{t1})
	equal(t, s2.myTenders(), []string{t2})
	out, params := s1.tenderParams(r.id)
	s1.call("submit_tender", out, params, protocol.ErrAlreadyTendered, nil)
	again := e.register(protocol.RoleSeller, "s1@example.com")
	equal(t, again.myTenders(), []string{})
	again.submit(r.id)
	equal(t, len(e.read(r.id, r.token, 200, "").Tenders), 3)
}

func TestEnclaveRejections(t *testing.T) {
	e := newEnv(t)
	buyer := e.register(protocol.RoleBuyer, "b@example.com")
	seller := e.register(protocol.RoleSeller, "s@example.com")
	r1, r2 := buyer.create("one", "text", time.Hour, "Legal"), buyer.create("two", "text", time.Hour, "Legal")
	tender := seller.submit(r1.id)

	// Named tenders reach the enclave service even when they belong to another
	// request, and unknown ones are left out.
	out, params := awardArgs(r2.id, tender)
	buyer.call("award", out, params, protocol.ErrTenderMismatch, nil)
	equal(t, len(e.enclave.calls[len(e.enclave.calls)-1].Records), 2)
	out, params = awardArgs(r1.id, newID())
	buyer.call("award", out, params, protocol.ErrTenderMismatch, nil)
	equal(t, len(e.enclave.calls[len(e.enclave.calls)-1].Records), 1)

	stranger := e.register(protocol.RoleBuyer, "x@example.com")
	out, params = awardArgs(r1.id, tender)
	stranger.call("award", out, params, protocol.ErrNotOwner, nil)

	// A sealed_owner copied from another request is detected.
	e.exec("UPDATE requests SET sealed_owner = (SELECT sealed_owner FROM requests WHERE request_id = $2) WHERE request_id = $1", r1.id, r2.id)
	buyer.call("award", out, params, protocol.ErrBadRecord, nil)
	equal(t, e.count("awards"), 0)
}

func TestRetention(t *testing.T) {
	e := newEnv(t)
	buyer := e.register(protocol.RoleBuyer, "b@example.com")
	seller := e.register(protocol.RoleSeller, "s@example.com")
	late := e.register(protocol.RoleSeller, "late@example.com")
	r := buyer.create("title", "text", time.Hour, "Legal")
	tender := seller.submit(r.id)
	var mine struct {
		Tenders []store.SellerTender `json:"tenders"`
	}

	// Expired: gone from the list, still served otherwise.
	e.clock.Add(3600)
	titles, _ := seller.search(nil)
	equal(t, titles, []string{})
	seller.get("/v1/requests/"+r.id, 200, "", &single{})
	seller.get("/v1/my/tenders", 200, "", &mine)
	equal(t, len(mine.Tenders), 1)
	out, params := late.tenderParams(r.id)
	late.call("submit_tender", out, params, protocol.ErrRequestExpired, nil)
	e.clock.Add(int64(retention.Seconds()) - 1)
	buyer.award(r.id, tender)
	e.read(r.id, r.token, 200, "")

	// Past the retention end: as if it did not exist, without an enclave call.
	e.clock.Add(1)
	calls := len(e.enclave.calls)
	seller.get("/v1/requests/"+r.id, 404, "not_found", nil)
	seller.get("/v1/my/tenders", 200, "", &mine)
	equal(t, len(mine.Tenders), 0)
	e.read(r.id, r.token, 404, "not_found")
	body, _ := late.seal("submit_tender", out, params)
	e.postWith(late.sealedHeaders("submit_tender", body), body, 404, "not_found")
	awardOut, awardParams := awardArgs(r.id, tender)
	body, _ = buyer.seal("award", awardOut, awardParams)
	e.post(body, 404, "not_found")
	equal(t, len(e.enclave.calls), calls)
}

func TestSearch(t *testing.T) {
	e := newEnv(t)
	buyer := e.register(protocol.RoleBuyer, "b@example.com")
	seller := e.register(protocol.RoleSeller, "s@example.com")
	buyer.create("Office move", "100% of the desks", time.Hour, "Logistics and transport", "Other")
	buyer.create("公司網站改版", "需要 React 經驗", time.Hour, "Software development")
	e.clock.Add(1)
	buyer.create(`a_b\c`, "plain", time.Hour, "Legal")

	for _, c := range []struct {
		q    string
		tags []string
		want []string
	}{
		{"網站", nil, []string{"公司網站改版"}},
		{"react 網站", nil, []string{"公司網站改版"}},
		{"react\u3000office", nil, []string{}},
		{"OFFICE desks", nil, []string{"Office move"}},
		{"%", nil, []string{"Office move"}},
		{"_", nil, []string{`a_b\c`}},
		{`b\c`, nil, []string{`a_b\c`}},
		{"", []string{"Legal", "Other"}, []string{`a_b\c`, "Office move"}},
		{"office", []string{"Legal"}, []string{}},
		{"office", []string{"Legal", "Other"}, []string{"Office move"}},
	} {
		got, next := seller.search(url.Values{"q": {c.q}, "tags": c.tags})
		if !slices.Equal(got, c.want) || next != nil {
			t.Errorf("%q %v: got %v, want %v", c.q, c.tags, got, c.want)
		}
	}

	// Pages hold two requests here. Two of the three share a creation time.
	first, next := seller.search(nil)
	equal(t, len(first), 2)
	equal(t, first[0], `a_b\c`)
	buyer.create("newer", "text", time.Hour, "Legal")
	second, last := seller.search(url.Values{"cursor": {*next}})
	equal(t, len(second), 1)
	equal(t, last == nil, true)
	all := append(first, second...)
	slices.Sort(all)
	equal(t, all, []string{"Office move", `a_b\c`, "公司網站改版"})

	for _, q := range []string{"q=%00", "q=%ff", "q=%zz", "tags=legal", "cursor=x", "cursor=1.x"} {
		seller.get("/v1/requests?"+q, 400, "bad_request", nil)
	}
}

func TestSellerLogin(t *testing.T) {
	e := newEnv(t)
	buyer := e.register(protocol.RoleBuyer, "b@example.com")
	seller := e.register(protocol.RoleSeller, "s@example.com")
	other := e.register(protocol.RoleSeller, "o@example.com")
	const target = "/v1/requests?q=a"
	good := seller.loginHeaders("GET", target, nil)
	s, b := e.send("GET", target, good, nil)
	e.expect(s, b, 200, "", &page{})

	mixed := seller.loginHeaders("GET", target, nil)
	mixed[login.HeaderCertificate] = other.cert.String()
	forged := seller.loginHeaders("GET", target, nil)
	cert := slices.Clone(seller.cert)
	cert[10] ^= 1 // email
	forged[login.HeaderCertificate] = cert.String()
	for name, c := range map[string]struct {
		target string
		header map[string]string
	}{
		"none":              {target, nil},
		"other query":       {"/v1/requests?q=b", good},
		"other path":        {"/v1/my/tenders", good},
		"other method":      {target, seller.loginHeaders("POST", target, nil)},
		"other certificate": {target, mixed},
		"forged email":      {target, forged},
		"buyer":             {target, buyer.loginHeaders("GET", target, nil)},
	} {
		t.Run(name, func(t *testing.T) {
			s, b := e.send("GET", c.target, c.header, nil)
			equal(t, s, 401)
			equal(t, string(b), `{"error":"unauthorized"}`)
		})
	}
	for _, path := range []string{"/v1/requests/" + newID(), "/v1/requests/x"} {
		s, _ := e.send("GET", path, nil, nil)
		equal(t, s, 401)
		seller.get(path, 404, "not_found", nil)
	}
}

func TestSubmitTenderLogin(t *testing.T) {
	e := newEnv(t)
	buyer := e.register(protocol.RoleBuyer, "b@example.com")
	seller := e.register(protocol.RoleSeller, "s@example.com")
	other := e.register(protocol.RoleSeller, "o@example.com")
	r1, r2 := buyer.create("one", "text", time.Hour, "Legal"), buyer.create("two", "text", time.Hour, "Legal")
	seller.submit(r1.id)

	const target = "/v1/sealed"
	out, params := other.tenderParams(r1.id)
	body, call := other.seal("submit_tender", out, params)
	mixed := other.loginHeaders("POST", target, body)
	mixed[login.HeaderCertificate] = seller.cert.String()
	calls := len(e.enclave.calls)
	for name, header := range map[string]map[string]string{
		"none":              nil,
		"other body":        other.loginHeaders("POST", target, append(slices.Clone(body), ' ')),
		"no body":           other.loginHeaders("POST", target, nil),
		"other method":      other.loginHeaders("GET", target, body),
		"other target":      other.loginHeaders("POST", target+"?", body),
		"other certificate": mixed,
		"buyer":             buyer.loginHeaders("POST", target, body),
	} {
		t.Run(name, func(t *testing.T) {
			s, b := e.send("POST", target, header, body)
			equal(t, s, 401)
			equal(t, string(b), `{"error":"unauthorized"}`)
		})
	}
	equal(t, len(e.enclave.calls), calls)

	// The lookup and the outer header use the email of the login. The answer to a
	// call that another seller sealed is the same whether or not they have a tender.
	for _, r := range []request{r1, r2} {
		out, params := seller.tenderParams(r.id)
		body, call := seller.seal("submit_tender", out, params)
		res, err := call.OpenResponse(e.postWith(other.loginHeaders("POST", target, body), body, 200, ""))
		check(t, err)
		equal(t, res.Error, protocol.ErrOuterMismatch)
		last := e.enclave.calls[len(e.enclave.calls)-1]
		equal(t, last.Outer.SellerEmail, other.email)
		equal(t, len(last.Records), 1)
	}
	equal(t, e.count("tenders"), 1)

	res, err := call.OpenResponse(e.postWith(other.loginHeaders("POST", target, body), body, 200, ""))
	check(t, err)
	equal(t, res.OK, true)
	equal(t, e.count("tenders"), 2)
}

func TestReadToken(t *testing.T) {
	e := newEnv(t)
	buyer := e.register(protocol.RoleBuyer, "b@example.com")
	r1, r2 := buyer.create("one", "text", time.Hour, "Legal"), buyer.create("two", "text", time.Hour, "Legal")
	e.read(r1.id, r1.token, 200, "")
	e.read(r1.id, r2.token, 404, "not_found")
	e.read(r1.id, nil, 404, "not_found")
	e.read(r1.id, protocol.Hash(r1.token), 404, "not_found")
	e.read(newID(), r1.token, 404, "not_found")
	e.read("x", r1.token, 404, "not_found")
}

func TestMalformedCalls(t *testing.T) {
	e := newEnv(t)
	id, hash, sealed := newID(), protocol.Hash(nil).String(), "AAAA"
	ids := []string{id}
	for name, body := range map[string]map[string]any{
		"unknown op":            {"op": "read", "sealed": sealed},
		"no sealed":             {"op": "register"},
		"unknown member":        {"op": "register", "sealed": sealed, "x": 1},
		"extra outer field":     {"op": "register", "sealed": sealed, "request_id": id},
		"no hash":               {"op": "create_request", "sealed": sealed},
		"short hash":            {"op": "create_request", "sealed": sealed, "read_token_hash": "AAAA"},
		"hash on submit_tender": {"op": "submit_tender", "sealed": sealed, "request_id": id, "read_token_hash": hash},
		"email in the body":     {"op": "submit_tender", "sealed": sealed, "request_id": id, "seller_email": "s@example.com"},
		"bad request id":        {"op": "award", "sealed": sealed, "request_id": "x", "tender_ids": ids},
		"no tender ids":         {"op": "award", "sealed": sealed, "request_id": id, "tender_ids": []string{}},
		"repeated tender id":    {"op": "award", "sealed": sealed, "request_id": id, "tender_ids": []string{id, id}},
		"too large":             {"op": "register", "sealed": strings.Repeat("A", 1<<20)},
	} {
		t.Run(name, func(t *testing.T) {
			b, err := json.Marshal(body)
			check(t, err)
			s, got := e.send("POST", "/v1/sealed", nil, b)
			equal(t, s, 400)
			equal(t, string(got), `{"error":"bad_request"}`)
		})
	}
	e.post([]byte(`{"op":"award","sealed":"AAAA","request_id":"`+id+`","tender_ids":["`+id+`"]}`), 404, "not_found")
	equal(t, len(e.enclave.calls), 0)
	e.post([]byte(`{"op":"register","sealed":"AAAA"}`), 400, "bad_sealed_call")

	s, b := e.send("DELETE", "/v1/requests", nil, nil)
	e.expect(s, b, 404, "not_found", nil)
}

// Replies that do not fit the call are refused and store nothing.
func TestInvalidWrites(t *testing.T) {
	e := newEnv(t)
	buyer := e.register(protocol.RoleBuyer, "b@example.com")
	for name, alter := range map[string]func(*protocol.InvokeReply){
		"signature":   func(r *protocol.InvokeReply) { r.Writes[0].EnclaveSig[0] ^= 1 },
		"sealed part": func(r *protocol.InvokeReply) { r.Writes[0].SealedOwner = nil },
		"count":       func(r *protocol.InvokeReply) { r.Writes = append(r.Writes, r.Writes[0]) },
		"response":    func(r *protocol.InvokeReply) { r.SealedResponse = nil },
	} {
		t.Run(name, func(t *testing.T) {
			e.enclave.mu.Lock()
			e.enclave.alter = alter
			e.enclave.mu.Unlock()
			body, _ := buyer.createBody(request{newID(), random(32)}, "title", "text", time.Hour, "Legal")
			s, b := e.send("POST", "/v1/sealed", nil, body)
			equal(t, s, 502)
			equal(t, string(b), `{"error":"unavailable"}`)
			equal(t, e.count("requests"), 0)
		})
	}
}

func TestUnavailable(t *testing.T) {
	e := newEnv(t)
	e.backend.Close()
	e.post([]byte(`{"op":"register","sealed":"AAAA"}`), 502, "unavailable")
	e.exec("DROP TABLE awards, tenders, requests")
	e.read(newID(), random(32), 500, "internal")
}
