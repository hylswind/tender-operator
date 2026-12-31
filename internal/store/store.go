// Package store keeps signed records in PostgreSQL. Each read method selects
// only the sealed parts that its caller may pass on.
package store

import (
	"context"
	_ "embed"
	"errors"
	"slices"
	"strings"

	"github.com/hylswind/tender-enclave/pkg/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schema string

// schemaLock is the advisory lock that keeps two starting instances from
// creating the schema at the same time.
const schemaLock = 0x74656e646572

var (
	// ErrNotFound means that the request is unknown or past its retention end.
	ErrNotFound = errors.New("not found")
	// ErrConflict means that a uniqueness rule was violated and nothing was
	// stored.
	ErrConflict = errors.New("conflict")
)

type Store struct{ pool *pgxpool.Pool }

// Open connects to the database, creates the tables that are missing and
// upgrades those of an earlier version.
func Open(ctx context.Context, url string) (*Store, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(schemaLock)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, schema)
		return err
	})
	if err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{pool}, nil
}

func (s *Store) Close() { s.pool.Close() }

// SaveRequest stores a new request with the hash of its read token.
func (s *Store) SaveRequest(ctx context.Context, r *protocol.Record, p *protocol.RequestPublic, readTokenHash []byte) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO requests (request_id, title, description, tags, created_at, expires_at,
		read_token_hash, public_bytes, enclave_sig, sealed_owner) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		p.RequestID, p.Title, p.Description, p.Tags, p.CreatedAt, p.ExpiresAt,
		readTokenHash, []byte(r.PublicBytes), []byte(r.EnclaveSig), []byte(r.SealedOwner))
	return conflict(err)
}

func keyHash(kemPublicKey protocol.Bytes) []byte { return protocol.Hash(kemPublicKey) }

// SaveTender stores a new tender.
func (s *Store) SaveTender(ctx context.Context, r *protocol.Record, p *protocol.TenderPublic) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO tenders (tender_id, request_id, seller_email, seller_key_hash, created_at,
		public_bytes, enclave_sig, sealed_for_buyer, sealed_for_seller) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		p.TenderID, p.RequestID, p.SellerEmail, keyHash(p.SellerKEMPublicKey), p.CreatedAt,
		[]byte(r.PublicBytes), []byte(r.EnclaveSig), []byte(r.SealedForBuyer), []byte(r.SealedForSeller))
	return conflict(err)
}

// Award is an award record with its parsed public part.
type Award struct {
	Record *protocol.Record
	Public *protocol.AwardPublic
}

// SaveAwards stores all awards of one call, or none of them.
func (s *Store) SaveAwards(ctx context.Context, awards []Award) error {
	// A fixed order keeps two overlapping calls from deadlocking.
	awards = slices.SortedFunc(slices.Values(awards), func(a, b Award) int {
		return strings.Compare(a.Public.TenderID, b.Public.TenderID)
	})
	return conflict(pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		for _, a := range awards {
			_, err := tx.Exec(ctx, `INSERT INTO awards (tender_id, request_id, awarded_at,
				public_bytes, enclave_sig, sealed_contact) VALUES ($1, $2, $3, $4, $5, $6)`,
				a.Public.TenderID, a.Public.RequestID, a.Public.AwardedAt,
				[]byte(a.Record.PublicBytes), []byte(a.Record.EnclaveSig), []byte(a.Record.SealedContact))
			if err != nil {
				return err
			}
		}
		return nil
	}))
}

func conflict(err error) error {
	const uniqueViolation = "23505"
	if pg, ok := errors.AsType[*pgconn.PgError](err); ok && pg.Code == uniqueViolation {
		return ErrConflict
	}
	return err
}

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// The methods below that take expiredAfter treat a request with an earlier or
// equal expires_at as if it did not exist.

// ForTender returns the records that a submit_tender call needs: the request,
// then the tender this seller already has on it, if any.
func (s *Store) ForTender(ctx context.Context, requestID string, seller *protocol.Certificate, expiredAfter int64) ([]protocol.Record, error) {
	return s.forCall(ctx, requestID, expiredAfter, "request_id = $1 AND seller_email = $2 AND seller_key_hash = $3",
		requestID, seller.Email, keyHash(seller.KEMPublicKey))
}

// ForAward returns the records that an award call needs: the request, then the
// named tenders that exist. It does not check that they belong to the request,
// because the enclave service does.
func (s *Store) ForAward(ctx context.Context, requestID string, tenderIDs []string, expiredAfter int64) ([]protocol.Record, error) {
	return s.forCall(ctx, requestID, expiredAfter, "tender_id = ANY($1)", tenderIDs)
}

func (s *Store) forCall(ctx context.Context, requestID string, expiredAfter int64, tenders string, args ...any) ([]protocol.Record, error) {
	request := protocol.Record{Type: protocol.TypeRequest}
	err := s.pool.QueryRow(ctx, `SELECT public_bytes, enclave_sig, sealed_owner FROM requests
		WHERE request_id = $1 AND expires_at > $2`, requestID, expiredAfter).
		Scan((*[]byte)(&request.PublicBytes), (*[]byte)(&request.EnclaveSig), (*[]byte)(&request.SealedOwner))
	if err != nil {
		return nil, notFound(err)
	}
	rows, err := s.pool.Query(ctx, `SELECT public_bytes, enclave_sig, sealed_for_buyer, sealed_for_seller
		FROM tenders WHERE `+tenders, args...)
	if err != nil {
		return nil, err
	}
	return pgx.AppendRows([]protocol.Record{request}, rows, func(row pgx.CollectableRow) (protocol.Record, error) {
		r := protocol.Record{Type: protocol.TypeTender}
		err := row.Scan((*[]byte)(&r.PublicBytes), (*[]byte)(&r.EnclaveSig),
			(*[]byte)(&r.SealedForBuyer), (*[]byte)(&r.SealedForSeller))
		return r, err
	})
}

// Position is a place in the list of requests, which runs from the newest to the
// oldest.
type Position struct {
	CreatedAt int64
	RequestID string
}

// Search selects open requests.
type Search struct {
	Terms []string  // Each must appear in the title or the description.
	Tags  []string  // The request has at least one of them. Empty means any.
	After *Position // Start after this request. Nil means from the newest.
	Now   int64     // Only requests that expire later.
	Limit int
}

var escapeLike = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// SearchRequests returns the public part of matching requests, newest first, and
// the position of the last one when there are more.
func (s *Store) SearchRequests(ctx context.Context, q Search) ([]protocol.Record, *Position, error) {
	patterns := make([]string, len(q.Terms))
	for i, t := range q.Terms {
		patterns[i] = "%" + escapeLike.Replace(t) + "%"
	}
	after := Position{}
	if q.After != nil {
		after = *q.After
	}
	rows, err := s.pool.Query(ctx, `SELECT public_bytes, enclave_sig, created_at, request_id FROM requests
		WHERE expires_at > $1
		AND NOT EXISTS (SELECT FROM unnest($2::text[]) AS p WHERE NOT (title ILIKE p OR description ILIKE p))
		AND (cardinality($3::text[]) = 0 OR tags && $3)
		AND ($4 OR (created_at, request_id) < ($5::bigint, $6::text))
		ORDER BY created_at DESC, request_id DESC LIMIT $7`,
		q.Now, patterns, append([]string{}, q.Tags...), q.After == nil, after.CreatedAt, after.RequestID, q.Limit+1)
	if err != nil {
		return nil, nil, err
	}
	var positions []Position
	records, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (protocol.Record, error) {
		var r protocol.Record
		var p Position
		err := row.Scan((*[]byte)(&r.PublicBytes), (*[]byte)(&r.EnclaveSig), &p.CreatedAt, &p.RequestID)
		positions = append(positions, p)
		return r, err
	})
	if err != nil {
		return nil, nil, err
	}
	if len(records) <= q.Limit {
		return records, nil, nil
	}
	return records[:q.Limit], &positions[q.Limit-1], nil
}

// Request returns the public part of one request.
func (s *Store) Request(ctx context.Context, requestID string, expiredAfter int64) (*protocol.Record, error) {
	var r protocol.Record
	err := s.pool.QueryRow(ctx, `SELECT public_bytes, enclave_sig FROM requests
		WHERE request_id = $1 AND expires_at > $2`, requestID, expiredAfter).
		Scan((*[]byte)(&r.PublicBytes), (*[]byte)(&r.EnclaveSig))
	if err != nil {
		return nil, notFound(err)
	}
	return &r, nil
}

// SellerTender is a tender as its own seller may see it.
type SellerTender struct {
	Tender  protocol.Record  `json:"tender"`
	Request protocol.Record  `json:"request"`
	Award   *protocol.Record `json:"award"`
}

// SellerTenders returns all tenders of one seller, newest first. Tenders that
// the same email submitted with other keys belong to another seller.
func (s *Store) SellerTenders(ctx context.Context, seller *protocol.Certificate, expiredAfter int64) ([]SellerTender, error) {
	rows, err := s.pool.Query(ctx, `SELECT t.public_bytes, t.enclave_sig, t.sealed_for_seller,
		r.public_bytes, r.enclave_sig, a.public_bytes, a.enclave_sig, a.sealed_contact
		FROM tenders t JOIN requests r USING (request_id) LEFT JOIN awards a USING (tender_id)
		WHERE t.seller_email = $1 AND t.seller_key_hash = $2 AND r.expires_at > $3
		ORDER BY t.created_at DESC, t.tender_id DESC`, seller.Email, keyHash(seller.KEMPublicKey), expiredAfter)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (SellerTender, error) {
		var t SellerTender
		var award protocol.Record
		err := row.Scan((*[]byte)(&t.Tender.PublicBytes), (*[]byte)(&t.Tender.EnclaveSig), (*[]byte)(&t.Tender.SealedForSeller),
			(*[]byte)(&t.Request.PublicBytes), (*[]byte)(&t.Request.EnclaveSig),
			(*[]byte)(&award.PublicBytes), (*[]byte)(&award.EnclaveSig), (*[]byte)(&award.SealedContact))
		if award.PublicBytes != nil {
			t.Award = &award
		}
		return t, err
	})
}

// BuyerTenders is a request with its tenders and awards as its buyer may see
// them.
type BuyerTenders struct {
	Request protocol.Record   `json:"request"`
	Tenders []protocol.Record `json:"tenders"`
	Awards  []protocol.Record `json:"awards"`
}

// BuyerTenders returns the tenders and awards on a request, oldest first. It
// returns ErrNotFound when allow rejects the stored read token hash.
func (s *Store) BuyerTenders(ctx context.Context, requestID string, expiredAfter int64, allow func(readTokenHash []byte) bool) (*BuyerTenders, error) {
	var out BuyerTenders
	// One snapshot, so that no award appears without its tender.
	options := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	err := pgx.BeginTxFunc(ctx, s.pool, options, func(tx pgx.Tx) error {
		var hash []byte
		err := tx.QueryRow(ctx, `SELECT read_token_hash, public_bytes, enclave_sig FROM requests
			WHERE request_id = $1 AND expires_at > $2`, requestID, expiredAfter).
			Scan(&hash, (*[]byte)(&out.Request.PublicBytes), (*[]byte)(&out.Request.EnclaveSig))
		if err != nil {
			return notFound(err)
		}
		if !allow(hash) {
			return ErrNotFound
		}
		rows, err := tx.Query(ctx, `SELECT public_bytes, enclave_sig, sealed_for_buyer FROM tenders
			WHERE request_id = $1 ORDER BY created_at, tender_id`, requestID)
		if err != nil {
			return err
		}
		out.Tenders, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (r protocol.Record, err error) {
			err = row.Scan((*[]byte)(&r.PublicBytes), (*[]byte)(&r.EnclaveSig), (*[]byte)(&r.SealedForBuyer))
			return r, err
		})
		if err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT public_bytes, enclave_sig FROM awards
			WHERE request_id = $1 ORDER BY awarded_at, tender_id`, requestID)
		if err != nil {
			return err
		}
		out.Awards, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (r protocol.Record, err error) {
			err = row.Scan((*[]byte)(&r.PublicBytes), (*[]byte)(&r.EnclaveSig))
			return r, err
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}
