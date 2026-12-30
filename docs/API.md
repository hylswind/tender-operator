# Operator API

This document specifies the HTTP API that the desktop apps use. Certificates, sealed calls, records, IDs and base64url are specified in [PROTOCOL.md](https://github.com/hylswind/tender-enclave/blob/main/protocol/PROTOCOL.md) of `tender-enclave`.

[Endpoints](#endpoints) • [Sealed calls](#sealed-calls) • [Search](#search) • [Seller login](#seller-login) • [Read token](#read-token) • [Errors](#errors)

## Endpoints

All bodies are JSON.

| Endpoint | Access | Success body |
| --- | --- | --- |
| `POST /v1/sealed` | The enclave service authenticates the call | `{ "sealed_response" }` |
| `GET /v1/requests` | [Seller login](#seller-login) | `{ "requests": [record], "next_cursor": string or null }` |
| `GET /v1/requests/{request_id}` | [Seller login](#seller-login) | `{ "request": record }` |
| `GET /v1/my/tenders` | [Seller login](#seller-login) | `{ "tenders": [ { "tender": record, "request": record, "award": record or null } ] }` |
| `GET /v1/requests/{request_id}/tenders` | [Read token](#read-token) | `{ "request": record, "tenders": [record], "awards": [record] }` |

Every record has `public_bytes` and `enclave_sig`. These are the only sealed parts returned:

| Endpoint | Sealed parts |
| --- | --- |
| `GET /v1/my/tenders` | `sealed_for_seller` of a tender, `sealed_contact` of an award |
| `GET /v1/requests/{request_id}/tenders` | `sealed_for_buyer` of a tender |

`GET /v1/my/tenders` lists the newest tender first. The buyer endpoint lists tenders and awards oldest first. Neither is paged.

A request is served until its retention end, 7 days after `expires_at`. After that every endpoint treats it as if it did not exist.

## Sealed calls

The body of `POST /v1/sealed` holds `op`, `sealed` and exactly the outer fields of that operation. Any other member is an error, and the body can be at most 1 MiB.

| op | Outer fields |
| --- | --- |
| `register` | none |
| `create_request` | `read_token_hash` |
| `submit_tender` | `request_id`, `seller_email` |
| `award` | `request_id`, `tender_ids` |

The status is 200 whenever the enclave service returns a sealed response, including a sealed error. The records that a successful call creates are stored before the answer is sent. If they break a uniqueness rule, nothing is stored and the answer is `conflict`.

## Search

`GET /v1/requests` returns requests that have not expired, newest first. All query parameters are optional.

| Parameter | Meaning |
| --- | --- |
| `q` | Text, split on whitespace into terms. Each term must appear in the title or the description, ignoring case |
| `tags` | An exact tag name. Repeat it to match requests that have any of several tags |
| `cursor` | `next_cursor` of the previous page, sent with the same `q` and `tags` |

A page holds up to 20 requests, which the operator can change. `next_cursor` is `null` on the last page. Clients must not interpret a cursor.

## Seller login

| Header | Value |
| --- | --- |
| `Tender-Certificate` | base64url of the seller certificate, 8946 characters |
| `Tender-Signature` | base64url of the login signature, 4412 characters |

The seller signs the ASCII string `<method> <target>` with the user signing key, using ML-DSA-65 and the context string `tender/v1/login`. The target is the path and query exactly as on the HTTP request line, for example:

```text
GET /v1/requests?q=a&tags=Legal
```

The signature has no time limit.

> [!NOTE]
> A reverse proxy in front of the service must accept a single header of 9 KB and about 14 KB in total, and must not rewrite the path or query.

## Read token

A read token is 32 random bytes that the buyer app makes for each request.

- `read_token_hash` in the `create_request` call is the base64url SHA-256 hash of the 32 bytes. No endpoint returns it.
- `Tender-Read-Token` is the header that reads the tenders on that request. Its value is base64url of the 32 bytes, 43 characters.

## Errors

A plain error has the body `{ "error": "<code>" }`.

| Status | Code | When |
| --- | --- | --- |
| 400 | `bad_request` | Malformed body or query |
| 400 | `bad_sealed_call` | The enclave service could not open the sealed call |
| 401 | `unauthorized` | Seller login failed |
| 404 | `not_found` | Unknown path or request, request past its retention end, or missing or wrong read token |
| 409 | `conflict` | A uniqueness rule was violated and nothing was stored |
| 500 | `internal` | Any other failure, such as an unreachable database |
| 502 | `unavailable` | The enclave service cannot be reached or gave an invalid answer |
