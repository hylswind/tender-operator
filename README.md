# tender-operator

*The public API and database of a confidential tender platform*

[Overview](#overview) • [Getting started](#getting-started) • [Configuration](#configuration) • [Files](#files) • [Testing](#testing)

On the platform, buyers post requests and sellers answer with sealed tenders. The operator service is the part that faces the network. It is not trusted: it stores confidential data only as ciphertext that it cannot decrypt.

## Overview

```mermaid
flowchart LR
    App[Desktop apps] -->|HTTP API| Op[Operator service]
    Op -->|POST /invoke| Enc[Enclave service]
    Op --> DB[(PostgreSQL)]
```

- **Writes** arrive as sealed calls. The service adds the stored records that a call needs, forwards it to the [enclave service](https://github.com/hylswind/tender-enclave), and stores the signed records that come back before it answers. A seller also logs in to submit a tender.
- **Reads** come straight from the database. Sellers log in with a signature, and a buyer reads the tenders on a request with that request's read token.
- **Search** runs on the public title, description and tags of a request.

The API is specified in [docs/API.md](docs/API.md).

> [!NOTE]
> This is a proof of concept. Records are never deleted. They are only no longer served after their retention end.

## Getting started

You need PostgreSQL with a UTF-8 database, a running enclave service and its public key file. To run from source you also need the Go version in `go.mod`:

```sh
export LISTEN_ADDR=127.0.0.1:8080
export DATABASE_URL=postgres://user:password@127.0.0.1:5432/tender
export ENCLAVE_URL=http://127.0.0.1:8081
export ENCLAVE_KEYS_FILE=enclave-public-keys.json
go run ./cmd/operator
```

The service creates its tables on first start. A later version upgrades them when it starts and keeps the stored records. After that, do not run an earlier version on the same database.

To run it in a container instead, put the same variables in a file, with addresses that are reachable from the container:

```sh
docker build -t tender-operator .
docker run --env-file operator.env -p 8080:8080 \
  -v "$PWD/enclave-public-keys.json:/keys.json:ro" tender-operator
```

In that file, set `LISTEN_ADDR=:8080` and `ENCLAVE_KEYS_FILE=/keys.json`.

> [!IMPORTANT]
> The service speaks plain HTTP. Outside a local machine, put a reverse proxy with HTTPS in front of it. The [seller login](docs/API.md#seller-login) needs large headers and an unchanged path, query and body.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `LISTEN_ADDR` | required | Address and port to listen on |
| `DATABASE_URL` | required | PostgreSQL connection string |
| `ENCLAVE_URL` | required | Base URL of the enclave service |
| `ENCLAVE_KEYS_FILE` | required | Public key file that the enclave service writes |
| `ENCLAVE_TIMEOUT` | `30s` | Longest wait for the enclave service |
| `RETENTION` | `168h` | How long a request is served after it expires. Must match the enclave service |
| `PAGE_SIZE` | `20` | Requests per page, 1 to 1000 |

## Files

| Path | Content |
| --- | --- |
| `cmd/operator/` | The program and its configuration |
| `internal/server/` | HTTP API, with the tests of the whole service |
| `internal/store/` | Database schema and queries |
| `internal/enclave/` | Client of the enclave service |
| `internal/login/` | Seller login and read token checks |

## Testing

The tests need a PostgreSQL database. Each one works in a temporary schema of its own, and a stand-in plays the enclave service.

```sh
export TEST_DATABASE_URL=postgres://user:password@127.0.0.1:5432/tender_test
go test ./...
```
