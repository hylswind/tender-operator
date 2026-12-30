// Command operator runs the operator service. All settings come from
// environment variables.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/hylswind/tender-enclave/pkg/protocol"
	"github.com/hylswind/tender-operator/internal/enclave"
	"github.com/hylswind/tender-operator/internal/server"
	"github.com/hylswind/tender-operator/internal/store"
)

type config struct {
	listenAddr      string
	databaseURL     string
	enclaveURL      string
	enclaveKeysFile string
	enclaveTimeout  time.Duration
	retention       time.Duration
	pageSize        int
}

// readConfig reads the settings and reports every problem at once.
func readConfig(getenv func(string) string) (config, error) {
	var errs []error
	required := func(name string) string {
		v := getenv(name)
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is not set", name))
		}
		return v
	}
	duration := func(name string, value time.Duration) time.Duration {
		if v := getenv(name); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				errs = append(errs, fmt.Errorf("%s is not a positive duration such as 30s or 168h", name))
			}
			return d
		}
		return value
	}
	c := config{
		listenAddr:      required("LISTEN_ADDR"),
		databaseURL:     required("DATABASE_URL"),
		enclaveURL:      required("ENCLAVE_URL"),
		enclaveKeysFile: required("ENCLAVE_KEYS_FILE"),
		enclaveTimeout:  duration("ENCLAVE_TIMEOUT", 30*time.Second),
		retention:       duration("RETENTION", 7*24*time.Hour),
		pageSize:        20,
	}
	if v := getenv("PAGE_SIZE"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			errs = append(errs, errors.New("PAGE_SIZE is not a number from 1 to 1000"))
		}
		c.pageSize = n
	}
	return c, errors.Join(errs...)
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, log); err != nil {
		log.Error("operator service failed", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, log *slog.Logger) error {
	c, err := readConfig(os.Getenv)
	if err != nil {
		return err
	}
	keys, err := enclave.ReadPublicKeys(c.enclaveKeysFile)
	if err != nil {
		return fmt.Errorf("ENCLAVE_KEYS_FILE: %w", err)
	}
	enclaveKey, err := protocol.ParseSigningPublicKey(keys.Signing)
	if err != nil {
		return fmt.Errorf("ENCLAVE_KEYS_FILE: %w", err)
	}
	client, err := enclave.NewClient(c.enclaveURL, c.enclaveTimeout)
	if err != nil {
		return fmt.Errorf("ENCLAVE_URL: %w", err)
	}
	db, err := store.Open(ctx, c.databaseURL)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer db.Close()

	api := &server.Server{
		Store: db, Enclave: client, EnclaveKey: enclaveKey,
		Retention: c.retention, PageSize: c.pageSize, Now: time.Now, Log: log,
	}
	const readTimeout = 30 * time.Second
	srv := &http.Server{
		Addr:           c.listenAddr,
		Handler:        api.Handler(),
		ReadTimeout:    readTimeout,
		WriteTimeout:   readTimeout + c.enclaveTimeout + 30*time.Second,
		IdleTimeout:    2 * time.Minute,
		MaxHeaderBytes: 64 << 10,
	}
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	log.Info("operator service started", "address", c.listenAddr)
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	// Let running calls finish, so that no answer is lost after its records are
	// stored.
	log.Info("operator service stopping")
	ctx, cancel := context.WithTimeout(context.Background(), srv.WriteTimeout)
	defer cancel()
	return srv.Shutdown(ctx)
}
