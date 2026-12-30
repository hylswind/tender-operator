package main

import (
	"strings"
	"testing"
	"time"
)

func TestReadConfig(t *testing.T) {
	env := map[string]string{
		"LISTEN_ADDR": ":8080", "DATABASE_URL": "postgres://db/tender",
		"ENCLAVE_URL": "http://enclave:8081", "ENCLAVE_KEYS_FILE": "/keys.json",
	}
	c, err := readConfig(func(k string) string { return env[k] })
	if err != nil || c.retention != 168*time.Hour || c.pageSize != 20 || c.enclaveTimeout != 30*time.Second {
		t.Fatalf("got %+v, %v", c, err)
	}
	env["RETENTION"], env["PAGE_SIZE"] = "1m", "5"
	if c, err = readConfig(func(k string) string { return env[k] }); err != nil || c.retention != time.Minute || c.pageSize != 5 {
		t.Fatalf("got %+v, %v", c, err)
	}
	env = map[string]string{"RETENTION": "7", "PAGE_SIZE": "0", "ENCLAVE_TIMEOUT": "-1s"}
	_, err = readConfig(func(k string) string { return env[k] })
	for _, name := range []string{"LISTEN_ADDR", "DATABASE_URL", "ENCLAVE_URL", "ENCLAVE_KEYS_FILE", "ENCLAVE_TIMEOUT", "RETENTION", "PAGE_SIZE"} {
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s is not reported in %v", name, err)
		}
	}
}
