package main

import (
	"bytes"
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alexedwards/argon2id"
)

func fixture(t *testing.T, origin, password, path string) *vault {
	t.Helper()
	hash, err := argon2id.CreateHash(password, argon2id.DefaultParams)
	if err != nil {
		t.Fatal(err)
	}
	v, err := newVault(origin, hash+"\n", "testdata/example.kdbx", path)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAccess(t *testing.T) {
	const origin = "https://vault.sacha.house"
	path := filepath.Join(t.TempDir(), "keys.json")
	v := fixture(t, origin, "first", path)
	post := func(action, source, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", origin+"/access/"+action, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", source)
		w := httptest.NewRecorder()
		v.ServeHTTP(w, r)
		return w
	}
	data, err := os.ReadFile(v.snapshot)
	if err != nil {
		t.Fatal(err)
	}
	const first = `{"password":"first"}`
	if post("password", "https://example.net", first).Code != 403 {
		t.Fatal("wrong origin accepted")
	}
	if !bytes.Equal(post("password", origin, first).Body.Bytes(), data) {
		t.Fatal("wrong snapshot")
	}
	if post("enroll", origin, first).Code != 200 {
		t.Fatal("registration failed")
	}
	for ticket := range v.pending {
		body := `{"ticket":"` + ticket + `","credential":{}}`
		if post("finish", origin, body).Code != 403 || len(v.pending) != 0 {
			t.Fatal("invalid response did not consume ticket")
		}
	}
	v = fixture(t, origin, "second", path)
	if post("password", origin, first).Code != 403 || post("password", origin, `{"password":"second"}`).Code != 200 {
		t.Fatal("rotation failed")
	}
}

func TestBrowser(t *testing.T) {
	if os.Getenv("PLAYWRIGHT") == "" {
		t.Skip("run the browser flake check")
	}
	s := httptest.NewUnstartedServer(nil)
	origin := "http://localhost:" + strings.Split(s.Listener.Addr().String(), ":")[1]
	v := fixture(t, origin, "fixture-site-password", filepath.Join(t.TempDir(), "keys.json"))
	s.Config.Handler = v
	s.Start()
	defer s.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "test.mjs", origin, v.keyFile)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	rotated := fixture(t, origin, "rotated", v.keyFile)
	records, err := rotated.load()
	if err != nil || len(records) != 1 {
		t.Fatal("missing registration after rotation")
	}
	for _, key := range records {
		if key.Eligible == nil || key.Count == 0 {
			t.Fatal("assertion not persisted")
		}
	}
}
