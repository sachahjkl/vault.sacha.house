package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/alexedwards/argon2id"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

//go:embed public/*
var assets embed.FS

type vault struct {
	origin, host, hash, snapshot, keyFile string
	auth                                  *webauthn.WebAuthn
	password                              sync.Mutex
	attempts                              window
	mu                                    sync.Mutex
	starts                                window
	pending                               map[string]ceremony
}

type window []time.Time

func (w *window) allow(max int) bool {
	now := time.Now()
	for len(*w) > 0 && now.Sub((*w)[0]) >= time.Minute {
		*w = (*w)[1:]
	}
	if len(*w) >= max {
		return false
	}
	*w = append(*w, now)
	return true
}

func newVault(origin, hash, snapshot, keyFile string) (*vault, error) {
	u, err := url.Parse(origin)
	if err != nil {
		return nil, err
	}
	hash = strings.TrimSpace(hash)
	if _, _, _, err := argon2id.DecodeHash(hash); err != nil || !strings.HasPrefix(hash, "$argon2id$") {
		return nil, fmt.Errorf("invalid site password hash")
	}
	auth, err := webauthn.New(&webauthn.Config{
		RPID: u.Hostname(), RPDisplayName: "Personal vault", RPOrigins: []string{origin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired},
	})
	if err != nil {
		return nil, err
	}
	v := &vault{origin: origin, host: u.Host, hash: hash, snapshot: snapshot, keyFile: keyFile, auth: auth, pending: make(map[string]ceremony)}
	_, err = v.load()
	return v, err
}

func main() {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		log.Fatal("Missing systemd credentials")
	}
	hash, err := os.ReadFile(filepath.Join(dir, "password-hash"))
	if err != nil {
		log.Fatal(err)
	}
	v, err := newVault("https://vault.sacha.house", string(hash), "/run/vault-snapshot/current.kdbx", "/data/VaultAuth/keys.json")
	if err != nil {
		log.Fatal(err)
	}
	server := http.Server{Addr: "127.0.0.1:18764", Handler: v, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 2 * time.Minute, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	log.Fatal(server.ListenAndServe())
}

func (v *vault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), display-capture=()")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
	if r.Host != v.host {
		w.WriteHeader(403)
		return
	}
	if r.Method == "GET" || r.Method == "HEAD" {
		path := r.URL.Path
		if path == "/" {
			path = "/index.html"
		}
		if path == "/reader.js" {
			h.Set("Content-Security-Policy", "default-src 'none'; script-src 'wasm-unsafe-eval'")
		}
		data, err := assets.ReadFile("public" + path)
		if err != nil {
			w.WriteHeader(404)
			return
		}
		kind := mime.TypeByExtension(filepath.Ext(path))
		if filepath.Ext(path) == ".woff2" {
			kind = "font/woff2"
		}
		h.Set("Content-Type", kind)
		w.Write(data)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.Header.Get("Origin") != v.origin || err != nil || media != "application/json" {
		w.WriteHeader(403)
		return
	}
	var b struct {
		Password, Ticket string
		Credential       json.RawMessage
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
	if err != nil || json.Unmarshal(data, &b) != nil {
		w.WriteHeader(400)
		return
	}
	action := strings.TrimPrefix(r.URL.Path, "/access/")
	if action == "password" || action == "enroll" {
		if code := v.check(b.Password); code != 200 {
			w.WriteHeader(code)
			return
		}
	}
	switch action {
	case "password":
		v.deliver(w)
	case "enroll", "login", "finish":
		reply, status := v.passkey(action, b.Ticket, b.Credential)
		if status != 200 {
			w.WriteHeader(status)
			return
		}
		if reply == nil {
			v.deliver(w)
			return
		}
		h.Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(reply)
	default:
		w.WriteHeader(404)
	}
}

func (v *vault) check(password string) int {
	if password == "" || len([]rune(password)) > 1024 {
		return 403
	}
	if !v.password.TryLock() {
		return 429
	}
	defer v.password.Unlock()
	if !v.attempts.allow(8) {
		return 429
	}
	if ok, err := argon2id.ComparePasswordAndHash(password, v.hash); err != nil || !ok {
		return 403
	}
	return 200
}

func (v *vault) deliver(w http.ResponseWriter) {
	f, err := os.Open(v.snapshot)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	io.Copy(w, f)
}
