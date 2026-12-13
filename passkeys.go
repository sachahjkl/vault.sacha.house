package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

type record struct {
	Key      string `json:"key"`
	Count    uint32 `json:"count"`
	Eligible *bool  `json:"eligible,omitempty"`
}

type owner []webauthn.Credential

func (owner) WebAuthnID() []byte                           { return []byte("owner") }
func (owner) WebAuthnName() string                         { return "Owner" }
func (owner) WebAuthnDisplayName() string                  { return "Owner" }
func (o owner) WebAuthnCredentials() []webauthn.Credential { return o }

type ceremony struct {
	enroll  bool
	expires time.Time
	session *webauthn.SessionData
}

var encoding = base64.RawURLEncoding

func (v *vault) load() (map[string]record, error) {
	records := make(map[string]record)
	data, err := os.ReadFile(v.keyFile)
	if errors.Is(err, os.ErrNotExist) {
		return records, nil
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(data, &records) != nil || records == nil {
		return nil, fmt.Errorf("invalid passkey records")
	}
	return records, nil
}

func (v *vault) save(records map[string]record) error {
	data, err := json.Marshal(records)
	if err != nil {
		return err
	}
	tmp := v.keyFile + ".tmp"
	if err = os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, v.keyFile)
}

func (v *vault) passkey(action, ticket string, raw []byte) (any, int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := time.Now()
	for id, c := range v.pending {
		if !now.Before(c.expires) {
			delete(v.pending, id)
		}
	}
	c, found := v.pending[ticket]
	if action == "finish" {
		if !found {
			return nil, 403
		}
		delete(v.pending, ticket)
	} else if !v.starts.allow(60) {
		return nil, 429
	}

	records, err := v.load()
	if err != nil {
		return nil, 503
	}
	var user owner
	for id, r := range records {
		key, err := encoding.DecodeString(r.Key)
		if err != nil || len(key) == 0 {
			return nil, 503
		}
		handle, err := encoding.DecodeString(id)
		if err != nil || len(handle) == 0 {
			return nil, 503
		}
		cred := webauthn.Credential{ID: handle, PublicKey: key}
		cred.Authenticator.SignCount = r.Count
		if r.Eligible != nil {
			cred.Flags.BackupEligible = *r.Eligible
		}
		user = append(user, cred)
	}
	if action != "finish" {
		return v.begin(user, action == "enroll")
	}

	var cred *webauthn.Credential
	if c.enroll {
		response, e := protocol.ParseCredentialCreationResponseBytes(raw)
		if e != nil {
			return nil, 403
		}
		cred, err = v.auth.CreateCredential(user, *c.session, response)
	} else {
		response, e := protocol.ParseCredentialRequestResponseBytes(raw)
		if e != nil {
			return nil, 403
		}
		// Flask did not store backup eligibility. Commit it only after signature verification.
		for i, k := range user {
			if records[encoding.EncodeToString(k.ID)].Eligible == nil {
				user[i].Flags.BackupEligible = response.Response.AuthenticatorData.Flags.HasBackupEligible()
			}
		}
		cred, err = v.auth.ValidateLogin(user, *c.session, response)
	}
	if err != nil || cred.Authenticator.CloneWarning {
		return nil, 403
	}
	id := encoding.EncodeToString(cred.ID)
	previous, exists := records[id]
	if c.enroll && (exists || len(records) >= 12) {
		return nil, 409
	}
	if !c.enroll && !exists {
		return nil, 403
	}
	if !exists || previous.Eligible == nil || previous.Count != cred.Authenticator.SignCount {
		records[id] = record{Key: encoding.EncodeToString(cred.PublicKey), Count: cred.Authenticator.SignCount, Eligible: &cred.Flags.BackupEligible}
		if v.save(records) != nil {
			return nil, 503
		}
	}
	if c.enroll {
		return map[string]bool{"registered": true}, 200
	}
	return nil, 200
}

func (v *vault) begin(user owner, enroll bool) (any, int) {
	var options any
	var session *webauthn.SessionData
	if enroll {
		exclusions := webauthn.Credentials(user).CredentialDescriptors()
		creation, s, err := v.auth.BeginRegistration(user, webauthn.WithExclusions(exclusions))
		if err != nil {
			return nil, 503
		}
		options, session = creation.Response, s
	} else {
		if len(user) == 0 {
			return nil, 409
		}
		assertion, s, err := v.auth.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
		if err != nil {
			return nil, 503
		}
		options, session = assertion.Response, s
	}
	ticket := rand.Text()
	v.pending[ticket] = ceremony{enroll, time.Now().Add(2 * time.Minute), session}
	return map[string]any{"ticket": ticket, "options": options}, 200
}
