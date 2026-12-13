// Package external stores linked social/SSO identities (the PHP ExternalIdentityStore).
package external

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"go.laravel.com/crypt"
)

// Cipher encrypts and decrypts provider-token JSON, as PHP's Crypt::encryptString does (no PHP
// serialization). A Cipher error never needs to carry the plaintext, and the Service never repeats it.
type Cipher interface {
	Encrypt(ctx context.Context, plaintext string) (string, error)
	Decrypt(ctx context.Context, payload string) (string, error)
}

// AppCipher is the framework's application encrypter: it uses APP_KEY, APP_CIPHER and
// APP_PREVIOUS_KEYS exactly like Laravel's Crypt facade, so PHP and Go read each other's ciphertext
// as long as the key and the cipher match.
type AppCipher struct{}

// Encrypt implements Cipher.
func (AppCipher) Encrypt(ctx context.Context, plaintext string) (string, error) {
	return crypt.EncryptString(ctx, plaintext)
}

// Decrypt implements Cipher.
func (AppCipher) Decrypt(ctx context.Context, payload string) (string, error) {
	return crypt.DecryptString(ctx, payload)
}

// seal turns provider tokens into the column text: {"enc":"<ciphertext>"} when encrypting, else plain JSON.
func seal(ctx context.Context, c Cipher, tokens map[string]any, encrypt bool) (string, error) {
	plain, err := marshal(tokens)
	if err != nil {
		return "", errors.New("sp-jwt: the provider tokens are not JSON")
	}
	if !encrypt {
		return plain, nil
	}
	enc, err := c.Encrypt(ctx, plain)
	if err != nil {
		return "", errors.New("sp-jwt: the provider tokens could not be encrypted (check APP_KEY and APP_CIPHER)")
	}
	return marshal(map[string]string{"enc": enc})
}

// open reads the column text: {"enc":...} is decrypted, legacy plain JSON (rows written before
// encryption existed) is returned as is, NULL is nil.
func open(ctx context.Context, c Cipher, raw string) (map[string]any, error) {
	if raw == "" || raw == "null" {
		return nil, nil
	}
	var generic any
	if err := json.Unmarshal([]byte(raw), &generic); err != nil {
		return nil, errors.New("sp-jwt: the stored provider tokens are not JSON")
	}
	obj, ok := generic.(map[string]any)
	if !ok {
		return map[string]any{}, nil // PHP's [] (an empty array)
	}
	if enc, ok := obj["enc"].(string); ok && len(obj) == 1 {
		plain, err := c.Decrypt(ctx, enc)
		if err != nil {
			return nil, errors.New("sp-jwt: the stored provider tokens could not be decrypted (check APP_KEY, APP_CIPHER and APP_PREVIOUS_KEYS)")
		}
		var inner any
		if err := json.Unmarshal([]byte(plain), &inner); err != nil {
			return nil, errors.New("sp-jwt: the decrypted provider tokens are not JSON")
		}
		m, _ := inner.(map[string]any)
		if m == nil {
			m = map[string]any{}
		}
		return m, nil
	}
	return obj, nil
}

// marshal is json_encode without HTML escaping; an empty map is PHP's [].
func marshal(v any) (string, error) {
	if m, ok := v.(map[string]any); ok && len(m) == 0 {
		return "[]", nil
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return string(bytes.TrimRight(b.Bytes(), "\n")), nil
}
