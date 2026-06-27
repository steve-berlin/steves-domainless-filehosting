package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
)

// Password hashing is PBKDF2-HMAC-SHA256, stdlib-only (crypto/pbkdf2, Go 1.24+).
// bcrypt/argon2 are not in the standard library; PBKDF2 is the NIST-recommended
// stdlib alternative. Stored format: "pbkdf2$<iter>$<saltB64>$<hashB64>".
const (
	pbkdf2Iter = 600_000 // OWASP 2023 floor for PBKDF2-HMAC-SHA256
	saltLen    = 16
	hashLen    = 32
	tokenLen   = 32 // session / share token entropy (bytes, see randToken in store.go)
)

var (
	errBadHash  = errors.New("dfs: malformed password hash")
	errBadCreds = errors.New("dfs: invalid username or password")
)

// hashPassword derives a fresh salted PBKDF2 hash for storage.
func hashPassword(password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iter, hashLen)
	if err != nil {
		return "", err
	}
	b64 := base64.RawStdEncoding.EncodeToString
	return "pbkdf2$" + strconv.Itoa(pbkdf2Iter) + "$" + b64(salt) + "$" + b64(dk), nil
}

// verifyPassword reports whether password matches the stored hash, in constant
// time. It returns errBadCreds on mismatch so callers can avoid leaking which of
// username/password was wrong.
func verifyPassword(stored, password string) error {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2" {
		return errBadHash
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil {
		return errBadHash
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return errBadHash
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return errBadHash
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iter, len(want))
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return errBadCreds
	}
	return nil
}
