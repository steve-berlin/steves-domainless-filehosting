package main

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, keySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func roundTrip(t *testing.T, plain []byte) {
	t.Helper()
	key := testKey(t)
	var ct bytes.Buffer
	if err := Encrypt(&ct, bytes.NewReader(plain), int64(len(plain)), key); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	var out bytes.Buffer
	if err := Decrypt(&out, bytes.NewReader(ct.Bytes()), key); err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(out.Bytes(), plain) {
		t.Fatalf("round-trip mismatch: got %d bytes, want %d", out.Len(), len(plain))
	}
}

func TestRoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 3*chunkSize + 7} {
		plain := make([]byte, n)
		rand.Read(plain)
		roundTrip(t, plain)
	}
}

func TestWrongKeyFails(t *testing.T) {
	plain := []byte("secret payload")
	var ct bytes.Buffer
	if err := Encrypt(&ct, bytes.NewReader(plain), int64(len(plain)), testKey(t)); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Decrypt(&out, bytes.NewReader(ct.Bytes()), testKey(t)); err == nil {
		t.Fatal("decrypt with wrong key should fail")
	}
}

func TestTamperDetected(t *testing.T) {
	plain := bytes.Repeat([]byte("A"), chunkSize+100)
	key := testKey(t)
	var ct bytes.Buffer
	if err := Encrypt(&ct, bytes.NewReader(plain), int64(len(plain)), key); err != nil {
		t.Fatal(err)
	}
	b := ct.Bytes()
	b[len(b)-1] ^= 0xff // flip a ciphertext bit
	var out bytes.Buffer
	if err := Decrypt(&out, bytes.NewReader(b), key); err == nil {
		t.Fatal("tampered ciphertext should fail authentication")
	}
}

func TestTruncationDetected(t *testing.T) {
	plain := bytes.Repeat([]byte("B"), 2*chunkSize)
	key := testKey(t)
	var ct bytes.Buffer
	if err := Encrypt(&ct, bytes.NewReader(plain), int64(len(plain)), key); err != nil {
		t.Fatal(err)
	}
	truncated := ct.Bytes()[:ct.Len()-chunkSize] // drop the last frame
	var out bytes.Buffer
	if err := Decrypt(&out, bytes.NewReader(truncated), key); err == nil {
		t.Fatal("truncated ciphertext should fail")
	}
}
