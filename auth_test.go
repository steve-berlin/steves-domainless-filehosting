package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPasswordRoundTrip(t *testing.T) {
	hash, err := hashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyPassword(hash, "correct horse battery staple"); err != nil {
		t.Fatalf("verify should succeed: %v", err)
	}
	if err := verifyPassword(hash, "wrong password"); err == nil {
		t.Fatal("verify should fail for wrong password")
	}
}

func TestPasswordSaltsDiffer(t *testing.T) {
	a, _ := hashPassword("same")
	b, _ := hashPassword("same")
	if a == b {
		t.Fatal("two hashes of the same password must differ (random salt)")
	}
}

func TestMalformedHash(t *testing.T) {
	if err := verifyPassword("not-a-valid-hash", "x"); err != errBadHash {
		t.Fatalf("want errBadHash, got %v", err)
	}
}

// TestStoreAuthAndFiles exercises the store end to end in a temp dir.
func TestStoreAuthAndFiles(t *testing.T) {
	dir := t.TempDir()
	store, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := hashPassword("hunter22")
	if err := store.AddUser("alice", hash); err != nil {
		t.Fatal(err)
	}
	if err := store.AddUser("alice", hash); err != errExists {
		t.Fatalf("duplicate user should fail with errExists, got %v", err)
	}

	tok, err := store.Authenticate("alice", "hunter22")
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if store.SessionUser(tok) != "alice" {
		t.Fatal("session should resolve to alice")
	}
	if _, err := store.Authenticate("alice", "wrong"); err != errBadCreds {
		t.Fatalf("bad password should fail, got %v", err)
	}

	f := &File{ID: "f1", Owner: "alice", Name: "a.txt", Size: 3}
	if err := store.AddFile(f); err != nil {
		t.Fatal(err)
	}
	// blob must exist for share/remove parity; create a dummy.
	os.WriteFile(filepath.Join(dir, "blobs", "f1"), []byte("x"), 0o600)

	share, err := store.SetShare("f1", "alice", true)
	if err != nil || share == "" {
		t.Fatalf("set share: %v", err)
	}
	got, err := store.FileByShare(share)
	if err != nil || got.ID != "f1" {
		t.Fatalf("file by share: %v", err)
	}
	if _, err := store.SetShare("f1", "bob", true); err != errNotFound {
		t.Fatal("non-owner should not be able to share")
	}

	if err := store.RemoveFile("f1", "bob"); err != errNotFound {
		t.Fatal("non-owner should not delete")
	}
	if err := store.RemoveFile("f1", "alice"); err != nil {
		t.Fatal(err)
	}
	files, _ := store.ListFiles("alice")
	if len(files) != 0 {
		t.Fatalf("expected no files after delete, got %d", len(files))
	}
}
