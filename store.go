package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"
)

// User is an account. Pass is the PBKDF2 hash (see auth.go); the plaintext
// password is never stored.
type User struct {
	Name      string    `json:"name"`
	Pass      string    `json:"pass"`
	CreatedAt time.Time `json:"createdAt"`
}

// File is the server-side record for one stored file. The blob on disk is the
// DFS1 container sealed under the server master key; Size is the plaintext size.
// Share, when non-empty, is a public bearer token granting unauthenticated
// download via /s/<token>.
type File struct {
	ID          string    `json:"id"`
	Owner       string    `json:"owner"`
	Name        string    `json:"name"`
	ContentType string    `json:"contentType"`
	Size        int64     `json:"size"`
	CreatedAt   time.Time `json:"createdAt"`
	Share       string    `json:"share,omitempty"`
}

// session is an in-memory login. Sessions are intentionally not persisted:
// restarting the server logs everyone out, which is acceptable and avoids
// writing bearer tokens to disk.
type session struct {
	user    string
	expires time.Time
}

var (
	errNotFound = errors.New("not found")
	errExists   = errors.New("already exists")
)

const sessionTTL = 24 * time.Hour

// Store is the on-disk state for a data directory. Like the reference project,
// the manifest is re-read under an advisory file lock on every operation so the
// long-running server and one-shot CLI commands never clobber each other.
// Sessions are the one exception: they live only in this process's memory.
type Store struct {
	dir      string
	mu       sync.Mutex
	master   []byte // 32-byte at-rest key, loaded once
	sessMu   sync.Mutex
	sessions map[string]session
}

func openStore(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, sessions: map[string]session{}}
	if err := s.loadMaster(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) lockPath() string          { return filepath.Join(s.dir, ".lock") }
func (s *Store) blobPath(id string) string { return filepath.Join(s.dir, "blobs", id) }

// loadMaster reads master.key, generating it on first run. It holds the at-rest
// encryption key and must never be committed (it is git-ignored with the rest of
// the data dir).
func (s *Store) loadMaster() error {
	path := filepath.Join(s.dir, "master.key")
	b, err := os.ReadFile(path)
	if err == nil && len(b) == keySize {
		s.master = b
		return nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return err
	}
	s.master = key
	return nil
}

// withLock serializes data-dir access across processes (shared lock for reads,
// exclusive for writes) and across goroutines within this process.
func (s *Store) withLock(exclusive bool, fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.lockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

// --- persistence helpers ---

type manifest struct {
	Users map[string]*User `json:"users"`
	Files map[string]*File `json:"files"`
}

func (s *Store) load() (*manifest, error) {
	m := &manifest{Users: map[string]*User{}, Files: map[string]*File{}}
	b, err := os.ReadFile(filepath.Join(s.dir, "manifest.json"))
	if errors.Is(err, os.ErrNotExist) || len(b) == 0 {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, m); err != nil {
		return nil, err
	}
	if m.Users == nil {
		m.Users = map[string]*User{}
	}
	if m.Files == nil {
		m.Files = map[string]*File{}
	}
	return m, nil
}

func (s *Store) save(m *manifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, "manifest.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.dir, "manifest.json"))
}

// --- user operations ---

// AddUser creates an account with the given PBKDF2 hash.
func (s *Store) AddUser(name, passHash string) error {
	return s.withLock(true, func() error {
		m, err := s.load()
		if err != nil {
			return err
		}
		if _, ok := m.Users[name]; ok {
			return errExists
		}
		m.Users[name] = &User{Name: name, Pass: passHash, CreatedAt: time.Now()}
		return s.save(m)
	})
}

// RemoveUser deletes an account and all of its files (and their blobs).
func (s *Store) RemoveUser(name string) error {
	return s.withLock(true, func() error {
		m, err := s.load()
		if err != nil {
			return err
		}
		if _, ok := m.Users[name]; !ok {
			return errNotFound
		}
		delete(m.Users, name)
		for id, f := range m.Files {
			if f.Owner == name {
				os.Remove(s.blobPath(id))
				delete(m.Files, id)
			}
		}
		return s.save(m)
	})
}

// ListUsers returns all accounts, newest first.
func (s *Store) ListUsers() ([]User, error) {
	var out []User
	err := s.withLock(false, func() error {
		m, err := s.load()
		if err != nil {
			return err
		}
		for _, u := range m.Users {
			out = append(out, *u)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, err
}

// --- authentication ---

// Authenticate verifies a username/password and, on success, mints an in-memory
// session token.
func (s *Store) Authenticate(name, password string) (string, error) {
	var hash string
	err := s.withLock(false, func() error {
		m, err := s.load()
		if err != nil {
			return err
		}
		u, ok := m.Users[name]
		if !ok {
			return errBadCreds
		}
		hash = u.Pass
		return nil
	})
	if err != nil {
		return "", err
	}
	if verifyPassword(hash, password) != nil {
		return "", errBadCreds
	}
	tok, err := randToken(tokenLen)
	if err != nil {
		return "", err
	}
	s.sessMu.Lock()
	s.sessions[tok] = session{user: name, expires: time.Now().Add(sessionTTL)}
	s.sessMu.Unlock()
	return tok, nil
}

// SessionUser returns the username for a live session token, or "" if invalid.
func (s *Store) SessionUser(tok string) string {
	if tok == "" {
		return ""
	}
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	se, ok := s.sessions[tok]
	if !ok {
		return ""
	}
	if time.Now().After(se.expires) {
		delete(s.sessions, tok)
		return ""
	}
	return se.user
}

// EndSession invalidates a session token (logout).
func (s *Store) EndSession(tok string) {
	s.sessMu.Lock()
	delete(s.sessions, tok)
	s.sessMu.Unlock()
}

// --- file operations ---

// AddFile records a new file. The caller has already written the ciphertext blob.
func (s *Store) AddFile(f *File) error {
	return s.withLock(true, func() error {
		m, err := s.load()
		if err != nil {
			return err
		}
		m.Files[f.ID] = f
		return s.save(m)
	})
}

// GetFile returns a copy of one file record.
func (s *Store) GetFile(id string) (File, error) {
	var out File
	err := s.withLock(false, func() error {
		m, err := s.load()
		if err != nil {
			return err
		}
		f, ok := m.Files[id]
		if !ok {
			return errNotFound
		}
		out = *f
		return nil
	})
	return out, err
}

// FileByShare resolves a public share token to its file, in constant time.
func (s *Store) FileByShare(token string) (File, error) {
	var out File
	err := s.withLock(false, func() error {
		m, err := s.load()
		if err != nil {
			return err
		}
		for _, f := range m.Files {
			if f.Share != "" && subtle.ConstantTimeCompare([]byte(f.Share), []byte(token)) == 1 {
				out = *f
				return nil
			}
		}
		return errNotFound
	})
	return out, err
}

// SetShare toggles a public share token on a file (empty token disables it) and
// returns the resulting token.
func (s *Store) SetShare(id, owner string, enable bool) (string, error) {
	var tok string
	err := s.withLock(true, func() error {
		m, err := s.load()
		if err != nil {
			return err
		}
		f, ok := m.Files[id]
		if !ok || f.Owner != owner {
			return errNotFound
		}
		if enable {
			if f.Share == "" {
				if f.Share, err = randToken(tokenLen); err != nil {
					return err
				}
			}
			tok = f.Share
		} else {
			f.Share = ""
		}
		return s.save(m)
	})
	return tok, err
}

// RemoveFile deletes a file record and its blob. If owner is non-empty it must
// match (ownership check for API callers); the CLI passes "" to force-delete.
func (s *Store) RemoveFile(id, owner string) error {
	return s.withLock(true, func() error {
		m, err := s.load()
		if err != nil {
			return err
		}
		f, ok := m.Files[id]
		if !ok || (owner != "" && f.Owner != owner) {
			return errNotFound
		}
		delete(m.Files, id)
		if err := s.save(m); err != nil {
			return err
		}
		if err := os.Remove(s.blobPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
}

// ListFiles returns files, newest first. If owner is non-empty, only that user's
// files; otherwise all files (CLI/admin view).
func (s *Store) ListFiles(owner string) ([]File, error) {
	var out []File
	err := s.withLock(false, func() error {
		m, err := s.load()
		if err != nil {
			return err
		}
		for _, f := range m.Files {
			if owner == "" || f.Owner == owner {
				out = append(out, *f)
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, err
}

// randToken returns n random bytes as an unpadded URL-safe base64 string.
func randToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
