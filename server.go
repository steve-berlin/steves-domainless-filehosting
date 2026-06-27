package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

//go:embed web/login.html web/app.html
var webFS embed.FS

const cookieName = "dfs_session"

// Server wires HTTP handlers to a Store. All file blobs are sealed under the
// store's master key, so handlers encrypt on upload and decrypt on download.
type Server struct {
	store *Store
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.handleHome)
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.handleLogout)
	mux.HandleFunc("GET /api/files", s.requireAuth(s.handleList))
	mux.HandleFunc("POST /api/files", s.requireAuth(s.handleUpload))
	mux.HandleFunc("GET /api/files/{id}", s.requireAuth(s.handleDownload))
	mux.HandleFunc("DELETE /api/files/{id}", s.requireAuth(s.handleDelete))
	mux.HandleFunc("POST /api/files/{id}/share", s.requireAuth(s.handleShare))
	mux.HandleFunc("GET /s/{token}", s.handlePublic)
	return securityHeaders(mux)
}

// securityHeaders adds conservative defaults to every response.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

// requireAuth wraps a handler, resolving the session cookie to a username and
// passing it via the request context header. Unauthenticated API calls get 401.
func (s *Server) requireAuth(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := s.currentUser(r)
		if user == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "not logged in"})
			return
		}
		next(w, r, user)
	}
}

func (s *Server) currentUser(r *http.Request) string {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return ""
	}
	return s.store.SessionUser(c.Value)
}

// --- pages ---

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if s.currentUser(r) == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	servePage(w, "web/app.html")
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	servePage(w, "web/login.html")
}

func servePage(w http.ResponseWriter, name string) {
	b, err := webFS.ReadFile(name)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}

// --- auth endpoints ---

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("user")
	pass := r.FormValue("password")
	tok, err := s.store.Authenticate(name, pass)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid username or password"})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode, // primary CSRF defense
		Expires:  time.Now().Add(sessionTTL),
	})
	writeJSON(w, http.StatusOK, map[string]string{"user": name})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		s.store.EndSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- file endpoints ---

func (s *Server) handleList(w http.ResponseWriter, r *http.Request, user string) {
	files, err := s.store.ListFiles(user)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "list failed"})
		return
	}
	writeJSON(w, http.StatusOK, files)
}

// handleUpload accepts a multipart "file" field, encrypts it under the master
// key, and records it for the logged-in user.
func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request, user string) {
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing file field"})
		return
	}
	defer file.Close()

	id, err := randToken(16)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "id failed"})
		return
	}
	out, err := os.OpenFile(s.store.blobPath(id), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "write failed"})
		return
	}
	if err := Encrypt(out, file, hdr.Size, s.store.master); err != nil {
		out.Close()
		os.Remove(s.store.blobPath(id))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "encrypt failed"})
		return
	}
	out.Close()

	ct := hdr.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	f := &File{
		ID: id, Owner: user, Name: filepath.Base(hdr.Filename),
		ContentType: ct, Size: hdr.Size, CreatedAt: time.Now(),
	}
	if err := s.store.AddFile(f); err != nil {
		os.Remove(s.store.blobPath(id))
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "record failed"})
		return
	}
	log.Printf("upload %s by %s (%q, %d bytes)", id, user, f.Name, f.Size)
	writeJSON(w, http.StatusOK, f)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request, user string) {
	f, err := s.store.GetFile(r.PathValue("id"))
	if err != nil || f.Owner != user {
		http.NotFound(w, r)
		return
	}
	s.streamFile(w, r, f)
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request, user string) {
	if err := s.store.RemoveFile(r.PathValue("id"), user); err != nil {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// handleShare toggles a public link. Body {"enable": true|false}; returns the
// share token and a ready-made URL when enabled.
func (s *Server) handleShare(w http.ResponseWriter, r *http.Request, user string) {
	var body struct {
		Enable bool `json:"enable"`
	}
	json.NewDecoder(r.Body).Decode(&body)
	tok, err := s.store.SetShare(r.PathValue("id"), user, body.Enable)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	resp := map[string]string{"share": tok}
	if tok != "" {
		resp["url"] = "/s/" + tok
	}
	writeJSON(w, http.StatusOK, resp)
}

// handlePublic serves a shared file to anyone holding the token — no login.
func (s *Server) handlePublic(w http.ResponseWriter, r *http.Request) {
	f, err := s.store.FileByShare(r.PathValue("token"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	s.streamFile(w, r, f)
}

// streamFile decrypts a blob and writes it as a download.
func (s *Server) streamFile(w http.ResponseWriter, r *http.Request, f File) {
	blob, err := os.Open(s.store.blobPath(f.ID))
	if err != nil {
		http.Error(w, "blob missing", http.StatusInternalServerError)
		return
	}
	defer blob.Close()
	w.Header().Set("Content-Type", f.ContentType)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", f.Size))
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+escapeFilename(f.Name))
	w.Header().Set("Cache-Control", "no-store")
	if err := Decrypt(w, blob, s.store.master); err != nil {
		log.Printf("decrypt %s failed: %v", f.ID, err)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// escapeFilename percent-encodes a filename for RFC 5987 Content-Disposition.
func escapeFilename(name string) string {
	var b strings.Builder
	for _, c := range []byte(name) {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.IndexByte("-_.", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// listenAndServe runs the server, serving HTTPS with a self-signed cert unless
// useHTTP is set (trusted LANs only).
func (s *Server) listenAndServe(addr, publicHost string, useHTTP bool) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if useHTTP {
		log.Printf("listening on http://%s (plaintext — trusted networks only)", addr)
		return srv.ListenAndServe()
	}
	certPath := filepath.Join(s.store.dir, "cert.pem")
	keyPath := filepath.Join(s.store.dir, "key.pem")
	fp, err := ensureCert(certPath, keyPath, publicHost)
	if err != nil {
		return err
	}
	log.Printf("listening on https://%s", addr)
	log.Printf("TLS certificate SHA-256 fingerprint: %s", fp)
	log.Printf("(self-signed — share this fingerprint so users can verify it)")
	return srv.ListenAndServeTLS(certPath, keyPath)
}

// ensureCert generates a self-signed ECDSA P-256 certificate if absent and
// returns its SHA-256 fingerprint.
func ensureCert(certPath, keyPath, publicHost string) (string, error) {
	if _, err := os.Stat(certPath); err == nil {
		return certFingerprint(certPath)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", err
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "dfs"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	if host := hostOnly(publicHost); host != "" && host != "localhost" {
		if ip := net.ParseIP(host); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, host)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", err
	}
	if err := writePEM(certPath, "CERTIFICATE", der, 0o644); err != nil {
		return "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	if err := writePEM(keyPath, "PRIVATE KEY", keyDER, 0o600); err != nil {
		return "", err
	}
	return fingerprint(der), nil
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	defer f.Close()
	return pem.Encode(f, &pem.Block{Type: typ, Bytes: der})
}

func certFingerprint(certPath string) (string, error) {
	b, err := os.ReadFile(certPath)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return "", fmt.Errorf("dfs: %s is not valid PEM", certPath)
	}
	return fingerprint(block.Bytes), nil
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = hex.EncodeToString([]byte{b})
	}
	return strings.ToUpper(strings.Join(parts, ":"))
}

func hostOnly(hostport string) string {
	if hostport == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// tlsClientConfig is used by the CLI. With insecure it accepts the self-signed
// server cert.
func tlsClientConfig(insecure bool) *tls.Config {
	return &tls.Config{InsecureSkipVerify: insecure} // #nosec G402 — opt-in for self-signed hosts
}
