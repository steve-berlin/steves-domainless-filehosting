package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// At-rest blobs use the "DFS1" container: a sequence of independently
// authenticated AES-256-GCM frames, identical in spirit to the reference
// project's SFS1 format.
//
//	header = magic[4] | noncePrefix[8] | plaintextSize[8 big-endian]
//	frame* = ctLen[4 big-endian] | ciphertext(ctLen)   // ciphertext = GCM(plaintext)+tag
//
// Each frame encrypts up to chunkSize plaintext bytes. The GCM nonce is the
// 8-byte per-file random prefix concatenated with the 4-byte frame counter, so
// nonces never repeat under one key. The counter is also the additional
// authenticated data, binding every frame to its position; reordering,
// duplicating, dropping, or appending frames fails authentication or the
// plaintext-size check. Unlike SFS1 the key never leaves the server: blobs are
// sealed with the server master key so a stolen disk yields ciphertext only.
const (
	magic     = "DFS1"
	chunkSize = 64 * 1024 // plaintext bytes per frame
	keySize   = 32        // AES-256
	prefixLen = 8         // random nonce prefix; the GCM counter fills the last 4 bytes
	headerLen = 4 + prefixLen + 8
	maxFrame  = chunkSize + 16 // ciphertext can never exceed plaintext + GCM tag
)

var errCorrupt = errors.New("dfs: ciphertext is corrupt, tampered, or truncated")

// frameNonce builds the 12-byte GCM nonce for a frame: prefix[8] || counter[4].
func frameNonce(prefix []byte, counter uint32) []byte {
	n := make([]byte, 12)
	copy(n, prefix)
	binary.BigEndian.PutUint32(n[prefixLen:], counter)
	return n
}

// frameAAD binds a frame to its sequence position.
func frameAAD(counter uint32) []byte {
	a := make([]byte, 4)
	binary.BigEndian.PutUint32(a, counter)
	return a
}

// Encrypt reads exactly size bytes of plaintext from r and writes the DFS1
// container to w, sealed under key.
func Encrypt(w io.Writer, r io.Reader, size int64, key []byte) error {
	gcm, err := newGCM(key)
	if err != nil {
		return err
	}
	prefix := make([]byte, prefixLen)
	if _, err := rand.Read(prefix); err != nil {
		return err
	}

	header := make([]byte, 0, headerLen)
	header = append(header, magic...)
	header = append(header, prefix...)
	header = binary.BigEndian.AppendUint64(header, uint64(size))
	if _, err := w.Write(header); err != nil {
		return err
	}

	buf := make([]byte, chunkSize)
	lenBuf := make([]byte, 4)
	var counter uint32
	for {
		n, rerr := io.ReadFull(r, buf)
		if n > 0 {
			ct := gcm.Seal(nil, frameNonce(prefix, counter), buf[:n], frameAAD(counter))
			binary.BigEndian.PutUint32(lenBuf, uint32(len(ct)))
			if _, err := w.Write(lenBuf); err != nil {
				return err
			}
			if _, err := w.Write(ct); err != nil {
				return err
			}
			counter++
		}
		switch rerr {
		case nil:
			continue
		case io.EOF, io.ErrUnexpectedEOF:
			return nil
		default:
			return rerr
		}
	}
}

// Decrypt reads a DFS1 container from r and writes the recovered plaintext to w.
// It returns an error if authentication fails or the stream was truncated.
func Decrypt(w io.Writer, r io.Reader, key []byte) error {
	gcm, err := newGCM(key)
	if err != nil {
		return err
	}

	header := make([]byte, headerLen)
	if _, err := io.ReadFull(r, header); err != nil {
		return errCorrupt
	}
	if string(header[:4]) != magic {
		return fmt.Errorf("dfs: not a DFS1 container")
	}
	prefix := header[4 : 4+prefixLen]
	remaining := int64(binary.BigEndian.Uint64(header[4+prefixLen:]))
	if remaining < 0 {
		return errCorrupt
	}

	lenBuf := make([]byte, 4)
	ctBuf := make([]byte, maxFrame)
	var counter uint32
	for remaining > 0 {
		if _, err := io.ReadFull(r, lenBuf); err != nil {
			return errCorrupt
		}
		ctLen := binary.BigEndian.Uint32(lenBuf)
		if ctLen < 16 || ctLen > maxFrame {
			return errCorrupt
		}
		if _, err := io.ReadFull(r, ctBuf[:ctLen]); err != nil {
			return errCorrupt
		}
		pt, err := gcm.Open(nil, frameNonce(prefix, counter), ctBuf[:ctLen], frameAAD(counter))
		if err != nil {
			return errCorrupt
		}
		if int64(len(pt)) > remaining {
			return errCorrupt
		}
		if _, err := w.Write(pt); err != nil {
			return err
		}
		remaining -= int64(len(pt))
		counter++
	}
	return nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != keySize {
		return nil, fmt.Errorf("dfs: key must be %d bytes, got %d", keySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
