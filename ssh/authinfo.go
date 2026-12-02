// Package ssh parses SSH authentication data provided to PAM modules,
// primarily the SSH_AUTH_INFO_0 environment variable set by OpenSSH's sshd.
package ssh

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// ErrCertificate is returned when a key blob is an OpenSSH certificate rather
// than a plain public key.
var ErrCertificate = errors.New("ssh: key is a certificate")

// ErrMalformedBlob is returned when a key blob cannot be read as a wire-format
// public key.
var ErrMalformedBlob = errors.New("ssh: malformed key blob")

// Key is an SSH public key in wire format.
type Key struct {
	Type string // e.g. "ssh-ed25519"
	Blob []byte // wire-format public key blob
}

// Fingerprint returns the "SHA256:<base64>" fingerprint of the key, matching
// `ssh-keygen -lf` output. It returns an error when the key is a certificate
// (ErrCertificate) or the blob cannot be read (ErrMalformedBlob).
func (k *Key) Fingerprint() (string, error) {
	if len(k.Blob) < 5 {
		return "", ErrMalformedBlob
	}
	n := int(k.Blob[0])<<24 | int(k.Blob[1])<<16 | int(k.Blob[2])<<8 | int(k.Blob[3])
	if n <= 0 || 4+n > len(k.Blob) {
		return "", ErrMalformedBlob
	}
	typeName := string(k.Blob[4 : 4+n])
	if strings.HasSuffix(typeName, "-cert-v01@openssh.com") {
		return "", fmt.Errorf("%w: %s", ErrCertificate, typeName)
	}
	sum := sha256.Sum256(k.Blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), nil
}

// Line is one line of the SSH_AUTH_INFO_0 environment variable.
type Line struct {
	Method    string // e.g. "publickey"
	Submethod string // part after "/", e.g. "pam"; empty if none
	Key       *Key   // public key used by the method; nil if the method has no key
	Comment   string // trailing comment, if any
}

// ParseAuthInfo parses the value of SSH_AUTH_INFO_0, as set by OpenSSH's
// sshd. See expose_authinfo() in OpenSSH auth-pam.c. Each line has the form:
//
//	method[/submethod] [key-type base64-key-blob] [comment]
//
// The key fields are only present for methods that involve a public key
// (publickey, hostbased). Lines without a key are preserved with a nil Key. A
// line whose second token is not valid base64 is treated as a plain method
// line (no key), not dropped.
func ParseAuthInfo(v string) []Line {
	var lines []Line
	for _, line := range strings.Split(v, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		l := Line{}
		m := fields[0]
		if i := strings.IndexByte(m, '/'); i >= 0 {
			l.Method, l.Submethod = m[:i], m[i+1:]
		} else {
			l.Method = m
		}
		rest := fields[1:]
		// A key line is "<key-type> <base64-blob>" with an optional trailing
		// comment. Anything else (password, keyboard-interactive, or a method
		// with arbitrary info) has no key and is kept without one.
		if len(rest) >= 2 {
			blob, err := base64.StdEncoding.DecodeString(rest[1])
			if err == nil {
				l.Key = &Key{Type: rest[0], Blob: blob}
				if len(rest) > 2 {
					l.Comment = strings.Join(rest[2:], " ")
				}
			}
		}
		lines = append(lines, l)
	}
	return lines
}
