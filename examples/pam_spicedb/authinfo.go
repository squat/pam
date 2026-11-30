package main

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
)

// authInfoLine is one line of the SSH_AUTH_INFO_0 environment variable,
// as set by OpenSSH's sshd. See expose_authinfo() in OpenSSH auth-pam.c.
type authInfoLine struct {
	method    string
	submethod string
	keyType   string // e.g. "ssh-ed25519"; empty if the method has no key
	keyBlob   []byte // wire-format public key blob; nil if none
	comment   string // trailing comment, if any
}

// parseAuthInfo parses the value of SSH_AUTH_INFO_0. Each line has the form:
//
//	method[/submethod] [key-type base64-key-blob] [comment]
//
// The key fields are only present for methods that involve a public key
// (publickey, hostbased). Lines without a key are preserved with an empty
// keyType. A line whose second token is not valid base64 is treated as a
// plain method line (no key), not dropped.
func parseAuthInfo(v string) []authInfoLine {
	var lines []authInfoLine
	for _, line := range strings.Split(v, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		l := authInfoLine{}
		m := fields[0]
		if i := strings.IndexByte(m, '/'); i >= 0 {
			l.method, l.submethod = m[:i], m[i+1:]
		} else {
			l.method = m
		}
		rest := fields[1:]
		// A key line is "<key-type> <base64-blob>" with an optional trailing
		// comment. Anything else (password, keyboard-interactive, or a method
		// with arbitrary info) has no key and is kept without one.
		if len(rest) >= 2 {
			blob, err := base64.StdEncoding.DecodeString(rest[1])
			if err == nil {
				l.keyType = rest[0]
				l.keyBlob = blob
				if len(rest) > 2 {
					l.comment = strings.Join(rest[2:], " ")
				}
			}
		}
		lines = append(lines, l)
	}
	return lines
}

// keyDigest returns the SHA256 digest of a public key's raw wire-format blob,
// encoded as unpadded standard base64 (the same bytes `ssh-keygen -lf` prints
// after "SHA256:"). The result contains only characters valid in a SpiceDB
// object id ([A-Za-z0-9+/]), so it is used directly as the subject object id.
// It reports ok=false when the blob is a certificate (type name ending in
// "-cert-v01@openssh.com") or cannot be read; this module only validates plain
// public keys.
func keyDigest(blob []byte) (string, bool) {
	if len(blob) < 5 {
		return "", false
	}
	n := int(blob[0])<<24 | int(blob[1])<<16 | int(blob[2])<<8 | int(blob[3])
	if n <= 0 || 4+n > len(blob) {
		return "", false
	}
	typeName := string(blob[4 : 4+n])
	if strings.HasSuffix(typeName, "-cert-v01@openssh.com") {
		return "", false // certificates are not validated by this module
	}
	sum := sha256.Sum256(blob)
	return base64.RawStdEncoding.EncodeToString(sum[:]), true
}

// keyFingerprint returns the "SHA256:<base64>" fingerprint of a public key,
// matching `ssh-keygen -lf` output. It reports ok=false for certificates or
// unreadable blobs (see keyDigest).
func keyFingerprint(blob []byte) (string, bool) {
	digest, ok := keyDigest(blob)
	if !ok {
		return "", false
	}
	return "SHA256:" + digest, true
}
