package ssh

import (
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// generateTestKey generates a real key pair with ssh-keygen and returns the
// public key text exactly as sshd places it in SSH_AUTH_INFO_0: the two
// tokens "<key-type> <base64-blob>" (see sshkey_format_text). It also returns
// the SHA256 fingerprint as printed by `ssh-keygen -lf`. This ensures the
// parser is tested against genuine sshd-produced data rather than
// hand-crafted blobs.
func generateTestKey(t *testing.T, alg string) (keyText, fingerprint string) {
	t.Helper()
	dir := t.TempDir()
	keyPath := dir + "/key"
	cmd := exec.Command("ssh-keygen", "-t", alg, "-N", "", "-C", "test@host", "-f", keyPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen %s failed: %v\n%s", alg, err, out)
	}
	cmd = exec.Command("ssh-keygen", "-l", "-f", keyPath+".pub")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("ssh-keygen -l failed: %v", err)
	}
	// output: "<bits> <SHA256:xxx comment> (ED25519)"
	fields := strings.Fields(string(out))
	fingerprint = fields[1]

	pubBytes, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatalf("reading public key: %v", err)
	}
	// The .pub file is "type base64-blob comment"; sshd emits the first two
	// tokens (type and blob) into session_info.
	pf := strings.Fields(string(pubBytes))
	keyText = pf[0] + " " + pf[1]
	return keyText, fingerprint
}

// wantLine describes the expected parse of one line of SSH_AUTH_INFO_0.
type wantLine struct {
	method     string
	submethod  string
	hasKey     bool
	comment    string // only checked when hasKey is true and commentSet is true
	commentSet bool
}

func TestParseAuthInfo(t *testing.T) {
	// Cases that need a real key reference one of these; the rest are static.
	keys := map[string]struct{ text, fp string }{}
	keyFor := func(alg string) (string, string) {
		if k, ok := keys[alg]; ok {
			return k.text, k.fp
		}
		text, fp := generateTestKey(t, alg)
		keys[alg] = struct{ text, fp string }{text, fp}
		return text, fp
	}

	tests := []struct {
		name  string
		input func() string
		// fpFor returns the `ssh-keygen -lf` fingerprint of the key used in this
		// case, so key lines are checked against real ssh-keygen output. Nil
		// when the case has no key.
		fpFor func() string
		want  []wantLine
	}{
		{
			name:  "empty",
			input: func() string { return "" },
			want:  nil,
		},
		{
			name:  "blank lines only",
			input: func() string { return "\n\n" },
			want:  nil,
		},
		{
			// Multi-line values: sshd joins lines with \n (see expose_authinfo).
			// The publickey line carries the key plus a trailing comment; the
			// keyboard-interactive line has no key.
			name: "publickey ed25519 with comment and keyless method",
			input: func() string {
				text, _ := keyFor("ed25519")
				return "publickey " + text + " test@host" + "\nkeyboard-interactive/pam\n"
			},
			fpFor: func() string { _, fp := keyFor("ed25519"); return fp },
			want: []wantLine{
				{method: "publickey", hasKey: true, comment: "test@host", commentSet: true},
				{method: "keyboard-interactive", submethod: "pam"},
			},
		},
		{
			name: "publickey rsa with comment and keyless method",
			input: func() string {
				text, _ := keyFor("rsa")
				return "publickey " + text + " test@host" + "\nkeyboard-interactive/pam\n"
			},
			fpFor: func() string { _, fp := keyFor("rsa"); return fp },
			want: []wantLine{
				{method: "publickey", hasKey: true, comment: "test@host", commentSet: true},
				{method: "keyboard-interactive", submethod: "pam"},
			},
		},
		{
			name: "multi-factor with key and custom otp method",
			input: func() string {
				text, _ := keyFor("ed25519")
				return "publickey " + text + " a@b" + "\ncustom/otp 12345678\n"
			},
			fpFor: func() string { _, fp := keyFor("ed25519"); return fp },
			want: []wantLine{
				{method: "publickey", hasKey: true, comment: "a@b", commentSet: true},
				{method: "custom", submethod: "otp"},
			},
		},
		{
			// A second token that is not valid base64 means the line carries no
			// key; it is kept as a plain method line rather than dropped. The
			// well-formed line keeps its blob.
			name: "malformed key line kept without blob",
			input: func() string {
				text, _ := keyFor("ed25519")
				return "publickey not-a-valid-key-blob!!!" + "\npublickey " + text + "\n"
			},
			fpFor: func() string { _, fp := keyFor("ed25519"); return fp },
			want: []wantLine{
				{method: "publickey"},
				{method: "publickey", hasKey: true},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lines := ParseAuthInfo(tt.input())
			if len(lines) != len(tt.want) {
				t.Fatalf("expected %d lines, got %d: %+v", len(tt.want), len(lines), lines)
			}
			for i, w := range tt.want {
				l := lines[i]
				if l.Method != w.method || l.Submethod != w.submethod {
					t.Errorf("line %d method = %q/%q, want %q/%q", i, l.Method, l.Submethod, w.method, w.submethod)
				}
				if !w.hasKey {
					if l.Key != nil {
						t.Errorf("line %d: expected no key, got %+v", i, l.Key)
					}
					continue
				}
				if l.Key == nil {
					t.Errorf("line %d: expected key, got none", i)
					continue
				}
				got, err := l.Key.Fingerprint()
				if err != nil {
					t.Errorf("line %d: Fingerprint returned error for a plain key: %v", i, err)
					continue
				}
				// The fingerprint must match `ssh-keygen -lf` for the same blob.
				if got != tt.fpFor() {
					t.Errorf("line %d: fingerprint = %s, want %s (ssh-keygen -lf)", i, got, tt.fpFor())
				}
				if w.commentSet && l.Comment != w.comment {
					t.Errorf("line %d: comment = %q, want %q", i, l.Comment, w.comment)
				}
			}
		})
	}
}

// TestFingerprintRejectsCertificate verifies that a certificate blob is not
// treated as a valid plain key.
func TestFingerprintRejectsCertificate(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("ssh-keygen", args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen %v: %v\n%s", args, err, out)
		}
	}

	run("-t", "ed25519", "-N", "", "-f", dir+"/ca")
	run("-t", "ed25519", "-N", "", "-C", "user@host", "-f", dir+"/user")
	run("-s", dir+"/ca", "-I", "test-cert", "-n", "alice,bob", "-V", "+52w", dir+"/user.pub")

	certBytes, err := os.ReadFile(dir + "/user-cert.pub")
	if err != nil {
		t.Fatalf("reading cert: %v", err)
	}
	cf := strings.Fields(string(certBytes))
	if !strings.HasSuffix(cf[0], "-cert-v01@openssh.com") {
		t.Fatalf("unexpected cert type %q", cf[0])
	}
	certBlob, err := base64.StdEncoding.DecodeString(cf[1])
	if err != nil {
		t.Fatal(err)
	}

	k := &Key{Type: cf[0], Blob: certBlob}
	if _, err := k.Fingerprint(); !errors.Is(err, ErrCertificate) {
		t.Errorf("expected Fingerprint to return ErrCertificate, got %v", err)
	}

	// A cert line in SSH_AUTH_INFO_0 must therefore yield no usable id.
	v := "publickey " + cf[0] + " " + cf[1] + "\n"
	lines := ParseAuthInfo(v)
	if len(lines) != 1 || lines[0].Key == nil {
		t.Fatalf("expected one key line, got %+v", lines)
	}
	if _, err := lines[0].Key.Fingerprint(); !errors.Is(err, ErrCertificate) {
		t.Errorf("parsed cert line should not yield a fingerprint, got %v", err)
	}
}

// TestFingerprintRejectsMalformedBlob verifies that unreadable blobs report
// ErrMalformedBlob.
func TestFingerprintRejectsMalformedBlob(t *testing.T) {
	for _, blob := range [][]byte{nil, {0x01}, {0xff, 0xff, 0xff, 0xff, 0x01}} {
		k := &Key{Type: "ssh-ed25519", Blob: blob}
		if _, err := k.Fingerprint(); !errors.Is(err, ErrMalformedBlob) {
			t.Errorf("blob %x: expected ErrMalformedBlob, got %v", blob, err)
		}
	}
}
