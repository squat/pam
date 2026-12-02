//go:build integration

package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"github.com/authzed/authzed-go/v1"
	ds "github.com/authzed/spicedb/pkg/cmd/datastore"
	srv "github.com/authzed/spicedb/pkg/cmd/server"
	"github.com/authzed/spicedb/pkg/cmd/util"
	"github.com/squat/pam/ssh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// generateTestKey generates a real key pair with ssh-keygen and returns the
// public key text exactly as sshd places it in SSH_AUTH_INFO_0: the two
// tokens "<key-type> <base64-blob>". It also returns the SHA256 fingerprint
// as printed by `ssh-keygen -lf`. This is a local copy of the helper in the
// pam/ssh package's tests, duplicated here because this file is gated by the
// "integration" build tag.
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

// subjectID derives the SpiceDB subject id the module computes for a public
// key line: the bare SHA256 digest of the wire-format blob.
func subjectID(t *testing.T, keyText string) string {
	t.Helper()
	fields := strings.Fields(keyText)
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		t.Fatalf("decoding key blob: %v", err)
	}
	fp, err := (&ssh.Key{Type: fields[0], Blob: blob}).Fingerprint()
	if err != nil {
		t.Fatalf("fingerprinting plain key: %v", err)
	}
	id, _ := strings.CutPrefix(fp, "SHA256:")
	return id
}

// moduleSO returns the path to the built pam_spicedb.so. The integration test
// is run by the flake check, which sets PAM_SPICEDB_SO to the built module.
func moduleSO(t *testing.T) string {
	t.Helper()
	so := os.Getenv("PAM_SPICEDB_SO")
	if so == "" {
		t.Skip("PAM_SPICEDB_SO not set; skipping integration test")
	}
	if _, err := os.Stat(so); err != nil {
		t.Fatalf("module %s not found: %v", so, err)
	}
	return so
}

// schemaPath locates the committed example schema next to the package.
func schemaPath(t *testing.T) string {
	t.Helper()
	p := "schema.spice"
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("schema file %s not found: %v", p, err)
	}
	return p
}

// spiceDBServer is a running in-process SpiceDB instance backed by an
// in-memory datastore, listening on a unix socket. It lets the test exercise
// the real pam_spicedb module over gRPC without running a separate server
// process or managing TCP ports.
type spiceDBServer struct {
	runnable srv.RunnableServer
	socket   string // absolute path of the unix socket
	cancel   context.CancelFunc
}

// endpoint returns a gRPC dial target for this server, e.g. "unix:///tmp/.../sock".
func (s *spiceDBServer) endpoint() string {
	return "unix://" + s.socket
}

// close stops the server and removes the socket file.
func (s *spiceDBServer) close() error {
	s.cancel()
	os.Remove(s.socket)
	return nil
}

// newSpiceDBServer starts an in-process SpiceDB server with an in-memory
// datastore, listening on a fresh unix socket. The returned server must be
// closed by the caller.
//
// The socket lives at a fixed short path under TMPDIR rather than inside the
// test's TempDir: t.TempDir() nests TestName/subtest/NNN deep under the build
// directory, and the resulting absolute path can exceed 108 bytes (sun_path),
// making bind fail with EINVAL. A unique file name avoids collisions between
// concurrent test processes sharing TMPDIR.
func newSpiceDBServer(ctx context.Context) (*spiceDBServer, error) {
	socket := filepath.Join(os.TempDir(), fmt.Sprintf("pam_spicedb_test_%d.sock", os.Getpid()))

	dsCfg := *ds.NewConfigWithOptionsAndDefaults(
		ds.WithEngine(ds.MemoryEngine),
		ds.WithGCWindow(10*time.Hour),
	)

	cfg := srv.NewConfigWithOptions(
		srv.WithDatastoreConfig(dsCfg),
		srv.WithGRPCServer(util.GRPCServerConfig{
			Network: "unix",
			Address: socket,
			Enabled: true,
		}),
		srv.WithGRPCAuthFunc(func(context.Context) (context.Context, error) {
			return ctx, nil // no auth for the in-process test server
		}),
		srv.WithHTTPGateway(util.HTTPServerConfig{HTTPEnabled: false}),
		srv.WithMetricsAPI(util.HTTPServerConfig{HTTPEnabled: false}),
		srv.WithDispatchServer(util.GRPCServerConfig{Enabled: false}),
	)

	runnable, err := cfg.Complete(ctx)
	if err != nil {
		return nil, fmt.Errorf("completing spicedb config: %w", err)
	}

	ctx, cancel := context.WithCancel(ctx)
	go func() {
		_ = runnable.Run(ctx)
	}()

	// Wait for the socket to accept connections.
	if err := waitSocket(socket, 10*time.Second); err != nil {
		cancel()
		return nil, err
	}

	return &spiceDBServer{runnable: runnable, socket: socket, cancel: cancel}, nil
}

func waitSocket(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.Dial("unix", path)
		if err == nil {
			conn.Close()
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return fmt.Errorf("spicedb socket %s not ready after %s", path, timeout)
}

// testEnv bundles the in-process SpiceDB server and a gRPC client to it.
type testEnv struct {
	client *authzed.Client
	srv    *spiceDBServer
	dir    string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()

	s, err := newSpiceDBServer(ctx)
	if err != nil {
		t.Fatalf("starting in-process spicedb: %v", err)
	}
	t.Cleanup(func() { s.close() })

	client, err := authzed.NewClient(s.endpoint(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dialing spicedb: %v", err)
	}

	schema, err := os.ReadFile(schemaPath(t))
	if err != nil {
		t.Fatalf("reading schema: %v", err)
	}
	if _, err := client.WriteSchema(ctx, &v1.WriteSchemaRequest{Schema: string(schema)}); err != nil {
		t.Fatalf("writing schema: %v", err)
	}

	return &testEnv{client: client, srv: s, dir: dir}
}

// enrollKey generates a real ed25519 key with ssh-keygen and returns its
// SSH_AUTH_INFO_0 publickey line. If enrolled is true it writes the matching
// SpiceDB tuple, using the same subject id the module computes (via
// Key.Fingerprint), so the test enrolls exactly what the module looks up.
func (e *testEnv) enrollKey(t *testing.T, resourceID string, enrolled bool) string {
	t.Helper()
	ctx := context.Background()

	keyText, _ := generateTestKey(t, "ed25519")
	if enrolled {
		id := subjectID(t, keyText)
		rel := &v1.Relationship{
			Resource: &v1.ObjectReference{ObjectType: "server", ObjectId: resourceID},
			Relation: "ssh",
			Subject:  &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: id}},
		}
		if _, err := e.client.WriteRelationships(ctx, &v1.WriteRelationshipsRequest{
			Updates: []*v1.RelationshipUpdate{{Operation: v1.RelationshipUpdate_OPERATION_TOUCH, Relationship: rel}},
		}); err != nil {
			t.Fatalf("writing relationship: %v", err)
		}
	}
	return "publickey " + keyText
}

// TestSpiceDBRoundTrip exercises the in-process SpiceDB server and the gRPC
// client path without touching PAM. It validates that a key enrolled via
// Key.Fingerprint is granted the `ssh` permission on the resource while a
// different key is not. This runs in any environment (no PAM required), so it
// gives the integration check real substance even where TestAccountManagement
// skips.
func TestSpiceDBRoundTrip(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()

	// Enroll one key and keep its subject id.
	keyText, _ := generateTestKey(t, "ed25519")
	enrolledID := subjectID(t, keyText)

	rel := &v1.Relationship{
		Resource: &v1.ObjectReference{ObjectType: "server", ObjectId: "test-server"},
		Relation: "ssh",
		Subject:  &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: enrolledID}},
	}
	if _, err := e.client.WriteRelationships(ctx, &v1.WriteRelationshipsRequest{
		Updates: []*v1.RelationshipUpdate{{Operation: v1.RelationshipUpdate_OPERATION_TOUCH, Relationship: rel}},
	}); err != nil {
		t.Fatalf("writing relationship: %v", err)
	}

	check := func(subjectID string) bool {
		resp, err := e.client.CheckPermission(ctx, &v1.CheckPermissionRequest{
			Resource:   &v1.ObjectReference{ObjectType: "server", ObjectId: "test-server"},
			Permission: "ssh",
			Subject:    &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: subjectID}},
		})
		if err != nil {
			t.Fatalf("CheckPermission(%s): %v", subjectID, err)
		}
		return resp.GetPermissionship() == v1.CheckPermissionResponse_PERMISSIONSHIP_HAS_PERMISSION
	}

	if !check(enrolledID) {
		t.Errorf("enrolled key %s: expected ssh permission, got none", enrolledID)
	}

	// A different, unenrolled key must not have the permission.
	otherText, _ := generateTestKey(t, "ed25519")
	otherID := subjectID(t, otherText)
	if check(otherID) {
		t.Errorf("unenrolled key %s: expected no ssh permission, got permission", otherID)
	}
}

// pamConfig writes a PAM config file (service name "pam_test") that loads the
// module with the given endpoint into e.dir, and returns confdir and service.
func (e *testEnv) pamConfig(t *testing.T, so string) (confdir, service string) {
	t.Helper()
	content := fmt.Sprintf(
		"account required %s --tls=false --endpoint=%s --token-file=%s --permission=ssh --resource-type=server --resource-id=test-server --subject-type=user\n",
		so, e.srv.endpoint(), filepath.Join(e.dir, "token"),
	)
	if err := os.WriteFile(filepath.Join(e.dir, "pam_test"), []byte(content), 0o600); err != nil {
		t.Fatalf("writing pam config: %v", err)
	}
	// The in-process server has no auth; write a dummy token.
	if err := os.WriteFile(filepath.Join(e.dir, "token"), []byte("test-token\n"), 0o600); err != nil {
		t.Fatalf("writing token: %v", err)
	}
	return e.dir, "pam_test"
}

func TestAccountManagement(t *testing.T) {
	so := moduleSO(t)

	if !pamCapable(t, so) {
		t.Skip("PAM cannot start a stack in this environment")
	}

	tests := []struct {
		name       string
		env        map[string]string // SSH_AUTH_INFO_0 value (key absent = unset)
		enroll     bool              // whether the key in env is enrolled
		wantReturn int               // expected pam_acct_mgmt return code
	}{
		{
			name:       "enrolled key is allowed",
			env:        map[string]string{}, // filled per-case below
			enroll:     true,
			wantReturn: pamSuccess,
		},
		{
			name:       "unregistered key is denied",
			env:        map[string]string{},
			enroll:     false,
			wantReturn: pamAuthErr,
		},
		{
			name:       "no SSH_AUTH_INFO_0 is denied",
			env:        nil,
			enroll:     false,
			wantReturn: pamAuthErr,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			confdir, service := e.pamConfig(t, so)

			env := map[string]string{}
			if tt.env != nil {
				env["SSH_AUTH_INFO_0"] = e.enrollKey(t, "test-server", tt.enroll)
			}

			got, err := pamAcctMgmt(confdir, service, "testuser", env)
			if err != nil {
				t.Fatalf("pam_acct_mgmt: %v", err)
			}
			if got != tt.wantReturn {
				t.Errorf("pam_acct_mgmt = %d, want %d", got, tt.wantReturn)
			}
		})
	}
}

// pamCapable reports whether PAM can start a stack in this environment. It
// starts the module via a minimal config and checks that pam_start succeeds;
// the module's own policy result (the return code from pam_acct_mgmt) is
// deliberately ignored, so this only fails where Linux-PAM itself cannot
// initialize, not where the module denies the probe.
func pamCapable(t *testing.T, so string) bool {
	t.Helper()
	dir := t.TempDir()
	cfg := fmt.Sprintf("account required %s --permission=ssh\n", so)
	if err := os.WriteFile(filepath.Join(dir, "probe"), []byte(cfg), 0o600); err != nil {
		return false
	}
	_, err := pamAcctMgmt(dir, "probe", "testuser", map[string]string{})
	return err == nil
}
