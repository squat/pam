//go:build integration

// pamclient is a minimal PAM application (client) used only by the
// integration test. It starts a PAM stack from a config file, injects an
// environment variable, and runs the account management phase — mirroring what
// sshd does when it sets SSH_AUTH_INFO_0 before calling pam_acct_mgmt. The
// module's command-line arguments come from the PAM config file, not from here.
//
// It lives in package main (not a separate importable package) and is gated by
// the "integration" build tag so it is never compiled into the shipped module.
package main

/*
#cgo LDFLAGS: -lpam
#include <security/pam_appl.h>
#include <stdlib.h>

// Thin wrappers so cgo does not have to parse the PAM_NONNULL-attributed
// prototypes directly. Linux-PAM declares the conversation pointer nonnull
// (PAM_NONNULL((1,3,5))), so passing NULL is undefined behavior and makes
// pam_start fail with PAM_SYSTEM_ERR on recent GCC. The module under test
// never prompts, so the no-op conversation below is never called.
static int conv_noop(int nmsg, const struct pam_message **msg,
    struct pam_response **resp, void *appdata_ptr) {
    (void)nmsg; (void)msg; (void)resp; (void)appdata_ptr;
    return PAM_CONV_ERR;
}
static struct pam_conv conv = {conv_noop, NULL};

static int harness_start(const char *service, const char *user,
    const char *confdir, pam_handle_t **pamh) {
    return pam_start_confdir(service, user, &conv, confdir, pamh);
}
static int harness_acct_mgmt(pam_handle_t *pamh) {
    return pam_acct_mgmt(pamh, 0);
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// PAM_SUCCESS and PAM_AUTH_ERR mirror the C constants for asserting results.
const (
	pamSuccess = int(C.PAM_SUCCESS)  // 0
	pamAuthErr = int(C.PAM_AUTH_ERR) // 7
)

// pamAcctMgmt starts the named PAM service for user from confdir, injects env,
// and runs the account management phase. It returns the raw PAM return code
// from pam_acct_mgmt. A NULL conversation is used because the module under test
// never prompts.
func pamAcctMgmt(confdir, service, user string, env map[string]string) (int, error) {
	var pamh *C.pam_handle_t
	rc := C.harness_start(C.CString(service), C.CString(user), C.CString(confdir), &pamh)
	if rc != 0 {
		return int(rc), fmt.Errorf("pam_start: %s", C.GoString(C.pam_strerror(pamh, rc)))
	}
	defer C.pam_end(pamh, 0)

	for k, v := range env {
		kv := C.CString(fmt.Sprintf("%s=%s", k, v))
		if e := C.pam_putenv(pamh, kv); e != 0 {
			C.free(unsafe.Pointer(kv))
			return int(e), fmt.Errorf("pam_putenv(%s): %s", k, C.GoString(C.pam_strerror(pamh, e)))
		}
		C.free(unsafe.Pointer(kv))
	}

	rc = C.harness_acct_mgmt(pamh)
	return int(rc), nil
}
