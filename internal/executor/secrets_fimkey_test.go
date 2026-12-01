// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"encoding/hex"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/nebula-operation-station/nebula-operation-station/internal/executordb"
	"github.com/nebula-operation-station/nebula-operation-station/internal/hostrun"
)

// A run's nebula_secrets can never carry the D6 installation key to a
// managed host (ADR 0015 D6).
func TestRunNamingFIMInstallationKeyIsRefused(t *testing.T) {
	for _, id := range []string{executordb.FIMInstallationKeySecretID, executordb.FIMInstallationKeyMarkerID} {
		for _, locked := range []bool{false, true} {
			e := newFIMKeyEnv(t)
			mustFIMHostKey(t, e.svc, "host-a")
			ikm, err := e.svc.fimInstallationKey()
			if err != nil {
				t.Fatal(err)
			}
			if locked {
				// A locked vault would answer vault_locked if it were
				// consulted; the refusal comes first.
				e.v.Lock()
			}
			params := `{"nebula_secrets":{"k":"` + id + `"}}`
			secrets, err := e.svc.runSecrets([]byte(params))
			wantCode(t, err, codes.InvalidArgument)
			if err != errReservedSecretInRun {
				t.Fatalf("%s locked=%v: %v, want the reserved-ID refusal", id, locked, err)
			}
			if len(secrets) != 0 {
				t.Fatalf("%s locked=%v: a secret was opened for the run", id, locked)
			}
			assertNoKeyBytes(t, err.Error(), ikm)
		}
	}
}

// openSecrets refuses a reserved ID however refs were built (a durable
// run's stored refs, an executor-built container run).
func TestOpenSecretsRefusesFIMInstallationKey(t *testing.T) {
	e := newFIMKeyEnv(t)
	mustFIMHostKey(t, e.svc, "host-a")
	secrets, err := e.svc.openSecrets(map[string]string{"k": executordb.FIMInstallationKeySecretID})
	if err != errReservedSecretInRun || len(secrets) != 0 {
		t.Fatalf("openSecrets: %d secrets, %v; want the reserved-ID refusal", len(secrets), err)
	}
	r := &hostrun.Result{Result: []byte("{}"), Log: []byte("out")}
	if err := e.svc.redactDurable(executordb.Run{SecretRefs: map[string]string{"k": executordb.FIMInstallationKeySecretID}}, r); err != nil {
		t.Fatal(err)
	}
	if r.Result != nil || string(r.Log) != withheldLog {
		t.Fatal("durable output with a reserved ref was not withheld")
	}
}

func TestRunNamingOtherSecretStillOpens(t *testing.T) {
	e := newFIMKeyEnv(t)
	mustFIMHostKey(t, e.svc, "host-a")
	if _, err := e.v.Put("pve-token-1", []byte("token"), "admin:uid0"); err != nil {
		t.Fatal(err)
	}
	secrets, err := e.svc.runSecrets([]byte(`{"nebula_secrets":{"t":"pve-token-1"}}`))
	if err != nil || len(secrets) != 1 || string(secrets[0].Value) != "token" {
		t.Fatalf("ordinary secret: %v", err)
	}
}

// assertNoKeyBytes fails if msg contains key, raw or hex encoded (also an
// 8-byte hex prefix).
func assertNoKeyBytes(t *testing.T, msg string, key []byte) {
	t.Helper()
	low := strings.ToLower(msg)
	if strings.Contains(msg, string(key)) || strings.Contains(low, hex.EncodeToString(key)) || strings.Contains(low, hex.EncodeToString(key[:8])) {
		t.Fatalf("message %q contains key material", msg)
	}
}
