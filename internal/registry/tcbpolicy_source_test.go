package registry

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"

	"github.com/rqlite/rqlite/v10/internal/ratls"
)

// TestMemoryRegistryTCBPolicy: the in-process source carries
// no policy entry until one is set, returns it while set, and
// carries none again once cleared.
func TestMemoryRegistryTCBPolicy(t *testing.T) {
	reg := &MemoryRegistry{}
	ctx := context.Background()
	if _, present, err := reg.TCBPolicy(ctx); err != nil || present {
		t.Fatalf("unset policy: present = %v, err = %v, want absent", present, err)
	}
	want := ratls.TCBPolicy{
		AllowedStatuses:   []string{"UpToDate", "ConfigurationAndSWHardeningNeeded"},
		QEAllowedStatuses: []string{"UpToDate"},
	}
	reg.SetTCBPolicy(&want)
	got, present, err := reg.TCBPolicy(ctx)
	if err != nil || !present || len(got.AllowedStatuses) != 2 || got.AllowedStatuses[1] != "ConfigurationAndSWHardeningNeeded" || len(got.QEAllowedStatuses) != 1 {
		t.Fatalf("set policy: got %+v, present = %v, err = %v", got, present, err)
	}
	reg.SetTCBPolicy(nil)
	if _, present, err := reg.TCBPolicy(ctx); err != nil || present {
		t.Fatalf("cleared policy: present = %v, err = %v, want absent", present, err)
	}
}

// TestFileRegistryTCBPolicy: the file source carries no policy
// entry while the file has no tcbPolicy member, and the member
// once present.
func TestFileRegistryTCBPolicy(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()

	plain := filepath.Join(dir, "plain.json")
	if err := os.WriteFile(plain, []byte(`{"nodeMeasurements": []}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, present, err := (&FileRegistry{Path: plain}).TCBPolicy(ctx); err != nil || present {
		t.Fatalf("file without a policy member: present = %v, err = %v, want absent", present, err)
	}

	withPolicy := filepath.Join(dir, "policy.json")
	content := `{"nodeMeasurements": [], "tcbPolicy": {"allowedStatuses": ["UpToDate"], "qeAllowedStatuses": ["UpToDate"], "allowDebug": true}}`
	if err := os.WriteFile(withPolicy, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got, present, err := (&FileRegistry{Path: withPolicy}).TCBPolicy(ctx)
	if err != nil || !present {
		t.Fatalf("file with a policy member: present = %v, err = %v", present, err)
	}
	if !got.AllowDebug || len(got.AllowedStatuses) != 1 || got.AllowedStatuses[0] != "UpToDate" {
		t.Fatalf("file policy = %+v", got)
	}
}

// rpcStub is a JSON-RPC endpoint answering eth_call for the
// contract's getConfig with one stored value, so the eth
// registry's configuration reads run against it.
type rpcStub struct {
	t     *testing.T
	value []byte
}

func (s *rpcStub) serveHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     json.RawMessage   `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.t.Fatalf("decode JSON-RPC request: %v", err)
	}
	if req.Method != "eth_call" {
		s.t.Fatalf("JSON-RPC method = %q, want eth_call", req.Method)
	}
	var call struct {
		Data  string `json:"data"`
		Input string `json:"input"`
	}
	if err := json.Unmarshal(req.Params[0], &call); err != nil {
		s.t.Fatalf("decode eth_call params: %v", err)
	}
	if call.Data == "" {
		call.Data = call.Input
	}
	parsed, err := abi.JSON(strings.NewReader(contractABI))
	if err != nil {
		s.t.Fatal(err)
	}
	data, err := hex.DecodeString(strings.TrimPrefix(call.Data, "0x"))
	if err != nil {
		s.t.Fatal(err)
	}
	method, err := parsed.MethodById(data[:4])
	if err != nil || method.Name != "getConfig" {
		s.t.Fatalf("called method = %v, %v, want getConfig", method, err)
	}
	args, err := method.Inputs.Unpack(data[4:])
	if err != nil {
		s.t.Fatal(err)
	}
	if key, ok := args[0].([32]byte); !ok || key != KeyTCBPolicy {
		s.t.Fatalf("getConfig key = %v, want the TCB policy key", args[0])
	}
	out, err := method.Outputs.Pack(s.value)
	if err != nil {
		s.t.Fatal(err)
	}
	resp, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      req.ID,
		"result":  "0x" + hex.EncodeToString(out),
	})
	_, _ = w.Write(resp)
}

// TestEthRegistryTCBPolicy: the eth source reads the policy
// from the contract's configuration entry: a stored policy is
// returned parsed, an empty entry is absent, and a malformed
// entry is an error, never a silent absence.
func TestEthRegistryTCBPolicy(t *testing.T) {
	ctx := context.Background()
	newReg := func(value []byte) *EthRegistry {
		stub := &rpcStub{t: t, value: value}
		srv := httptest.NewServer(http.HandlerFunc(stub.serveHTTP))
		t.Cleanup(srv.Close)
		reg, err := NewEthRegistry(srv.URL, common.Address{0x24})
		if err != nil {
			t.Fatal(err)
		}
		return reg
	}

	stored := []byte(`{"allowedStatuses":["UpToDate","ConfigurationAndSWHardeningNeeded"],"qeAllowedStatuses":["UpToDate","ConfigurationAndSWHardeningNeeded"]}`)
	got, present, err := newReg(stored).TCBPolicy(ctx)
	if err != nil || !present {
		t.Fatalf("stored policy: present = %v, err = %v", present, err)
	}
	if !got.Allows("ConfigurationAndSWHardeningNeeded") || got.Allows("OutOfDate") || !got.AllowsQE("ConfigurationAndSWHardeningNeeded") {
		t.Fatalf("stored policy = %+v", got)
	}

	if _, present, err := newReg(nil).TCBPolicy(ctx); err != nil || present {
		t.Fatalf("empty entry: present = %v, err = %v, want absent", present, err)
	}

	if _, _, err := newReg([]byte(`{"allowedStatuses":`)).TCBPolicy(ctx); err == nil {
		t.Fatal("malformed entry: expected an error, got none")
	}
}
