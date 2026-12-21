package snapshot

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/profemzy/routerctl/internal/sshros"
)

type stubReader struct {
	payloads map[sshros.Menu][]byte
}

func (s *stubReader) ReadJSON(_ context.Context, menu sshros.Menu) ([]byte, error) {
	if err := sshros.ValidateMenu(menu); err != nil {
		return nil, err
	}
	b, ok := s.payloads[menu]
	if !ok {
		return nil, fmt.Errorf("missing fixture for menu %s", menu)
	}
	return b, nil
}

func (s *stubReader) Close() error { return nil }

func TestDecodeSingletonObjectAndArray(t *testing.T) {
	var id1 Identity
	if err := DecodeSingleton([]byte(`{"name":"router-a"}`), &id1); err != nil {
		t.Fatalf("object singleton failed: %v", err)
	}
	if id1.Name != "router-a" {
		t.Fatalf("got %q, want router-a", id1.Name)
	}

	var id2 Identity
	if err := DecodeSingleton([]byte(`[{"name":"00123"}]`), &id2); err != nil {
		t.Fatalf("1-element array singleton failed: %v", err)
	}
	if id2.Name != "00123" {
		t.Fatalf("leading-zero string corrupted: got %q, want 00123", id2.Name)
	}

	for _, raw := range []string{`[]`, `[{"name":"a"},{"name":"b"}]`, ``, `   `} {
		var dst Identity
		if err := DecodeSingleton([]byte(raw), &dst); err == nil {
			t.Fatalf("expected error decoding invalid singleton %q", raw)
		}
	}
}

func TestDecodeListEmptyAndNonEmpty(t *testing.T) {
	empty, err := DecodeList[DNSStaticRecord]([]byte(`[]`))
	if err != nil {
		t.Fatalf("empty list decode failed: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("expected 0 records, got %d", len(empty))
	}

	recs, err := DecodeList[DHCPLease]([]byte(`[{"server":"dhcp-servers","address":"192.0.2.123","mac-address":"02:00:00:00:01:23","comment":"managed: 00123","host-name":"1234"}]`))
	if err != nil {
		t.Fatalf("lease decode failed: %v", err)
	}
	if recs[0].Comment != "managed: 00123" || recs[0].HostName != "1234" {
		t.Fatalf("string fidelity lost: %+v", recs[0])
	}

	for _, raw := range []string{`{}`, ``, `   `} {
		if _, err := DecodeList[DNSStaticRecord]([]byte(raw)); err == nil {
			t.Fatalf("expected error decoding invalid list %q", raw)
		}
	}
}

func TestCaptureSanitizedGoldenFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "sanitized", "snapshot_clean.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var byMenu map[string]json.RawMessage
	if err := json.Unmarshal(raw, &byMenu); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	stub := &stubReader{payloads: make(map[sshros.Menu][]byte, len(byMenu))}
	for k, v := range byMenu {
		stub.payloads[sshros.Menu(k)] = v
	}

	snap, err := Capture(context.Background(), stub)
	if err != nil {
		t.Fatalf("Capture failed: %v", err)
	}
	if snap.Identity.Name != "sanitized-router" {
		t.Fatalf("unexpected identity: %q", snap.Identity.Name)
	}
	if len(snap.DHCPServers) != 3 || len(snap.DHCPLeases) != 8 {
		t.Fatalf("unexpected DHCP counts: servers=%d leases=%d", len(snap.DHCPServers), len(snap.DHCPLeases))
	}
}
