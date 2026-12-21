package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/profemzy/routerctl/internal/sshros"
)

// Capture reads every allowlisted RouterOS menu once in fixed order and decodes it into a typed Snapshot.
func Capture(ctx context.Context, r sshros.Reader) (*Snapshot, error) {
	s := &Snapshot{}
	var err error

	if err = readSingleton(ctx, r, sshros.MenuIdentity, &s.Identity); err != nil {
		return nil, err
	}
	if err = readSingleton(ctx, r, sshros.MenuResource, &s.Resource); err != nil {
		return nil, err
	}
	if err = readSingleton(ctx, r, sshros.MenuClock, &s.Clock); err != nil {
		return nil, err
	}
	if err = readSingleton(ctx, r, sshros.MenuDNS, &s.DNS); err != nil {
		return nil, err
	}
	if s.DNSStatic, err = readList[DNSStaticRecord](ctx, r, sshros.MenuDNSStatic); err != nil {
		return nil, err
	}
	if s.DHCPServers, err = readList[DHCPServer](ctx, r, sshros.MenuDHCPServer); err != nil {
		return nil, err
	}
	if s.DHCPPools, err = readList[DHCPPool](ctx, r, sshros.MenuDHCPPool); err != nil {
		return nil, err
	}
	if s.DHCPLeases, err = readList[DHCPLease](ctx, r, sshros.MenuDHCPLease); err != nil {
		return nil, err
	}
	if s.AddressLists, err = readList[AddressListEntry](ctx, r, sshros.MenuAddressList); err != nil {
		return nil, err
	}
	if s.FirewallFilters, err = readList[FirewallFilterRule](ctx, r, sshros.MenuFirewallFilter); err != nil {
		return nil, err
	}
	if s.LoggingActions, err = readList[LoggingAction](ctx, r, sshros.MenuLoggingAction); err != nil {
		return nil, err
	}
	if s.LoggingRules, err = readList[LoggingRule](ctx, r, sshros.MenuLogging); err != nil {
		return nil, err
	}
	if s.Schedulers, err = readList[SchedulerEntry](ctx, r, sshros.MenuScheduler); err != nil {
		return nil, err
	}
	if s.KidControl, err = readList[KidControlProfile](ctx, r, sshros.MenuKidControl); err != nil {
		return nil, err
	}
	if s.KidControlDevices, err = readList[KidControlDevice](ctx, r, sshros.MenuKidControlDevice); err != nil {
		return nil, err
	}
	if s.Users, err = readList[RouterUser](ctx, r, sshros.MenuUser); err != nil {
		return nil, err
	}
	if s.UserGroups, err = readList[RouterUserGroup](ctx, r, sshros.MenuUserGroup); err != nil {
		return nil, err
	}
	return s, nil
}

// DecodeSingleton decodes a RouterOS singleton JSON payload which may be an object {...} or a 1-element array [{...}].
func DecodeSingleton[T any](raw []byte, dst *T) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("empty singleton JSON")
	}
	if trimmed[0] == '[' {
		var arr []T
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return err
		}
		if len(arr) != 1 {
			return fmt.Errorf("expected exactly 1 singleton element, got %d", len(arr))
		}
		*dst = arr[0]
		return nil
	}
	return json.Unmarshal(trimmed, dst)
}

// DecodeList decodes a RouterOS list menu JSON payload (expecting [] or [...]).
func DecodeList[T any](raw []byte) ([]T, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty list JSON")
	}
	if trimmed[0] != '[' {
		return nil, fmt.Errorf("expected JSON array, got leading byte %q", trimmed[0])
	}
	var items []T
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return nil, err
	}
	if items == nil {
		items = []T{}
	}
	return items, nil
}

func readSingleton[T any](ctx context.Context, r sshros.Reader, menu sshros.Menu, dst *T) error {
	raw, err := r.ReadJSON(ctx, menu)
	if err != nil {
		return err
	}
	if err := DecodeSingleton(raw, dst); err != nil {
		return fmt.Errorf("decode singleton %s: %w", menu, err)
	}
	return nil
}

func readList[T any](ctx context.Context, r sshros.Reader, menu sshros.Menu) ([]T, error) {
	raw, err := r.ReadJSON(ctx, menu)
	if err != nil {
		return nil, err
	}
	items, err := DecodeList[T](raw)
	if err != nil {
		return nil, fmt.Errorf("decode list %s: %w", menu, err)
	}
	return items, nil
}
