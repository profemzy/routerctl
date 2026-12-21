package sshros

import "fmt"

// Menu identifies a closed set of allowed read-only RouterOS menus.
type Menu string

const (
	MenuIdentity         Menu = "/system/identity"
	MenuResource         Menu = "/system/resource"
	MenuClock            Menu = "/system/clock"
	MenuDNS              Menu = "/ip/dns"
	MenuDNSStatic        Menu = "/ip/dns/static"
	MenuDHCPServer       Menu = "/ip/dhcp-server"
	MenuDHCPPool         Menu = "/ip/pool"
	MenuDHCPLease        Menu = "/ip/dhcp-server/lease"
	MenuAddressList      Menu = "/ip/firewall/address-list"
	MenuFirewallFilter   Menu = "/ip/firewall/filter"
	MenuLoggingAction    Menu = "/system/logging/action"
	MenuLogging          Menu = "/system/logging"
	MenuScheduler        Menu = "/system/scheduler"
	MenuKidControl       Menu = "/ip/kid-control"
	MenuKidControlDevice Menu = "/ip/kid-control/device"
	MenuUser             Menu = "/user"
	MenuUserGroup        Menu = "/user/group"
)

// AllMenus is the fixed read-only snapshot capture order.
var AllMenus = []Menu{
	MenuIdentity,
	MenuResource,
	MenuClock,
	MenuDNS,
	MenuDNSStatic,
	MenuDHCPServer,
	MenuDHCPPool,
	MenuDHCPLease,
	MenuAddressList,
	MenuFirewallFilter,
	MenuLoggingAction,
	MenuLogging,
	MenuScheduler,
	MenuKidControl,
	MenuKidControlDevice,
	MenuUser,
	MenuUserGroup,
}

// ValidateMenu checks m against the closed internal allowlist so arbitrary Menu("...") conversions fail closed.
func ValidateMenu(m Menu) error {
	switch m {
	case MenuIdentity,
		MenuResource,
		MenuClock,
		MenuDNS,
		MenuDNSStatic,
		MenuDHCPServer,
		MenuDHCPPool,
		MenuDHCPLease,
		MenuAddressList,
		MenuFirewallFilter,
		MenuLoggingAction,
		MenuLogging,
		MenuScheduler,
		MenuKidControl,
		MenuKidControlDevice,
		MenuUser,
		MenuUserGroup:
		return nil
	default:
		return fmt.Errorf("menu %q is not in the read-only allowlist", string(m))
	}
}

// BuildReadCommand constructs the static RouterOS 7.13+ JSON serialization command framed with line-exact sentinels.
func BuildReadCommand(menu Menu, beginSentinel, endSentinel string) (string, error) {
	if err := ValidateMenu(menu); err != nil {
		return "", err
	}
	return fmt.Sprintf(
		`:put "%s"; :put [:serialize to=json options=json.no-string-conversion [%s/print as-value]]; :put "%s"`,
		beginSentinel,
		string(menu),
		endSentinel,
	), nil
}
