package intent

import "github.com/profemzy/routerctl/internal/normalize"

// Intent is the generalized, public desired-state schema (schema_version: 1) for routerctl.
// Every slice section is optional; omitting a section skips reconciling it and never prunes live records.
type Intent struct {
	SchemaVersion     int                     `json:"schema_version" yaml:"schema_version"`
	Name              string                  `json:"name,omitempty" yaml:"name,omitempty"`
	Ownership         *OwnershipConfig        `json:"ownership,omitempty" yaml:"ownership,omitempty"`
	Clock             *ClockIntent            `json:"clock,omitempty" yaml:"clock,omitempty"`
	DNS               *DNSIntent              `json:"dns,omitempty" yaml:"dns,omitempty"`
	DHCP              *DHCPIntent             `json:"dhcp,omitempty" yaml:"dhcp,omitempty"`
	AddressLists      []AddressListIntent     `json:"address_lists,omitempty" yaml:"address_lists,omitempty"`
	Syslog            *SyslogIntent           `json:"syslog,omitempty" yaml:"syslog,omitempty"`
	FirewallLogRules  *FirewallLogIntent      `json:"firewall_log_rules,omitempty" yaml:"firewall_log_rules,omitempty"`
	KidControl        *KidControlIntent       `json:"kid_control,omitempty" yaml:"kid_control,omitempty"`
	DeclaredUncovered []DeclaredUncoveredItem `json:"declared_uncovered,omitempty" yaml:"declared_uncovered,omitempty"`
	Metadata          map[string]any          `json:"metadata,omitempty" yaml:"metadata,omitempty"`
}

func (i *Intent) CommentPrefix() string {
	if i == nil || i.Ownership == nil {
		return normalize.DefaultCommentPrefix
	}
	return normalize.CommentPrefix(i.Ownership.CommentPrefix)
}

type OwnershipConfig struct {
	CommentPrefix string `json:"comment_prefix,omitempty" yaml:"comment_prefix,omitempty"`
}

type ClockIntent struct {
	Timezone   string `json:"timezone" yaml:"timezone"`
	Autodetect bool   `json:"autodetect,omitempty" yaml:"autodetect,omitempty"`
}

type DNSIntent struct {
	Servers       []string          `json:"servers,omitempty" yaml:"servers,omitempty"`
	StaticRecords []DNSStaticIntent `json:"static_records,omitempty" yaml:"static_records,omitempty"`
}

type DNSStaticIntent struct {
	Name    string `json:"name" yaml:"name"`
	Address string `json:"address" yaml:"address"`
	Comment string `json:"comment" yaml:"comment"`
}

type DHCPIntent struct {
	Segments []DHCPSegmentIntent `json:"segments" yaml:"segments"`
}

type DHCPSegmentIntent struct {
	Name         string            `json:"name" yaml:"name"`
	Interface    string            `json:"interface,omitempty" yaml:"interface,omitempty"`
	Server       string            `json:"server,omitempty" yaml:"server,omitempty"`
	Subnet       string            `json:"subnet,omitempty" yaml:"subnet,omitempty"`
	Reservations []DHCPReservation `json:"reservations,omitempty" yaml:"reservations,omitempty"`
}

type DHCPReservation struct {
	Name string `json:"name" yaml:"name"`
	IP   string `json:"ip" yaml:"ip"`
	MAC  string `json:"mac" yaml:"mac"`
}

type AddressListIntent struct {
	List    string                   `json:"list" yaml:"list"`
	Entries []AddressListEntryIntent `json:"entries" yaml:"entries"`
}

type AddressListEntryIntent struct {
	Address string `json:"address" yaml:"address"`
	Comment string `json:"comment" yaml:"comment"`
}

type SyslogIntent struct {
	Action            SyslogActionIntent     `json:"action" yaml:"action"`
	RuleCommentPrefix string                 `json:"rule_comment_prefix,omitempty" yaml:"rule_comment_prefix,omitempty"`
	Rules             []SyslogRuleIntent     `json:"rules" yaml:"rules"`
	Heartbeat         *SyslogHeartbeatIntent `json:"heartbeat,omitempty" yaml:"heartbeat,omitempty"`
}

func (s *SyslogIntent) EffectiveRulePrefix(ownerPrefix string) string {
	sub := "syslog-"
	if s != nil && s.RuleCommentPrefix != "" {
		sub = s.RuleCommentPrefix
	}
	return normalize.SubPrefix(ownerPrefix, sub)
}

type SyslogActionIntent struct {
	Name            string `json:"name" yaml:"name"`
	Remote          string `json:"remote" yaml:"remote"`
	RemotePort      int    `json:"remote_port" yaml:"remote_port"`
	Protocol        string `json:"protocol" yaml:"protocol"`
	SourceAddress   string `json:"source_address,omitempty" yaml:"source_address,omitempty"`
	LogFormat       string `json:"log_format" yaml:"log_format"`
	Facility        string `json:"facility" yaml:"facility"`
	AddTopicsString bool   `json:"add_topics_string" yaml:"add_topics_string"`
}

type SyslogRuleIntent struct {
	Comment string `json:"comment" yaml:"comment"`
	Topics  string `json:"topics" yaml:"topics"`
}

type SyslogHeartbeatIntent struct {
	Scheduler string `json:"scheduler" yaml:"scheduler"`
	Comment   string `json:"comment" yaml:"comment"`
	Interval  string `json:"interval" yaml:"interval"`
	Message   string `json:"message" yaml:"message"`
}

type FirewallLogIntent struct {
	CommentPrefix string                  `json:"comment_prefix,omitempty" yaml:"comment_prefix,omitempty"`
	Rules         []FirewallLogRuleIntent `json:"rules" yaml:"rules"`
}

func (f *FirewallLogIntent) EffectivePrefix(ownerPrefix string) string {
	sub := "fw-log-"
	if f != nil && f.CommentPrefix != "" {
		sub = f.CommentPrefix
	}
	return normalize.SubPrefix(ownerPrefix, sub)
}

type FirewallLogRuleIntent struct {
	Comment          string `json:"comment" yaml:"comment"`
	Prefix           string `json:"prefix" yaml:"prefix"`
	Chain            string `json:"chain" yaml:"chain"`
	Protocol         string `json:"protocol,omitempty" yaml:"protocol,omitempty"`
	InInterfaceList  string `json:"in_interface_list,omitempty" yaml:"in_interface_list,omitempty"`
	OutInterfaceList string `json:"out_interface_list,omitempty" yaml:"out_interface_list,omitempty"`
	DstPort          string `json:"dst_port,omitempty" yaml:"dst_port,omitempty"`
	Limit            string `json:"limit" yaml:"limit"`
	BeforeComment    string `json:"before_comment" yaml:"before_comment"`
	Description      string `json:"description,omitempty" yaml:"description,omitempty"`
}

type KidControlIntent struct {
	Profile       string               `json:"profile" yaml:"profile"`
	AllowedHours  map[string]string    `json:"allowed_hours" yaml:"allowed_hours"`
	Devices       []KidDeviceIntent    `json:"devices" yaml:"devices"`
	OperatorAudit *OperatorAuditIntent `json:"operator_audit,omitempty" yaml:"operator_audit,omitempty"`
}

type KidDeviceIntent struct {
	Name string   `json:"name" yaml:"name"`
	MACs []string `json:"macs" yaml:"macs"`
}

type OperatorAuditIntent struct {
	User             string   `json:"user" yaml:"user"`
	Group            string   `json:"group" yaml:"group"`
	AllowedAddresses []string `json:"allowed_addresses" yaml:"allowed_addresses"`
	AllowedPolicies  []string `json:"allowed_policies,omitempty" yaml:"allowed_policies,omitempty"`
}

type DeclaredUncoveredItem struct {
	Section string `json:"section" yaml:"section"`
	Reason  string `json:"reason" yaml:"reason"`
}
