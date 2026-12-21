package snapshot

// Snapshot holds one consistent, strongly-typed point-in-time capture of all allowlisted RouterOS menus.
type Snapshot struct {
	Identity          Identity
	Resource          Resource
	Clock             Clock
	DNS               DNSSettings
	DNSStatic         []DNSStaticRecord
	DHCPServers       []DHCPServer
	DHCPPools         []DHCPPool
	DHCPLeases        []DHCPLease
	AddressLists      []AddressListEntry
	FirewallFilters   []FirewallFilterRule
	LoggingActions    []LoggingAction
	LoggingRules      []LoggingRule
	Schedulers        []SchedulerEntry
	KidControl        []KidControlProfile
	KidControlDevices []KidControlDevice
	Users             []RouterUser
	UserGroups        []RouterUserGroup
}

type Identity struct {
	Name string `json:"name"`
}

type Resource struct {
	Version          string `json:"version"`
	BoardName        string `json:"board-name"`
	ArchitectureName string `json:"architecture-name"`
	Platform         string `json:"platform"`
	Uptime           string `json:"uptime"`
}

type Clock struct {
	Date               string `json:"date"`
	Time               string `json:"time"`
	TimeZoneName       string `json:"time-zone-name"`
	TimeZoneAutodetect bool   `json:"time-zone-autodetect"`
	DSTActive          bool   `json:"dst-active"`
}

type DNSSettings struct {
	Servers             []string `json:"servers"`
	AllowRemoteRequests bool     `json:"allow-remote-requests"`
}

type DNSStaticRecord struct {
	ID       string `json:".id"`
	Name     string `json:"name"`
	Address  string `json:"address"`
	Type     string `json:"type"`
	Comment  string `json:"comment"`
	Disabled bool   `json:"disabled"`
	Dynamic  bool   `json:"dynamic"`
	TTL      string `json:"ttl"`
}

type DHCPServer struct {
	ID          string `json:".id"`
	Name        string `json:"name"`
	Interface   string `json:"interface"`
	AddressPool string `json:"address-pool"`
	Disabled    bool   `json:"disabled"`
	Dynamic     bool   `json:"dynamic"`
	Invalid     bool   `json:"invalid"`
	Comment     string `json:"comment"`
}

type DHCPPool struct {
	ID      string   `json:".id"`
	Name    string   `json:"name"`
	Ranges  []string `json:"ranges"`
	Comment string   `json:"comment"`
}

type DHCPLease struct {
	ID         string `json:".id"`
	Server     string `json:"server"`
	Address    string `json:"address"`
	MACAddress string `json:"mac-address"`
	Comment    string `json:"comment"`
	Disabled   bool   `json:"disabled"`
	Dynamic    bool   `json:"dynamic"`
	Status     string `json:"status"`
	HostName   string `json:"host-name"`
}

type AddressListEntry struct {
	ID       string `json:".id"`
	List     string `json:"list"`
	Address  string `json:"address"`
	Comment  string `json:"comment"`
	Disabled bool   `json:"disabled"`
	Dynamic  bool   `json:"dynamic"`
	Timeout  string `json:"timeout"`
}

type FirewallFilterRule struct {
	ID               string `json:".id"`
	Chain            string `json:"chain"`
	Action           string `json:"action"`
	Comment          string `json:"comment"`
	Protocol         string `json:"protocol"`
	InInterfaceList  string `json:"in-interface-list"`
	OutInterfaceList string `json:"out-interface-list"`
	DstPort          string `json:"dst-port"`
	Limit            string `json:"limit"`
	LogPrefix        string `json:"log-prefix"`
	SrcAddressList   string `json:"src-address-list"`
	Disabled         bool   `json:"disabled"`
	Dynamic          bool   `json:"dynamic"`
	Invalid          bool   `json:"invalid"`
}

type LoggingAction struct {
	ID              string `json:".id"`
	Name            string `json:"name"`
	Target          string `json:"target"`
	Remote          string `json:"remote"`
	RemotePort      int    `json:"remote-port"`
	RemoteProtocol  string `json:"remote-protocol"`
	SrcAddress      string `json:"src-address"`
	RemoteLogFormat string `json:"remote-log-format"`
	SyslogFacility  string `json:"syslog-facility"`
	AddTopicsString bool   `json:"add-topics-string"`
	Default         bool   `json:"default"`
}

type LoggingRule struct {
	ID       string   `json:".id"`
	Action   string   `json:"action"`
	Comment  string   `json:"comment"`
	Topics   []string `json:"topics"`
	Disabled bool     `json:"disabled"`
	Default  bool     `json:"default"`
	Invalid  bool     `json:"invalid"`
	Prefix   string   `json:"prefix"`
}

type SchedulerEntry struct {
	ID        string `json:".id"`
	Name      string `json:"name"`
	Comment   string `json:"comment"`
	Interval  string `json:"interval"`
	OnEvent   string `json:"on-event"`
	Disabled  bool   `json:"disabled"`
	StartDate string `json:"start-date"`
	StartTime string `json:"start-time"`
	RunCount  int    `json:"run-count"`
}

type KidControlProfile struct {
	ID          string   `json:".id"`
	Name        string   `json:"name"`
	Mon         []string `json:"mon"`
	Tue         []string `json:"tue"`
	Wed         []string `json:"wed"`
	Thu         []string `json:"thu"`
	Fri         []string `json:"fri"`
	Sat         []string `json:"sat"`
	Sun         []string `json:"sun"`
	Disabled    bool     `json:"disabled"`
	Paused      bool     `json:"paused"`
	Blocked     bool     `json:"blocked"`
	RateLimited bool     `json:"rate-limited"`
	PauseLeft   string   `json:"pause-left"`
	PauseTill   string   `json:"pause-till"`
}

type KidControlDevice struct {
	ID         string `json:".id"`
	Name       string `json:"name"`
	User       string `json:"user"`
	MACAddress string `json:"mac-address"`
	Disabled   bool   `json:"disabled"`
	Dynamic    bool   `json:"dynamic"`
	Inactive   bool   `json:"inactive"`
	Blocked    bool   `json:"blocked"`
	Limited    bool   `json:"limited"`
	IdleTime   string `json:"idle-time"`
}

// RouterUser decodes strictly non-secret fields from /user.
type RouterUser struct {
	ID       string   `json:".id"`
	Name     string   `json:"name"`
	Group    string   `json:"group"`
	Address  []string `json:"address"`
	Comment  string   `json:"comment"`
	Disabled bool     `json:"disabled"`
	Expired  bool     `json:"expired"`
}

type RouterUserGroup struct {
	ID      string   `json:".id"`
	Name    string   `json:"name"`
	Policy  []string `json:"policy"`
	Comment string   `json:"comment"`
}
