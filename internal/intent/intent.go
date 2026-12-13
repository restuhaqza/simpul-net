// Package intent holds Simpul's desired state: the devices, address prefixes,
// policy groups, IPsec tunnels, and policies that an operator describes in a
// YAML file. The package only models and checks that intent; it never talks to
// a device.
package intent

// Sections of an intent document.
const (
	ActionAllow = "allow"
	ActionDeny  = "deny"

	// Any is the wildcard an operator may use as a policy source or
	// destination instead of a group name.
	Any = "any"
)

// Intent is the full desired state read from one YAML file.
type Intent struct {
	Devices  []Device `yaml:"devices"`
	Prefixes []Prefix `yaml:"prefixes"`
	Groups   []Group  `yaml:"groups"`
	Tunnels  []Tunnel `yaml:"tunnels"`
	Policies []Policy `yaml:"policies"`
}

// Device is a firewall or VPN gateway that terminates tunnels and enforces
// policies.
type Device struct {
	Name    string `yaml:"name"`
	Site    string `yaml:"site"`
	Vendor  string `yaml:"vendor,omitempty"`
	Address string `yaml:"address,omitempty"`
}

// Prefix is an address range that policies can cover. Prefixes carry tags so
// that groups can select them without listing every range by name.
type Prefix struct {
	Name string   `yaml:"name"`
	CIDR string   `yaml:"cidr"`
	Site string   `yaml:"site"`
	Tags []string `yaml:"tags,omitempty"`
}

// Group is a named set of prefixes chosen by a selector such as
// "tag:prod AND tag:app-tier". Owner is who answers for the group.
type Group struct {
	Name        string `yaml:"name"`
	Owner       string `yaml:"owner"`
	Selector    string `yaml:"selector"`
	Description string `yaml:"description,omitempty"`
}

// Tunnel is an IPsec tunnel. Every tunnel needs exactly two terminations, one
// per end. IKE and ESP proposals can be overridden per tunnel; otherwise the
// renderer applies its defaults.
type Tunnel struct {
	Name         string        `yaml:"name"`
	Terminations []Termination `yaml:"terminations"`
	PSKRef       string        `yaml:"psk_ref,omitempty"`
	IKEProposals []string      `yaml:"ike_proposals,omitempty"`
	ESPProposals []string      `yaml:"esp_proposals,omitempty"`
}

// Termination binds one end of a tunnel to a device and its local address.
type Termination struct {
	Device  string `yaml:"device"`
	Address string `yaml:"address"`
	Role    string `yaml:"role,omitempty"`
}

// Policy is one ordered rule. Source and Destination are group names or Any.
type Policy struct {
	Name        string   `yaml:"name"`
	Order       int      `yaml:"order"`
	Action      string   `yaml:"action"`
	Source      string   `yaml:"source"`
	Destination string   `yaml:"destination"`
	Services    []string `yaml:"services,omitempty"`
	Tunnel      string   `yaml:"tunnel,omitempty"`
}
