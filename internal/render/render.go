// Package render turns an intent into the vendor-neutral configuration a
// driver applies, and from there into strongSwan's swanctl.conf text.
//
// Rendering never reads a secret: it only emits the reference the device uses
// to fetch one, so a rendered file can be committed, diffed, and shipped.
package render

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/intent"
	"github.com/restuhaqza/simpul-net/internal/resolve"
)

// Default proposals apply when a tunnel does not override them. Each list is
// tried in order: an AEAD proposal first, then a classic one for older peers.
//
// An AEAD cipher has no separate integrity algorithm, so its proposal must not
// name one: strongSwan silently drops "sha256" from aes256gcm16-sha256-ecp256
// instead of rejecting the file, which hides the mistake until someone reads
// the negotiated SA. IKE names the PRF explicitly; ESP does not take one.
var (
	DefaultIKEProposals = []string{"aes256gcm16-prfsha256-ecp256", "aes256-sha256-modp2048"}
	DefaultESPProposals = []string{"aes256gcm16-ecp256", "aes256-sha256-modp2048"}
)

// Render builds the desired configuration from an intent.
//
// A connection comes from each tunnel. The first termination is the local end
// and the second is the remote end. Traffic selectors are the prefixes of the
// policies bound to that tunnel, split by the sites of the two terminations.
func Render(in *intent.Intent) (driver.Config, error) {
	resolutions, err := resolve.ResolveGroups(in)
	if err != nil {
		return driver.Config{}, err
	}

	groupPrefixes := make(map[string][]intent.Prefix, len(resolutions))
	for _, resolution := range resolutions {
		groupPrefixes[resolution.Group.Name] = resolution.Prefixes
	}

	devices := make(map[string]intent.Device, len(in.Devices))
	for _, device := range in.Devices {
		devices[device.Name] = device
	}

	config := driver.Config{
		Connections: make([]driver.Connection, 0, len(in.Tunnels)),
		Secrets:     make([]driver.Secret, 0, len(in.Tunnels)),
	}
	for _, tunnel := range in.Tunnels {
		connection, secret, err := renderTunnel(tunnel, devices, groupPrefixes, in.Policies)
		if err != nil {
			return driver.Config{}, err
		}
		config.Connections = append(config.Connections, connection)
		config.Secrets = append(config.Secrets, secret)
	}

	sort.SliceStable(config.Connections, func(i, j int) bool {
		return config.Connections[i].Name < config.Connections[j].Name
	})
	sort.SliceStable(config.Secrets, func(i, j int) bool {
		return config.Secrets[i].Name < config.Secrets[j].Name
	})
	return config, nil
}

func renderTunnel(
	tunnel intent.Tunnel,
	devices map[string]intent.Device,
	groupPrefixes map[string][]intent.Prefix,
	policies []intent.Policy,
) (driver.Connection, driver.Secret, error) {
	if len(tunnel.Terminations) != 2 {
		return driver.Connection{}, driver.Secret{},
			fmt.Errorf("tunnel %q: needs exactly two terminations, found %d", tunnel.Name, len(tunnel.Terminations))
	}

	local, remote := tunnel.Terminations[0], tunnel.Terminations[1]
	localDevice, ok := devices[local.Device]
	if !ok {
		return driver.Connection{}, driver.Secret{},
			fmt.Errorf("tunnel %q: termination names unknown device %q", tunnel.Name, local.Device)
	}
	remoteDevice, ok := devices[remote.Device]
	if !ok {
		return driver.Connection{}, driver.Secret{},
			fmt.Errorf("tunnel %q: termination names unknown device %q", tunnel.Name, remote.Device)
	}
	if localDevice.Site == remoteDevice.Site {
		return driver.Connection{}, driver.Secret{},
			fmt.Errorf("tunnel %q: both terminations are at site %q, so no traffic can traverse the tunnel", tunnel.Name, localDevice.Site)
	}

	localTS, remoteTS, err := trafficSelectors(tunnel, localDevice.Site, remoteDevice.Site, groupPrefixes, policies)
	if err != nil {
		return driver.Connection{}, driver.Secret{}, err
	}

	ref, err := secretRef(tunnel)
	if err != nil {
		return driver.Connection{}, driver.Secret{}, err
	}

	connection := driver.Connection{
		Name:        tunnel.Name,
		Version:     2,
		Proposals:   proposalsOr(tunnel.IKEProposals, DefaultIKEProposals),
		LocalAddrs:  []string{local.Address},
		RemoteAddrs: []string{remote.Address},
		Local:       driver.Auth{Method: "psk", ID: local.Address},
		Remote:      driver.Auth{Method: "psk", ID: remote.Address},
		Children: []driver.Child{{
			Name:         tunnel.Name,
			LocalTS:      localTS,
			RemoteTS:     remoteTS,
			ESPProposals: proposalsOr(tunnel.ESPProposals, DefaultESPProposals),
			StartAction:  "trap",
			DPDAction:    "restart",
		}},
	}
	secret := driver.Secret{Name: "ike-" + tunnel.Name, ID: local.Address, Ref: ref}
	return connection, secret, nil
}

// trafficSelectors splits the prefixes of the tunnel's policies by the sites
// of its two terminations.
func trafficSelectors(
	tunnel intent.Tunnel,
	localSite, remoteSite string,
	groupPrefixes map[string][]intent.Prefix,
	policies []intent.Policy,
) ([]string, []string, error) {
	local := make(map[string]struct{})
	remote := make(map[string]struct{})

	bound := 0
	for _, policy := range policies {
		if policy.Tunnel != tunnel.Name {
			continue
		}
		bound++
		if policy.Source == intent.Any || policy.Destination == intent.Any {
			return nil, nil, fmt.Errorf(
				"tunnel %q: policy %q uses any, which cannot become a traffic selector; name the groups it covers",
				tunnel.Name, policy.Name)
		}
		for _, group := range []string{policy.Source, policy.Destination} {
			prefixes, ok := groupPrefixes[group]
			if !ok {
				return nil, nil, fmt.Errorf("tunnel %q: policy %q references unknown group %q", tunnel.Name, policy.Name, group)
			}
			for _, prefix := range prefixes {
				switch prefix.Site {
				case localSite:
					local[prefix.CIDR] = struct{}{}
				case remoteSite:
					remote[prefix.CIDR] = struct{}{}
				default:
					return nil, nil, fmt.Errorf(
						"tunnel %q: prefix %q sits at site %q, which neither termination covers",
						tunnel.Name, prefix.Name, prefix.Site)
				}
			}
		}
	}

	if bound == 0 {
		return nil, nil, fmt.Errorf(
			"tunnel %q: no policy references it, so it has no traffic selectors; add a policy or remove the tunnel",
			tunnel.Name)
	}

	localTS, remoteTS := sortedCIDRs(local), sortedCIDRs(remote)
	if len(localTS) == 0 || len(remoteTS) == 0 {
		return nil, nil, fmt.Errorf(
			"tunnel %q: policies cover only one site, so one traffic selector would be empty", tunnel.Name)
	}
	return localTS, remoteTS, nil
}

// secretRef turns the tunnel's psk_ref into the name of an environment
// variable. A literal PSK cannot pass through this check, which keeps secrets
// out of rendered output and out of the repository.
func secretRef(tunnel intent.Tunnel) (string, error) {
	scheme, name, found := strings.Cut(tunnel.PSKRef, ":")
	if !found || scheme != "env" || name == "" {
		return "", fmt.Errorf(
			"tunnel %q: psk_ref %q must look like env:NAME so the secret stays outside the config",
			tunnel.Name, tunnel.PSKRef)
	}
	if !isEnvName(name) {
		return "", fmt.Errorf("tunnel %q: psk_ref %q is not a valid environment variable name", tunnel.Name, tunnel.PSKRef)
	}
	return name, nil
}

func proposalsOr(overrides, defaults []string) []string {
	if len(overrides) > 0 {
		return append([]string(nil), overrides...)
	}
	return append([]string(nil), defaults...)
}

// sortedCIDRs orders CIDR strings by network so rendered files are stable.
func sortedCIDRs(set map[string]struct{}) []string {
	cidrs := make([]string, 0, len(set))
	for cidr := range set {
		cidrs = append(cidrs, cidr)
	}
	sort.SliceStable(cidrs, func(i, j int) bool {
		left, leftErr := netip.ParsePrefix(cidrs[i])
		right, rightErr := netip.ParsePrefix(cidrs[j])
		switch {
		case leftErr == nil && rightErr == nil && left != right:
			return left.Addr().Compare(right.Addr()) < 0
		case leftErr == nil && rightErr != nil:
			return true
		case leftErr != nil && rightErr == nil:
			return false
		}
		return cidrs[i] < cidrs[j]
	})
	return cidrs
}
