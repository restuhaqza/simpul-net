package api

import (
	"fmt"
	"sort"
	"strings"

	"github.com/restuhaqza/simpul-net/internal/driver"
)

type tunnelRow struct {
	Name        string         `json:"name"`
	ConfigState string         `json:"config_state"`
	DaemonState string         `json:"daemon_state"`
	Loaded      bool           `json:"loaded"`
	State       driver.SAState `json:"state"`
	Children    int            `json:"children"`
	Local       string         `json:"local"`
	Remote      string         `json:"remote"`
	Unmanaged   bool           `json:"unmanaged,omitempty"`
}

func panelDaemonState(entry driver.ConnectionHealth, found bool, healthErr error) (string, bool, driver.SAState) {
	if healthErr != nil {
		return "vici unavailable", false, driver.SAAbsent
	}
	if !found {
		return "not loaded", false, driver.SAAbsent
	}
	state := panelStateText(entry.State)
	if entry.Loaded {
		return "loaded · " + state, true, entry.State
	}
	return "not loaded · " + state, false, entry.State
}

func panelStateText(state driver.SAState) string {
	switch state {
	case driver.SAInstalled:
		return "installed"
	case driver.SAEstablished:
		return "established"
	default:
		return "absent"
	}
}

func panelTunnelRows(configured []driver.Connection, health driver.Health, healthErr error) []tunnelRow {
	healthByName := health.ByName()
	rows := make([]tunnelRow, 0, len(configured)+len(health.Connections))
	seen := make(map[string]bool)
	for _, connection := range configured {
		seen[connection.Name] = true
		entry, found := healthByName[connection.Name]
		daemonState, loaded, saState := panelDaemonState(entry, found, healthErr)
		actions := make([]string, 0, len(connection.Children))
		for _, child := range connection.Children {
			actions = append(actions, child.StartAction)
		}
		rows = append(rows, tunnelRow{
			Name:        connection.Name,
			ConfigState: fmt.Sprintf("managed · %d child SA(s) · %s", len(connection.Children), strings.Join(actions, ", ")),
			DaemonState: daemonState,
			Loaded:      loaded,
			State:       saState,
			Children:    len(connection.Children),
			Local:       strings.Join(connection.LocalAddrs, ", "),
			Remote:      strings.Join(connection.RemoteAddrs, ", "),
		})
	}
	for _, entry := range health.Connections {
		if seen[entry.Name] {
			continue
		}
		daemonState, loaded, saState := panelDaemonState(entry, true, healthErr)
		rows = append(rows, tunnelRow{
			Name:        entry.Name,
			ConfigState: "not in intent",
			DaemonState: daemonState,
			Loaded:      loaded,
			State:       saState,
			Unmanaged:   true,
		})
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	return rows
}
