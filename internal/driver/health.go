package driver

import "fmt"

// HealthDeviations reports loaded-connection differences between a baseline
// config and what the daemon reports. A connection the baseline expects but the
// daemon has not loaded is drift, and so is a loaded connection the baseline
// never contained. An SA that is merely absent is not a deviation: a trap
// connection is idle until traffic arrives.
func HealthDeviations(expected Config, health Health) []string {
	expectedNames := make(map[string]struct{}, len(expected.Connections))
	for _, connection := range expected.Connections {
		expectedNames[connection.Name] = struct{}{}
	}
	observed := health.ByName()

	var deviations []string
	for _, connection := range expected.Connections {
		entry, found := observed[connection.Name]
		if !found || !entry.Loaded {
			deviations = append(deviations, fmt.Sprintf("connection %s is not loaded by the daemon", connection.Name))
		}
	}
	for _, entry := range health.Connections {
		if _, found := expectedNames[entry.Name]; !found {
			deviations = append(deviations, fmt.Sprintf("connection %s exists on the daemon but is not in the last applied plan", entry.Name))
		}
	}
	return deviations
}
