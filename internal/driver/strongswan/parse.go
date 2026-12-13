package strongswan

import (
	"bufio"
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/restuhaqza/simpul-net/internal/driver"
)

// parseConfig reads the subset of swanctl.conf that Simpul writes. Unknown
// keys and blocks are ignored, so a file that also carries settings Simpul
// does not manage still reads back cleanly.
func parseConfig(data []byte) (driver.Observed, error) {
	var path []string

	connections := make(map[string]*driver.Connection)
	children := make(map[string]map[string]*driver.Child)
	secrets := make(map[string]*driver.Secret)

	scanner := bufio.NewScanner(bytes.NewReader(data))
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++

		line := strings.TrimSpace(stripComment(scanner.Text()))
		if line == "" {
			continue
		}

		if line == "}" {
			if len(path) == 0 {
				return driver.Observed{}, fmt.Errorf("line %d: unexpected closing brace", lineNumber)
			}
			path = path[:len(path)-1]
			continue
		}

		if strings.HasSuffix(line, "{") {
			name := strings.TrimSpace(strings.TrimSuffix(line, "{"))
			if name == "" {
				return driver.Observed{}, fmt.Errorf("line %d: block without a name", lineNumber)
			}
			path = append(path, name)

			switch {
			case len(path) == 2 && path[0] == "connections":
				connections[name] = &driver.Connection{Name: name}
			case len(path) == 2 && path[0] == "secrets":
				secrets[name] = &driver.Secret{Name: name}
			case len(path) == 4 && path[0] == "connections" && path[2] == "children":
				if children[path[1]] == nil {
					children[path[1]] = make(map[string]*driver.Child)
				}
				children[path[1]][name] = &driver.Child{Name: name}
			}
			continue
		}

		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		if err := applyKey(path, strings.TrimSpace(key), unquote(strings.TrimSpace(value)),
			connections, children, secrets); err != nil {
			return driver.Observed{}, fmt.Errorf("line %d: %w", lineNumber, err)
		}
	}
	if err := scanner.Err(); err != nil {
		return driver.Observed{}, err
	}
	if len(path) != 0 {
		return driver.Observed{}, fmt.Errorf("unexpected end of file: block %q is not closed", strings.Join(path, " "))
	}

	var config driver.Observed
	for _, name := range sortedKeys(connections) {
		connection := connections[name]
		for _, childName := range sortedKeys(children[name]) {
			connection.Children = append(connection.Children, *children[name][childName])
		}
		config.Connections = append(config.Connections, *connection)
	}
	for _, name := range sortedKeys(secrets) {
		config.Secrets = append(config.Secrets, *secrets[name])
	}
	return config, nil
}

func applyKey(
	path []string,
	key, value string,
	connections map[string]*driver.Connection,
	children map[string]map[string]*driver.Child,
	secrets map[string]*driver.Secret,
) error {
	switch {
	case len(path) == 2 && path[0] == "connections":
		connection := connections[path[1]]
		switch key {
		case "version":
			version, err := strconv.Atoi(value)
			if err != nil {
				return fmt.Errorf("connection %q: version %q is not a number", path[1], value)
			}
			connection.Version = version
		case "proposals":
			connection.Proposals = splitList(value)
		case "local_addrs":
			connection.LocalAddrs = splitList(value)
		case "remote_addrs":
			connection.RemoteAddrs = splitList(value)
		}

	case len(path) == 3 && path[0] == "connections" && path[2] == "local":
		connection := connections[path[1]]
		switch key {
		case "auth":
			connection.Local.Method = value
		case "id":
			connection.Local.ID = value
		}

	case len(path) == 3 && path[0] == "connections" && path[2] == "remote":
		connection := connections[path[1]]
		switch key {
		case "auth":
			connection.Remote.Method = value
		case "id":
			connection.Remote.ID = value
		}

	case len(path) == 4 && path[0] == "connections" && path[2] == "children":
		child := children[path[1]][path[3]]
		if child == nil {
			return nil
		}
		switch key {
		case "local_ts":
			child.LocalTS = splitList(value)
		case "remote_ts":
			child.RemoteTS = splitList(value)
		case "esp_proposals":
			child.ESPProposals = splitList(value)
		case "start_action":
			child.StartAction = value
		case "dpd_action":
			child.DPDAction = value
		}

	case len(path) == 2 && path[0] == "secrets":
		secret := secrets[path[1]]
		switch key {
		case "id":
			secret.ID = value
		case "secret":
			secret.Ref = envRef(value)
		}
	}
	return nil
}

// stripComment removes a trailing comment, leaving '#' inside quotes alone.
func stripComment(line string) string {
	inQuotes := false
	for i, r := range line {
		switch r {
		case '"':
			inQuotes = !inQuotes
		case '#':
			if !inQuotes {
				return line[:i]
			}
		}
	}
	return line
}

func unquote(value string) string {
	if len(value) >= 2 && strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) {
		return value[1 : len(value)-1]
	}
	return value
}

// splitList splits a comma separated swanctl value.
func splitList(value string) []string {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// envRef unwraps a "%env:NAME%" secret reference. Anything else is kept as
// written so a literal secret shows up as a diff instead of being hidden.
func envRef(value string) string {
	name, found := strings.CutPrefix(value, "%env:")
	if !found {
		return value
	}
	name, found = strings.CutSuffix(name, "%")
	if !found {
		return value
	}
	return name
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
