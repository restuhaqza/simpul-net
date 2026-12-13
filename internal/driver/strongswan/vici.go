package strongswan

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/restuhaqza/simpul-net/internal/driver"
)

// DefaultViciSocket is where charon exposes its control socket.
const DefaultViciSocket = "/run/charon.vici"

// viciTimeout bounds one health query. Health is a diagnostic; it must not hang
// a command when the socket exists but the daemon stopped answering.
const viciTimeout = 5 * time.Second

// Vici is the part of the vici protocol the driver needs. Tests replace it to
// describe a daemon without one.
type Vici interface {
	// LoadedConnections returns the names the daemon has loaded.
	LoadedConnections(ctx context.Context) ([]string, error)
	// ListSAs returns the daemon's IKE_SAs, grouped by connection name.
	ListSAs(ctx context.Context) ([]SAInfo, error)
}

// SAInfo is one IKE_SA from the daemon.
type SAInfo struct {
	Name     string
	State    string
	Children []ChildSAInfo
}

// ChildSAInfo is one CHILD_SA under an IKE_SA.
type ChildSAInfo struct {
	Name  string
	State string
}

// SocketVici talks to charon over its UNIX socket. It needs no swanctl binary,
// so health works even when the CLI or its file is unavailable.
type SocketVici struct {
	Socket string
}

// LoadedConnections implements Vici with list-conns and its streamed
// list-conn events. Unlike get-conns, this includes connections a daemon
// loaded from a backend other than vici.
func (c *SocketVici) LoadedConnections(ctx context.Context) ([]string, error) {
	events, _, err := c.roundTrip(ctx, "list-conns", []string{"list-conn"})
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{})
	for _, event := range events {
		if event.name != "list-conn" {
			continue
		}
		message, err := decodeMessage(event.body)
		if err != nil {
			return nil, fmt.Errorf("vici list-conn: %w", err)
		}
		for name := range message {
			seen[name] = struct{}{}
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

// ListSAs implements Vici with list-sas and its streamed list-sa events.
func (c *SocketVici) ListSAs(ctx context.Context) ([]SAInfo, error) {
	events, _, err := c.roundTrip(ctx, "list-sas", []string{"list-sa"})
	if err != nil {
		return nil, err
	}
	var sas []SAInfo
	for _, event := range events {
		if event.name != "list-sa" {
			continue
		}
		message, err := decodeMessage(event.body)
		if err != nil {
			return nil, fmt.Errorf("vici list-sa: %w", err)
		}
		for name, value := range message {
			section, ok := value.(map[string]any)
			if !ok {
				continue
			}
			sa := SAInfo{Name: name}
			sa.State, _ = section["state"].(string)
			if children, ok := section["child-sas"].(map[string]any); ok {
				for _, childValue := range children {
					childSection, ok := childValue.(map[string]any)
					if !ok {
						continue
					}
					child := ChildSAInfo{}
					child.Name, _ = childSection["name"].(string)
					child.State, _ = childSection["state"].(string)
					sa.Children = append(sa.Children, child)
				}
			}
			sas = append(sas, sa)
		}
	}
	sort.SliceStable(sas, func(i, j int) bool { return sas[i].Name < sas[j].Name })
	return sas, nil
}

type viciEvent struct {
	name string
	body []byte
}

// roundTrip registers for each event, runs one command, and collects the
// streamed events until the response arrives. One connection carries one
// command at a time, as the protocol requires.
func (c *SocketVici) roundTrip(ctx context.Context, command string, events []string) ([]viciEvent, []byte, error) {
	socket := c.Socket
	if socket == "" {
		socket = DefaultViciSocket
	}
	path := strings.TrimPrefix(socket, "unix://")

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, nil, fmt.Errorf("connect vici socket %s: %w", path, err)
	}
	defer conn.Close()

	deadline := time.Now().Add(viciTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, nil, fmt.Errorf("vici deadline: %w", err)
	}

	for _, event := range events {
		if err := writeFrame(conn, registerPacket(event)); err != nil {
			return nil, nil, err
		}
		packetType, _, _, err := readPacket(conn)
		if err != nil {
			return nil, nil, err
		}
		switch packetType {
		case viciEventConfirm:
		case viciEventUnknown:
			return nil, nil, fmt.Errorf("vici: daemon does not know event %q", event)
		default:
			return nil, nil, fmt.Errorf("vici: unexpected reply %d to event registration", packetType)
		}
	}

	if err := writeFrame(conn, commandPacket(command)); err != nil {
		return nil, nil, err
	}

	var collected []viciEvent
	for {
		packetType, name, body, err := readPacket(conn)
		if err != nil {
			return nil, nil, err
		}
		switch packetType {
		case viciEventMessage:
			collected = append(collected, viciEvent{name: name, body: body})
		case viciResponse:
			if err := responseError(body); err != nil {
				return nil, nil, err
			}
			return collected, body, nil
		case viciUnknown:
			return nil, nil, fmt.Errorf("vici: daemon does not know command %q", command)
		default:
			return nil, nil, fmt.Errorf("vici: unexpected packet type %d for %q", packetType, command)
		}
	}
}

// Packet types from the vici protocol.
const (
	viciCommand       byte = 0
	viciResponse      byte = 1
	viciUnknown       byte = 2
	viciEventRegister byte = 3
	viciEventConfirm  byte = 5
	viciEventUnknown  byte = 6
	viciEventMessage  byte = 7
)

// Message element types from the vici protocol.
const (
	viciSectionStart byte = 1
	viciSectionEnd   byte = 2
	viciKeyValue     byte = 3
	viciListStart    byte = 4
	viciListItem     byte = 5
	viciListEnd      byte = 6
)

func registerPacket(event string) []byte {
	return append([]byte{viciEventRegister, byte(len(event))}, event...)
}

func commandPacket(command string) []byte {
	return append([]byte{viciCommand, byte(len(command))}, command...)
}

func writeFrame(w io.Writer, packet []byte) error {
	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, uint32(len(packet)))
	if _, err := w.Write(header); err != nil {
		return fmt.Errorf("vici: write frame: %w", err)
	}
	if _, err := w.Write(packet); err != nil {
		return fmt.Errorf("vici: write frame: %w", err)
	}
	return nil
}

func readPacket(r io.Reader) (byte, string, []byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(r, header); err != nil {
		return 0, "", nil, fmt.Errorf("vici: read frame: %w", err)
	}
	length := binary.BigEndian.Uint32(header)
	if length == 0 || length > 1<<20 {
		return 0, "", nil, fmt.Errorf("vici: bad frame length %d", length)
	}
	packet := make([]byte, length)
	if _, err := io.ReadFull(r, packet); err != nil {
		return 0, "", nil, fmt.Errorf("vici: read frame: %w", err)
	}

	packetType := packet[0]
	position := 1
	var name string
	switch packetType {
	case viciCommand, viciEventRegister, viciEventMessage:
		if position >= len(packet) {
			return 0, "", nil, errors.New("vici: packet is missing its name")
		}
		nameLength := int(packet[position])
		position++
		if position+nameLength > len(packet) {
			return 0, "", nil, errors.New("vici: packet name is truncated")
		}
		name = string(packet[position : position+nameLength])
		position += nameLength
	}
	return packetType, name, packet[position:], nil
}

func responseError(body []byte) error {
	if len(body) == 0 {
		return nil
	}
	message, err := decodeMessage(body)
	if err != nil {
		return nil // a response we cannot parse is still a successful reply
	}
	if success, ok := message["success"].(string); ok && success == "no" {
		errmsg, _ := message["errmsg"].(string)
		if errmsg == "" {
			errmsg = "daemon reported failure"
		}
		return fmt.Errorf("vici: %s", errmsg)
	}
	return nil
}

// decodeMessage turns the vici element stream into nested maps, string values,
// and string lists. It is deliberately small: the driver only reads packets.
func decodeMessage(data []byte) (map[string]any, error) {
	position := 0

	var section func() (map[string]any, error)
	section = func() (map[string]any, error) {
		message := make(map[string]any)
		for position < len(data) {
			element := data[position]
			position++
			switch element {
			case viciSectionEnd:
				return message, nil
			case viciSectionStart:
				name, err := readName(data, &position)
				if err != nil {
					return nil, err
				}
				child, err := section()
				if err != nil {
					return nil, err
				}
				message[name] = child
			case viciKeyValue:
				name, err := readName(data, &position)
				if err != nil {
					return nil, err
				}
				value, err := readValue(data, &position)
				if err != nil {
					return nil, err
				}
				message[name] = value
			case viciListStart:
				name, err := readName(data, &position)
				if err != nil {
					return nil, err
				}
				items, err := readList(data, &position)
				if err != nil {
					return nil, err
				}
				message[name] = items
			default:
				return nil, fmt.Errorf("unknown message element %d", element)
			}
		}
		return message, nil
	}

	return section()
}

func readList(data []byte, position *int) ([]string, error) {
	var items []string
	for *position < len(data) {
		element := data[*position]
		*position = *position + 1
		switch element {
		case viciListEnd:
			return items, nil
		case viciListItem:
			value, err := readValue(data, position)
			if err != nil {
				return nil, err
			}
			items = append(items, value)
		default:
			return nil, fmt.Errorf("unexpected list element %d", element)
		}
	}
	return nil, errors.New("unterminated list")
}

func readName(data []byte, position *int) (string, error) {
	if *position >= len(data) {
		return "", errors.New("truncated name length")
	}
	length := int(data[*position])
	*position++
	if *position+length > len(data) {
		return "", errors.New("truncated name")
	}
	name := string(data[*position : *position+length])
	*position += length
	return name, nil
}

func readValue(data []byte, position *int) (string, error) {
	if *position+2 > len(data) {
		return "", errors.New("truncated value length")
	}
	length := int(binary.BigEndian.Uint16(data[*position : *position+2]))
	*position += 2
	if *position+length > len(data) {
		return "", errors.New("truncated value")
	}
	value := string(data[*position : *position+length])
	*position += length
	return value, nil
}

// buildHealth combines loaded connection names with the SA list.
func buildHealth(loaded []string, sas []SAInfo) driver.Health {
	entries := make(map[string]driver.ConnectionHealth, len(loaded)+len(sas))
	for _, name := range loaded {
		entries[name] = driver.ConnectionHealth{Name: name, Loaded: true, State: driver.SAAbsent}
	}
	for _, sa := range sas {
		entry := entries[sa.Name]
		entry.Name = sa.Name
		// Loaded stays false here: an SA can outlive the connection config
		// that was unloaded, and that is exactly the drift worth reporting.
		state := driver.SAAbsent
		for _, child := range sa.Children {
			if child.State == "INSTALLED" {
				state = driver.SAInstalled
				break
			}
		}
		if state != driver.SAInstalled && sa.State == "ESTABLISHED" {
			state = driver.SAEstablished
		}
		if stateRank(state) > stateRank(entry.State) {
			entry.State = state
		}
		entries[sa.Name] = entry
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)

	health := driver.Health{Connections: make([]driver.ConnectionHealth, 0, len(names))}
	for _, name := range names {
		health.Connections = append(health.Connections, entries[name])
	}
	return health
}

func stateRank(state driver.SAState) int {
	switch state {
	case driver.SAInstalled:
		return 2
	case driver.SAEstablished:
		return 1
	default:
		return 0
	}
}
