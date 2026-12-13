package main

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
)

// fakeVici serves get-conns and list-sas replies so tests can exercise health
// without a daemon or swanctl.
type fakeVici struct {
	conns []string
	sas   map[string]string // connection name -> IKE state
}

func serveFakeVici(t *testing.T, socket string, daemon fakeVici) {
	t.Helper()
	serveViciListener(t, socket, func() fakeVici { return daemon })
}

// serveViciListener accepts health queries and asks state for the daemon each
// time, so a test can change what the daemon reports between two calls.
func serveViciListener(t *testing.T, socket string, state func() fakeVici) {
	t.Helper()
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("listen %s: %v", socket, err)
	}
	t.Cleanup(func() { listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveFakeViciConn(conn, state())
		}
	}()
}

func serveFakeViciConn(conn net.Conn, daemon fakeVici) {
	defer conn.Close()
	for {
		packet, err := readViciFrame(conn)
		if err != nil {
			return
		}
		if len(packet) == 0 {
			return
		}
		switch packet[0] {
		case 3: // event registration
			if err := writeViciFrame(conn, []byte{5}); err != nil {
				return
			}
		case 0: // command
			length := int(packet[1])
			command := string(packet[2 : 2+length])
			switch command {
			case "list-conns":
				var body []byte
				for _, name := range daemon.conns {
					body = append(body, viciSection(name)...)
				}
				event := append([]byte{7, byte(len("list-conn"))}, "list-conn"...)
				if err := writeViciFrame(conn, append(event, body...)); err != nil {
					return
				}
				if err := writeViciFrame(conn, []byte{1}); err != nil {
					return
				}
			case "list-sas":
				for name, state := range daemon.sas {
					body := viciSection(name,
						viciKV("state", state),
						viciSection("child-sas",
							viciSection(name+"-2",
								viciKV("name", name),
								viciKV("state", "INSTALLED"),
							),
						),
					)
					event := append([]byte{7, byte(len("list-sa"))}, "list-sa"...)
					if err := writeViciFrame(conn, append(event, body...)); err != nil {
						return
					}
				}
				if err := writeViciFrame(conn, []byte{1}); err != nil {
					return
				}
			}
		}
	}
}

func readViciFrame(r io.Reader) ([]byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header)
	packet := make([]byte, length)
	if _, err := io.ReadFull(r, packet); err != nil {
		return nil, err
	}
	return packet, nil
}

func writeViciFrame(w io.Writer, packet []byte) error {
	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, uint32(len(packet)))
	if _, err := w.Write(header); err != nil {
		return err
	}
	_, err := w.Write(packet)
	return err
}

func viciSection(name string, body ...[]byte) []byte {
	encoded := []byte{1, byte(len(name))}
	encoded = append(encoded, name...)
	for _, part := range body {
		encoded = append(encoded, part...)
	}
	return append(encoded, 2)
}

func viciKV(name, value string) []byte {
	encoded := []byte{3, byte(len(name))}
	encoded = append(encoded, name...)
	encoded = append(encoded, byte(len(value)>>8), byte(len(value)))
	return append(encoded, value...)
}
