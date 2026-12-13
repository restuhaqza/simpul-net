package intent

import (
	"fmt"
	"io"
	"os"

	"gopkg.in/yaml.v3"
)

// Load reads and parses an intent file. Unknown fields are rejected so that a
// typo in a key fails loudly instead of being silently ignored.
func Load(path string) (*Intent, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	in, err := Decode(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return in, nil
}

// Decode parses an intent document from r.
func Decode(r io.Reader) (*Intent, error) {
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)

	var in Intent
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("parse intent: %w", err)
	}
	return &in, nil
}
