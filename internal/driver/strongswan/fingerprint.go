package strongswan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"

	"github.com/restuhaqza/simpul-net/internal/driver"
)

// SecretFingerprint hashes each secret's resolved value. The value itself never
// leaves this function: the caller gets a name-to-SHA-256 map, which is enough
// to notice a rotation without storing or logging the credential.
func SecretFingerprint(secrets []driver.Secret) (map[string]string, error) {
	fingerprint := make(map[string]string, len(secrets))
	for _, secret := range secrets {
		if secret.Ref == "" {
			return nil, fmt.Errorf("secret %q has no reference", secret.Name)
		}
		value, found := os.LookupEnv(secret.Ref)
		if !found || value == "" {
			return nil, fmt.Errorf("secret %q references environment %s, which is not set or empty", secret.Name, secret.Ref)
		}
		sum := sha256.Sum256([]byte(value))
		fingerprint[secret.Name] = hex.EncodeToString(sum[:])
	}
	return fingerprint, nil
}
