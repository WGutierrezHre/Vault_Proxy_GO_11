package security

import (
	"fmt"
	"time"
)

type VaultClient struct {
	store map[string]string
}

func NewVaultClient() *VaultClient {
	return &VaultClient{store: map[string]string{
		"db.password": "super-secret-pass",
		"api.key":     "api-key-123",
		"jwt.secret":  "jwt-ultra-secret",
	}}
}

func (v *VaultClient) GetSecret(key string) (string, error) {
	logInfo(" Consultando Vault para key=%q", key)

	time.Sleep(100 * time.Millisecond)
	value, ok := v.store[key]
	if !ok {
		logError(" Secret no encontrado en Vault: %q", key)
		return "", fmt.Errorf(" secret %q no encontrado", key)
	}
	logOK(" Vault respondio para key=%q", key)
	return value, nil
}
