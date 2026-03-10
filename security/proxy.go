package security

import "fmt"

type SecurityProxy struct {
	client      SecretReader //*VaultClient
	cache       map[string]string
	allowedKeys map[string]struct{}
}

func NewSecurityProxy(client SecretReader, keys []string) *SecurityProxy {
	allowed := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		allowed[k] = struct{}{}
	}
	return &SecurityProxy{
		client:      client,
		cache:       make(map[string]string),
		allowedKeys: allowed,
	}
}

func (p *SecurityProxy) GetSecret(key string) (string, error) {
	if _, ok := p.allowedKeys[key]; !ok {
		logSecurity(" Acceso denegado para key=%q", key)
		return "", fmt.Errorf(" acceso denegado para key %q", key)
	}
	if value, ok := p.cache[key]; ok {
		logCache(" Cargada en Cache para key=%q", key)
		return value, nil
	}

	logCache(" Cache no encontrado para key=%q", key)
	value, err := p.client.GetSecret(key)
	if err != nil {
		return "", err
	}
	p.cache[key] = value
	logCache(" Guardado en Cache para key=%q", key)

	return value, nil
}
