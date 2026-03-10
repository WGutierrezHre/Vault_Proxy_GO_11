package security

import (
	"log"
	"os"
	"strings"
	"testing"
	"time"
)

type mockVault struct {
	calls int
	value string
	err   error
}

func (m *mockVault) GetSecret(key string) (string, error) {
	m.calls++
	if m.err != nil {
		return "", m.err
	}
	return m.value, nil
}

// PRUEBA UNITARIA Verifica que el proxy bloquee keys no permitidas
// SIN llamar al servicio real (calls debe quedar en 0)

func TestProxyAccessControl(t *testing.T) {
	log.SetOutput((os.Stdout))

	mock := &mockVault{
		value: "no-retornar",
	}
	proxy := NewSecurityProxy(mock, []string{
		"db.password",
		"api.key",
	})
	_, err := proxy.GetSecret("jwt.secret")
	if err == nil {
		t.Fatal(" Se esperaba error de acceso denegado, pero fue nil")
	}
	if !strings.Contains(err.Error(), "acceso denegado") {
		t.Fatalf(" Se esperaba error con - acceso denegado, pero fue: %v", err)
	}
	if mock.calls != 0 {
		t.Fatalf(" El servicio real no debio ser llamado, pero fue llamado: #%d ", mock.calls)
	}
}

// PRUEBA DE INTEGRACIÓN Verifica que la segunda llamada sea instantánea
// y que el vault real solo sea llamado UNA vez
func TestCachePerformance(t *testing.T) {
	log.SetOutput((os.Stdout))

	vault := NewVaultClient()
	proxy := NewSecurityProxy(vault, []string{
		"db.password",
		"api.key",
		"jwt.secret",
	})
	start1 := time.Now()
	value1, err := proxy.GetSecret("db.password")
	elapsed1 := time.Since(start1)
	if err != nil {
		t.Fatalf(" Primera llamada falló: %v", err)
	}

	start2 := time.Now()
	value2, err := proxy.GetSecret("db.password")
	elapsed2 := time.Since(start2)
	if err != nil {
		t.Fatalf(" Segunda llamada falló: %v", err)
	}

	if value1 != value2 {
		t.Fatalf(" Los valores no coinciden: primera=%q segunda=%q", value1, value2)
	}

	if elapsed1 < 100*time.Millisecond {
		t.Fatalf(" La primera llamada debio tardar al menos ~100ms, pero tardó %v", elapsed1)
	}

	if elapsed2 > 1*time.Millisecond {
		t.Fatalf("La segunda llamada debio salir de cache y tardar < 1ms, pero tardo %v", elapsed2)
	}

	t.Logf(" Tiempo de la primera llamada: %v", elapsed1)
	t.Logf(" Tiempo de la segunda llamada: %v", elapsed2)

}
