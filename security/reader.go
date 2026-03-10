package security

import "log"

type SecretReader interface {
	GetSecret(key string) (string, error)
}

// FUNCIONES AUXILIARES
func logInfo(format string, args ...any) {
	log.Printf("[INFO] "+format, args...)
}

func logOK(format string, args ...any) {
	log.Printf("[ OK ] "+format, args...)
}

func logError(format string, args ...any) {
	log.Printf("[ERROR] "+format, args...)
}

func logCache(format string, args ...any) {
	log.Printf("[CACHE] "+format, args...)
}

func logSecurity(format string, args ...any) {
	log.Printf("[SEGURITY] "+format, args...)
}
