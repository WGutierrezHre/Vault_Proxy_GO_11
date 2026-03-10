package main

import (
	"VaultProxy/security"
	"fmt"
	"time"
)

func main() {

	vault := security.NewVaultClient()
	proxy := security.NewSecurityProxy(vault, []string{
		"db.password",
		"api.key",
	})

	var reader security.SecretReader = proxy

	fmt.Println("\n Primera lectura - espera latencia de red")
	start := time.Now()
	val, err := reader.GetSecret("db.password")
	elapsed := time.Since(start)
	if err != nil {
		fmt.Printf(" FAIL: %v\n", err)
	} else {
		fmt.Printf(" OK: - valor=%q  tiempo=%v\n", val, elapsed)
	}

	fmt.Println("\n Segunda lectura con la misma key")
	start = time.Now()
	val, err = reader.GetSecret("db.password")
	elapsed = time.Since(start)
	if err != nil {
		fmt.Printf(" FAIL: %v\n", err)
	} else {
		fmt.Printf(" OK: valor=%q  tiempo=%v\n", val, elapsed)
	}

	fmt.Println("\n Tercera lectura con otra key")
	start = time.Now()
	val, err = reader.GetSecret("api.key")
	elapsed = time.Since(start)
	if err != nil {
		fmt.Printf(" FAIL: %v\n", err)
	} else {
		fmt.Printf(" OK: valor=%q  tiempo=%v\n", val, elapsed)
	}

	fmt.Println("\n Cuarta lectura con key no permitida")
	start = time.Now()
	val, err = reader.GetSecret("jws.secret")
	elapsed = time.Since(start)
	if err != nil {
		fmt.Printf(" FAIL: %v - tiempo=%v\n", err, elapsed)
	} else {
		fmt.Println(" DEBERIA SER ERROR ")
	}

	fmt.Println("\n Quinta lectura con key no existente")
	start = time.Now()
	val, err = reader.GetSecret("no.secret")
	elapsed = time.Since(start)
	if err != nil {
		fmt.Printf(" FAIL: %v - tiempo=%v\n", err, elapsed)
	} else {
		fmt.Println(" DEBERIA SER ERROR ")
	}

}
