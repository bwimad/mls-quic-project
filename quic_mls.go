package main

import (
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"github.com/cisco/go-mls"
	"log"
	"net"
)

var (
	groupID   = []byte{0x01, 0x02, 0x03, 0x04}
	userID    = []byte{0x04, 0x05, 0x06, 0x07}
	suite     = mls.P256_AES128GCM_SHA256_P256.Scheme()
	groupSize = 5

	testMessage, _ = hex.DecodeString("1112131415")
)

func main() {
	// Scheme setup
	scheme := mls.P256_AES128GCM_SHA256_P256.Scheme()
	initSecret1 := []byte("initSecret1")
	initSecret2 := []byte("initSecret2")
	//initSecret3 := []byte("initSecret3")

	sigPriv1, err := scheme.Derive(initSecret1)
	if err != nil {
		log.Fatalf("Failed to derive signature key: %v", err)
	}

	sigPriv2, err := scheme.Derive(initSecret2)
	if err != nil {
		log.Fatalf("Failed to derive signature key: %v", err)
	}

	//sigPriv3, err := scheme.Derive(initSecret3)
	//if err != nil {
	//	log.Fatalf("Failed to derive signature key: %v", err)
	//}

	cred1 := mls.NewBasicCredential([]byte{0x01, 0x02, 0x03, 0x04}, scheme, sigPriv1.PublicKey)
	cred2 := mls.NewBasicCredential([]byte{0x05, 0x06, 0x07, 0x08}, scheme, sigPriv2.PublicKey)
	//cred3 := mls.NewBasicCredential([]byte{0x05, 0x06, 0x07, 0x08}, scheme, sigPriv3.PublicKey)

	kp1, err := mls.NewKeyPackageWithSecret(mls.P256_AES128GCM_SHA256_P256, initSecret1, cred1, sigPriv1)
	if err != nil {
		log.Fatalf("Failed to create key package: %v", err)
	}

	kp2, err := mls.NewKeyPackageWithSecret(mls.P256_AES128GCM_SHA256_P256, initSecret2, cred2, sigPriv2)
	if err != nil {
		log.Fatalf("Failed to create key package: %v", err)
	}

	//kp3, err := mls.NewKeyPackageWithSecret(mls.P256_AES128GCM_SHA256_P256, initSecret3, cred3, sigPriv3)
	//if err != nil {
	//	log.Fatalf("Failed to create key package: %v", err)
	//}

	serverCrt := InitializeClient(
		[]byte{0x01, 0x02, 0x03, 0x04},
		initSecret1,
		sigPriv1,
		*kp1,
	)
	clientCrt := InitializeClient(
		[]byte{0x05, 0x06, 0x07, 0x08},
		initSecret2,
		sigPriv2,
		*kp2,
	)

	address := "localhost:4242"

	// Load server TLS certificate
	cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
	if err != nil {
		log.Fatalf("Failed to load TLS certificate: %v", err)
	}

	go func() {
		if err := StartMLSQUICServer(serverCrt, address, cert); err != nil {
			log.Fatalf("Server error: %v", err)
		}
	}()

	listener, err := net.Listen("udp", address)
	if err == nil {
		fmt.Println("Error connecting:", err)
		defer listener.Close()
	}

	//listener2, err := net.Listen("udp", address)
	//if err == nil {
	//	defer listener2.Close()
	//}

	if err := ConnectMLSQUICClient(clientCrt, address, &cert); err != nil {
		log.Fatalf("Client error: %v", err)
	}

	//fmt.Println("Listening on protocol:", listener.Addr().Network()) // Prints "udp"
	//fmt.Println("Listening on address:", listener.Addr().String())   // Prints "4242"

	//if err := ConnectMLSQUICClient2(clientCrt2, address, &cert); err != nil {
	//	log.Fatalf("Client error: %v", err)
	//}
}
