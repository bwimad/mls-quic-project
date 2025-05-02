package main

import (
	"crypto/tls"
	"net"
	"testing"

	mls "github.com/cisco/go-mls"
)

func TestMLSQUICConnectionSetup(t *testing.T) {
	scheme := mls.P256_AES128GCM_SHA256_P256.Scheme()
	initSecret1 := []byte("initSecret1")
	initSecret2 := []byte("initSecret2")

	sigPriv1, err := scheme.Derive(initSecret1)
	if err != nil {
		t.Fatalf("Failed to derive signature key: %v", err)
	}

	sigPriv2, err := scheme.Derive(initSecret2)
	if err != nil {
		t.Fatalf("Failed to derive signature key: %v", err)
	}

	cred1 := mls.NewBasicCredential([]byte{0x01, 0x02, 0x03, 0x04}, scheme, sigPriv1.PublicKey)
	cred2 := mls.NewBasicCredential([]byte{0x05, 0x06, 0x07, 0x08}, scheme, sigPriv2.PublicKey)

	kp1, err := mls.NewKeyPackageWithSecret(mls.P256_AES128GCM_SHA256_P256, initSecret1, cred1, sigPriv1)
	if err != nil {
		t.Fatalf("Failed to create key package: %v", err)
	}

	kp2, err := mls.NewKeyPackageWithSecret(mls.P256_AES128GCM_SHA256_P256, initSecret2, cred2, sigPriv2)
	if err != nil {
		t.Fatalf("Failed to create key package: %v", err)
	}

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
		t.Fatalf("Failed to load TLS certificate: %v", err)
	}

	go func() {
		if err := StartMLSQUICServer(serverCrt, address, cert); err != nil {
			t.Fatalf("Server error: %v", err)
		}
	}()

	listener, err := net.Listen("udp", address)
	if err == nil {
		listener.Close()
	}

	if err := ConnectMLSQUICClient(clientCrt, address, &cert); err != nil {
		t.Fatalf("Client error: %v", err)
	}
}
