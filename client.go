package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"github.com/cisco/go-mls"
	syntax "github.com/cisco/go-tls-syntax"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"log"
	"time"
)

// ConnectMLSQUICClient connects to the MLS QUIC server.
func ConnectMLSQUICClient(clientID *Identity, address string, rootCA *tls.Certificate) error {
	rootCAPool := x509.NewCertPool()
	rootCAPool.AddCert(rootCA.Leaf)

	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "localhost",
		RootCAs:            rootCAPool,
		NextProtos:         []string{"h3-29", http3.NextProtoH3},
	}
	quicConfig := &quic.Config{}

	//ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	//defer cancel()
	ctx := context.Background()

	log.Printf("Dialing QUIC server at %s...", address)
	sess, err := quic.DialAddr(ctx, address, tlsConfig, quicConfig)
	if err != nil {
		return fmt.Errorf("failed to connect to address %s: %v", address, err)
	}
	log.Printf("Connected to server at %s\n", address)
	for {
		log.Println("Opening stream...")
		//stream, err := sess.OpenStreamSync(context.Background())
		stream, err := sess.OpenStreamSync(ctx)
		if err != nil {
			return fmt.Errorf("failed to open stream: %v", err)
		}
		defer stream.Close()
		log.Println("Stream opened successfully")

		log.Println("Sending KeyPackage to server...")
		//log.Printf("Print Client KeyPackage : %x", clientID.KeyPackage)

		kpBytes, err := syntax.Marshal(clientID.KeyPackage)
		if err != nil {
			return fmt.Errorf("failed to marshal KeyPackage: %v", err)
		}
		//log.Printf("Sending KeyPackage bytes (length %d): %x", len(kpBytes), kpBytes)
		if err := writeBytesToStream(stream, kpBytes); err != nil {
			return fmt.Errorf("failed to send KeyPackage: %v", err)
		}

		log.Println("Reading commit message from server...")
		commitBytes, err := readBytesFromStream(stream)
		if err != nil {
			log.Printf("Client error: failed to read commit message: %v", err)
			return fmt.Errorf("failed to read commit message: %v", err)
		}
		//log.Printf("Received Commit bytes (length %d): %x", len(commitBytes), commitBytes)

		var commit mls.MLSPlaintext
		//log.Printf("Created Commit bytes Client : %x", commit)
		if _, err := syntax.Unmarshal(commitBytes, &commit); err != nil {
			return fmt.Errorf("failed to unmarshal commit message: %v", err)
		}

		log.Println("Reading Welcome message from server...")
		welcomeBytes, err := readBytesFromStream(stream)
		if err != nil {
			log.Printf("Client error: failed to read Welcome message: %v", err)
			return fmt.Errorf("failed to read Welcome message: %v", err)
		}
		//log.Printf("Received Welcome bytes (length %d): %x", len(welcomeBytes), welcomeBytes)
		var welcome mls.Welcome
		if _, err := syntax.Unmarshal(welcomeBytes, &welcome); err != nil {
			return fmt.Errorf("failed to unmarshal Welcome message: %v", err)
		}

		start := time.Now()
		newState, err := mls.NewJoinedState(clientID.InitSecret, []mls.SignaturePrivateKey{clientID.IdentityPriv}, []mls.KeyPackage{clientID.KeyPackage}, welcome)
		if err != nil {
			return fmt.Errorf("failed to initialize new state: %v", err)
		}
		elapsed := time.Since(start)

		testMessage, err := hex.DecodeString("1112131415")

		log.Println("Sending test message to server...", testMessage)

		ct, err := newState.Protect(testMessage)
		fmt.Printf("Type is %T", ct)

		//sending encrypted message to server
		ctBytes, err := syntax.Marshal(ct)

		if err != nil {
			return fmt.Errorf("failed to marshal ciphertext: %v", err)
		}
		//log.Printf("Sending KeyPackage bytes (length %d): %x", len(kpBytes), kpBytes)
		if err := writeBytesToStream(stream, ctBytes); err != nil {
			return fmt.Errorf("failed to send ciphertext: %v", err)
		}

		//log.Printf("Client joined group successfully. State: %v\n", newState)
		//time.Sleep(500 * time.Millisecond)
		//Update Req for current state
		log.Println("Sending UpdateReq to server...")
		start2 := time.Now()
		oldCred := clientID.KeyPackage.Credential
		newPriv, _ := oldCred.Scheme().Generate()
		newCred := mls.NewBasicCredential(oldCred.Identity(), oldCred.Scheme(), newPriv.PublicKey)
		scheme := mls.P256_AES128GCM_SHA256_P256.Scheme()
		newSecret := randomBytes(32)
		newInitKey, err := scheme.Derive(newSecret)
		scheme.Derive(newSecret)
		newKP, err := mls.NewKeyPackageWithInitKey(mls.P256_AES128GCM_SHA256_P256, mls.HPKEPublicKey(newInitKey.PublicKey), newCred, newPriv)
		update, err := newState.Update(newSecret, &newPriv, *newKP)
		newState.Handle(update)

		commitSecret := randomBytes(32)
		newcommit, _, nextSt, err := newState.Commit(commitSecret)
		newState = nextSt

		elapsed2 := time.Since(start2)

		//log.Printf("Client Group updated successfully. State: %v\n", newState)
		var trig bool = false

		log.Println("Sending new Update message to server...")
		newUpdateBytes, err := syntax.Marshal(*update)
		//log.Printf("Created Commit bytes Server : %x", commit)
		if err != nil {
			return fmt.Errorf("failed to marshal update message: %v", err)
		}

		if err := writeBytesToStream(stream, newUpdateBytes); err != nil {
			return fmt.Errorf("failed to write update message: %v", err)
		}
		log.Printf("New Update bytes %x streamed...", newUpdateBytes)

		log.Println("Client new commit message to server...")
		newCommitBytes, err := syntax.Marshal(*newcommit)
		//log.Printf("Created Commit bytes Server : %x", commit)
		if err != nil {
			return fmt.Errorf("failed to marshal update message: %v", err)
		}
		/*else {
			log.Printf("Commit bytes %x streamed...", commitBytes)
		}*/

		if err := writeBytesToStream(stream, newCommitBytes); err != nil {
			return fmt.Errorf("failed to write update message: %v", err)
		} else {
			trig = true
		}

		log.Printf("New Commit bytes %x streamed...", newCommitBytes)

		fmt.Printf("Client Elapsed time InitHS: %v\n", elapsed)
		fmt.Printf("Client Elapsed time PCSUpdate: %v\n", elapsed2)

		if trig {
			time.Sleep(500 * time.Millisecond)
			log.Println("Received STOP signal from server. Exiting loop.")
			break
		}
	}
	return nil
}
