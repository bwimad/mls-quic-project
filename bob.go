//New Bob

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
	"math/rand"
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

		var stateList []mls.State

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

		//start := time.Now()
		newState, err := mls.NewJoinedState(clientID.InitSecret, []mls.SignaturePrivateKey{clientID.IdentityPriv}, []mls.KeyPackage{clientID.KeyPackage}, welcome)
		if err != nil {
			return fmt.Errorf("failed to initialize new state: %v", err)
		}

		stateList = append(stateList, *newState)
		//elapsed := time.Since(start)
		//var testMessagemls mls.MLSPlaintext
		testMessage, err := hex.DecodeString("1112131415")
		//aad, err := hex.DecodeString("fghsbdhsbdysgy73723672")

		log.Println("Sending test message to server...", testMessage)

		//var sdCt []uint8
		//datakey := newState.Keys.SenderDataKey
		senderDataNonce := make([]byte, newState.CipherSuite.Constants().NonceSize)
		senderDataAAD := make([]byte, 16)
		var reuseGuard [4]byte
		var reuseGuardAAD [4]byte
		rand.Read(reuseGuard[:])
		rand.Read(senderDataNonce)
		rand.Read(reuseGuardAAD[:])
		rand.Read(senderDataAAD)
		sdAead, _ := newState.CipherSuite.NewAEAD(newState.Keys.ExporterSecret)
		sdCt := sdAead.Seal(nil, senderDataNonce, testMessage, senderDataAAD)

		keyList := KeyList{exporterKey: newState.Keys.ExporterSecret}
		fmt.Println(keyList)
		//senderDataAADVal := senderDataAAD(newState.GroupID, newState.Epoch, testMessagemls.Content.Type(), senderDataNonce)

		//ct := newState.GetSecrets()
		fmt.Printf("Type is %T", senderDataNonce)
		//log.Println("The keypackage is ...", ct)
		log.Println("The aad is ...", senderDataAAD)

		wrapped := QUICMsg{
			KeyID: 0,
			Nonce: senderDataNonce,
			AAD:   senderDataAAD,
			Ctxt:  sdCt,
		}

		//sending encrypted message to server
		ctBytes, err := syntax.Marshal(wrapped)

		if err != nil {
			return fmt.Errorf("failed to marshal ciphertext: %v", err)
		}

		//log.Printf("Sending KeyPackage bytes (length %d): %x", len(kpBytes), kpBytes)
		if err := writeBytesToStream(stream, ctBytes); err != nil {
			return fmt.Errorf("failed to send ciphertext: %v", err)
		}

		//log.Printf("Client joined group successfully. State: %v\n", newState)
		//time.Sleep(500 * time.Millisecond)
		var trig bool = false

		//for i := 0; i < 100; i++ {
		//Update Req for current state
		log.Println("Sending UpdateReq to Alice...")
		//start2 := time.Now()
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
		//if _, err := newState.Handle(&update); err != nil {
		//	return fmt.Errorf("failed to handle update message: %v", err)
		//}

		//log.Println("Sending new Update message to Alice...")
		//newUpdateBytes, err := syntax.Marshal(*update)
		////log.Printf("Created update bytes Bob : %x", newUpdateBytes)
		//if err != nil {
		//	return fmt.Errorf("failed to marshal update message: %v", err)
		//}
		//if err := writeBytesToStream(stream, newUpdateBytes); err != nil {
		//	return fmt.Errorf("failed to write update message: %v", err)
		//}
		//log.Printf("New Update bytes %x streamed...", newUpdateBytes)

		commitSecret := randomBytes(32)
		newcommit, _, nextSt, err := newState.Commit(commitSecret)

		//elapsed2 := time.Since(start2)

		log.Printf("Bob's new commit structure: %v\n", newcommit)

		log.Printf("Bob new Update message to Alice... %v\n", update)
		newUpdateBytes, err := syntax.Marshal(*update)
		//log.Printf("Created Commit bytes Server : %x", commit)
		if err != nil {
			return fmt.Errorf("failed to marshal update message: %v", err)
		}

		if err := writeBytesToStream(stream, newUpdateBytes); err != nil {
			return fmt.Errorf("failed to write update message: %v", err)
		}
		//log.Printf("New Update bytes %x streamed...", newUpdateBytes)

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
		}

		//log.Printf("New Commit bytes %x streamed...", newCommitBytes)

		//log.Printf("New epoch key bytes %x ...", newState.Keys.ExporterSecret)

		aliceMsg, err := readBytesFromStream(stream)
		//log.Printf("Bob Commit bytes (length %d): %x", len(newCommitBytes), newCommitBytes)
		if err != nil {
			log.Printf("Client error: failed to read commit message: %v", err)
			return fmt.Errorf("failed to read commit approval: %v", err)
		}

		var AliceOK CommitOK

		if _, err := syntax.Unmarshal(aliceMsg, &AliceOK); err != nil {
			return fmt.Errorf("failed to unmarshal update message: %v", err)
		}

		isTrue := AliceOK.Value == 1

		if isTrue {
			stateList = append(stateList, *nextSt)
			newState = nextSt
		} else {
			return fmt.Errorf("Admin rejected the commit message")
		}
		//}
		//fmt.Printf("Client Elapsed time InitHS: %v\n", elapsed)
		//fmt.Printf("Client Elapsed time PCSUpdate: %v\n", elapsed2)
		///////////////////////////////////////handle new commit from alice

		//var trig bool = false
		//
		//newCommitBytes, err := readBytesFromStream(stream)
		////log.Printf("Bob Commit bytes (length %d): %x", len(newCommitBytes), newCommitBytes)
		//if err != nil {
		//	log.Printf("Client error: failed to read commit message: %v", err)
		//	return fmt.Errorf("failed to read update message: %v", err)
		//}
		//
		//var newCommit mls.MLSPlaintext
		//if _, err := syntax.Unmarshal(newCommitBytes, &newCommit); err != nil {
		//	return fmt.Errorf("failed to unmarshal update message: %v", err)
		//
		//}
		//
		//fmt.Printf("Bob New Commit bytes %v received...", newCommit)
		////start3 := time.Now()
		//
		//updatedState, err := newState.Handle(&newCommit)
		//
		//newState = updatedState
		//
		//
		////elapsed3 := time.Since(start3)
		////log.Printf("Server Group updated successfully. State: %v\n", state)
		//fmt.Printf("New update state: %v\n", updatedState)
		//log.Printf("New Commit bytes %x received...", newCommitBytes)

		///////////////////////////////////////send another quic ciphertext

		newTestMessage, err := hex.DecodeString("67951112131415")
		//aad, err := hex.DecodeString("fghsbdhsbdysgy73723672")

		log.Println("Sending another test message to server...", newTestMessage)

		//var sdCt []uint8
		//datakey := newState.Keys.SenderDataKey
		newSenderDataNonce := make([]byte, newState.CipherSuite.Constants().NonceSize)
		newSenderDataAAD := make([]byte, 16)
		var newReuseGuard [4]byte
		var newRseGuardAAD [4]byte
		rand.Read(newReuseGuard[:])
		rand.Read(newSenderDataNonce)
		rand.Read(newRseGuardAAD[:])
		rand.Read(newSenderDataAAD)
		newSdAead, _ := newState.CipherSuite.NewAEAD(newState.Keys.ExporterSecret)
		newSdCt := newSdAead.Seal(nil, newSenderDataNonce, newTestMessage, newSenderDataAAD)

		keyList.exporterKey = append(keyList.exporterKey, newState.Keys.ExporterSecret...)
		log.Println("The updated KeyList is ...")
		fmt.Println(keyList)
		//senderDataAADVal := senderDataAAD(newState.GroupID, newState.Epoch, testMessagemls.Content.Type(), senderDataNonce)

		//ct := newState.GetSecrets()
		fmt.Printf("Type is %T", newSenderDataNonce)
		//log.Println("The keypackage is ...", ct)
		log.Println("The aad is ...", newSenderDataAAD)

		newWrapped := QUICMsg{
			KeyID: 1,
			Nonce: newSenderDataNonce,
			AAD:   newSenderDataAAD,
			Ctxt:  newSdCt,
		}

		//sending encrypted message to server
		newCtBytes, err := syntax.Marshal(newWrapped)

		if err != nil {
			return fmt.Errorf("failed to marshal ciphertext: %v", err)
		}

		//log.Printf("Sending KeyPackage bytes (length %d): %x", len(kpBytes), kpBytes)
		if err := writeBytesToStream(stream, newCtBytes); err != nil {
			log.Println("There is an error")
			return fmt.Errorf("failed to send ciphertext: %v", err)
		} else {
			trig = true
		}

		////////////////////////////////////////

		//elapsed2 := time.Since(start2)

		//log.Printf("Client Group updated successfully. State: %v\n", newState)

		/*else {
			log.Printf("Commit bytes %x streamed...", commitBytes)
		}*/

		//fmt.Printf("Client Elapsed time InitHS: %v\n", elapsed)
		//fmt.Printf("Client Elapsed time PCSUpdate: %v\n", elapsed2)

		//for index, state := range stateList {
		//	fmt.Printf("Index: %d, State: %+v\n", index, state)
		//}

		///////////////////read commits and update arrays from alice
		///***Atm the read/write functions cannot handle the length of the long messages

		//log.Println("Reading Update slice from alice...")
		//updateBytesArr, err := readBytesFromStreamLong(stream)
		//if err != nil {
		//	log.Printf("Client error: failed to read Welcome message: %v", err)
		//	return fmt.Errorf("failed to read Welcome message: %v", err)
		//}
		////log.Printf("Received Welcome bytes (length %d): %x", len(welcomeBytes), welcomeBytes)
		//var updateArr NewUpdates
		//if _, err := syntax.Unmarshal(updateBytesArr, &updateArr); err != nil {
		//	//log.Printf("Received %v", updateBytesArr)
		//	return fmt.Errorf("failed to unmarshal Welcome message: %v", err)
		//
		//}
		//
		//log.Println("Reading commit slice from alice...")
		//
		//commitBytesArr, err := readBytesFromStream(stream)
		//if err != nil {
		//	log.Printf("Client error: failed to read commit message: %v", err)
		//	return fmt.Errorf("failed to read commit message: %v", err)
		//}
		////log.Printf("Received Commit bytes (length %d): %x", len(commitBytes), commitBytes)
		//
		//var commitArr NewCommits
		////log.Printf("Created Commit bytes Client : %x", commit)
		//if _, err := syntax.Unmarshal(commitBytesArr, &commitArr); err != nil {
		//	return fmt.Errorf("failed to unmarshal commit message: %v", err)
		//}

		///////////////////////////////////
		index := 1 // pointer to traverse the admin state
		if index < len(stateList) {
			state := stateList[index]

			// Access specific fields.
			fmt.Printf("Accessing index %d:\n", index)
			fmt.Printf("Exporter Key: %v\n", state.Keys.ExporterSecret)
		}

		if trig {
			time.Sleep(5000 * time.Millisecond)
			log.Println("Received STOP signal from server. Exiting loop.")
			//fmt.Printf("Commits Bob: %v\n", commitArr)
			//log.Printf("Created Commit bytes Bob : %x", commitBytesArr)
			//fmt.Printf("Updates Bob: %v\n", updateArr)
			break
		}
	}
	return nil
}
