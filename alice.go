//New Alice

package main

import (
	"context"
	"crypto/tls"
	"fmt"
	mls "github.com/cisco/go-mls"
	syntax "github.com/cisco/go-tls-syntax"
	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"log"
)

// MLSQuicConfig contains the configuration for MLS QUIC.
type MLSQuicConfig struct {
	StateManager *mls.State
	QuicConfig   *quic.Config
	TLSConfig    *tls.Config
}

// NewMLSQuicConfig creates a new MLSQuicConfig.
func NewMLSQuicConfig(stateMgr *mls.State, tlsCert tls.Certificate) *MLSQuicConfig {
	return &MLSQuicConfig{
		StateManager: stateMgr,
		QuicConfig:   &quic.Config{},
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			NextProtos:   []string{"h3-29", http3.NextProtoH3},
		},
	}
}

// StartMLSQUICServer starts the MLS QUIC server.
func StartMLSQUICServer(identity *Identity, address string, tlsCert tls.Certificate) error {

	groupID := []byte{0x01, 0x02, 0x03, 0x04}

	state, err := mls.NewEmptyState(groupID, identity.InitSecret, identity.IdentityPriv, identity.KeyPackage)
	if err != nil {
		return fmt.Errorf("failed to create initial state: %v", err)
	}
	config := NewMLSQuicConfig(state, tlsCert)

	listener, err := quic.ListenAddr(address, config.TLSConfig, config.QuicConfig)
	if err != nil {
		return fmt.Errorf("failed to listen on address %s: %v", address, err)
	}
	defer listener.Close()
	log.Printf("Server listening on %s\n", address)

	for {
		session, err := listener.Accept(context.Background())
		if err != nil {
			log.Printf("Failed to accept session: %v", err)
			continue
		}
		go func(sess quic.Connection, state *mls.State) {
			if err := handleSession(sess, state); err != nil {
				log.Printf("Error handling session: %v", err)
			}
		}(session, state)
	}
}

// handleSession handles the incoming sessions from clients.
func handleSession(sess quic.Connection, state *mls.State) error {
	log.Println("Handling new session...")
	ctx := context.Background()
	var stateList []mls.State

	for {
		stream, err := sess.AcceptStream(ctx)
		if err != nil {
			return fmt.Errorf("failed to accept stream: %v", err)
		}
		defer stream.Close()

		keyPackageBytes, err := readBytesFromStream(stream)
		if err != nil {
			return fmt.Errorf("failed to read key package: %v", err)
		}

		var keyPackage mls.KeyPackage
		if _, err := syntax.Unmarshal(keyPackageBytes, &keyPackage); err != nil {
			return fmt.Errorf("failed to unmarshal key package: %v", err)
		}

		add, err := state.Add(keyPackage)
		if err != nil {
			return fmt.Errorf("failed to add key package: %v", err)
		}
		if _, err := state.Handle(add); err != nil {
			return fmt.Errorf("failed to handle add proposal: %v", err)
		}

		secret := randomBytes(32)
		commit, welcome, newState, err := state.Commit(secret)
		if err != nil {
			return fmt.Errorf("failed to commit changes: %v", err)
		}
		state = newState

		stateList = append(stateList, *state)

		commitBytes, err := syntax.Marshal(*commit)
		if err != nil {
			return fmt.Errorf("failed to marshal commit message: %v", err)
		}

		if err := writeBytesToStream(stream, commitBytes); err != nil {
			return fmt.Errorf("failed to write commit message: %v", err)
		}

		//log.Printf("Server Commit bytes %x streamed...", commitBytes)

		welcomeBytes, err := syntax.Marshal(*welcome)
		if err != nil {
			return fmt.Errorf("failed to marshal Welcome message: %v", err)
		}

		if err := writeBytesToStream(stream, welcomeBytes); err != nil {
			return fmt.Errorf("failed to write Welcome message: %v", err)
		}

		//Reading ciphertext from client
		encryptedBytes, err := readBytesFromStream(stream)
		if err != nil {
			return fmt.Errorf("failed to read ciphertext: %v", err)
		}

		var encryptedMsg QUICMsg
		if _, err := syntax.Unmarshal(encryptedBytes, &encryptedMsg); err != nil {
			return fmt.Errorf("failed to unmarshal ciphertext: %v", err)
		}

		//sdAAD, err := hex.DecodeString("fghsbdhsbdysgy73723672")
		//senderDataNonce := make([]byte, newState.CipherSuite.Constants().NonceSize)

		//sdAAD := senderDataAAD(ct.GroupID, ct.Epoch, ContentType(ct.ContentType), ct.SenderDataNonce)
		sdAead, _ := state.CipherSuite.NewAEAD(state.Keys.ExporterSecret)
		pt, err := sdAead.Open(nil, encryptedMsg.Nonce, encryptedMsg.Ctxt, encryptedMsg.AAD)
		keyList := KeyList{exporterKey: state.Keys.ExporterSecret}
		//pt, err := state.Unprotect(encryptedMsg)

		log.Println("Decrypted ciphertext is ...", pt)
		//Update Req from client
		log.Println("Reading UpdateReq from client...")

		newUpateBytes, err := readBytesFromStream(stream)
		//log.Printf("Server UpdateReq bytes (length %d): %x", len(newUpateBytes), newUpateBytes)
		if err != nil {
			log.Printf("Client error: failed to read update message: %v", err)
			return fmt.Errorf("failed to read update message: %v", err)

		}

		var newUpdate mls.MLSPlaintext
		//log.Printf("Created Commit bytes Client : %x", commit)
		if _, err := syntax.Unmarshal(newUpateBytes, &newUpdate); err != nil {
			return fmt.Errorf("failed to unmarshal update message: %v", err)

		}
		//start2 := time.Now()
		if _, err := state.Handle(&newUpdate); err != nil {
			return fmt.Errorf("failed to handle new update: %v", err)

		}

		//elapsed2 := time.Since(start2)
		//log.Printf("Received NewCommit bytes (length %d): %x", len(newUpateBytes), newUpateBytes)
		//log.Println("Server Reading NewCommit from client...")
		newCommitBytes, err := readBytesFromStream(stream)
		log.Printf("Server Commit bytes (length %d): %x", len(newCommitBytes), newCommitBytes)
		if err != nil {
			log.Printf("Client error: failed to read update message: %v", err)
			return fmt.Errorf("failed to read update message: %v", err)

		}

		var newCommit mls.MLSPlaintext
		if _, err := syntax.Unmarshal(newCommitBytes, &newCommit); err != nil {
			return fmt.Errorf("failed to unmarshal update message: %v", err)

		}
		//start3 := time.Now()
		updatedState, err := state.Handle(&newCommit)

		state = updatedState

		stateList = append(stateList, *state)
		//log.Printf("New epoch key bytes %x ...", state.Keys.ExporterSecret)

		commitOK := CommitOK{Value: 1}

		marshaledMessage, err := syntax.Marshal(commitOK)
		if err != nil {
			fmt.Println("Error marshaling message:", err)
			return fmt.Errorf("Server failed to marshal commit reponse: %v", err)
		}
		if err := writeBytesToStream(stream, marshaledMessage); err != nil {
			return fmt.Errorf("failed to write update message: %v", err)
		}
		//log.Println("Alice new commit message to Bob...")
		//newCommitBytes, err := syntax.Marshal(*newcommit)
		////log.Printf("Created Commit bytes Server : %x", commit)
		//if err != nil {
		//	return fmt.Errorf("failed to marshal update message: %v", err)
		//}
		//
		//if err := writeBytesToStream(stream, newCommitBytes); err != nil {
		//	return fmt.Errorf("failed to write update message: %v", err)
		//}
		//log.Printf("New Commit bytes %x streamed...", newCommitBytes)

		//Reading a new ciphertext from Bob

		newEncryptedBytes, err := readBytesFromStream(stream)
		if err != nil {
			return fmt.Errorf("failed to read ciphertext: %v", err)
		}

		var newEncryptedMsg QUICMsg
		if _, err := syntax.Unmarshal(newEncryptedBytes, &newEncryptedMsg); err != nil {
			return fmt.Errorf("failed to unmarshal ciphertext: %v", err)
		}

		newSdAead, _ := state.CipherSuite.NewAEAD(state.Keys.ExporterSecret)
		newPt, err := newSdAead.Open(nil, newEncryptedMsg.Nonce, newEncryptedMsg.Ctxt, newEncryptedMsg.AAD)

		keyList.exporterKey = append(keyList.exporterKey, state.Keys.ExporterSecret...)
		//pt, err := state.Unprotect(encryptedMsg)

		log.Println("Decrypted ciphertext is ...", newPt)

		fmt.Println(sliceHasBooleans(stateList))

		// file to save the data
		filename := "states.bin"

		// Save the slice of State to a file
		if err := saveToFile(filename, stateList); err != nil {
			fmt.Printf("Error saving to file: %v\n", err)
			return fmt.Errorf("Error saving file: %v", err)
		}
		fmt.Printf("States successfully saved to %s\n", filename)
		//elapsed2 := time.Since(start2)
		//log.Printf("Received NewCommit bytes (length %d): %x", len(newUpateBytes), newUpateBytes)
		//log.Println("Server Reading NewCommit from client...")

		//fmt.Printf("Elapsed time PCSUpdate: %v\n", elapsed2+elapsed3)
	}
	return nil
}
