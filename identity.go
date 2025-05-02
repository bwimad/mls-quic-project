package main

import mls "github.com/cisco/go-mls"

// Identity contains the identity information for MLS QUIC.
type Identity struct {
	InitSecret   []byte
	IdentityPriv mls.SignaturePrivateKey
	KeyPackage   mls.KeyPackage
}

// InitializeClient initializes a new client identity.
func InitializeClient(userID, initSecret []byte, priv mls.SignaturePrivateKey, keyPackage mls.KeyPackage) *Identity {
	return &Identity{
		InitSecret:   initSecret,
		IdentityPriv: priv,
		KeyPackage:   keyPackage,
	}
}
