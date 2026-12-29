package main

import (
	"bytes"
	"errors"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// hybridAgent exposes the identity loaded for this process.
type hybridAgent struct {
	mu           sync.Mutex
	rawKey       []byte
	publicKey    *compositePublicKey
	signOnDevice func([]byte) ([]byte, error)
}

func (a *hybridAgent) List() ([]*agent.Key, error) {
	return []*agent.Key{{
		Format:  keyType,
		Blob:    sshPublicBlob(a.rawKey),
		Comment: "tkey-hybrid-ssh-agent",
	}}, nil
}

func (a *hybridAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *hybridAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if flags != 0 {
		return nil, errors.New("unsupported hybrid signature flags")
	}
	if key == nil || !bytes.Equal(key.Marshal(), sshPublicBlob(a.rawKey)) {
		return nil, errors.New("requested key does not match the TKey identity")
	}
	message := compositeMessage(data)
	a.mu.Lock()
	defer a.mu.Unlock()
	rawSignature, err := a.signOnDevice(signingInput(a.rawKey, message))
	if err != nil {
		return nil, err
	}
	return a.publicKey.sshSignature(message, rawSignature)
}

var errUnsupported = errors.New("operation unsupported by the TKey agent")

func (a *hybridAgent) Add(agent.AddedKey) error       { return errUnsupported }
func (a *hybridAgent) Remove(ssh.PublicKey) error     { return errUnsupported }
func (a *hybridAgent) RemoveAll() error               { return errUnsupported }
func (a *hybridAgent) Lock([]byte) error              { return errUnsupported }
func (a *hybridAgent) Unlock([]byte) error            { return errUnsupported }
func (a *hybridAgent) Signers() ([]ssh.Signer, error) { return nil, errUnsupported }
func (a *hybridAgent) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}
