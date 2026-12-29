package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func decodeSSH(t *testing.T, data []byte, target any) {
	t.Helper()
	if err := ssh.Unmarshal(data, target); err != nil {
		t.Fatal(err)
	}
}

func TestOpenSSHAgentRoundTrip(t *testing.T) {
	t.Parallel()
	fields := bytes.Fields(fixture(t, "mldsa87-p384.pub"))
	expectedKey, err := base64.StdEncoding.DecodeString(string(fields[1]))
	if err != nil {
		t.Fatal(err)
	}
	var wireKey struct {
		Type string
		Key  []byte
	}
	decodeSSH(t, expectedKey, &wireKey)
	var point struct{ Point []byte }
	decodeSSH(t, wireKey.Key[mldsa87.PublicKeySize:], &point)
	rawKey := append(bytes.Clone(wireKey.Key[:mldsa87.PublicKeySize]), point.Point...)
	key, err := parsePublicKey(rawKey)
	if err != nil {
		t.Fatal(err)
	}

	block, _ := pem.Decode(fixture(t, "mldsa87-p384.sig"))
	if block == nil || !bytes.HasPrefix(block.Bytes, []byte("SSHSIG")) {
		t.Fatal("invalid SSH signature fixture")
	}
	var container struct {
		Version   uint32
		Key       []byte
		Namespace string
		Reserved  []byte
		Hash      string
		Signature []byte
	}
	decodeSSH(t, block.Bytes[len("SSHSIG"):], &container)
	if !bytes.Equal(container.Key, expectedKey) {
		t.Fatal("signature and public key fixtures disagree")
	}
	var expectedSignature ssh.Signature
	decodeSSH(t, container.Signature, &expectedSignature)
	var scalars struct{ R, S *big.Int }
	decodeSSH(t, expectedSignature.Blob[mldsa87.SignatureSize:], &scalars)
	rawSig := bytes.Clone(expectedSignature.Blob[:mldsa87.SignatureSize])
	rawSig = append(rawSig, scalars.R.FillBytes(make([]byte, p384ScalarSize))...)
	rawSig = append(rawSig, scalars.S.FillBytes(make([]byte, p384ScalarSize))...)

	file := fixture(t, "signed-data")
	var digest []byte
	switch container.Hash {
	case "sha512":
		sum := sha512.Sum512(file)
		digest = sum[:]
	case "sha256":
		sum := sha256.Sum256(file)
		digest = sum[:]
	default:
		t.Fatal("unexpected SSHSIG hash")
	}
	message := append([]byte("SSHSIG"), ssh.Marshal(struct {
		Namespace string
		Reserved  []byte
		Hash      string
		Digest    []byte
	}{container.Namespace, container.Reserved, container.Hash, digest})...)

	// The mock returns the public regression signature in device format.
	// No private key or hardware is needed.
	server := &hybridAgent{
		rawKey:    rawKey,
		publicKey: key,
		signOnDevice: func(input []byte) ([]byte, error) {
			if !bytes.Equal(input, signingInput(rawKey, compositeMessage(message))) {
				return nil, io.ErrUnexpectedEOF
			}
			return rawSig, nil
		},
	}
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	go agent.ServeAgent(server, serverConn)
	client := agent.NewClient(clientConn)
	keys, err := client.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].Type() != keyType || !bytes.Equal(keys[0].Marshal(), expectedKey) {
		t.Fatal("listed key differs from the OpenSSH fixture")
	}
	otherKey := &agent.Key{Format: keyType, Blob: bytes.Clone(expectedKey)}
	otherKey.Blob[len(otherKey.Blob)-1] ^= 1
	if _, err := client.Sign(otherKey, message); err == nil {
		t.Fatal("agent accepted a different key")
	}
	signature, err := client.Sign(keys[0], message)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ssh.Marshal(signature), container.Signature) {
		t.Fatal("agent signature differs from the OpenSSH fixture")
	}
}
