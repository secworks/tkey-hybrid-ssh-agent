package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha3"
	"crypto/sha512"

	"errors"
	"fmt"
	"golang.org/x/crypto/ssh"
	"math/big"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const (
	compositePrefix      = "CompositeAlgorithmSignatures2025"
	compositeLabel       = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
	p384ScalarSize       = 48
	p384PublicSize       = 1 + 2*p384ScalarSize
	p384RawSignatureSize = 2 * p384ScalarSize
	publicKeySize        = mldsa87.PublicKeySize + p384PublicSize
	rawSignatureSize     = mldsa87.SignatureSize + p384RawSignatureSize
	muSize               = 64
)

type compositePublicKey struct {
	mldsa mldsa87.PublicKey
	ecdsa ecdsa.PublicKey
}

func parsePublicKey(raw []byte) (*compositePublicKey, error) {
	if len(raw) != publicKeySize {
		return nil, fmt.Errorf("composite public key must be %d bytes", publicKeySize)
	}
	var key compositePublicKey
	if err := key.mldsa.UnmarshalBinary(raw[:mldsa87.PublicKeySize]); err != nil {
		return nil, fmt.Errorf("decode ML-DSA-87 public key: %w", err)
	}
	curve := elliptic.P384()
	x, y := elliptic.Unmarshal(curve, raw[mldsa87.PublicKeySize:])
	if x == nil {
		return nil, errors.New("invalid uncompressed P-384 public key")
	}
	key.ecdsa = ecdsa.PublicKey{Curve: curve, X: x, Y: y}
	return &key, nil
}

const keyType = "ssh-mldsa87-p384"

// compositeMessage uses the empty application context required by SSH.
func compositeMessage(data []byte) []byte {
	prehash := sha512.Sum512(data)
	message := append([]byte(compositePrefix), compositeLabel...)
	return append(append(message, 0), prehash[:]...)
}

func sshPublicBlob(raw []byte) []byte {
	point := ssh.Marshal(struct{ Point []byte }{raw[mldsa87.PublicKeySize:]})
	composite := append(append([]byte(nil), raw[:mldsa87.PublicKeySize]...), point...)
	return ssh.Marshal(struct {
		Type string
		Key  []byte
	}{keyType, composite})
}

// signingInput computes external mu for pure ML-DSA with the RFC label as
// its FIPS 204 context, followed by the P-384 SHA-384 digest.
func signingInput(publicKey, message []byte) []byte {
	tr := sha3.SumSHAKE256(publicKey[:mldsa87.PublicKeySize], muSize)
	h := sha3.NewSHAKE256()
	h.Write(tr)
	h.Write([]byte{0, byte(len(compositeLabel))})
	h.Write([]byte(compositeLabel))
	h.Write(message)
	input := make([]byte, muSize, muSize+sha512.Size384)
	h.Read(input)
	digest := sha512.Sum384(message)
	return append(input, digest[:]...)
}

// sshSignature validates both device signatures before encoding the SSH reply.
func (key *compositePublicKey) sshSignature(message, raw []byte) (*ssh.Signature, error) {
	if len(raw) != rawSignatureSize {
		return nil, fmt.Errorf("device signature must be %d bytes", rawSignatureSize)
	}
	pair := raw[mldsa87.SignatureSize:]
	r := new(big.Int).SetBytes(pair[:p384ScalarSize])
	s := new(big.Int).SetBytes(pair[p384ScalarSize:])
	digest := sha512.Sum384(message)
	if !mldsa87.Verify(&key.mldsa, message, []byte(compositeLabel), raw[:mldsa87.SignatureSize]) ||
		!ecdsa.Verify(&key.ecdsa, digest[:], r, s) {
		return nil, errors.New("TKey composite signature verification failed")
	}
	mpints := ssh.Marshal(struct{ R, S *big.Int }{r, s})
	blob := append(append([]byte(nil), raw[:mldsa87.SignatureSize]...), mpints...)
	return &ssh.Signature{Format: keyType, Blob: blob}, nil
}
