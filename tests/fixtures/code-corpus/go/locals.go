package payments

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

func keyFor(bits int) (*ecdsa.PrivateKey, error) {
	var curve elliptic.Curve
	switch bits {
	case 384:
		curve = elliptic.P384() // expect: EC-P-384
	default:
		curve = elliptic.P256() // expect: EC-P-256
	}
	return ecdsa.GenerateKey(curve, rand.Reader)
}

func isNIST(c elliptic.Curve) bool {
	switch c {
	case elliptic.P256():
		return true
	}
	return c == elliptic.P384()
}
