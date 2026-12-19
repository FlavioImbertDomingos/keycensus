package payments

import (
	"crypto"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

const legacyBits = 1024

func NewKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, legacyBits) // expect: RSA-1024
}

func ModernKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 3072) // expect: RSA-3072
}

func Checksum(b []byte) [16]byte {
	return md5.Sum(b) // expect: MD5
}

func Hash(b []byte) [32]byte {
	return sha256.Sum256(b) // expect: SHA-256
}

func Legacy(key []byte) (cipher.Block, error) {
	return des.NewTripleDESCipher(key) // expect: 3DES-168
}

func ByID() crypto.Hash {
	h := crypto.SHA1 // expect: SHA-1
	return h
}

const help = "replace md5.Sum with sha256.Sum256"

func Usage() string {
	return `Example:
	  sha1.Sum(data)
	  des.NewCipher(key)
	`
}

var retries = 3 // was md5.New() before the review
