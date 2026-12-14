package encid

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"io"
)

const (
	// CipherBlockSize is the block size of [Cipher] in bytes.
	CipherBlockSize = 12

	// CipherKeySize is the key size of [Cipher] in bytes.
	CipherKeySize = 32
)

// Cipher is a 96-bit (12-byte) block cipher using a 4-round Feistel network
// with HMAC-SHA256 as the round function.
// It implements [crypto/cipher.Block] and therefore [Encrypter] and [Decrypter].
type Cipher struct {
	key [CipherKeySize]byte
}

// NewCipherFromReader creates a [Cipher] by reading a 32-byte key from r.
func NewCipherFromReader(r io.Reader) (Cipher, error) {
	var result Cipher
	_, err := io.ReadFull(r, result.key[:])
	return result, err
}

// NewCipherFromKey creates a [Cipher] from a 32-byte key.
func NewCipherFromKey(key [CipherKeySize]byte) Cipher {
	return Cipher{key: key}
}

// NewCipher creates a [Cipher] from a 32-byte key supplied as a byte slice.
// Its signature matches [crypto/aes.NewCipher] for use with keystore constructors.
func NewCipher(key []byte) (cipher.Block, error) {
	if len(key) != CipherKeySize {
		return nil, fmt.Errorf("invalid key size %d (want %d)", len(key), CipherKeySize)
	}
	return NewCipherFromKey([CipherKeySize]byte(key)), nil
}

// BlockSize returns the cipher block size in bytes (12).
func (c Cipher) BlockSize() int {
	return CipherBlockSize
}

// Encrypt encrypts the first 12-byte block of src into dst.
// Dst and src must overlap entirely or not at all.
func (c Cipher) Encrypt(dst, src []byte) {
	c.feistel(dst, src, [4]byte{0, 1, 2, 3})
}

// Decrypt decrypts the first 12-byte block of src into dst.
// Dst and src must overlap entirely or not at all.
func (c Cipher) Decrypt(dst, src []byte) {
	c.feistel(dst, src, [4]byte{3, 2, 1, 0})
}

func (c Cipher) feistel(dst, src []byte, rounds [4]byte) {
	const halfSize = CipherBlockSize / 2

	if len(src) < CipherBlockSize {
		panic("encid: input not full block")
	}
	if len(dst) < CipherBlockSize {
		panic("encid: output not full block")
	}

	var l, r [halfSize]byte
	copy(l[:], src[:halfSize])
	copy(r[:], src[halfSize:CipherBlockSize])

	h := hmac.New(sha256.New, c.key[:])
	var msg [1 + halfSize]byte
	var sum [sha256.Size]byte

	for i, round := range rounds {
		if i > 0 {
			h.Reset()
		}
		msg[0] = round
		copy(msg[1:], r[:])
		_, _ = h.Write(msg[:])
		digest := h.Sum(sum[:0])

		var nextR [halfSize]byte
		for j := range halfSize {
			nextR[j] = l[j] ^ digest[j]
		}
		l, r = r, nextR
	}

	copy(dst[:halfSize], r[:])
	copy(dst[halfSize:CipherBlockSize], l[:])
}
