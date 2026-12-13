package encid

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"io"
)

const (
	// DefaultCipherBlockSize is the block size of [DefaultCipher] in bytes.
	DefaultCipherBlockSize = 12

	// DefaultCipherKeySize is the key size of [DefaultCipher] in bytes.
	DefaultCipherKeySize = 32
)

// DefaultCipher is a 96-bit (12-byte) block cipher implemented as a 4-round Feistel network
// using HMAC-SHA256 as the round function.
// It implements [Encrypter], [Decrypter], and [crypto/cipher.Block].
type DefaultCipher struct {
	key [DefaultCipherKeySize]byte
}

// NewDefaultCipher creates a [DefaultCipher] by reading a 32-byte key from r.
func NewDefaultCipher(r io.Reader) (DefaultCipher, error) {
	var result DefaultCipher
	_, err := io.ReadFull(r, result.key[:])
	return result, err
}

// NewDefaultCipherFromBytes creates a [DefaultCipher] from a 32-byte key.
func NewDefaultCipherFromBytes(key [DefaultCipherKeySize]byte) DefaultCipher {
	return DefaultCipher{key: key}
}

// NewDefaultCipherFromSlice creates a [DefaultCipher] from a 32-byte key slice.
// Its signature matches [crypto/aes.NewCipher] for use with keystore constructors.
func NewDefaultCipherFromSlice(key []byte) (cipher.Block, error) {
	if len(key) != DefaultCipherKeySize {
		return nil, fmt.Errorf("encid: invalid key size %d (want %d)", len(key), DefaultCipherKeySize)
	}
	return NewDefaultCipherFromBytes([DefaultCipherKeySize]byte(key)), nil
}

// BlockSize returns the cipher block size in bytes (12).
func (c DefaultCipher) BlockSize() int {
	return DefaultCipherBlockSize
}

// Encrypt encrypts the first 12-byte block of src into dst.
// Dst and src must overlap entirely or not at all.
func (c DefaultCipher) Encrypt(dst, src []byte) {
	c.feistel(dst, src, [4]byte{0, 1, 2, 3})
}

// Decrypt decrypts the first 12-byte block of src into dst.
// Dst and src must overlap entirely or not at all.
func (c DefaultCipher) Decrypt(dst, src []byte) {
	c.feistel(dst, src, [4]byte{3, 2, 1, 0})
}

func (c DefaultCipher) feistel(dst, src []byte, rounds [4]byte) {
	const halfSize = DefaultCipherBlockSize / 2

	if len(src) < DefaultCipherBlockSize {
		panic("encid: input not full block")
	}
	if len(dst) < DefaultCipherBlockSize {
		panic("encid: output not full block")
	}

	var l, r [halfSize]byte
	copy(l[:], src[:halfSize])
	copy(r[:], src[halfSize:DefaultCipherBlockSize])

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
	copy(dst[halfSize:DefaultCipherBlockSize], l[:])
}
