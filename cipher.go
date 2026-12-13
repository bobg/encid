package encid

import "io"

type DefaultCipher struct {
	key [32]byte
}

func NewDefaultCipher(r io.Reader) (DefaultCipher, error) {
	var result DefaultCipher
	_, err := io.ReadFull(r, result.key[:])
	return result, err
}

func NewDefaultCipherFromBytes(key [32]byte) DefaultCipher {
	return DefaultCipher{key: key}
}

func (c DefaultCipher) BlockSize() int {
	return 8
}

func (c DefaultCipher) Encrypt(dst, src []byte) {
	// xxx
}

func (c DefaultCipher) Decrypt(dst, src []byte) {
	// xxx
}
