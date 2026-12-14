package encid_test

import (
	"bytes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"testing"

	"github.com/bobg/encid/v2"
)

var (
	_ cipher.Block    = encid.Cipher{}
	_ encid.Encrypter = encid.Cipher{}
	_ encid.Decrypter = encid.Cipher{}
)

func testCipherKey(seed byte) [encid.CipherKeySize]byte {
	var key [encid.CipherKeySize]byte
	for i := range key {
		key[i] = seed + byte(i)
	}
	return key
}

func TestCipherNewAndBlockSize(t *testing.T) {
	c, err := encid.NewCipherFromReader(rand.Reader)
	if err != nil {
		t.Fatalf("NewCipher(rand.Reader): %v", err)
	}
	if got := c.BlockSize(); got != encid.CipherBlockSize {
		t.Errorf("BlockSize() = %d, want %d", got, encid.CipherBlockSize)
	}

	_, err = encid.NewCipherFromReader(bytes.NewReader(make([]byte, encid.CipherKeySize-1)))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("NewCipher(short) error = %v, want %v", err, io.ErrUnexpectedEOF)
	}

	key := testCipherKey(3)
	cFromBytes := encid.NewCipherFromKey(key)
	cFromSlice, err := encid.NewCipher(key[:])
	if err != nil {
		t.Fatalf("NewCipherFromSlice(valid): %v", err)
	}
	if cFromSlice.BlockSize() != encid.CipherBlockSize {
		t.Errorf("NewCipherFromSlice BlockSize() = %d, want %d", cFromSlice.BlockSize(), encid.CipherBlockSize)
	}

	pt := []byte("0123456789ab")
	ctBytes := make([]byte, encid.CipherBlockSize)
	ctSlice := make([]byte, encid.CipherBlockSize)
	cFromBytes.Encrypt(ctBytes, pt)
	cFromSlice.Encrypt(ctSlice, pt)
	if !bytes.Equal(ctBytes, ctSlice) {
		t.Errorf("NewCipherFromSlice encrypted %x, want %x", ctSlice, ctBytes)
	}

	for _, badLen := range []int{0, 16, 31, 33} {
		if _, err := encid.NewCipher(make([]byte, badLen)); err == nil {
			t.Errorf("NewCipherFromSlice(len=%d) returned nil error, want error", badLen)
		}
	}
}

func TestCipherRoundTrip(t *testing.T) {
	c := encid.NewCipherFromKey(testCipherKey(1))

	inputs := [][]byte{
		{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76},
	}
	for i := range 1000 {
		var buf [encid.CipherBlockSize]byte
		binary.BigEndian.PutUint64(buf[4:], uint64(i+1))
		inputs = append(inputs, buf[:])
	}

	seen := make(map[[encid.CipherBlockSize]byte]struct{}, len(inputs))
	for _, pt := range inputs {
		ct1 := make([]byte, encid.CipherBlockSize)
		ct2 := make([]byte, encid.CipherBlockSize)
		c.Encrypt(ct1, pt)
		c.Encrypt(ct2, pt)

		if !bytes.Equal(ct1, ct2) {
			t.Fatalf("Encrypt not deterministic for %x: %x != %x", pt, ct1, ct2)
		}

		var key [encid.CipherBlockSize]byte
		copy(key[:], ct1)
		if _, dup := seen[key]; dup {
			t.Fatalf("duplicate ciphertext %x for distinct plaintext %x", ct1, pt)
		}
		seen[key] = struct{}{}

		gotPT := make([]byte, encid.CipherBlockSize)
		c.Decrypt(gotPT, ct1)
		if !bytes.Equal(gotPT, pt) {
			t.Fatalf("Decrypt(Encrypt(%x)) = %x", pt, gotPT)
		}

		// Verify Encrypt is also the inverse of Decrypt (arbitrary block decrypted then re-encrypted).
		dec := make([]byte, encid.CipherBlockSize)
		reenc := make([]byte, encid.CipherBlockSize)
		c.Decrypt(dec, pt)
		c.Encrypt(reenc, dec)
		if !bytes.Equal(reenc, pt) {
			t.Fatalf("Encrypt(Decrypt(%x)) = %x", pt, reenc)
		}
	}
}

func TestCipherInPlaceAndLargeBuffers(t *testing.T) {
	c := encid.NewCipherFromKey(testCipherKey(7))
	orig := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0}

	// In-place Encrypt and Decrypt.
	buf := append([]byte(nil), orig...)
	c.Encrypt(buf, buf)
	if bytes.Equal(buf, orig) {
		t.Fatalf("ciphertext unexpectedly equal to plaintext %x", orig)
	}
	c.Decrypt(buf, buf)
	if !bytes.Equal(buf, orig) {
		t.Fatalf("in-place Decrypt(Encrypt(%x)) = %x", orig, buf)
	}

	// Buffers larger than 12 bytes: only first 12 bytes read/written, trailing bytes preserved.
	src := append(append([]byte(nil), orig...), 0xaa, 0xbb, 0xcc, 0xdd)
	dst := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0xde, 0xad, 0xbe, 0xef}

	c.Encrypt(dst, src)
	if !bytes.Equal(dst[12:], []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Errorf("Encrypt modified trailing dst bytes: %x", dst[12:])
	}

	wantCT := make([]byte, encid.CipherBlockSize)
	c.Encrypt(wantCT, orig)
	if !bytes.Equal(dst[:12], wantCT) {
		t.Errorf("Encrypt with larger src/dst produced %x, want %x", dst[:12], wantCT)
	}

	out := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44}
	c.Decrypt(out, dst)
	if !bytes.Equal(out[:12], orig) {
		t.Errorf("Decrypt with larger src/dst produced %x, want %x", out[:12], orig)
	}
	if !bytes.Equal(out[12:], []byte{0x11, 0x22, 0x33, 0x44}) {
		t.Errorf("Decrypt modified trailing dst bytes: %x", out[12:])
	}
}

func TestCipherKeySeparation(t *testing.T) {
	c1 := encid.NewCipherFromKey(testCipherKey(1))
	c2 := encid.NewCipherFromKey(testCipherKey(2))

	pt := []byte("encidkey1234")
	ct1 := make([]byte, encid.CipherBlockSize)
	ct2 := make([]byte, encid.CipherBlockSize)
	c1.Encrypt(ct1, pt)
	c2.Encrypt(ct2, pt)

	if bytes.Equal(ct1, ct2) {
		t.Fatalf("different keys produced identical ciphertext %x", ct1)
	}

	wrongPT := make([]byte, encid.CipherBlockSize)
	c2.Decrypt(wrongPT, ct1)
	if bytes.Equal(wrongPT, pt) {
		t.Fatalf("wrong key decrypted ciphertext back to original plaintext %x", pt)
	}
}

func TestCipherAvalanche(t *testing.T) {
	c := encid.NewCipherFromKey(testCipherKey(42))
	pt := []byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44}
	ct := make([]byte, encid.CipherBlockSize)
	c.Encrypt(ct, pt)

	for _, bitPos := range []struct {
		byteIdx int
		bitMask byte
	}{
		{0, 0x01},  // flip bit in left half
		{11, 0x80}, // flip bit in right half
	} {
		pt2 := append([]byte(nil), pt...)
		pt2[bitPos.byteIdx] ^= bitPos.bitMask
		ct2 := make([]byte, encid.CipherBlockSize)
		c.Encrypt(ct2, pt2)

		if bytes.Equal(ct[:6], ct2[:6]) {
			t.Errorf("flipping bit at byte %d did not change left half of ciphertext", bitPos.byteIdx)
		}
		if bytes.Equal(ct[6:], ct2[6:]) {
			t.Errorf("flipping bit at byte %d did not change right half of ciphertext", bitPos.byteIdx)
		}
	}
}

func TestCipherKnownAnswer(t *testing.T) {
	key := testCipherKey(0xa0)
	pt := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c}

	// Independently compute 4-round HMAC-SHA256 Feistel encryption.
	var l, r [6]byte
	copy(l[:], pt[:6])
	copy(r[:], pt[6:12])
	for round := range byte(4) {
		mac := hmac.New(sha256.New, key[:])
		mac.Write([]byte{round, r[0], r[1], r[2], r[3], r[4], r[5]})
		digest := mac.Sum(nil)
		var nextR [6]byte
		for j := range 6 {
			nextR[j] = l[j] ^ digest[j]
		}
		l, r = r, nextR
	}
	wantCT := append(append([]byte(nil), r[:]...), l[:]...)

	c := encid.NewCipherFromKey(key)
	gotCT := make([]byte, encid.CipherBlockSize)
	c.Encrypt(gotCT, pt)
	if !bytes.Equal(gotCT, wantCT) {
		t.Fatalf("Encrypt() = %x, want %x", gotCT, wantCT)
	}

	gotPT := make([]byte, encid.CipherBlockSize)
	c.Decrypt(gotPT, gotCT)
	if !bytes.Equal(gotPT, pt) {
		t.Fatalf("Decrypt() = %x, want %x", gotPT, pt)
	}
}

func TestCipherPanicsOnShortBlocks(t *testing.T) {
	c := encid.NewCipherFromKey(testCipherKey(9))
	full := make([]byte, encid.CipherBlockSize)
	short := make([]byte, encid.CipherBlockSize-1)

	cases := []struct {
		name string
		fn   func()
	}{
		{"EncryptShortSrc", func() { c.Encrypt(full, short) }},
		{"EncryptShortDst", func() { c.Encrypt(short, full) }},
		{"DecryptShortSrc", func() { c.Decrypt(full, short) }},
		{"DecryptShortDst", func() { c.Decrypt(short, full) }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("%s did not panic", tc.name)
				}
			}()
			tc.fn()
		})
	}
}

func TestCipherConcurrent(t *testing.T) {
	c := encid.NewCipherFromKey(testCipherKey(55))
	var wg sync.WaitGroup

	for g := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var pt, ct, dec [encid.CipherBlockSize]byte
			for i := range 50 {
				binary.BigEndian.PutUint64(pt[4:], uint64(id*1000+i))
				c.Encrypt(ct[:], pt[:])
				c.Decrypt(dec[:], ct[:])
				if pt != dec {
					t.Errorf("concurrent round-trip mismatch: got %x, want %x", dec, pt)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}
