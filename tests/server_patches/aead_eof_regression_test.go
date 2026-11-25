package vmess

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"io"
	"testing"

	"github.com/sagernet/sing/common/buf"
)

func makeEOFReader(t *testing.T, forged bool) *AEADReader {
	t.Helper()
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	var wire bytes.Buffer
	for i, plain := range [][]byte{[]byte("payload"), nil} {
		binary.BigEndian.PutUint16(nonce, uint16(i))
		chunk := gcm.Seal(nil, nonce, plain, nil)
		if i == 1 && forged {
			chunk[0] ^= 1
		}
		if err = binary.Write(&wire, binary.BigEndian, uint16(len(chunk))); err != nil {
			t.Fatal(err)
		}
		wire.Write(chunk)
	}
	return NewAEADReader(NewStreamChunkReader(&wire, nil, nil), gcm, make([]byte, gcm.NonceSize()))
}

func TestAuthenticatedEOF(t *testing.T) {
	for _, buffered := range []bool{false, true} {
		for _, forged := range []bool{false, true} {
			r := makeEOFReader(t, forged)
			if buffered {
				b := buf.NewSize(1024)
				if err := r.ReadBuffer(b); err != nil || string(b.Bytes()) != "payload" {
					t.Fatalf("payload: %q %v", b.Bytes(), err)
				}
				b.Reset()
				err := r.ReadBuffer(b)
				b.Release()
				if forged && (err == nil || err == io.EOF) {
					t.Fatalf("forged tag accepted: %v", err)
				}
				if !forged && err != io.EOF {
					t.Fatalf("end: %v", err)
				}
			} else {
				b := make([]byte, 1024)
				n, err := r.Read(b)
				if err != nil || string(b[:n]) != "payload" {
					t.Fatalf("payload: %q %v", b[:n], err)
				}
				_, err = r.Read(b)
				if forged && (err == nil || err == io.EOF) {
					t.Fatalf("forged tag accepted: %v", err)
				}
				if !forged && err != io.EOF {
					t.Fatalf("end: %v", err)
				}
			}
			if !forged {
				if _, err := r.Read(make([]byte, 1)); err != io.EOF {
					t.Fatalf("EOF not persistent: %v", err)
				}
			}
		}
	}
}
