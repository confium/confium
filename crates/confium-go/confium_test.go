package confium

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"math/big"
	"testing"
)

func verifyP256(t *testing.T, pk, msg, sig []byte) {
	t.Helper()
	if len(sig) != 64 {
		t.Fatalf("signature length = %d, want 64", len(sig))
	}
	x, y := elliptic.UnmarshalCompressed(elliptic.P256(), pk)
	if x == nil {
		t.Fatal("public key did not decompress")
	}
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	digest := sha256.Sum256(msg)
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		t.Fatal("signature did not verify under stdlib ecdsa")
	}
}

func TestCmp20KeygenSignVerify(t *testing.T) {
	kg, err := Cmp20Keygen(2, 3)
	if err != nil {
		t.Fatalf("Cmp20Keygen: %v", err)
	}
	if len(kg.Shares) != 3 {
		t.Fatalf("got %d shares, want 3", len(kg.Shares))
	}
	if len(kg.PublicKey) != 33 {
		t.Fatalf("public key length = %d, want 33", len(kg.PublicKey))
	}
	msg := []byte("hello from Go")
	sig, err := Cmp20Sign(kg.Shares[:2], 2, msg)
	if err != nil {
		t.Fatalf("Cmp20Sign: %v", err)
	}
	verifyP256(t, kg.PublicKey, msg, sig)
}

func TestGg18KeygenSignVerify(t *testing.T) {
	kg, err := Gg18Keygen(2, 3)
	if err != nil {
		t.Fatalf("Gg18Keygen: %v", err)
	}
	if len(kg.Shares) != 3 {
		t.Fatalf("got %d shares, want 3", len(kg.Shares))
	}
	msg := []byte("hello GG18 from Go")
	sig, err := Gg18Sign(kg.Shares[:2], 2, msg)
	if err != nil {
		t.Fatalf("Gg18Sign: %v", err)
	}
	verifyP256(t, kg.PublicKey, msg, sig)
}

func TestCmp20KeygenRejectsBadThreshold(t *testing.T) {
	if _, err := Cmp20Keygen(4, 3); err == nil {
		t.Fatal("expected an error when threshold exceeds party count")
	}
}

func TestCmp20SignRejectsCorruptShare(t *testing.T) {
	kg, err := Cmp20Keygen(2, 3)
	if err != nil {
		t.Fatalf("Cmp20Keygen: %v", err)
	}
	bad := make([]byte, len(kg.Shares[0]))
	for i := range bad {
		bad[i] = 0xAA
	}
	if _, err := Cmp20Sign([][]byte{bad, kg.Shares[1]}, 2, []byte("x")); err == nil {
		t.Fatal("expected an error for a corrupt share blob")
	}
}

func TestVersion(t *testing.T) {
	if Version() == "" {
		t.Fatal("Version returned an empty string")
	}
}
