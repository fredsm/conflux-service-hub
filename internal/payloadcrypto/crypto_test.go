package payloadcrypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDigestAndMACVectors(t *testing.T) {
	msg := []byte("abc")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	for _, v := range []struct{ alg, want string }{
		{SHA256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{SHA512, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"},
	} {
		got, err := Digest(v.alg, msg)
		if err != nil || !bytes.Equal(got, unhex(t, v.want)) || len(got) != DigestSize(v.alg) {
			t.Fatalf("digest %s: %v", v.alg, err)
		}
	}
	for _, v := range []struct{ alg, want string }{
		{HMACSHA256, "f0133729c4163dede81e21cd47839256da58171238c8a0d874397c73b14e1e47"},
		{HMACSHA512, "69d4a21e226bf0d348cb9a847c01cf24e93e8ac30d7c951704b936f82f795a624b470e23abd33ac8700e797f0f2a499b932bac7d283bbbb37d8fecf70d5e08a7"},
	} {
		got, err := MAC(v.alg, key, msg)
		if err != nil || !bytes.Equal(got, unhex(t, v.want)) || VerifyMAC(v.alg, key, msg, got) != nil {
			t.Fatalf("MAC %s: %v", v.alg, err)
		}
		if !errors.Is(VerifyMAC(v.alg, key, []byte("abd"), got), ErrAuthentication) {
			t.Fatal("accepted tampered message")
		}
		if !errors.Is(VerifyMAC(v.alg, key, msg, got[:len(got)-1]), ErrAuthentication) {
			t.Fatal("accepted truncated MAC")
		}
		got[0] ^= 1
		if !errors.Is(VerifyMAC(v.alg, key, msg, got), ErrAuthentication) {
			t.Fatal("accepted tampered tag")
		}
	}
	if _, err := Digest("sha1", msg); !errors.Is(err, ErrAlgorithm) {
		t.Fatal(err)
	}
	if _, err := MAC(SHA256, key, msg); !errors.Is(err, ErrAlgorithm) {
		t.Fatal(err)
	}
	if _, err := MAC(HMACSHA256, key[:16], msg); !errors.Is(err, ErrKey) {
		t.Fatal(err)
	}
}

func TestGCMInteropAndAuthentication(t *testing.T) {
	key := make([]byte, 32)
	// Known AES-256-GCM empty message vector with zero key and nonce.
	envelope := unhex(t, "000000000000000000000000530f8afbc74536b9a963b4f1c4cb738b")
	if out, err := Decrypt(key, envelope, nil); err != nil || len(out) != 0 {
		t.Fatalf("vector: %v", err)
	}
	msg, aad := []byte("confidential payload"), []byte("context")
	first, err := Encrypt(key, msg, aad)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Encrypt(key, msg, aad)
	if err != nil || bytes.Equal(first[:NonceBytes], second[:NonceBytes]) {
		t.Fatal("nonce generation")
	}
	if len(first) != len(msg)+EncryptionOverhead {
		t.Fatal("envelope length")
	}
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b)
	plain, err := g.Open(nil, first[:NonceBytes], first[NonceBytes:], aad)
	if err != nil || !bytes.Equal(plain, msg) {
		t.Fatal("interop")
	}
	plain, err = Decrypt(key, first, aad)
	if err != nil || !bytes.Equal(plain, msg) {
		t.Fatal("round trip")
	}
	for _, at := range []int{0, NonceBytes, len(first) - 1} {
		bad := bytes.Clone(first)
		bad[at] ^= 1
		if out, err := Decrypt(key, bad, aad); out != nil || !errors.Is(err, ErrAuthentication) {
			t.Fatal("tampered envelope accepted")
		}
	}
	if out, err := Decrypt(key, first, []byte("wrong")); out != nil || !errors.Is(err, ErrAuthentication) {
		t.Fatal("wrong AAD accepted")
	}
	wrong := bytes.Clone(key)
	wrong[0] = 1
	if out, err := Decrypt(wrong, first, aad); out != nil || !errors.Is(err, ErrAuthentication) {
		t.Fatal("wrong key accepted")
	}
	if _, err := Encrypt(key[:16], msg, aad); !errors.Is(err, ErrKey) {
		t.Fatal(err)
	}
	if _, err := Decrypt(key, first[:27], aad); !errors.Is(err, ErrAuthentication) {
		t.Fatal(err)
	}
}

func TestEd25519RFC8032(t *testing.T) {
	seed := unhex(t, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	public := unhex(t, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	want := unhex(t, "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"+"5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
	sig, err := Sign(seed, nil)
	if err != nil || !bytes.Equal(sig, want) || Verify(public, nil, sig) != nil {
		t.Fatalf("RFC vector: %v", err)
	}
	if !errors.Is(Verify(public, []byte("x"), sig), ErrAuthentication) {
		t.Fatal("accepted tampered message")
	}
	sig[1] ^= 1
	if !errors.Is(Verify(public, nil, sig), ErrAuthentication) {
		t.Fatal("accepted tampered signature")
	}
	if !errors.Is(Verify(public, nil, sig[:63]), ErrAuthentication) {
		t.Fatal("accepted short signature")
	}
	if !errors.Is(Verify(public[:31], nil, sig), ErrKey) {
		t.Fatal("accepted malformed key")
	}
	if _, err := Sign(seed[:31], nil); !errors.Is(err, ErrKey) {
		t.Fatal(err)
	}
}

func TestCryptoLimits(t *testing.T) {
	key := make([]byte, 32)
	big := make([]byte, MaxPayload+1)
	for _, f := range []func() error{
		func() error { _, err := Digest(SHA256, big); return err },
		func() error { _, err := MAC(HMACSHA256, key, big); return err },
		func() error { _, err := Encrypt(key, big[:MaxPayload], nil); return err },
		func() error { _, err := Decrypt(key, big, nil); return err },
		func() error { _, err := Encrypt(key, nil, big[:MaxAAD+1]); return err },
		func() error { _, err := Sign(key, big); return err },
		func() error { return Verify(key, big, nil) },
	} {
		if err := f(); !errors.Is(err, ErrLimit) {
			t.Fatal(err)
		}
	}
	boundary, err := Encrypt(key, big[:MaxPayload-EncryptionOverhead], nil)
	if err != nil || len(boundary) != MaxPayload {
		t.Fatal("boundary", err)
	}
	plain, err := Decrypt(key, boundary, nil)
	if err != nil || len(plain) != MaxPayload-EncryptionOverhead {
		t.Fatal("boundary", err)
	}
}
