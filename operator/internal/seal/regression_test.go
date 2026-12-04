package seal

import (
	"encoding/base64"
	"encoding/hex"
	"testing"
)

// Regression test: a token sealed to a
// low-order recipient key (the all-zero key passed the 32-byte check) has a
// shared key anyone can derive, so a third party with any private key could
// open it. ParseRecipient must reject every low-order point.
func TestRegression_RejectsLowOrderRecipient(t *testing.T) {
	lowOrder := []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	}
	for _, h := range lowOrder {
		raw, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseRecipient(base64.StdEncoding.EncodeToString(raw)); err == nil {
			t.Errorf("ParseRecipient accepted low-order key %s", h)
		}
	}
	// the base point is a valid key
	base := append([]byte{9}, make([]byte, 31)...)
	if _, err := ParseRecipient(base64.StdEncoding.EncodeToString(base)); err != nil {
		t.Fatalf("ParseRecipient rejected the base point: %v", err)
	}
}
