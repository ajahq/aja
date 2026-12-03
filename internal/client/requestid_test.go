package client

import "testing"

func TestCheckRequestID(t *testing.T) {
	for _, id := range []string{"req_" + "abcdefghijklmnopqrstuvwxyz", "req_2", "req_aws1"} {
		if err := CheckRequestID(id); err != nil {
			t.Errorf("%q refused: %v", id, err)
		}
	}
	for _, id := range []string{"", "req_", "../../x", "req_../x", "req_a/b", "req_a.b", "req_A", "x_abc", "/req_a", "req_a\x00", "req_" + string(make([]byte, 80))} {
		if CheckRequestID(id) == nil {
			t.Errorf("%q accepted", id)
		}
	}
}
