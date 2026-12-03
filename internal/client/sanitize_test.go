package client

import (
	"net/http"
	"testing"
)

func TestRequestErrorStripsControlCharacters(t *testing.T) {
	body := []byte(`{"error":"reason_format","message":"bad\u001b[31m red\r\nnext\u202e x","hint":"hint\u009b1m \u007f ok"}`)
	err := requestError(&http.Response{StatusCode: 403}, body)
	re := err.(*RequestError)
	for _, s := range []string{re.Message, re.Error(), re.Body} {
		for _, r := range s {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) {
				t.Fatalf("control char %U in %q", r, s)
			}
		}
	}
	if re.Message != "bad [31m red next x: hint 1m ok" {
		t.Fatalf("message = %q", re.Message)
	}
}
