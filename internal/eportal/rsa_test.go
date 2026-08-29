package eportal

import (
	"errors"
	"testing"
)

func TestRSAEncryptStringMatchesPortalJavaScript(t *testing.T) {
	const (
		input    = "p@ssw0rd>0123456789abcdef0123456789abcdef"
		exponent = "10001"
		modulus  = "94dd2a8675fb779e6b9f7103698634cd400f27a154afa67af6166a43fc26417222a79506d34cacc7641946abda1785b7acf9910ad6a0978c91ec84d40b71d2891379af19ffb333e7517e390bd26ac312fe940c340466b4a5d4af1d65c3b5944078f96a1a51a5a53e4bc302818b7c9f63c4a1b07bd7d874cef1c3d4b2f5eb7871"
		expected = "4c3df9e01f1f5a870564c12706c930ec09a9cdaf43c6f89282831718fadece15d50267cb42f64054585fc68f973826d30bf9061f8c497d07afdc8bc1ce2d9f2c7b897750802e75d5b06119435ba03b6263a01cff42bb5cd866e492bcf3343c4bb8cfad2d16f22d6af68e5b97ec0900b3ad9b6ac2c71da81f2ecbdb232b803ad9"
	)

	actual, err := rsaEncryptString(input, modulus, exponent)
	if err != nil {
		t.Fatalf("rsaEncryptString returned an error: %v", err)
	}
	if actual != expected {
		t.Fatalf("cipher mismatch\nwant: %s\n got: %s", expected, actual)
	}
}

func TestRSAEncryptStringRejectsPortalJavaScriptUnicodeBug(t *testing.T) {
	const (
		input    = "密碼p@ss>0123456789abcdef0123456789abcdef"
		exponent = "10001"
		modulus  = "94dd2a8675fb779e6b9f7103698634cd400f27a154afa67af6166a43fc26417222a79506d34cacc7641946abda1785b7acf9910ad6a0978c91ec84d40b71d2891379af19ffb333e7517e390bd26ac312fe940c340466b4a5d4af1d65c3b5944078f96a1a51a5a53e4bc302818b7c9f63c4a1b07bd7d874cef1c3d4b2f5eb7871"
	)
	if _, err := rsaEncryptString(input, modulus, exponent); !errors.Is(err, ErrUnsupportedPasswordCharacters) {
		t.Fatalf("want ErrUnsupportedPasswordCharacters, got %v", err)
	}
}

func TestEncodeTwiceMatchesBrowser(t *testing.T) {
	tests := map[string]string{
		"a b+%":                  "a%2520b%252B%2525",
		"wlanuserip=abc&mac=def": "wlanuserip%253Dabc%2526mac%253Ddef",
	}
	for input, expected := range tests {
		if actual := encodeTwice(input); actual != expected {
			t.Errorf("encodeTwice(%q): want %q, got %q", input, expected, actual)
		}
	}
}
