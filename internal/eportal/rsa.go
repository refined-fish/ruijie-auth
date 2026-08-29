package eportal

import (
	"errors"
	"fmt"
	"math/big"
	"strings"
	"unicode/utf16"
)

var (
	ErrUnsupportedPasswordCharacters = errors.New("portal RSA only safely supports password characters with code points up to 255")
	ErrUnsupportedPasswordLength     = errors.New("portal RSA does not safely define raw passwords of 150 or more UTF-16 code units")
	ErrEncryptionUnavailable         = errors.New("portal did not provide a usable encrypted password mode")
)

// rsaEncryptString reproduces the legacy RSAUtils.encryptedString routine
// shipped by this ePortal build. It is raw textbook RSA with little-endian
// character packing; standard PKCS#1/OAEP helpers are intentionally not used.
func rsaEncryptString(input, modulusHex, exponentHex string) (string, error) {
	modulusHex = strings.TrimSpace(modulusHex)
	exponentHex = strings.TrimSpace(exponentHex)
	if modulusHex == "" || exponentHex == "" {
		return "", errors.New("missing RSA public key")
	}
	n := new(big.Int)
	if _, ok := n.SetString(modulusHex, 16); !ok || n.Sign() <= 0 {
		return "", errors.New("invalid RSA modulus")
	}
	e := new(big.Int)
	if _, ok := e.SetString(exponentHex, 16); !ok || e.Sign() <= 0 {
		return "", errors.New("invalid RSA exponent")
	}

	// security.js stores the modulus as 16-bit little-endian digits and uses
	// chunkSize = 2 * biHighIndex(modulus).
	highIndex := (n.BitLen() - 1) / 16
	chunkSize := 2 * highIndex
	if chunkSize < 2 {
		return "", errors.New("RSA modulus is too small")
	}

	units := utf16.Encode([]rune(input))
	for _, unit := range units {
		if unit > 0xff {
			return "", ErrUnsupportedPasswordCharacters
		}
	}
	for left, right := 0, len(units)-1; left < right; left, right = left+1, right-1 {
		units[left], units[right] = units[right], units[left]
	}
	if len(units) == 0 {
		units = []uint16{0}
	}
	for len(units)%chunkSize != 0 {
		units = append(units, 0)
	}

	blocks := make([]string, 0, len(units)/chunkSize)
	for offset := 0; offset < len(units); offset += chunkSize {
		m := new(big.Int)
		for k, digit := 0, 0; k < chunkSize; digit++ {
			// This mirrors:
			//   block.digits[j] = a[k++];
			//   block.digits[j] += a[k++] << 8;
			value := new(big.Int).SetUint64(uint64(units[offset+k]))
			k++
			second := new(big.Int).SetUint64(uint64(units[offset+k]))
			second.Lsh(second, 8)
			value.Add(value, second)
			value.Lsh(value, uint(16*digit))
			m.Add(m, value)
			k++
		}
		cipher := new(big.Int).Exp(m, e, n)
		// RSAUtils.biToHex emits four hex characters per non-leading 16-bit
		// digit, rather than padding every result to the modulus length.
		width := ((cipher.BitLen() + 15) / 16) * 4
		if width == 0 {
			width = 4
		}
		blocks = append(blocks, fmt.Sprintf("%0*x", width, cipher))
	}
	return strings.Join(blocks, " "), nil
}
