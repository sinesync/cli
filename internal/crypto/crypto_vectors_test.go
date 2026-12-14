package crypto

// Cross-implementation contract vectors for Argon2id master-key derivation.
//
// The Go CLI (DeriveKey in this package) and the web client
// (web/src/lib/crypto.ts, deriveKey, through hash-wasm's argon2id) must derive
// the same 32-byte master key from the same password, secret key and salt. If
// they diverge, a vault encrypted on one client cannot be decrypted on the
// other, and nothing else in either repository notices: the only thing that
// otherwise holds them together is a "must match Go" comment in the web file.
//
// Together the vectors pin every input to the derivation: Argon2id as the
// variant (not Argon2i or Argon2d), time cost 3, memory 64 MiB (64*1024 KiB),
// parallelism 4, a 32-byte output, the composition password + ":" + secretKey,
// UTF-8 encoding of that string, and the hex-DECODED salt bytes as the Argon2
// salt. The 32-byte output length is also the AES-256 key size, so changing it
// breaks Encrypt and Decrypt as well as compatibility.
//
// Two properties look like bugs but are contract, because both clients share
// them. Do not "fix" either in one client alone:
//
//   - The ":" separator is ambiguous. Password "a:b" with secret key "c" and
//     password "a" with secret key "b:c" both compose to "a:b:c" and derive the
//     same key. A real secret key is base32 with dashes and never contains ":",
//     so reaching this takes a malformed secret key.
//   - The password is NOT Unicode-normalized. The NFC and NFD spellings of
//     "caf\u00e9" derive different keys. This deliberately differs from the SRP
//     path (internal/srp), which applies NFKC. Adding normalization here would
//     change the key of every user whose password is not already in that form,
//     and lock them out of their vaults.
//
// Non-ASCII passwords are written with \u and \U escapes, never as literal
// characters, so that no editor or formatter can silently normalize them and
// change what is being tested.
//
// Provenance: the first three vectors are web/tests/crypto-derivekey.test.mjs,
// recorded from the web client's deriveKey at commit c345cf6 (hash-wasm
// 4.12.0). The other five, the empty-secret-key, separator and normalization
// vectors, were generated later by that same web implementation. All eight now
// agree byte for byte across hash-wasm, this package's
// golang.org/x/crypto/argon2, and OpenSSL via Node v24.13.1's
// crypto.argon2Sync, so they are real Argon2id outputs and not only what one
// implementation happened to emit. None of them was produced by the Go code
// under test.
// Never regenerate them from this package's own output: a vector recorded from
// the code it guards only proves that code agrees with itself, and would turn a
// real divergence into a green test.
//
// Do not update these values to make the test pass. A failure means existing
// vaults can no longer be decrypted: by either client, or by one of them. Change
// them only together with the web client's copy and an explicit migration of
// existing vault keys.

import (
	"encoding/hex"
	"testing"

	"golang.org/x/text/unicode/norm"
)

// The NFC and NFD spellings of "caf\u00e9". They must stay byte-distinct but
// canonically equivalent; TestDeriveKeyVectorLiterals checks both.
const (
	cafeNFC = "caf\u00e9"
	cafeNFD = "cafe\u0301"
)

var deriveKeyVectors = []struct {
	name      string
	password  string
	secretKey string
	saltHex   string // 16 bytes; DeriveKey gets the decoded bytes
	key       string // 32 bytes, lowercase hex
}{
	{
		name:      "web vector: ASCII",
		password:  "correct horse battery staple",
		secretKey: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789-ABCD-EFGH-JKLM-NPQR-STUV",
		saltHex:   "000102030405060708090a0b0c0d0e0f",
		key:       "9f2c45246fa482070e51062b335fca4999f80c656c2af5991e4fbc2c206a933b",
	},
	{
		name:      "web vector: empty password",
		password:  "",
		secretKey: "2345-6789-2345-6789-2345-6789-2345-6789-2345-6789-2345-6789-2345",
		saltHex:   "ffffffffffffffffffffffffffffffff",
		key:       "c471b33a746ad3ea95fb3a9b53aa146a8974895766024716f671e5bf0712a37b",
	},
	{
		name:      "web vector: UTF-8 non-ASCII",
		password:  "p\u00e4ssw\u00f6rd-\u65e5\u672c\u8a9e-\U0001F511",
		secretKey: "ZZZZ-YYYY-XXXX-WWWW-VVVV-UUUU-TTTT-SSSS-RRRR-QQQQ-PPPP-NNNN-MMMM",
		saltHex:   "5a17c0ffee00badd00d1e5ca1ab1e000",
		key:       "c4a98e5bdc3475b28c7bf9865262004bce09cc40fc82d3438f34ce1a9bf2d32f",
	},
	{
		// internal/orgkey calls DeriveKey(passphrase, "", salt), so the
		// composed input ends in a bare ":".
		name:      "empty secret key, as orgkey uses it",
		password:  "passphrase",
		secretKey: "",
		saltHex:   "000102030405060708090a0b0c0d0e0f",
		key:       "b74524d05ce48271ff74569bf4af19c6d0698ea5f42ddc60ed6c8233a19a9575",
	},
	{
		name:      "ambiguous separator: colon in password",
		password:  "a:b",
		secretKey: "c",
		saltHex:   "000102030405060708090a0b0c0d0e0f",
		key:       "1e4deb5ed2543196db273c3a24e011d815d6863cfc2ea05a88d7f8eddb72bc2d",
	},
	{
		name:      "ambiguous separator: colon in secret key",
		password:  "a",
		secretKey: "b:c",
		saltHex:   "000102030405060708090a0b0c0d0e0f",
		key:       "1e4deb5ed2543196db273c3a24e011d815d6863cfc2ea05a88d7f8eddb72bc2d",
	},
	{
		name:      "no normalization: NFC password",
		password:  cafeNFC,
		secretKey: "X",
		saltHex:   "000102030405060708090a0b0c0d0e0f",
		key:       "ec6bb370146787cd44efb84ca995e992441cb0c155649461112437d5fe931ca9",
	},
	{
		name:      "no normalization: NFD password",
		password:  cafeNFD,
		secretKey: "X",
		saltHex:   "000102030405060708090a0b0c0d0e0f",
		key:       "6f5a7bce852528d6b6749267580d9f3fa55a59a392d56284fac6e3f9254123ea",
	},
}

func TestDeriveKeyCrossClientVectors(t *testing.T) {
	for _, v := range deriveKeyVectors {
		t.Run(v.name, func(t *testing.T) {
			salt, err := hex.DecodeString(v.saltHex)
			if err != nil {
				t.Fatalf("decode salt: %v", err)
			}
			if len(salt) != 16 {
				t.Fatalf("salt is %d bytes, want 16", len(salt))
			}

			if got := hex.EncodeToString(DeriveKey(v.password, v.secretKey, salt)); got != v.key {
				t.Errorf("key mismatch: vaults encrypted by the web client could not be decrypted here\n got: %s\nwant: %s", got, v.key)
			}
		})
	}
}

// TestDeriveKeyVectorLiterals guards the inputs rather than the derivation, so
// that the normalization vectors keep testing normalization even if someone
// "tidies" one literal into the other's form.
func TestDeriveKeyVectorLiterals(t *testing.T) {
	if cafeNFC == cafeNFD {
		t.Fatal("NFC and NFD passwords are byte-identical: a literal was normalized")
	}
	if !norm.NFC.IsNormalString(cafeNFC) {
		t.Error("cafeNFC is not in NFC")
	}
	if !norm.NFD.IsNormalString(cafeNFD) {
		t.Error("cafeNFD is not in NFD")
	}
	if norm.NFC.String(cafeNFD) != cafeNFC {
		t.Error("cafeNFC and cafeNFD are not the same text: the pair no longer tests normalization")
	}
}
