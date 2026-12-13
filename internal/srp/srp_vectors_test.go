package srp

// Cross-implementation contract vectors for SRP private-key and verifier
// derivation.
//
// The Go CLI (this package) and the web client (web/src/lib/srp.ts, through
// js-srp6a's deriveSafePrivateKey and deriveVerifier) must derive the same
// private key x, and so the same verifier v = g^x mod N, from the same
// password and salt. If they diverge, an account created on one client cannot
// log in from the other, and nothing else in either repository notices.
//
// The expected values below were produced by js-srp6a 1.0.3, the library the
// web client uses, at 310000 PBKDF2-SHA-256 iterations, and NOT by the Go code
// under test. This package produces the same bytes, so the vectors prove the
// two implementations agree. Never regenerate them from this package's own
// output: a vector recorded from the code it guards only proves that code
// agrees with itself, and would turn a real divergence into a green test.
// Together the vectors pin every input to the derivation:
// the iteration count, NFKC normalization of the password, UTF-8 encoding,
// the hex-decoded salt bytes as the PBKDF2 salt, the 32-byte output length,
// and (through the verifier) the group parameters N and g.
//
// Do not update these values to make the test pass. A failure means existing
// verifiers no longer match: users could not log in, or could log in from only
// one client. Change them only together with the web client's copy and an
// explicit migration of stored verifiers.
//
// The test lives inside package srp, not srp_test, because the exported API
// cannot derive a verifier for a caller-chosen salt: ComputeVerifier always
// generates a random one.

import (
	"fmt"
	"math/big"
	"testing"

	"golang.org/x/text/unicode/norm"
)

// vectorSaltHex is the salt as it travels on the wire. The derivation uses
// its hex-DECODED bytes, never the hex string itself.
const vectorSaltHex = "000102030405060708090a0b0c0d0e0f"

var crossClientVectors = []struct {
	name     string
	password string
	// nfkcChanges records whether NFKC normalization changes password. The
	// test checks it, so that the cases meant to cover normalization keep
	// doing so even if someone "tidies" a literal into its normalized form.
	nfkcChanges bool
	x           string // 32 bytes, lowercase hex
	verifier    string // padded to len(N), lowercase hex
}{
	{
		name:        "ASCII",
		password:    "correct horse battery staple",
		nfkcChanges: false,
		x:           "7b8ad24392905caa0cc9ebb5b45a445371cca3ab69958986ede276f3458f73fa",
		verifier: "09951bb185c987335ecb15eea42af67a942e416e56bdf06505089d1bcbd2988b" +
			"adc81718a2041b9c4fd11a1950b4f229392dde7880d0298804c4bdc1aacda810" +
			"d48401112aa1ea0b2741b4a10b3c6786cc4b778d1c06070654c09fbbd469d9e6" +
			"5037a96d03e1e0e0ad82ff4b693927a2b82d701c805ed597ae07e99b4012c801" +
			"fccabaf5d3f1a7d76a1aa95952a37c214561dc09d7eb92523b428f9ee126b3da" +
			"3ecccf067e05432c9a28e8f66d59e8fd1ee1329e817d4966e9fc8ed0fbd4fb31" +
			"42142e0763fddec6c39b8790d4ea584159d6c9cddcd5f7266be1cd2366bf0998" +
			"fab723d5da8c48bb9b909e3e144213b8c68f095954ea778d00465fb8559e3aac" +
			"297793404715b12317e32015d05f9510696abdefd97fe87a1f1a76d54c79ed23" +
			"b6bdacc2eac6308f2b1cddd64642af522243e2e4c2ab0f0720e2c4a3a2278178" +
			"4998fe1334706fd4dde33ca9f28af0f561598027956c217443c290017af73411" +
			"f2318a6c733760ac1891868caaaf13e0f03bdbf60d53f2c64d4e360b71b4a515" +
			"415811a2f8064d69260989bef49e5a05b8ff239e9bbf276f2293de884060baf4" +
			"b7a1b64f75e789da927b9d857052b633dc9d066303cbb8610145855f0a38840c" +
			"f233ae3732911a065e1b44856b1b02005f9050692db3362cd00b39f297757d74" +
			"9ff3a1a723277b2fe13f0fb960fbdeab5644effff3bf560db88f0fb7938648d5",
	},
	{
		name:        "UTF-8 non-ASCII, already NFKC",
		password:    "p\u00e4ssw\u00f6rd-\u65e5\u672c\u8a9e-\U0001F511",
		nfkcChanges: false,
		x:           "a5af994101eb0ccf4a7f33d941565c49532b3f7ecf0c356f8cdfbdf104123250",
		verifier: "d8822dde4b119c28055cc891e4b5c259f66ed455b710cbfc81b5a703c06a86ea" +
			"c16f45c60e54fa7b348b47a2ad24d9d06d87e829fa65dc17ef95f82e3b52261c" +
			"301be13956277284ac481237c67fd4d99b7c7da27f7175a5f6e90fb1d5b7ada2" +
			"994546eb549ee0734d7c4b276bf6eaccb92f754e557d7757986bd1bc85b9e18c" +
			"c5882a10051173e0443b19fedbb8d3c3e67e05b9506fa0523c550e93aae72432" +
			"1e5f04c9211d3932accee6f522c22447402151ce928d3402dbb8ad7f014463af" +
			"da3097bae057f0439eca02d3904a54257188015471a9fd55d8a9fda52fd7e15d" +
			"f95d7d760be2016b5b05688bcc1d26882c04ff6b603f020fce8f093d0da8bbdf" +
			"aa4ff095741799749a9194452f935dcd263aa31a0920269fff505c09524509df" +
			"d823ac79dca42456f662c1dd74133ca33e28d872c422ac070213a44a0360953c" +
			"a0dbc570669ef2316b1cd886fdfc338c663cb4cd5e478381a3c9588ee5ade838" +
			"a8a80e05ffa08210eeb0c562ca347d623af514cc7f2eb969dd40b2ceef25a007" +
			"9a285804faaf5858b45310981fdf8baa9461ef626fa4ad738fe7156a152f1867" +
			"aa6942b75894f471ed0ba15194e09d83c834664507e3c011fae9a367694b63b8" +
			"61adb408681eb7f1bb3b7540cebcb63dcace08ac8729bfcb578c02940de66cd5" +
			"8d6c0aff26079e793394cae1c918a6cd6afe912835563e90940b9db40b76ebf3",
	},
	{
		name:        "combining accents, NFKC (and NFC) recompose",
		password:    "cafe\u0301 cre\u0300me bru\u0302le\u0301e",
		nfkcChanges: true,
		x:           "612b29c68a6a99ab0ad6bf21bd345a94c9a805e29c533af850ae26172269566a",
		verifier: "b655a372b7b04013a802762fba47099f7bed7388e47bc65b2381071bbedec21a" +
			"8b696db2632658f3a1d81f5a4d1129163ce2f64e7bd3dc709194095ae372d395" +
			"d3e1273ae5c9cf934daf487c6b12a2a1703259066cafce28a2496bab6d826411" +
			"32040f0fd49750a6e49ed6bb190002bc4764ad998932dcb2eab087a87121bd75" +
			"2a1edb981937e88abffe66be0a31ba68279348e55e676a6cf884d765ef5cb135" +
			"4454633ae94ebff4f21ce29991cfdda9ce566d74d4c9d960d22149506308d4ab" +
			"8e52cd4c5c8b3cf1d739ec0c8302438a1773624fe8fc1c9b092fd7622cba48cb" +
			"a4e4ce0cfe8a00cef8b920648a2f35a39fb3b20aa7863e8370d9919bd97c3e96" +
			"ac85acf08d0f06100ff56871dfbaf3da9ab42e5ea32e08f83351c838e0c5e5f9" +
			"4c6232b79370968788123ea7e9326b9999f98c7dab56b351a14fa799a2754cc1" +
			"04c09b1df2ba59d223ade7dac47b39ac0b1f1e387bc28e2db8aea5821125eb76" +
			"e176ffcd695aca37efa8b922f11d3b2279284c4a3507df7308dd9a2ec500a220" +
			"4c6c8f565cb4c1a9a1b75e2094f04fcb0c9543131359101c6702f48047c63838" +
			"50da98d7bee14d93b72ba04253469e29af2624fb0511cd9fca9a3043522be265" +
			"83cce1d29bff9ec881a87411d717595f7dee9860b135f63d4da7ca5aee849f2a" +
			"75bc8f9963554bcf4ac5a407ded1c36fe6a1becb0e20539586b440332b0de805",
	},
	{
		name:        "compatibility characters, NFKC folds but NFC does not",
		password:    "\uFB01ne \uFF21\uFF22\uFF23 \u2460",
		nfkcChanges: true,
		x:           "99c031e53f1e09eb7cc92616cedc1fa15526caa7c90030486e5364a7f9b73ff3",
		verifier: "a10c09c34be3d05a869acdb5eb10d10c8112b526280ca4aaf7ef29fba4e741fa" +
			"3dceecae0c7591599a9a80332dd58b8e66f8075caae037cb0fed9ab322bc7d29" +
			"44eea27e1ce68a05e3d0bcd8956a84e30c70b460c7399f684821dbd7516f49e5" +
			"bdf1529195ddfd70a274a7ed0d72ca49572251e9e385ed1af2709ab8b8f25663" +
			"4429e353e24dabdb863beff914b0c90661ae7732ed188e50e0bcdadab46817be" +
			"a7287e6ff3ad86e50e0e0adb5b9d9d6ca46e2a97bb3c3c1a5c11fe0cb150d73a" +
			"d46ac5db9237b1cd95ee0e50c9f1bd672b209841e911f1c3c29a06496bdf7b67" +
			"624b3d7a8ef0de8285a5f5bdb29cc474746d6cbabf07fe1b61f78769164eb51b" +
			"c8a3497c08f20303290dc35d8a05fa0883f01c0deeef48d446f03ba7f68ad32b" +
			"e7cafc2baa88a2657d9b6ff214e1ccba8f4d641e14f160dd464c1db712506388" +
			"843fc36e6fe8fc5f9ff8a0ca6f08fc2659ecda2ec025759e1de7c6abfcb31076" +
			"5ad043a4eea05a7f98b16deb35c169999be87346e41eaa1ac74e6c425418bc06" +
			"604e55adffe47588025b2acf40ebfadc256622b7868146884ac1bac2916fb11b" +
			"9930ae1ff1c2d33c6877f80999e61ec9f91d9684b268218d9f9bee064e1e4718" +
			"609af51a9d7e782dc3a9eb22eee336c479cc04a3081a7568b775d89792221aeb" +
			"d5bb5e42676b3bfa68d2e1d1c7bc3ac2da2b51446a99205b1c0b0b228e2bfe60",
	},
}

func TestCrossClientVectors(t *testing.T) {
	// Any B that is nonzero mod N gets ComputeSession past its checks. The
	// session values are random and not asserted; only x and v are pinned.
	const serverPublicHex = "02"

	for _, v := range crossClientVectors {
		t.Run(v.name, func(t *testing.T) {
			if got := norm.NFKC.String(v.password) != v.password; got != v.nfkcChanges {
				t.Fatalf("NFKC changes password = %v, vector says %v: the literal itself was altered", got, v.nfkcChanges)
			}

			c := NewClient("vector@example.com", v.password)
			if _, err := c.ComputeSession(vectorSaltHex, serverPublicHex); err != nil {
				t.Fatalf("ComputeSession: %v", err)
			}
			if c.x == nil {
				t.Fatal("ComputeSession did not derive x")
			}

			if got := fmt.Sprintf("%064x", c.x); got != v.x {
				t.Errorf("x mismatch: this breaks login compatibility with the web client\n got: %s\nwant: %s", got, v.x)
			}
			if got := toHex(new(big.Int).Exp(g, c.x, N)); got != v.verifier {
				t.Errorf("verifier mismatch: this breaks login compatibility with the web client\n got: %s\nwant: %s", got, v.verifier)
			}
		})
	}
}
