// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// ML-KEM-768 of FIPS 203. The vectors are those of the ACVP server of NIST, and kyber-py gives the values of the sweep.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/common.h"
#include "src/crypto/pqc/ml_kem.h"
#include "src/sha256.h"
#include "support/hex.h"

#include <unity.h>

#define KEY_LEN IDEMIP_ML_KEM_PUBLIC_LEN
#define SECRET_LEN IDEMIP_ML_KEM_SECRET_LEN
#define CIPHER_LEN IDEMIP_ML_KEM_CIPHER_LEN

// The working sets, on eight octets so their words are aligned.
static uint64_t g_words[(IDEMIP_ML_KEM_WORK_BYTES + 7u) / 8u];
#define WORK ((uint8_t *)(void *)g_words)
static uint64_t g_hash_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#define HASH ((uint8_t *)(void *)g_hash_words)

static uint8_t g_key[KEY_LEN];
static uint8_t g_secret[SECRET_LEN];
static uint8_t g_cipher[CIPHER_LEN];
static uint8_t g_shared[2][IDEMIP_ML_KEM_SHARED_LEN];

// The source of random octets. It gives the seeds of a vector where there are some, and a pattern where there are none.
static const char *g_seeds[2];
static uint32_t g_draws;
static uint32_t g_last; // the draw that has no octets

static embed_bool draw(uint8_t *out, size_t len)
{
    TEST_ASSERT_EQUAL(32u, len);
    for (size_t at = 0u; at < len; at++)
    {
        out[at] = (uint8_t)((at * 5u) + (g_draws * 31u) + ((at * g_draws) >> 3));
    }
    if (g_seeds[0] != NULL)
    {
        from_hex(out, g_seeds[g_draws]);
    }
    g_draws++;
    return (embed_bool)(g_draws != g_last);
}

void setUp(void)
{
    g_seeds[0] = NULL;
    g_draws = 0u;
    g_last = 0u;
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

// The key pair, the ciphertext and the secret of NIST. The hash of a long value stands for it.
static const char *const KEYGEN_D = "e582b7d75e6c80b05ae392a1fc9f7153b12390fd99930368cc67a768baebc8a0";
static const char *const KEYGEN_Z = "1cdacb8740c0b87c4a379575f187b367cbfa3b300bf591b109f79816e9cbe8f0";
static const char *const KEYGEN_KEY = "4158f6afb5e516c99f1da07da8c651348422b17c1f4e9a08ad73fb1f91249b3e";
static const char *const KEYGEN_SECRET = "7aab35839207f72b310abe36e2daa1cc7ff6f7fa8941e439967cd47d9b437079";
static const char *const ENCAP_KEY =
    "9c6839354086919bc7b8a547ff18b523075fd1706856400952489e4cd13ed8b17a817a3076e0947b860ec9558bd9d3c94df5"
    "418a7a7301763999c09996715ce32aacfef767a44969925949cc9b8120cb78953bcf6fb8282427cb3f4cbbc50ab23274493a"
    "8ba7e5c09088160fda731b55980867912bac53125b27073bb502afac5e74973e0f3601dc50ce08cc7f3fa44ce331a43f9673"
    "be745295e693077264a8e238f0a912c0a59c44d561e2a8bd831541fe869b3110b051100db3517f87510ecad8651ce4998bb6"
    "48002ba41a5351fa2a4ed94a58cb707214a59f8876176cf82fceb99364971c7c0896e8b62c0544463ff101983c2045981ccd"
    "9173eb33ba18483ed915bd11ea950db3a8787c105263242e3a64c748b8b1a5947880c5bf3896e08b4b9916a39fd70c2ff8bd"
    "041a2b18e251d16a276e38100a613ea96a86cb3652dcc83f2d31cd9f8b79e42541a66752d191436cf5b5d8350ee7835cdb12"
    "2855392c1da5c33fda12ad1028f2806861a2ab9c63785fd11e220346322c250936ab819254734a8dc9241971ac90cda6696a"
    "db90d1e327dc977841aba38324c8fb2092784942003a0808e5546d034592f03bacc19e3138c9070ccea80a933d536c49e477"
    "1091af8a70207d474574c64b9f1c8e47224174061117e98c18897a7b1b3c4478c6558c321a89a84b6c508947cb61c89204fb"
    "ca43bcaa1d688f768b02e50babebf0c5fb8962b2355973c4193fa92e0ce4b9f8473e154828c986bf63e1cd985c6f0462c9b4"
    "374594d226c5e99b8a844978db8dd2839e27138aacf75e917635cec4b407a54f184c22f62981b9f4552fb334ff2b7ff68b47"
    "0fd61b993c32581cc0f39881a5a6a769a60297f4b0579acbf52a8abb143885886245ca2636e20498959e4f2857ab96706e64"
    "09c4164ba88c7193e568e4446120215a6d8499c6b4bc559628a9f481c7db51e2e10df1f4339a647b4ccc0405b79f70a90ca9"
    "a8ad07789222ba6e66c3aff42b61baa637af15126c88b2e210a7cad9cb08cbb5123a7f9bb4ad63daaea6b43f9aaba5612128"
    "23cb898a676c967b2d64f4b6333439f8993bd7b19687248926e077a9700431a59157b9668ee022b6d31343f15c08f1448887"
    "7dfb30a552c06f96a16f354b9a3f19090b32a043b43256ba5b1088b56a4125588c8746d4099ea21c4f33ad8c5c7c32286dee"
    "2ca76fc2651d57aee9d847824ac609b5bfd5c87316c2afe0e153d6326af89987ecb70cf0a0a77fa000e0e0acc2685e231742"
    "9c3a7513f42873cb98f669703ae9146919226db58d6c2b93b6f50c7cdab677b505945a0f2523886c1b82a6a7cc7eba925109"
    "6d88360d7ef6473acbcd359a0d20414b95c209b2413b1483a3a061386377b28e3896bcd8c5e2692681cc803e1694efb6ce35"
    "3082ffca4079ea9bb7b2025bcb68990466ed2803ab11516d80325dc4cde3da9e020653e084c45f837c88711df3aa6075741c"
    "1283121c8b1c691013969a62b2563e556206cf0810848691c7c408d018617a7300ad943e189a9b44512ef13b669831392f13"
    "29e2ac7c623aa044223079139b7f1c213e93682ed86165468377d40884310163a5539f27745e667adf506896ba933b002e4d"
    "50b2497ecff09d0bbca4f7e6f9db9e10c643d23701bd6385e163cf71c1e919a6e20a";
static const char *const ENCAP_SEED = "4e77596168711e913965d8175ac3bd76aab08b7f9385a02ae883cf6c6e17dd81";
static const char *const ENCAP_CIPHER = "6aa5618fa7e32446603b9b828f0367fde929305f422d29fbbd5e36e98c94f07c";
static const char *const ENCAP_SHARED = "79d74f6c6c2d916bec47bd828fd9b67295a37f54927fab1263c0d122f1c6f1ed";
static const char *const DECAP_SECRET_FIRST =
    "859384dfc0c207a6466ccbbc507c26dfeca413e06e46e30cf18528577b76c108c31e1b6efa8b41044a4fb2152d3ff391bc64"
    "43b57060ae655b0efcbabc889032ecc986d2a144153c8189505c37c6bb1471e5ea8c1521770d732e88a1a3b0624e5a2a4266"
    "1c1743677591296b81447169635160f80d61f31c420a5d35f5adfea37e4254be39741e197056082c1bd9390a030b2a63fc37"
    "dfa561ae091dd9da11649bb7406464838bc23c872423b7515e3444fb862ba7d51becabcf9b458f302905cff983d00578ad89"
    "686721432221782ba7a134e052bba7879a36654c081e4c3b615a1c764c128afbd79ef0d816c7e5af135a51448c14cf3c6172"
    "e022741b889da485c208899190bb2cb8090bd2b7f8213213e090b27a9c3c56bf87024bd2e3001cea031be20e959bc1a75281"
    "b8a3639f487c12f40786e5458b14747d965e0e294947d6a487d44938d50829d0723a910806b9376e76480141960757cf37e2"
    "ac03b4a6767a68381a69f6b45c274c62b800403c1c992d0b84d336560d6b4bfed4a38edcca3c61699d31cb6bb88c10909cc6"
    "081d1bc9a549f604373576f2b5b14d453eec5c7673b5a39ffa8b6a223972019f0ee7300bc82da77414e4413648b68fc8e7b5"
    "1dc6cbf083098c1a2f2cc680e52a9e7a8964eacb2df18b8da1d603317298b797bc17524ea03376ba3b410ff1b1b23526d3eb"
    "7a8255380793c5d938861e4983d4d23cad3a34bb256434dcc315c40c8d0a9d2132a595b78dfbb655f9f2361a379047706400"
    "e5cfa1654ac779841c0767ac8c1dd27254599137d9f3355328cd34e581e1e1bdd64c082eaa29a7f71610b65766882ca80410"
    "6ce0bc5e20630a44bc5ff87db491c2cf7746b3150ba03abd907096d8004fa20384fb154f553659bbc451c09c0d42a4303599"
    "4cc24b4f798bc7c961c6c64c92f2c63e87149d89e98221a9337f0a973226557056952bbc05abba46c7ec6ce1b2721a048768"
    "7c16cff6b50cd5bd59443ca765353848aa42323ebed3776c014d60d8a6b6d6b31de26f11c15822991249f76c3130735d2c22"
    "d5d4b4550a3428004349073e3f296a286c3a0d6572c383b3fd277439c85a03b42b584c97b5779a2d675b6de024949438aa87"
    "00aeebc9ffca10c8b327ca6b917b899d3ed817c4543cdf288b489c2ef3aa2f95f310b0688e3e81aa83005571812a5267781a"
    "c21c92f7c41f359de74877c19124fa462b3a181bd885a3c3534f16d99afea4bb6a434ce177c99020c880eb368fd211261172"
    "f0bb7ae4270fc9aa6dfdb5985a1c069f1815e9277bee24cdb1ecba0cf2c3c48100f540a24e4050f9b376868098805136e673"
    "150c957b73ea3e7bbab076b459d2157e9e501734500bd2b574b9c563a7ca8ad83b6cfbec76727b1d3c61c289958fc8805ae6"
    "e4455a5257e8903854e35112b7cd46185ea16339dc0838e118971cba5a78025f86749433a38ab79b58e6e6885003470e2087"
    "35177f82d738c3f7a52d848b742a75d115a528f4915078632fbb639145668b504c30abb96929a75fec5deae90973b2431d68"
    "5f74c98d36db263bbb6c73d71974993e13b50242167110262a8eb406c987481eaacd44069d53c2b967003dd2dcb979d81a97"
    "f62351344bc40a6b203083918c40aa459ea2e20892514749556294534cb3e3b948f1c0f7a941fde49874c609973a4e845b11";
static const char *const DECAP_SECRET_LAST =
    "2456974b3aaf9877b3159b7ed0c4c423889c8a8b1c5b33409a8c6b26f573a6668a5fe0c74ad0ca28304d1c7a498a93bc0892"
    "1d3943042f986438abcc61a358c6482839a524845b04ffca16cb741f7db5b0afd7b9874b6b53d156b3e036b3d41e963b27ac"
    "0c87b411436471591001635e6440903a0b38302a92c8777f264de5290dd1e511bc7c0a68e3266882cedd30aca8928596b7af"
    "fb28b94d8711e31a8c9e5ac2a9567b55630d5ff8627e52386408a1bb3bc2d6b90a7c33c04aaa60e9046e10d89b41fbb8e3e2"
    "6cbc27c1c062411436cc22d637dd021cb93b6972cb7aee5c98ad64006b0cd070b0ad99d467158c85852b88666ba1de29cfa3"
    "047396a5bddc76b1afaba62d622e17f846e17487a167ca9b45070309526ee08791647cee81b7aff21ca97c7d09a7b0a2880d"
    "b0110461f168a8f5bafa045864373217b05ed1223fd0b00a1d7810e341c15ce69567e8265110918b857f2546beb5761de384"
    "9fde971e2cc649c363c0ef296e2dc94b07499869851ba3032248e4a628294d626c6f38c42530a07952d6b44b650112f77c8d"
    "f5c5939102090c8188db61f3713e93c4a22a61c91fea79ea06bb1344a5ccd63812f540a8907ffcf62fbdd7344a744095bc5d"
    "f65047dcf8362a38bff92b5b6098893ae96286f4199f857dc5351b962204807b9421602a0f00222a82b6f4785daf303354f9"
    "c097cb74a0723cbfda0553c4b0b4454e1ed11c6926396be9ad5cd16011d333a1a880e123934243542776a0848b0ccc442bcb"
    "117c24982c42d10510683e7d534ac47c6631acb187039d098b7de551b868a28ffc42112253aef0f86f4c358c778017b30c0c"
    "3510254e6abf50664fb54c197bacbb790c32a935783093c88927b65c5c696c695cab4a845b262219c639c4f07dcf66391409"
    "4b1db58dd04105d7c6bc32b6392d481bf954abacac7570cb30bdf265e955ac1df3a356ab59c89b0cc6db7ecf4185f81ba9af"
    "7ba8ca47bf69a278681c1c8216cabb4887a366204118764669209d502be63bc8f21429e7434b381b55c95c53da864e333c13"
    "e7818644788a381215a4954cf3a038dae27ca4684b130268436cc22fa100ebd843d6d9a20dd0b8c4bc8d56899fd3e4272ca1"
    "301ac9429986977a9a4910a785990629dffc7ef2093aaa646741825e53ac6c43b962b5624a4d31a5e054436a2b7b880460a5"
    "2062e4c5c9b2e72225dc2355d44dd6b22a18ca6a05094bf8d3b2a0c58c13777bbe448fd0182b876a596e595ad4e79db6f0c1"
    "b4e1435507802e2b539edc25820b23e7127655e11b34a5aaff25c11a7b617ed7083650c9030462a79ab77be63780a45f8ca9"
    "6dcb15358e56aedc31360b2030010282ca67cde5169993fa808ee475bda0af49c216af9506330c9b0384bd2c3c51b814cff0"
    "9b3c530ca754e67966c22e44f68650b7117f78235d8425929816526b0a46f647a85a7929b49d677a38418368091590fd1276"
    "ee9629e63944db4770b7c22e30b2cffba5b6d46a9a1217b7fa44b54b8266f07554b3ea970cc30d1e92c03f41ce2a2093f58a"
    "831a4353e02393cb8969a582d55545ec39a61104ba2e5bf082d0d9573988cc26089b222718d29bcfb365365bd9529c55aaba"
    "5635850809b305614091247e8bb47315503a07337ed40ca79d3c8b8d240d3af38c8a7a65ed18047b92600ff09eb509820f0e";
static const char *const DECAP_CIPHER =
    "f8ffae03ca26e156af3aa562e6f84159596d3a985ae42da4e45171ba7c8a1cfee2549efddc414b27ff697920bfc8a006be16"
    "51b0ecd18f91c91f1df9e6332178c3ba45407099c0c5c223e9c88d4bed9742d8a3e1251c6af4b03cf79f2671d8746e7c86eb"
    "270f0c54b3362f691387539f5e7b16680ab51c1f93d098d40cb8698827ae9eb1a85f52199589d561a0fb1140fad888ab0b03"
    "fce03a9d1d1069f0ffe274362f3f1b656e402e3075efc29cfdcd3d3a4163f74ce6b1566cf4626d14544a2a33ddf5860612af"
    "5d337c6b55a7eae01422ca01882baa591f9edda6976e2bfdf945277b4c145cdbea5f22b636dd9761f8edc518c33223fd46d7"
    "71e39756b26dfd35798d3aa071f90d2250220d4869c59b3cad020b1e786eb8c856d2ab33ffa1605fb61cb91c64de695fcc1d"
    "61ba06941b5336cb67e648b4197af2b297f4eed2df996e213d63e0bfb54a86c47b286a9d5059580dad4007e4dc6fb944a537"
    "17f325d94eb6a514c13efc445f8e4ebffde3d7b00b955aebce826e4e9568c5e4eb69e0f3be52c7b441cb7f09ee441bc01058"
    "183accde0a9473881bf09c992a86c6511319ee5af76fa80079de11ea7c8b9d0947c308345a6586a8eda5d00aa7a26346c3e2"
    "c90c1709e52ee7ca292e89e1c22b5447449ae508ba0fe2c801e3a0f6d12e22c93bd98d19ce199aa055d209431fddc46beab5"
    "db20fad6b53b93e1e723785ebc29d486fb240d6a4813683e2e71ff05b4f53eb57c068c2c35f0b0ddabd8e17b48f8477747d1"
    "d97aff5434d1f09ce1dd325dc2bb5f79523dd4185dd38d3629b6e83f76257bbbdcd6963b1edffbdf4456c6a6d2641f035d08"
    "a7ee3a7f1c046cd3be550ab93853fc689913e0e136a83ba15f948d8f229cfd6e12d19c2fddc9f17dfde4b28a7eac09043f1d"
    "4f37ddd4923151e837d7c9c9fc4dc9de1576686b50f6934474402d53439d45a015ba6558c3032571e1b3263bc7e6cad549d1"
    "050fdd49f9b5cb2024cf543b6fb706b636106b54e938f8ea664d9cbd75ff7042ed9d81546bda255d177d7335a7df06b5d0ed"
    "c98c6678318f7131ed7564d5344df54802241144502eedcb057be3ca1d3ff8c65fa7487521dc9d4db49265dff8158b4ce2a1"
    "893399bcb4bbfcd2c3f7d9c2286eedcd76518026d6586f10a79e02477efd8ff93931b01210c6ad0f75d23a62f68044200597"
    "dd277cebab9b5c21c74c5cd74b63a8b6d59789f5c50cace6676c93990db2f7b4f39e00f455ac002c12367d7bfd0cb0327ef0"
    "77c45382f0454255b2e11a942254608bc41b890172be38e3edd20ed028c37006aa6ed5907c78614748e53b7ee3242a7c1000"
    "552eddb67a5436fe8808d53699e9bb3c190f5b966a1fdbb1da68e8fc630d841c63f5fbe7161baa0670bf970c3e617aaac12c"
    "83ff3c1d19761b7421685f1f6c9c93eb35900e54f10744d90f4d444e06c45e2a9faef1a96f0b752d4df1df86a9503d8d99cd"
    "f8a62622184a919e19df8230e7017d5f411a89da304b67e63cc3e3d901f998f563ca9bd4c9be";
static const char *const DECAP_SHARED = "34cfae7f2ca3b0b9c3e06afeed554c053f6e51d875d3bd3ff0eda2086ee79f3a";
static const uint8_t SWEEP[32] = {0x29, 0xed, 0x97, 0x3a, 0x72, 0x75, 0xc1, 0x34, 0xc8, 0x74, 0x73,
                                  0x82, 0x08, 0x35, 0xc5, 0xa0, 0xea, 0x99, 0xe8, 0x51, 0xa2, 0x9f,
                                  0xe8, 0xb8, 0xd0, 0xc0, 0x59, 0xdb, 0xa6, 0xcc, 0x9e, 0x51};

static void same_hash(const char *want_hex, const uint8_t *octets, size_t len)
{
    uint8_t want[32];
    from_hex(want, want_hex);
    sha256.begin(HASH);
    sha256.take(HASH, octets, len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, sha256.finish(HASH), sizeof want);
}

// FIPS 203 sec 3.3: "All other data shall be destroyed prior to the algorithm terminating."
static void clean(void)
{
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK, IDEMIP_ML_KEM_WORK_BYTES);
}

// FIPS 203 sec 7.1 Algorithm 19 steps 1 to 7. FIPS 203 sec 6.1 Algorithm 16 steps 1 to 4. FIPS 203 sec 5.1 Algorithm 13
// steps 1 to 21.
//
// FIPS 203 sec 7.2 Algorithm 20 steps 1 to 6. FIPS 203 sec 6.2 Algorithm 17 steps 1 to 3. FIPS 203 sec 5.2 Algorithm 14
// steps 1 to 24.
//
// FIPS 203 sec 7.3 Algorithm 21 steps 1 to 2. FIPS 203 sec 6.3 Algorithm 18 steps 1 to 12. FIPS 203 sec 5.3 Algorithm
// 15 steps 1 to 8.
//
// FIPS 203 sec 3.3: "implementers shall ensure that intermediate data is destroyed as soon as it is no longer needed."
//
// FIPS 203 sec 3.3: "All other data shall be destroyed prior to the algorithm terminating."
//
// FIPS 203 sec 4.1: "shall be instantiated as H(s) ∶= SHA3-256(s) and J(s) ∶= SHAKE256(s,8⋅32)".
//
// FIPS 203 sec 4.1: "Each function shall be instantiated by means of an approved hash function or an approved
// eXtendable-Output Function (XOF), as prescribed below."
//
// FIPS 203 sec 4.1: "The function G shall be instantiated as G(c) ∶= SHA3-512(c)."
//
// FIPS 203 sec 3.3: "The public-key encryption scheme K-PKE described in Section 5 shall not be used as a stand-alone
// cryptographic scheme."
//
// FIPS 203 sec 3.2: "shall not be used as a stand-alone scheme (see Section 3.3)."
//
// FIPS 203 sec 5 step 1.
//
// FIPS 203 sec 5 step 2.
//
// FIPS 203 sec 5 step 3.
//
// FIPS 203 sec 4.1 Algorithm 2 steps 1 to 8. FIPS 203 sec 4.2.1 Algorithm 3 steps 1 to 5.
// FIPS 203 sec 4.2.1 Algorithm 4 steps 1 to 8. FIPS 203 sec 4.2.1 Algorithm 5 steps 1 to 9.
// FIPS 203 sec 4.2.1 Algorithm 6 steps 1 to 5. FIPS 203 sec 4.2.2 Algorithm 7 steps 1 to 17.
// FIPS 203 sec 4.2.2 Algorithm 8 steps 1 to 7. FIPS 203 sec 4.3 Algorithm 10 steps 1 to 15.
// FIPS 203 sec 4.3.1 Algorithm 11 steps 1 to 4. FIPS 203 sec 4.3.1 Algorithm 12 steps 1 to 3.
void test_the_vectors_of_nist(void)
{
    uint8_t want[IDEMIP_ML_KEM_SHARED_LEN];
    g_seeds[0] = KEYGEN_D;
    g_seeds[1] = KEYGEN_Z;
    TEST_ASSERT_TRUE(ml_kem.generate(WORK, draw, g_key, g_secret));
    clean();
    same_hash(KEYGEN_KEY, g_key, sizeof g_key);
    same_hash(KEYGEN_SECRET, g_secret, sizeof g_secret);
    g_seeds[0] = ENCAP_SEED;
    g_draws = 0u;
    from_hex(g_key, ENCAP_KEY);
    TEST_ASSERT_TRUE(ml_kem.encaps(WORK, draw, g_key, KEY_LEN, g_cipher, g_shared[0]));
    clean();
    same_hash(ENCAP_CIPHER, g_cipher, sizeof g_cipher);
    from_hex(want, ENCAP_SHARED);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, g_shared[0], sizeof want);
    const size_t half = from_hex(g_secret, DECAP_SECRET_FIRST);
    from_hex(g_secret + half, DECAP_SECRET_LAST);
    from_hex(g_cipher, DECAP_CIPHER);
    TEST_ASSERT_TRUE(ml_kem.decaps(WORK, g_secret, SECRET_LEN, g_cipher, CIPHER_LEN, g_shared[0]));
    clean();
    from_hex(want, DECAP_SHARED);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, g_shared[0], sizeof want);
}

// The last value of a row is the secret of a ciphertext with one wrong bit.
//
// FIPS 203 sec 6.3: "this flag shall be destroyed prior to ML-KEM.Decaps_internal terminating."
//
// FIPS 203 sec 4.3 Algorithm 9 steps 1 to 14.
//
// FIPS 203 sec 4.3.1 has the product of two polynomials.
//
// FIPS 203 sec 4.2.1: "Floating-point computations shall not be used."
//
// FIPS 203 sec 3.3: "Implementations of ML-KEM shall not use floating-point arithmetic".
//
// FIPS 203 sec 4.1 steps 1 to 3.
// FIPS 203 sec 4.2.2 has the samples.
//
// FIPS 203 sec B: "Implementations should not bound this loop, if at all possible."
//
// FIPS 203 sec A has the powers of the root. FIPS 203 sec 8 has the sizes.
//
// FIPS 203 sec 4.1: "it shall be instantiated as PRFη (s,b) ∶= SHAKE256(s‖b,8⋅64⋅η)".
void test_the_values_of_kyber_py(void)
{
    static uint64_t running[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
    uint8_t *const all = (uint8_t *)(void *)running;
    sha256.begin(all);
    for (uint32_t row = 0u; row < 24u; row++)
    {
        TEST_ASSERT_TRUE(ml_kem.generate(WORK, draw, g_key, g_secret));
        TEST_ASSERT_TRUE(ml_kem.encaps(WORK, draw, g_key, KEY_LEN, g_cipher, g_shared[0]));
        sha256.take(all, g_key, sizeof g_key);
        sha256.take(all, g_secret, sizeof g_secret);
        sha256.take(all, g_cipher, sizeof g_cipher);
        sha256.take(all, g_shared[0], sizeof g_shared[0]);
        TEST_ASSERT_TRUE(ml_kem.decaps(WORK, g_secret, SECRET_LEN, g_cipher, CIPHER_LEN, g_shared[1]));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_shared[0], g_shared[1], sizeof g_shared[0]);
        sha256.take(all, g_shared[1], sizeof g_shared[1]);
        g_cipher[(row * 47u) % CIPHER_LEN] ^= (uint8_t)(1u << (row % 8u));
        TEST_ASSERT_TRUE(ml_kem.decaps(WORK, g_secret, SECRET_LEN, g_cipher, CIPHER_LEN, g_shared[1]));
        clean();
        sha256.take(all, g_shared[1], sizeof g_shared[1]);
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SWEEP, sha256.finish(all), sizeof SWEEP);
}

// Put a number of 12 bits in the place of a coefficient of the key.
static void coefficient(uint32_t at, uint32_t value)
{
    uint8_t *const place = g_key + ((at / 2u) * 3u);
    if ((at % 2u) == 0u)
    {
        place[0] = (uint8_t)value;
        place[1] = (uint8_t)((place[1] & 0xF0u) | (value >> 8));
        return;
    }
    place[1] = (uint8_t)((place[1] & 0x0Fu) | ((value & 0x0Fu) << 4));
    place[2] = (uint8_t)(value >> 4);
}

// FIPS 203 sec 7.2 steps 1 to 2.
//
// FIPS 203 sec 7.2: "ML-KEM.Encaps shall not be run with an encapsulation key that has not been checked as above."
//
// FIPS 203 sec 7 step 2.
//
// FIPS 203 sec 3.3: "Implementers shall ensure that ML-KEM.Encaps and ML-KEM.Decaps are only executed on inputs that
// have been checked, as described in Section 7."
//
// FIPS 203 sec 7: "implementers shall ensure that the parameter set used in any particular invocation of ML-KEM.Encaps
// or ML-KEM.Decaps matches the parameter set associated to the provided inputs."
void test_an_encapsulation_key_that_is_not_valid_is_refused(void)
{
    TEST_ASSERT_TRUE(ml_kem.generate(WORK, draw, g_key, g_secret));
    TEST_ASSERT_FALSE(ml_kem.encaps(WORK, draw, g_key, KEY_LEN - 1u, g_cipher, g_shared[0]));
    TEST_ASSERT_FALSE(ml_kem.encaps(WORK, draw, g_key, KEY_LEN + 1u, g_cipher, g_shared[0]));
    for (uint32_t at = 0u; at < 768u; at += 59u)
    {
        coefficient(at, 3329u);
        TEST_ASSERT_FALSE(ml_kem.encaps(WORK, draw, g_key, KEY_LEN, g_cipher, g_shared[0]));
        coefficient(at, 4095u);
        TEST_ASSERT_FALSE(ml_kem.encaps(WORK, draw, g_key, KEY_LEN, g_cipher, g_shared[0]));
        clean();
        coefficient(at, 3328u);
        TEST_ASSERT_TRUE(ml_kem.encaps(WORK, draw, g_key, KEY_LEN, g_cipher, g_shared[0]));
    }
}

// FIPS 203 sec 7.3 steps 1 to 3.
//
// FIPS 203 sec 7.3: "ML-KEM.Decaps shall not be run with a decapsulation key or a ciphertext unless both have been
// checked." and "Ciphertext checking shall be performed with every execution of ML-KEM.Decaps."
//
// FIPS 203 sec 7 step 3.
//
// FIPS 203 sec 3.3: "Implementers shall ensure that ML-KEM.Encaps and ML-KEM.Decaps are only executed on inputs that
// have been checked, as described in Section 7."
void test_a_decapsulation_key_or_a_ciphertext_that_is_not_valid_is_refused(void)
{
    // An octet of the encapsulation key and one of its hash, each one in the decapsulation key.
    static const size_t place[4] = {1152u, 2335u, 2336u, 2367u};
    TEST_ASSERT_TRUE(ml_kem.generate(WORK, draw, g_key, g_secret));
    TEST_ASSERT_TRUE(ml_kem.encaps(WORK, draw, g_key, KEY_LEN, g_cipher, g_shared[0]));
    TEST_ASSERT_FALSE(ml_kem.decaps(WORK, g_secret, SECRET_LEN, g_cipher, CIPHER_LEN - 1u, g_shared[1]));
    TEST_ASSERT_FALSE(ml_kem.decaps(WORK, g_secret, SECRET_LEN, g_cipher, CIPHER_LEN + 1u, g_shared[1]));
    TEST_ASSERT_FALSE(ml_kem.decaps(WORK, g_secret, SECRET_LEN - 1u, g_cipher, CIPHER_LEN, g_shared[1]));
    for (size_t row = 0u; row < 4u; row++)
    {
        g_secret[place[row]] ^= 1u;
        TEST_ASSERT_FALSE(ml_kem.decaps(WORK, g_secret, SECRET_LEN, g_cipher, CIPHER_LEN, g_shared[1]));
        clean();
        g_secret[place[row]] ^= 1u;
    }
    TEST_ASSERT_TRUE(ml_kem.decaps(WORK, g_secret, SECRET_LEN, g_cipher, CIPHER_LEN, g_shared[1]));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_shared[0], g_shared[1], sizeof g_shared[0]);
}

// A wrong octet anywhere in the ciphertext gives another secret, and the return is the same.
//
// FIPS 203 sec 6.3: "in the same manner as should have been done in encapsulation."
void test_each_part_of_a_ciphertext_is_in_the_compare(void)
{
    TEST_ASSERT_TRUE(ml_kem.generate(WORK, draw, g_key, g_secret));
    TEST_ASSERT_TRUE(ml_kem.encaps(WORK, draw, g_key, KEY_LEN, g_cipher, g_shared[0]));
    for (size_t at = 0u; at < CIPHER_LEN; at += (at == CIPHER_LEN - 64u) ? 63u : 64u)
    {
        g_cipher[at] ^= 0x80u;
        TEST_ASSERT_TRUE(ml_kem.decaps(WORK, g_secret, SECRET_LEN, g_cipher, CIPHER_LEN, g_shared[1]));
        TEST_ASSERT_FALSE(span.eq(g_shared[0], g_shared[1], sizeof g_shared[0]));
        g_cipher[at] ^= 0x80u;
    }
    TEST_ASSERT_TRUE(ml_kem.decaps(WORK, g_secret, SECRET_LEN, g_cipher, CIPHER_LEN, g_shared[1]));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_shared[0], g_shared[1], sizeof g_shared[0]);
}

// FIPS 203 sec 7.1 Algorithm 19 steps 3 to 5. FIPS 203 sec 7.2 Algorithm 20 steps 2 to 4.
//
// FIPS 203 sec 3.3: "These random bytes shall be generated using an approved RBG".
//
// FIPS 203 sec 7 step 1.
//
// FIPS 203 sec 3.3: "A fresh string of random bytes must be generated for every such invocation."
//
// FIPS 203 sec 3.3: "The interfaces for these functions should not be made available to applications other than for
// testing purposes." A key generation and an encapsulation "shall be performed by the cryptographic module."
//
// FIPS 203 sec 6: "should not be made available to applications other than for testing purposes, and the random seeds
// (as specified in ML-KEM.KeyGen and ML-KEM.Encaps in Section 7) shall be generated by the cryptographic module."
void test_a_source_with_no_octets_gives_no_key_and_no_secret(void)
{
    TEST_ASSERT_TRUE(ml_kem.generate(WORK, draw, g_key, g_secret));
    for (uint32_t last = 1u; last <= 2u; last++)
    {
        g_draws = 0u;
        g_last = last;
        TEST_ASSERT_FALSE(ml_kem.generate(WORK, draw, g_key, g_secret));
        TEST_ASSERT_EQUAL_UINT32(last, g_draws);
        clean();
    }
    g_draws = 0u;
    g_last = 1u;
    TEST_ASSERT_FALSE(ml_kem.encaps(WORK, draw, g_key, KEY_LEN, g_cipher, g_shared[0]));
    clean();
}

// A key pair from a different source: the two keys must be good, and must belong together.
//
// FIPS 203 sec 7.1 steps 2 to 4.
void test_the_check_of_a_key_pair(void)
{
    static uint8_t room[IDEMIP_ML_KEM_CHECK_BYTES];
    static uint8_t key[KEY_LEN];
    TEST_ASSERT_TRUE(ml_kem.generate(WORK, draw, key, g_secret));
    TEST_ASSERT_TRUE(ml_kem.generate(WORK, draw, g_key, g_secret));
    TEST_ASSERT_TRUE(ml_kem.check(WORK, draw, g_key, KEY_LEN, g_secret, SECRET_LEN, room));
    clean();
    for (size_t at = 0u; at < sizeof room; at++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, room[at]);
    }
    // The key of a different pair, a key with a wrong length, and a private key with a wrong octet of its own secret.
    TEST_ASSERT_FALSE(ml_kem.check(WORK, draw, key, KEY_LEN, g_secret, SECRET_LEN, room));
    TEST_ASSERT_FALSE(ml_kem.check(WORK, draw, g_key, KEY_LEN - 1u, g_secret, SECRET_LEN, room));
    TEST_ASSERT_FALSE(ml_kem.check(WORK, draw, g_key, KEY_LEN, g_secret, SECRET_LEN - 1u, room));
    g_secret[5] ^= 0x40u;
    TEST_ASSERT_FALSE(ml_kem.check(WORK, draw, g_key, KEY_LEN, g_secret, SECRET_LEN, room));
}
