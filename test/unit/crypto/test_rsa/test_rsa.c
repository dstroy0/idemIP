// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The RSA signatures of RFC 8017 with the limits of FIPS 186-5. OpenSSL made the keys and the signatures, and it
// verified each signature of RSASSA-PSS here that has no fault. Plain integers made those that have one.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/asymmetric/rsa.h"
#include "src/sha256.h"

#include "support/hex.h"

#include <unity.h>

void setUp(void)
{
    // Nothing to arrange: every case builds the state it needs.
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

static uint64_t g_hash_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#define HASH ((uint8_t *)(void *)g_hash_words)

// The working set, on eight octets so its words are aligned.
static uint64_t g_words[(IDEMIP_RSA_SIGN_BYTES + 7u) / 8u];
#define WORK ((uint8_t *)(void *)g_words)

#define LEN 512u

static const uint8_t MESSAGE[50] = "The signatures of RFC 8017 are over this message.";

typedef struct
{
    size_t len;
    const char *modulus;
    const char *public_exponent;
    const char *secret;
} Key;

// The bits of the moduli are 2048, 2050, 2054, 3072, 4096, 2048.
static const Key KEYS[6] = {
    {256u,
     "e193a065280fdb665d2d24d09284c1c3755b9929d952e98c24531c1978bc4102323e6f6d14c0a74e22833002e584da4453ef"
     "a212772abe782ae3ac97ec466825cf60303ef31ab48682e3cd625eae3dcf475319cc10f1f3e76ee474a8bfef5568643f08f9"
     "d690308b5894db1f2c734090e0c82cd9aea7fd60a3827e7beaa8268d02a8cf79381138460f7098ae3bc65eaf4757aac4983e"
     "dee0753238eb2d388fb6f3a264a17f550ab6d9d58372695af969345cebfa1dcc0f2235f0220a6ea6d58ae497dcd76bc24985"
     "f8a7c4991c9a88c176f7e106d6d9fe634338e10168e71baea3af6824bd936155215a1952cfa367d8156a355a7ed2184d2000"
     "507dd58b216f",
     "010001",
     "2df904c4e8f3c65ea7d9b5f98e0ae16480ec009c9f4e7f0b9131a0f5edfdcbeff32677560f572e21c5f5df988f8752667f86"
     "c48ca7ddbdc0c6d8ecc96f9d6fc758eabd1a6f383f97746091f09ce43cf39c112b1e444bd34e14f3197574dc8597076b335c"
     "9ba67a4643f0de718d8115a51132aab5589ba30f8973646cc3c7ae4747cfc2a6e5e44bdcc663436c60b0ef29b3e03b736abc"
     "e75328a2714e375162b8fd00909e745416ade1d9b8f8983bb0b23336bcf9baaa8831e8ac37cc8c9cd772fdfe2e805bb90344"
     "74b1f528618ce72964ae027ff2b38d8b17e63f44aea277ce97b1314c377ad62ca1f267ff57d27fc2418a6786f5b677297d8f"
     "0a5c89328961"},
    {257u,
     "02883f2f4d1a6e8935954e64d81a06142b5edff50973bfc6766ce28215b6ab0044602e81ad6047d6a91f0c396aff38b62394"
     "4990093c6f5fad885a64ccb9809a4b06c912e2232e25a66d6559a4d2d3aa4ded56f96f0f95cfcc2590b722f75a53b7fa9db2"
     "210dec470081bf3de0579a257cc7cc7976e64fcde4177dbdf83178a1179a0ec58508bd615cbe65998b186e5ab38b9e78e176"
     "211a970effa149ac202ab7095af6df91d42fa32ec9705ae66ba935e89165dc23c9dc7de9497f57b3e146de34a45cb1c816ae"
     "de3a4e2202bac525e0593cf191cde95cc872685941dd266c6ba758e5e9744a3160152b5cf17784c897e9acb52472ce39d54c"
     "fd9b99b457499b",
     "010001",
     "001c65e035997dd426f3c67e6675256506cd5e3446d8ba4300771ea92238615f5e9f740a1c45468061e2494fce9f25a5dd03"
     "2701d755bd6f4c93d799e8da0b8736d83240d0854805403834a36bb40cafbe40327a34e252e6ca83aec64712dcf323f127ad"
     "610352217e2530f28dfc687551f512c113735d75a09362dfca9aa8352e469a70c4e6af65b299dfb2a5e29b697624677d6fac"
     "0bdb19b3b05b721a99a11b720f47d422938d21198d272a1751edb71a07b5aee2296bebaf65e541e2362c7bc7433a74f19802"
     "0aaf75b3bd975a6a3d30ef880b01aae9cc1adf46130b772cefc2422fe04ba920d492f1bc70229409c9db903156c6eba67f9f"
     "9278e12c016119"},
    {257u,
     "2ed76f8438210710b8d73ab5f015b087a63a7e4e55211cb350f73e12569aced9d6ce23da8033524f660729caa89bd2d8ad54"
     "fa02bf8e6e1afff3415053e7c96a2fe57e1bf98b1108d8050bba68bd9c3a6d191b7bdd5eb15df5d74a34d529787efbcb718e"
     "29f22f477d1269eaf59594ef602cba2626719abe8804df402298e2c18865423d9744385dad3a108c9fd0cfdc217041fc08a1"
     "04344426db10cc9a46cadd3ec54782a67774d260abf80c3cbbe932ee7eec6a1068082549b77b6eac7b29bf7d40c725481b50"
     "1252e53d00cee2191a3eb0d8317079355d0e0b241c4dbdee016b77d0967622f40cc1880aec533a50b092f54d97a427ac90e8"
     "9361697e7294d9",
     "010001",
     "0447165f0bc53060fd906243353eb5d55d7fe003055135cec6691dd90ce1ac5c467aa2d994759b61b6de969974566ea5ed06"
     "62a2979dc93e5bfb7a0e7ceb2100ba8909c04244c9f475cdd82958e1600011f0860b04c75e0947a73696a694d7f538c77682"
     "562050e30570060e38094605aa51cb5a2a8e9b642505d4e1858752c5fa8c5079b7ed2cd61eecac9f11bc3b06b42c05b65c9f"
     "e8bf8745638f844f3316f481304fcbbf4e2ae961c9bc6f9e6cd58dd2ae261d665bca8d878bfb02daec1cc9be54d4dc96ecb0"
     "27a41e4f4517d6cf753a7e078e408f602424962d875e4853d93f85734483f8c9441038497f8d30aacae54cc51f8363ace02d"
     "bdd2d8a0d3db65"},
    {384u,
     "b9d915db1d306c05d3d799aadd29a8341a7526b798ec947eb18e513d02ba0279ab8ac98b2040cd903eeb3a81a78ea4c7e7e2"
     "963961d062c6d9de0a93292ea8ac79f74450d5a333352ba7f2d43d6ec266d582b1924b733ba09cbae359ceb470d6e433ab69"
     "59e594c40263dccdcf86c0f48035ed9ed9b0c1e91afc634e788cfaacedc47a2c1214c7969ac14b389fe2315edcaabbc4099b"
     "b3da6fe05eb22e2cde509bf687bafb923515891e9cd2c5302bb7bc5548f9ee944314bccda435e8589746d41648dc06d14be0"
     "4e535c0d6633b045cd34e6d69fb62eea87997437bf0964ad8649a23264c0e80097e8f88de4119955f88ab824d1a77e8dff1f"
     "d47e4e9afd6e9fe477f1162b02288282b98dcc3861bd2673f94c456966a6d240eb9369a0711b53cf7e65ac4148d7e196fefe"
     "b4e8b42a8f1dc2f06018ca8c25eaefd89c5dcec949f26b0260adb6951e505cfdf8b5d9bee216940401e6669b46a46a9a2dc8"
     "9b65dac1a33b1fe78dc0502406d1b30bd4bea27e66fe4eb25f490bc7696eae5a694f",
     "010001",
     "4cfed6b2b6279b015910401e4d4d565debbe3061ad0e0ac1686f4551e900c648c11c993e3609130119481c2f9e0b1752a8cb"
     "b3a027598daac3955dbd35391af186003ec1dc98a5fcf7ceb7685de136d222cfe8206b78dcb1c06d1f06d47fe625e95a4cc0"
     "3359cda5dd35a1437520676d847693311610486dfa5ba90ad81fd434f3b6cc44d8e2da0397aed02aaff6a6ac9df070251a33"
     "f331e2daca70b877a74d2f2856784d8477d0a9c3d085f3e2eea1caf96c67fb835a3d4bb148c07ab7c548020efbb8a2c1ef9e"
     "e281b8c45429b224c0f47aa44c35d1c97ca02992a464d20862aba5d18ccd5f1e684bd28234ebd2dbdcb7106df6dbaf49eeb2"
     "9875daf14397824e89e5e7b3026c15276a4684a8fbfeae9a45e640929fe11c5370d57388f2cbeecd7ee84a19654a02a23cfa"
     "71ab9207407da5be1a00010ace609f867241bea50cf445107fa5f034417fe2ac6c8633b2b1963cd0fc8e2bbfc1a38df520c4"
     "598ec5574a4b5d3fd1150481284f01671e8c9acb9f6b014e04cba1c266d6ed8fea2d"},
    {512u,
     "c1c9a17ef293cd5bae6d5c418a423ab23536be934e3c91b961b6aac9962b2721b6cf3a4bf53a1fafa26bbb997138e34ba9a6"
     "adce8ca2a109f3e019246212ed702a4661616e3c9be68472916092a8b8a0b93a8ce9975c2c10818e140cf8c9d9810066c5fb"
     "b52d41e0f2b9f6b87a61aa0a5bd209bde9fd238dd225fbe58a00d5a6fd1a6572011c375e6f11a29a81284d0e57ebae6a2346"
     "9b24ec95acb1bd59d8a589161005145924f94ea84d2769221536991c5c1694b2c1d69fe090ce05d6919dcc1ab4d2ebe06785"
     "d74896f3bd9f35e5a5e8deeefa1546eae10d38646b20549e9411e663bc28348e679be2ce0425f95ff9eab0529ba8bcc4790a"
     "6e4c477905f95a49a5f8c198de2b8fea1dac491d749a40e70b9e24a61c8a01cc841e4839be7134a37902fa7c9cb3c82067a1"
     "d8b74c6e1267bc0417f8e4c0cd97018c543a4ab8c554ca44ad1499d1aa028f97b41fd3c57141f1e38a4e707d969cc89cb054"
     "96b13f9ad62caf06ee1af671e7af022a851b47b27fc9437eb01b2df7ee478e6011906987ed6761e625ce4659bd50b8d0adb7"
     "201ee0cb4652442e669663fd1f5e9745c02786da4ec49c410415c0a113fc6dc22e032a519ef3066c36d4d68f615e80949a46"
     "37c908e6a83a9a4e2d32478a4e09674f53eb119a62d7544e65f0ebf77ae519b545e7c2035ed364961df9fd5b2aae3e419870"
     "c978427b8bd27edf7ce3a9e3",
     "010001",
     "032474ecb0cd78ff8767d6a87d43940ec759be2dc6a33308aacf15eb35ed114a7eb45cb64c617106050c4669c625be9670ee"
     "f209bb3764fb33ae636c72094db0e8fa471d7062eaae45888e88687c1bd96983d581ac5a5202e96ee8a5050d2893e10f9859"
     "c0ad539f58ef0cd3464dff5bda0717531e905a18e59aaec5487592015cde08d3a217ab00ccc00c7f3c343e22b75ea70cf867"
     "8bf8944603af502a158b6506ba8601550b0a40fbee1196e1f6dfde0c1ff38b7b0d8402f411f0223ef2c2db083fae04fe53b0"
     "a844daf4de30a7785b851cd945c0aa309e7a2cac596c845dd703fed4b032c0b4a788eb0431102ee2da451ff3fefa1d13fa13"
     "9357265117d12dbfaa8ce4fbf1a6fd727b0cbf795ebb82fc3dd99eb39ef15195342fa7d69c667be2efcc401509eeeb26af13"
     "b419fe07a13c82cb805e960d487a8086535934106281c952ef0962e5c98708ef0214c79fa1fb3db58967935f78dbaf8188ff"
     "6dfb856a1a31e7e87d0291e2e2e626237b7335c36a7fd42aa8f324a08f6139acfa3698967b04024d5dbd66b245d6b4d85d86"
     "e55f574344dc1f928d092e96ac9d3b6008fe1a7cb49aa7feeaaa731d64e24bdd3356bfbe5bc7891a880eef9c18eaa3de0f53"
     "ade4f829a6b80d0331f0bae140894d075884e98605d7dd5ada5d30bf76277b7ab0e5550ee9c28c95a0094c51644e170b9e06"
     "7f78545905ef30df62263c9d"},
    {256u,
     "e193a065280fdb665d2d24d09284c1c3755b9929d952e98c24531c1978bc4102323e6f6d14c0a74e22833002e584da4453ef"
     "a212772abe782ae3ac97ec466825cf60303ef31ab48682e3cd625eae3dcf475319cc10f1f3e76ee474a8bfef5568643f08f9"
     "d690308b5894db1f2c734090e0c82cd9aea7fd60a3827e7beaa8268d02a8cf79381138460f7098ae3bc65eaf4757aac4983e"
     "dee0753238eb2d388fb6f3a264a17f550ab6d9d58372695af969345cebfa1dcc0f2235f0220a6ea6d58ae497dcd76bc24985"
     "f8a7c4991c9a88c176f7e106d6d9fe634338e10168e71baea3af6824bd936155215a1952cfa367d8156a355a7ed2184d2000"
     "507dd58b216f",
     "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd",
     "5b7541807cb0831d169480e190b72bd504974d263cd603db0d33f90f7551387d6af049cd553bc0411f9a15c12b7df19fa25d"
     "acecf303e2b5224e0745383cda799cf486db5c2ab438afaafaae4ad27311e1c0d75b7aad2f5310a9bef921137cb00a038006"
     "4330ad92108d505de13b09bec19afa96a3b2d99ff5764016a32880f0b03adfafd04338e60a85a41bb433613e90686a7172e3"
     "c153137d9b8ab2540b4101ab34e1fe28d82d010580ffd2fd9823004afa843cc8ba06e93d0cf3c4902f24c31612f538952668"
     "ea55bfdae27ffc2e2e9beffc88b77a14c46d91427e4e28f6502ae9066b1f06ddc6f36dd4a1fbd79327b1007bbff5d21da4eb"
     "d54f1d0dc7f5"},
};

typedef struct
{
    size_t key;
    size_t digest;
    const char *sig;
} Row;

// The SHA-256 of each signature that OpenSSL makes, because RSASSA-PKCS1-v1_5 gives one signature for a message.
static const Row SIGNS[10] = {
    {0u, 32u, "2c5281b592b732f1d075615ea086b499f3da24a1f05b7734abb46cd42863318d"},
    {0u, 48u, "bdc59820a29ee367894c0d85d9df06a8571c1f892ae7adbd841ac28f73d4a1d6"},
    {0u, 64u, "3e1d7038588c21b4c9bb5e103d61110d18388d878df7cefc8a920c5bea471f40"},
    {1u, 32u, "64a7d47b7300d75b354628b00129e76935afab78a53b3dfbea5113434f8c95a1"},
    {1u, 48u, "1d53ea8402e7919722aab06b185b0fdce79552ebdb0273681b5a324aef79b1e8"},
    {1u, 64u, "d31417e1c60ba89b7814bbde32dce7b3c38c2611134933f8fb307327a867d88a"},
    {2u, 64u, "1ef9168e17b524f3a6ab830c2d893f9a953d75818fffd08b6e2caec2f91188d0"},
    {3u, 32u, "64c221053278b9af20122a40c4ce953bf9d9d44173a2d11b814e1027a91be7e5"},
    {4u, 48u, "9b415f033be1e6346edcb927bd7c449611a44ea56dc04225ef28beab3278a09e"},
    {5u, 64u, "3eaf41017362530806d1c493b32d2656478bd9fa87a3890555d9a3ff9cd4bc95"},
};

// The same for RSASSA-PSS with the salt 0, 1, 2 and so on. OpenSSL verified each one.
static const Row SALTED[10] = {
    {0u, 32u, "730cd83152f8b8471e4163e100b7af522481340cbbf5c728ca88782dbcdf3462"},
    {0u, 48u, "9a79ea62a1ea42ba8c20b80970dadc34f239e39786140bcd147123b5fe2ec906"},
    {0u, 64u, "0a24a018f608af48a01ac50b4cab7a74328c27bbb9b73fadf2f010960e5a7f15"},
    {1u, 32u, "3f4f163e6e25fe5e2b01f5a43a529d7b9ea5d4fbcd5e97855b92e38744a53e83"},
    {1u, 48u, "83e98333045581b7c2d1b653927512fca2bc24812162849753d6db9d44ea72f6"},
    {1u, 64u, "ef67d5e881bc444110450e7dad5968fd06c50bc73fd33ee23e332a84cac188cf"},
    {2u, 64u, "7846ac6ed1f5f355f7d8c0362e027a6b02d857dbbb1304d27c701efb568a8f15"},
    {3u, 32u, "8e8dbeaa51aabf9e0766c0469cb743e5cef6a61e0906118628878eb091531d45"},
    {4u, 48u, "86329df45476bfb31a75f8661b1b7f37868ef9589521abafef40dd76dc15dbd2"},
    {5u, 64u, "19494cda1ec67f280a2a8a627afa53a1db1995614982810ecdddcf794ef223da"},
};

typedef struct
{
    size_t len;
    const char *modulus;
    const char *public_exponent;
    const char *pkcs1;
    const char *pss;
} Refused;

// The signatures are right, but the keys are not permitted: 2049 bits, the exponent 3, and an exponent above 2^256.
static const Refused REFUSED[3] = {
    {257u,
     "01ea7db2be054763f6a03f2357b631c78e36c702aa0d73d248d4e6338d09f80433d8ca149d3dcc95e59c916a75625e7539c3"
     "9d445ff0c5a134857bce5b233366c9d80c826bebaa6a46e5d0b4177b821746277da7edf68fe5d0389d89754160f0fc85c930"
     "9f9391768455cacd5cb0331ad3ab58ef40eaad405702e39ed21d3fb754c244065e628207c8fefcdeb86ca441f6cce47b9ae8"
     "19f321f83ded476f888c0b840872847a0c9990982bf0ecfdd57679fa5b1ce80cbf026a9576d28d82d61852d070a7440cbe85"
     "f280182b576826527b62f4e254e00649b977df4a8e196833a7c170675f041f59ee72419e622044ea14bdcb4623cf72572541"
     "e6c8d750949c81",
     "010001",
     "001ccd4a311023e747bb045a88b2f8d53badfd65c542f6de0c180c8e561b8a597f0e379d81ea0612f82bd18f0a4aeb5af2d7"
     "66c98ef744cc55fab268a627c407917345a667494c97bc610fec251fb065aeb460bdb95d48b2e574faeb15546e868315c4d9"
     "74586463580eef474530fcec80209dc3842d9e82257bd52173b28245325b663ccd0a3d765bb6e740ae7ec0a2384863cf7550"
     "ebbf15255cc0c18803308e172e03e13d4240eeadee8695131fbf26474453b1293147bd5f529fa6945163e417a40b7df1956b"
     "ec595e192a5acf28a1454cbc61811cfeef81600b674ebb5f21b71ebd6f739dde7bbaa189a4a90e94a110954986cd8a6aa9de"
     "17fa6a9dd379e1",
     "00be609d531448aea06f386c4ff7ad5ecbc30db8eb0e1c310a560ac06124d97d6b1eafbef6125eaf34f116e6ea01c4af4b9f"
     "1a63183a37df1ff0d4122ffa9adcd150b339e6418bd7ed0362630c4df276e20dff3d55e43a32897edaf82cdf9e7fbdd8253c"
     "60220a3625b44e97afa28dbc5e507dad869f108cfbfacc94e19cec4574cec730ff9237b7d1a22f2ae225058f555cae67de4b"
     "d612aed3a34d15580d08a7528002070b35c1db3fa769ac92e314ea0ec6ee03e5a33c7a93736a7808e895d8adfdb10a9be9ac"
     "e02c161000e209b26365444f64bc62c7aaffd77c7cf31de0900c90702e9d382a5803dabe3dcd60eb008cdcaf99015908a180"
     "b85dfc275e8889"},
    {256u,
     "c75e7195cbaf2e4197030f525217ba7128fa91a0f0bbac457c1c519cbc1d383ae952c13ccd6aa7c80097708cb9914bba383b"
     "e569b2df02ad5ffe749f7935b121eea7d500725e595ab6a33ea5c708bb759fc7a21698cb6e6d013fcb1b1ec3862199b25926"
     "306249e439c87a2d08d71ceb39ec1db5c3da64d92af8fda42e42d37bb61a8ee2949c2847d49e7dbcc4f214cc14cc177628f8"
     "abc2597e6f939712db1561d9840b12e55705c5139eb694e1a2da01d2a37a183bc575c9aeca2688419a0440572997d1d9f757"
     "8f3a0e765f140d5b200d1c84b4ed7268f78b5fbcd7a3483380ae3e25416261a61675664a43f12cf5ef7479aaa9ad76098dca"
     "55fa0ff84293",
     "03",
     "631d93246ef3c132b59e01319cac27d909d652934d48b554918816bdd8fcec0ea79c8fd9af87873e0bbebe9cc392664d354d"
     "4ae9ff8d06f5cd8c7458779b40263aaa24c7e959d64d043ca6474f3497398cb9871117cd0ccf80fee1f8efef7be93f367886"
     "f2c8846f2ade98518479a8004e9ffe5ef1d2ef3f3ddef6f74a2d89102e61fca0484e96034da7b7d41f735b4904c5afd201c7"
     "af72b0a94bccb5479ce8a53fee70bbb717c00fcd3ddf7c04d2f2fc945ad29c429fe014204e037a616450f0228d84104fbb3c"
     "8fa3e3e35ecf50a83adfca63d47b0a08835871607f3150773ef7e38a4e9e54c8483006c69ea353b3f6501f4642ae9ec44f20"
     "c48dde79f325",
     "2395a015eecd595afa004c00aae3a6d3316bdf231ffb055863923ee859d2b939982774b071f635b730578345a4b20fcc2def"
     "fab1918fba6fb492ae084383e66e56d339e998bf4eb8d7d8cc55838cd00930529560776712554bd7e31dd5310e8190ad0529"
     "a03a8c915a97ecd510df5ddd85540278f836417694937d38a57cab57c4fdd6decff6bc0213c2c0ef57ff6769f12734f46b73"
     "6b3ec15b61db0e39fe4eba6d71c8d25e2ffaf96f03fdc8e474bc4629415809275ef29b6a29efe51a09a881db1d5f9614f792"
     "9e1dd8c5b460fb68c81d0030eb69eab45ede8abf041238e4824c393b5b8434a490aeca8cfd242254f1ab5e27edc256c0d519"
     "bd7e3231e1f8"},
    {256u,
     "e193a065280fdb665d2d24d09284c1c3755b9929d952e98c24531c1978bc4102323e6f6d14c0a74e22833002e584da4453ef"
     "a212772abe782ae3ac97ec466825cf60303ef31ab48682e3cd625eae3dcf475319cc10f1f3e76ee474a8bfef5568643f08f9"
     "d690308b5894db1f2c734090e0c82cd9aea7fd60a3827e7beaa8268d02a8cf79381138460f7098ae3bc65eaf4757aac4983e"
     "dee0753238eb2d388fb6f3a264a17f550ab6d9d58372695af969345cebfa1dcc0f2235f0220a6ea6d58ae497dcd76bc24985"
     "f8a7c4991c9a88c176f7e106d6d9fe634338e10168e71baea3af6824bd936155215a1952cfa367d8156a355a7ed2184d2000"
     "507dd58b216f",
     "010000000000000000000000000000000000000000000000000000000000000001",
     "31da0d269c1014d789647e069d021d2c3f97a601be6f6537b53503d819818788dc76ae1a251a588bd0bcd83e36af1d65e1ec"
     "9b284eb392d640dbd51b5e9b3db0f745419d63dda8249790232a7afd6444446a5065fa931fdac7d2dac5c1df9211b90019ba"
     "4de54b93f029666e4fae3502806e658a5ce3d2cc835ebed27bfaea067cb9a1d77238abeac4e9115cf8771d4c4efd2942cea4"
     "791dcf43d641f3ac787b4ad1e273a724ebd18a204f70f7ed977f86a80d321e02957f1a7e8abd886ee23e074b6bd21615ad15"
     "543118ef62356a3326bfe02c4a6ce640111d4c2447776dbd77d1b8c3698c4325dddc5f8037e0248906d5f5a5e2617b1bbcec"
     "5f9553b398a7",
     "9dccada7f9cfb36c1aa9ffe442bb465df4522b3eba0322f6cdc8d2855e303f4a3f723d2bd9960ae2c8e0b3af4589d048be8f"
     "55c9921e32ad550d05f2b766e4c45d9e31488eb68867ab2943ef065df5bc33bc476bd3c9039268b59411ee466ab77c0202a8"
     "669bde5d4a1a33c5df7dfa051e781399ab74ff60be5d52b4ba92617316e7930796332e62c07e89f9f1693452364c523bb54c"
     "64cfc7b6bd79a92411ef8258c57b5e664cb0dcf86b6e86059c97cfa2685657a7b584db47dfcf5c5621778fac97ee8c58d3ec"
     "9804c05ffca601e204ac574b878ca986d64e0e90886dd56c8d528077e14c904ac031477ae1c996c7d8885a3157cfe0f87862"
     "a9ab2cabefdd"},
};

static const Row GOOD[10] = {
    {0u, 32u,
     "164588e6ab22633b30400427e599238e8061061305b92973acb4c846b81d1b951538a988e4cbf3b88a933547294398766ff2"
     "96bd4a26bf3eed849c977d1f915904b4920117c96611584c786684efb2604a639186d2297e606b481835872bfb7f24b59fd3"
     "3f5c13ee8f1927c5e4f3f1b7e8aa7af5fc78c3b854001f09f0aec35c780c86ae509f575004a3c8dff4722368246731c78c99"
     "79159e3bfccc7287c69291488b378360eab6452bb522e750ae61fc3167b5c4ed7d2ba11ed3ff15e79cfe88c0577585e4f04c"
     "97873066999ee4613d2aabe4f3232237e450969342395318b72167ef144ec05e2ab6b33f946f733109c06270dbfb173622b3"
     "168a3e5abe79"},
    {0u, 48u,
     "6ab630a967aff47942d92c67054e84a68d5007d2983022570fc5152bbdec445c0f41e3e74cba0538cac63187c7aecd1ed1e5"
     "b94efd1f4ed44df1011bf9fa584b4bd3e57af44aa6320227e69a54c5ed3cfd8800eee9b100be2efb9ed6bc5efe1d5ebb05ec"
     "862b51659138f0b1a1bac0c09fb9aa8feb5304c155a980e1cbc2d2bc4cd6fbfe061c57205291753f6b57be6901cdb2bd5a76"
     "3725273761107d50412fab61f22e153b8e298f38d1da8479b96eaeddc27443c10fa5ae71be598ebf722a99473a7615eefa73"
     "80a0c24a064146c849f0d781bacf7e802cb73eb4c2413e6497a0540f011bc64353d11d102c1fcdf633d2b3c3b1de620e4086"
     "b5ff6da1e38d"},
    {0u, 64u,
     "70545a0370259a08fab0935e2919194243b50bf14bb13277e4b9aa7498735fab5f75710baf85a42a77877f4bfaccd739ce5a"
     "17a4e0fe499ffea9638d4996cb8dd66047916ef3944b089903774d57ee1433321f1d83ea99f3e5d6420a80ec0d4ec34a8c5d"
     "2dbddffe50f893b99641970e8d1a82dbb02e2aaeb6f1162bd724295df1f462f1e2957706a9fb17450b1e8d303b520d050370"
     "df26199c5c704c540f8f2c278288654f49a80b44cb081ed8c011508b9d207550f14b51e55a8de621b556c00ccfb4ccafd300"
     "6c1768529a2ec71cbba87bdc2933098400a8c21e6e8b258b4687aeea1f5c0e5899100070c5e9ea262b884ccd6fce944965dc"
     "606f65a64a33"},
    {1u, 32u,
     "007ba40bb869067b373e4057a36cb67e2c53a73560ab4f032cc85412db7dfd552f103c151deff1be68ce140e06113433c6f8"
     "5e5ff599b50443402c207c066a996cd4bf4e8e56ab148281fbd25a82815673febbdd3b1cb346de20d95a712bc5f8b830e287"
     "7ea7e681d2f806e9df2c1a6bbe0a15254d7d1ba6e1dccd18ec54969072ccd2131465dbb5716bc957e5217bd8fb2c6907cf3c"
     "ead676aeead58cca7fb5fb330e5a4f0ffa34b8f24d8d882dc86bbe5d17eacf80984ae2773c52a65ab549be379f5e989888f0"
     "a7a28826983dd8967dcecea5d4ab87ba81145c4aa92e8cfa65ab006b1ff979cdccde8e8627b0acf4313e900fc5d39ef08277"
     "e6f5c39e30daa6"},
    {1u, 48u,
     "00e8ebdcffb0f3701eafe86b6a7fe9be627a52fe94eaacb260b0167451c7431630a5db89245a2979a3e63b8850bf364d1c11"
     "c93f8a62534889aad6924be8a8ac663459b61ba5e5e9374477f4b8c445d88a57a723c219fb53157c253a1dd6986cc05a87e9"
     "43b75cfb060e878c61c1ad2ad8f1d900b46278e657fdbbf848b9d8cb454bb1c2b4a3313bc825456847a0889d2393d9acc0de"
     "e25582fca6d873e64285528af5939bcd7e758158d916e291578eb3b9fe28e75ac72b547f1ed93050198c97bf42e3b6af2cfb"
     "0f32bddea8239c56aace4ce7b85bec6248711f38a8d163b8d9773dd69cf2d7b6d549c3dcb9b6f153bb3aac8fd74a098d6c06"
     "5cedef567504d1"},
    {1u, 64u,
     "00977d0331a38ae4270e4b7e83ba0d8efb19f78bcff0f48506a52b4d3c78fa0045b16c772a4724602e0c2d4799198d45c75a"
     "6d72e64be63c12700db526603c7f9c0edb1a3b9a696ebdb6fc2a3fceabafb2ed24aae9c4d07f14c5bb83ca3af56706d8e67f"
     "b442eb2fec7afd3f877fbf6bc2f2e8ee05fab4e0be55f974af976e99539c727e8c4312238dcbcef9540f0ac3a0be17b47263"
     "47243d1e84c7e2da67660dfda192f30c49bab0d2540f10c7ace7633de226d8066487c81fd11499b32a5f23b753b749d79446"
     "370f602a5f5959af0d582ec82fb3c3cf75f01d52fa0b04b77ac0e7c893fe76b2f760b7f8d7d0362a273968ea3ec9cc8d5eaa"
     "ee1d7b5afa44b3"},
    {2u, 64u,
     "26507a06b12d920087902ee0fb97c66286f03a2f293ad82139bd63e1767d46d7497f1d88acf495c3a025a854f699b2cdd26a"
     "e0f902a1e16f12f7717bea0dda95a4561019e44a78a3e1ddd48682772da161f1156e5d1fdcde599734ac3121e4476b9f58e8"
     "f5317505a4dbf9a184b047a36e1ba0f33314d8f642c434a1b144f5600b72cf3e72088427505521f04ee425fb72d98a9103bc"
     "c3cb58b10a9595f4c74bad59cd33dacfa048812d3795a40d79c89c45ebb4803997f287f67947a8a8c92cef49ee756ccb0059"
     "8e7e8d789417782121bdfe977df3429eaef80055d50056123ceac84cc7411d12940abd9e7e537b196fafa66a6e94a5edf776"
     "0db38da689b0f2"},
    {3u, 32u,
     "7d337154bf3b1a7563d8fd2de1cc72a7b87ce10a84cc2234f4e2f8165de428f6ae493d2f1774affdd6b13c4e01ac585e981e"
     "35474d56477bed994ebb7319f1a9cc0122db92229035702f0fee84621caa69e4ac54ea4d1c8f79b7184f16eb70024d572c37"
     "5eb766ddfbb33fc5830a6340781e6fa7e942ce2cfbcb5fc35aa0c979aae4f65fa78d787b8c9ef1db625b01efe135d9be077d"
     "800364ac033cea0cdb389cec4e14d25c8e4099deff983c9ef7e442f0b0bfbdc844cfdfd4cc6c19aa0db5a8c9b2989ac23cb5"
     "51128921e1d208b23fda11e6371e02834eddecc7fae4f8c4344a3bebdaec097af961eef3cf2c46dd9e2ee77d90956555bc92"
     "33626cc8b3f5eee4b8265be3ff5ab7c67ae99928e87aab943bea5dc0348fbb1fbfeb109e0d7ec4d90bcbd205a005a6dfab26"
     "41be6c05cd7c8fc384db45904fd4e1f22cc1341f53c1fd09fd8e39ff1a058be23855b9d4950d5f9a973f7b5919ce2e68b8ca"
     "2253c156b1cf5ac386b38de087b8e597b6155d3872438ef91f375c44d219ea8fbd34"},
    {4u, 48u,
     "4057822a92b284ffb230fcd08e7a13d063d2e85b80de131090acf53eb6440dbaeb188d6ca33080bbb776b147faef8e5df603"
     "ca3450c10252a20bc507c4ca999b311f13c9b8f9cbadb630a5cb868e7228ace80dd507d95bb67185d64ba45acd2f0d9cf539"
     "464684ca3fdcdacc6fa156b160937dd75f4997fb55b270c71284b9ca730e8baf767987468cebf1379d0675dc108bb99f2cf2"
     "43fd1c8c321e65cccdb03d8beec56050e88b86cfff3c42697cce4512baf1cfef7a1d95df0c0d7082deb4570b0c5523d06e0b"
     "8d468ce9d047e97ce757390876a3cd9fa40ba2e03a23029154e693c01b644889a4481ac708064f6acce8c9d8f6a10bdfb17c"
     "bc08b9624e84dc0740012c0d77a793262264bd8c78e6230d9fdebcb0e47a3199a0bf017a9b02f0d03a0a1e59b0bb3e7bfb5b"
     "ae6364b4c0194248356829abdf277a0bf3e8edabde77740859b4dc6fe74294f2b35bb9d31e0615b6986a0ca21b7570e0f5b8"
     "f0c9d326cb834d4cba29ceac2dcd4f6b7a8ef7f0c5d099afb5d73eed4b9f22e6e1485f8df965bd6987b38f16a3243a79a795"
     "a66f6927f3b43e09decce9d8ed22bdc7ae14e166e8ada1bedcb5857f36ce2c2d844ee1345eab8fdf85a8b7aa831ef4d68b8c"
     "6ed4820c09f4e7b69c4ca6984016c66e2979032cefa0310e2dd53749d1eed05189b2d11d05b2c476fd720c4f52759fd1c174"
     "28cb3c279892c0ae2094fcf0"},
    {5u, 64u,
     "a32b87981be722764adaa5877ea3cd16692942c88bafbc4e8e30c9d11180199615b263e5fd13d85fbd0ec62fc251b5be8cb2"
     "234cc3e4dad09ac0f804759c1b8137a5bd9cc56fc9aff348171e55807fef96125cbf77063903f4945230b9075d4873de48ba"
     "6026d41cecd5a18180b4cde8cf9b415ef7911e8fcf6d773957059bb77dd23d62d67cf4c8a87c8235dc48287e06864c10799f"
     "0cee121a4951666e713b57494801caa910197c341728093e659a0bf338207a8050be864d85c2c36c09a2ca1d286c4dc5a061"
     "ea39b240b7d184a5b35fcbc5298f51be78961c089738cdb25528f7e3b9e3d3836fa89bd1a5e3fc5a24cac60920efa0863dc8"
     "173698b63004"},
};

static const Row BAD[7] = {
    // RFC 8017 sec 9.1.2 step 4, the last octet.
    {0u, 32u,
     "c96ac96aabbd798be093a2e19c2b6f693fc5f124bfcb723343c9baf6ceb249f3ec118d687366b365525c0fc1d63bfa7b09fa"
     "ed261399470d944e3d9e1531cd512f6e15ed84f7375b7483dd24886d87fb50fadc4cc2be16efb186c0902142bf4452ddf7cb"
     "86ad2707dd29c8ed6b09ceb12f8d1ce37b975f674ba43b0930d7c7de63b83149c6d15e1a7758aa806cb0b8c1b27a43e01056"
     "6f1fb8161940a4882a1749f6e8947d72d2c5e2ed2b781601ba5eb98c98715baa6d71bbe3bddb39b9f0afd4a7dcfefe0acd0b"
     "c1dc1f1876ccea1c82a9b9e97e74e233fd7a2d8b31ccd738fefe815c266508d54b22e22074f8be1b47683d28133504cff88f"
     "5e2944d9e0de"},
    // step 10, the first octet of DB.
    {0u, 32u,
     "174fec0705a7991f8ac0270718f090418b5bcd1a6eba41564f993bbc6f7fe5cc8843b3e5d9fb5a156263ad1a155dd81bc37f"
     "4d87581d5008689839af9de8b25935b569d5bc2e980966bdcecc41d89bf8ac97755e07eef3524fdbe55c98db278722032419"
     "8dd09cf344ab8f249e246dec8b826c75995e41fd96bed473c93c8bc1ca92600a9581d86f4a8aa44479c69d5fee4e334e5b48"
     "f3ef850928f20ffdc44bd4d81af23759cfd550b7f8e5acb82ea95970e84b8d33ee464b70010294a0c72fd6fbaf706a709464"
     "087c52b3e4635dea09a6afef8a9a77538ef6d122e6f7da49852cdebff8f4fe7c63f09c4a896d39d3ee299eef371bed774e46"
     "5a1748aea999"},
    // step 10, the last zero of DB.
    {0u, 32u,
     "2f342bbeb3d9926277fa062d42aedab40d37646fe4fe8885cfd148c5cf7b8cebcccdfec84a6015aa29166352db7652ba8892"
     "521470103040eb47b2469e4c13c86ce0ff61e14aa39d1b6a2d4a3559d6e66bc8c64c3f66a2561c37578d73c37efca0eec922"
     "0fe047d9cd32531c7c411d2cb329f83d98221bfda4c2067f3760e9f6a90a64dba3427d25bd76eeb3d4719b0d67d5616252e0"
     "45e2cf0e181d13496060a71e2e360cba426a8d02c2c253b8703113f29c0c56ded9bd2194e9c8cbfd502831c6a5ae99f6c023"
     "b711ca00deaa7297f1d61eb55daf15d631bc44bb23a9dfcb49a6d6006f5a8f5a48ca7b428e8128697645c292fef6b5edb751"
     "84debf12cf01"},
    // step 10, the octet 0x01.
    {0u, 32u,
     "7d7a783a95fed237ef3c2359ec5dfe98ed1dd07193b2672d3ec08c8a435f0c0905c83408bbf85cac67119d628203e5d74de1"
     "ae4f457ec3316218ff8f672233f5248a5fd37b7da9f0d02a19337b8ccea89a6631790b7df7806928fc9cb2477bc186389c23"
     "6f51a0c78d894248d9f40570ecd6589659d99dec29c9f6eefd7e81c40208716c049278b370dd9128c4d84e3e67d9a3cc40e4"
     "585b0b236bca1d76b636a955892fe0c1154388f72b5cbfd3986b35eab9288daa2ae9da9faff591d0d54d33cc762f36a9dfe6"
     "e15ece314290d3acebc6fc126c1710cb29aa65b53012aac82060e55963ac5de51e630578ef089e10d010d954b448a1351360"
     "08d528e79013"},
    // step 14, H.
    {0u, 32u,
     "b8b80f4305bce6395c421e3d0dbf22a42fb3cb6e775e6de3611a671f9d28ed0c8cee4b5bc6d704a4d1acf102d412adfacce1"
     "26c4b01fc4770fab2f4d6ef32e866f277b764bbaf46d56c3862b27d0a8d3545fcecd3c2d774ba6bf1f2c01f5722c66f16348"
     "d34d12a639806b476f77e8576a029e873e784d9af28f7fd7959459159e3b678dab62bc0362366e233de67e3dc57a4d00343b"
     "438edaa2d245b0581867f1f7d0bfcd6e04eebece73c278348e073c6270df3cad5cd10ac2e64856800f72fd55f6e3f1e1dea5"
     "1fb88df01de402e6fd7e8fdd89d14e33de1f40047fb2149e0f5f170294e00ccf85a384c978622be3da88d8cb2620bc387074"
     "e1f7091cdc36"},
    // another number.
    {0u, 32u,
     "8cfaef598ae2beec96c69680da0a7e5ce07bc47f0dc31f1adc573c0336dda566a86f3f028bdc67c088342c775f0a42b8207a"
     "f3bfa7448a490c2751dc16d4f4a615dfb7ccf326c7aa245b35b4e9987d115d8708ceb18ad608eed1237dd30e4a2837999c52"
     "1165069c244521efe63f18eb40a2f36d71eef3b740f4167bb6ec9ed18ccca254e8e6012e14341df7679f07d9e5f58e4ad08a"
     "b3185588759193527906eef5e0dc238ca89de52d60086f5f1cd9fbb8d37ab7c32a99f95f137db4cda642edda5339aa4e685a"
     "a39c27e62bc89ca5ccb5838eb53ecd4b5a06c9f09f90d0e79e722c5b70e7e9f1a2719e8cb764697bb223fada5c1f36b28ed7"
     "e3c52c1a4f60"},
    // step 6, a bit in front of EM.
    {0u, 32u,
     "8e6eb756756856680d4c14a068b3f723b131940769135eab518e887bf6e3be72089de6036ae15c2b139240e4a282b72722dc"
     "baed4556e0776a787c12e995faca405acc0a3d636eb76795734e92a74055e54a40b54dfdd6f59be3188ad750f8187c102310"
     "25e91cdc31c3215bf8f75e7b188c12696b31bbb9ea5bc4a8cd87de2b662206523737d7aaf09508e59a5d7ea5f23a55a663a2"
     "6b66ac6120017eea8aa276cc827c4e0361c8059e623de7a84dc435989c830adf1feb68b7b75eea5f825a4f564fcf8170e186"
     "74e043e80800dbbece67a31f6b03c4c324b18d2490c2bd03096327f1758cad866713e763458ffe2d3645330ff558f4af9516"
     "3dc1ea3e407d"},
};

static uint8_t g_modulus[LEN + 1u];
static uint8_t g_exponent[LEN + 1u];
static uint8_t g_sig[LEN + 1u];

static RsaKey key_of(size_t at, embed_bool secret)
{
    RsaKey key = {.modulus = g_modulus, .exponent = g_exponent};
    key.modulus_len = from_hex(g_modulus, KEYS[at].modulus);
    key.exponent_len = from_hex(g_exponent, secret ? KEYS[at].secret : KEYS[at].public_exponent);
    TEST_ASSERT_EQUAL(KEYS[at].len, key.modulus_len);
    return key;
}

static RsaMessage message_of(size_t digest)
{
    const RsaMessage message = {.text = MESSAGE, .len = sizeof MESSAGE - 1u, .digest = digest};
    return message;
}

// The source of random octets: 0, 1, 2 and so on. It has none where g_dry is true.
static embed_bool g_dry;
static embed_bool count_up(uint8_t *out, size_t len)
{
    for (size_t at = 0u; at < len; at++)
    {
        out[at] = (uint8_t)at;
    }
    return (embed_bool)!g_dry;
}

// RFC 8017 sec 8.2.1 steps 1 to 3. RFC 8017 sec 8.2.2 steps 1 to 4. RFC 8017 sec 9.2 steps 1 to 6.
//
// RFC 8017 sec 5.2.1 steps 1 to 3. RFC 8017 sec 5.2.2 steps 1 to 3.
//
// RFC 8017 sec B.1: "Exception: When formatting the DigestInfoValue in EMSA-PKCS1-v1_5 (see Section 9.2), the
// parameters field associated with id-sha1, id-sha224, id-sha256, id-sha384, id-sha512, id-sha512/224, and
// id-sha512/256 shall have a value of type NULL."
//
// FIPS 186-5 sec 5.1: "Approved hash functions shall be used during the generation of key pairs and digital
// signatures."
//
// FIPS 186-5 sec 5.4: "either an approved hash function or XOF (extendable-output function) shall be used" and "(c) For
// RSASSA-PKCS-v1.5, only approved hash functions shall be used."
//
// RFC 8017 sec B.1: "512/224, and SHA-512/256 are RECOMMENDED." and "are RECOMMENDED for new applications".
//
// FIPS 186-5 sec 5.4 steps 1 to 2. FIPS 186-5 sec 5.4: "the DigestInfo data structure shall be accomplished by either"
// and "Only if the extracted DigestInfo has the appropriate form shall the signature verification process continue."
// and "the following two checks shall be performed".
//
// FIPS 186-5 sec 5.4: "The algorithm identifier extracted from DigestInfo shall be examined" and "The length of the
// digest value that is extracted from DigestInfo shall be determined and verified" and "Only upon successful
// verification of both the algorithm identifier and the length of the digest value shall the extracted digest value be
// used". An identifier or a length that is not the right one makes other octets.
void test_pkcs1_gives_the_signatures_of_openssl(void)
{
    for (size_t at = 0u; at < sizeof SIGNS / sizeof SIGNS[0]; at++)
    {
        const RsaMessage message = message_of(SIGNS[at].digest);
        uint8_t want[32];
        from_hex(want, SIGNS[at].sig);
        const RsaKey secret = key_of(SIGNS[at].key, EMBED_TRUE);
        TEST_ASSERT_TRUE(rsa.pkcs1_sign(WORK, &secret, &message, g_sig));
        sha256.begin(HASH);
        sha256.take(HASH, g_sig, secret.modulus_len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, sha256.finish(HASH), sizeof want);
        const RsaKey key = key_of(SIGNS[at].key, EMBED_FALSE);
        TEST_ASSERT_TRUE(rsa.pkcs1_verify(WORK, &key, &message, g_sig, key.modulus_len));
        TEST_ASSERT_FALSE(rsa.pss_verify(WORK, &key, &message, g_sig, key.modulus_len));
        g_sig[key.modulus_len - 1u] ^= 1u;
        TEST_ASSERT_FALSE(rsa.pkcs1_verify(WORK, &key, &message, g_sig, key.modulus_len));
        g_sig[key.modulus_len - 1u] ^= 1u;
        RsaMessage other = message;
        other.len--;
        TEST_ASSERT_FALSE(rsa.pkcs1_verify(WORK, &key, &other, g_sig, key.modulus_len));
        other = message_of((SIGNS[at].digest == 32u) ? 64u : 32u);
        TEST_ASSERT_FALSE(rsa.pkcs1_verify(WORK, &key, &other, g_sig, key.modulus_len));
    }
}

// RFC 8017 sec 8.1.1 steps 1 to 3. RFC 8017 sec 9.1.1 steps 1 to 13.
//
// FIPS 186-5 sec 5.4: "(f) Random numbers shall be generated using an approved random bit generator, as specified in SP
// 800-90A".
//
// FIPS 186-5 sec 5.1: "Approved hash functions shall be used during the generation of key pairs and digital
// signatures."
//
// FIPS 186-5 sec 5.4: "either an approved hash function or XOF (extendable-output function) shall be used" and "(c) For
// RSASSA-PKCS-v1.5, only approved hash functions shall be used."
//
// RFC 8017 sec B.1: "512/224, and SHA-512/256 are RECOMMENDED." and "are RECOMMENDED for new applications".
//
// FIPS 186-5 sec 5.4: "(g) For RSASSA-PSS, the length (in bytes) of the salt (sLen) shall satisfy". The salt has the
// octets of the digest.
//
// RFC 8017 sec 8: "RSASSA-PSS is REQUIRED in new applications."
void test_pss_gives_the_signatures_of_a_known_salt(void)
{
    for (size_t at = 0u; at < sizeof SALTED / sizeof SALTED[0]; at++)
    {
        const RsaMessage message = message_of(SALTED[at].digest);
        uint8_t want[32];
        from_hex(want, SALTED[at].sig);
        const RsaKey secret = key_of(SALTED[at].key, EMBED_TRUE);
        g_dry = EMBED_TRUE;
        TEST_ASSERT_FALSE(rsa.pss_sign(WORK, &secret, &message, count_up, g_sig));
        g_dry = EMBED_FALSE;
        TEST_ASSERT_TRUE(rsa.pss_sign(WORK, &secret, &message, count_up, g_sig));
        sha256.begin(HASH);
        sha256.take(HASH, g_sig, secret.modulus_len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, sha256.finish(HASH), sizeof want);
        const RsaKey key = key_of(SALTED[at].key, EMBED_FALSE);
        TEST_ASSERT_TRUE(rsa.pss_verify(WORK, &key, &message, g_sig, key.modulus_len));
    }
}

// RFC 8017 sec 8.1.2 steps 1 to 4. RFC 8017 sec 9.1.2 steps 1 to 14. RFC 8017 sec B.2.1 steps 1 to 4.
//
// FIPS 186-5 sec 5.4: "This inequality shall also be checked during the signature verification process".
//
// FIPS 186-5 sec 5.4.1 permits MGF1.
//
// RFC 8017 sec 8.1: "it is RECOMMENDED that the EMSA-PSS mask generation function be based on the same hash function."
//
// RFC 8017 sec 9.1: "it is RECOMMENDED that the hash function be the same as the one that is applied to the message".
//
// FIPS 186-5 sec 5.4: "nonzero byte (which should be 0x01) in the recovered DB".
void test_pss_takes_a_signature_and_refuses_each_fault(void)
{
    for (size_t at = 0u; at < sizeof GOOD / sizeof GOOD[0]; at++)
    {
        const RsaMessage message = message_of(GOOD[at].digest);
        const RsaKey key = key_of(GOOD[at].key, EMBED_FALSE);
        const size_t len = from_hex(g_sig, GOOD[at].sig);
        TEST_ASSERT_TRUE(rsa.pss_verify(WORK, &key, &message, g_sig, len));
        TEST_ASSERT_FALSE(rsa.pkcs1_verify(WORK, &key, &message, g_sig, len));
        RsaMessage other = message;
        other.len--;
        TEST_ASSERT_FALSE(rsa.pss_verify(WORK, &key, &other, g_sig, len));
    }
    for (size_t at = 0u; at < sizeof BAD / sizeof BAD[0]; at++)
    {
        const RsaMessage message = message_of(BAD[at].digest);
        const RsaKey key = key_of(BAD[at].key, EMBED_FALSE);
        const size_t len = from_hex(g_sig, BAD[at].sig);
        TEST_ASSERT_FALSE(rsa.pss_verify(WORK, &key, &message, g_sig, len));
    }
}

static void refused(const RsaKey *key, const RsaMessage *message, size_t sig_len)
{
    TEST_ASSERT_FALSE(rsa.pkcs1_verify(WORK, key, message, g_sig, sig_len));
    TEST_ASSERT_FALSE(rsa.pss_verify(WORK, key, message, g_sig, sig_len));
}

// RFC 8017 sec 8.1.2 step 1 and sec 5.2.2 step 1: the length of a signature, and a number that is not less than the
// modulus.
void test_a_signature_out_of_its_range_is_refused(void)
{
    const RsaMessage message = message_of(32u);
    const RsaKey key = key_of(0u, EMBED_FALSE);
    from_hex(g_sig, GOOD[0].sig);
    refused(&key, &message, 255u);
    refused(&key, &message, 257u);
    from_hex(g_sig, KEYS[0].modulus);
    refused(&key, &message, 256u);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_sig, .val = 0xFF, .bytes = sizeof g_sig);
    refused(&key, &message, 256u);
}

static void bad_key(const RsaKey *key)
{
    const RsaMessage message = message_of(32u);
    uint8_t out[LEN + 1u];
    refused(key, &message, key->modulus_len);
    TEST_ASSERT_FALSE(rsa.pkcs1_sign(WORK, key, &message, out));
    TEST_ASSERT_FALSE(rsa.pss_sign(WORK, key, &message, count_up, out));
}

// RFC 8017 sec 3.1: "In a valid RSA public key, the RSA modulus n is a product of u distinct odd primes".
//
// FIPS 186-5 sec 5.4: "(e) The exponent e shall be an odd, positive integer such that 2". FIPS 186-5 sec 5.1 has an
// even count of the bits of a modulus.
void test_a_right_signature_of_a_key_that_is_not_permitted_is_refused(void)
{
    const RsaMessage message = message_of(32u);
    // A permitted key first, so each refusal below is about the key.
    const RsaKey secret = key_of(0u, EMBED_TRUE);
    TEST_ASSERT_TRUE(rsa.pkcs1_sign(WORK, &secret, &message, g_sig));
    const RsaKey permitted = key_of(0u, EMBED_FALSE);
    TEST_ASSERT_TRUE(rsa.pkcs1_verify(WORK, &permitted, &message, g_sig, permitted.modulus_len));
    for (size_t at = 0u; at < sizeof REFUSED / sizeof REFUSED[0]; at++)
    {
        RsaKey key = {.modulus = g_modulus, .exponent = g_exponent};
        key.modulus_len = from_hex(g_modulus, REFUSED[at].modulus);
        key.exponent_len = from_hex(g_exponent, REFUSED[at].public_exponent);
        TEST_ASSERT_EQUAL(REFUSED[at].len, key.modulus_len);
        from_hex(g_sig, REFUSED[at].pkcs1);
        TEST_ASSERT_FALSE(rsa.pkcs1_verify(WORK, &key, &message, g_sig, key.modulus_len));
        from_hex(g_sig, REFUSED[at].pss);
        TEST_ASSERT_FALSE(rsa.pss_verify(WORK, &key, &message, g_sig, key.modulus_len));
    }
}

// FIPS 186-5 sec A.1.1 has a private exponent of more than 2^(bits / 2). The octet @p from has the bit of that limit.
void test_the_limits_of_a_private_exponent(void)
{
    const RsaMessage message = message_of(32u);
    static const size_t row[2] = {0u, 2u}; // 2048 bits and 2054 bits, so the limits are 2^1024 and 2^1027
    static const uint8_t bit[2] = {1u, 8u};
    uint8_t out[LEN];
    for (size_t at = 0u; at < 2u; at++)
    {
        const RsaKey key = key_of(row[at], EMBED_TRUE);
        const size_t from = key.modulus_len - 129u;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = g_exponent, .val = 0, .bytes = sizeof g_exponent);
        g_exponent[from] = bit[at];
        TEST_ASSERT_FALSE(rsa.pkcs1_sign(WORK, &key, &message, out)); // the limit is even
        g_exponent[key.modulus_len - 1u] = 1u;
        TEST_ASSERT_TRUE(rsa.pkcs1_sign(WORK, &key, &message, out));
        g_exponent[from] = (uint8_t)(bit[at] - 1u);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = g_exponent + from + 1u, .val = 0xFF, .bytes = 128u);
        TEST_ASSERT_FALSE(rsa.pkcs1_sign(WORK, &key, &message, out)); // the limit less 1
    }
}

void test_a_key_that_is_not_valid_is_refused(void)
{
    static const uint8_t one[1] = {1u};
    static const uint8_t two[1] = {2u};
    from_hex(g_sig, GOOD[0].sig);
    // A modulus out of its sizes.
    RsaKey key = key_of(0u, EMBED_FALSE);
    key.modulus_len = 255u;
    bad_key(&key);
    key.modulus_len = LEN + 1u;
    bad_key(&key);
    // A zero octet in front of a modulus of 2050 bits.
    key = key_of(1u, EMBED_FALSE);
    for (size_t at = key.modulus_len; at > 0u; at--)
    {
        g_modulus[at] = g_modulus[at - 1u];
    }
    g_modulus[0] = 0u;
    key.modulus_len++;
    bad_key(&key);
    // A modulus of 2042 bits, and an even one.
    key = key_of(0u, EMBED_FALSE);
    g_modulus[0] = 2u;
    bad_key(&key);
    key = key_of(0u, EMBED_FALSE);
    g_modulus[255] ^= 1u;
    bad_key(&key);
    // An exponent that has more octets than the modulus, that is 1, that is even, and that is the modulus.
    key = key_of(0u, EMBED_FALSE);
    key.exponent_len = 257u;
    bad_key(&key);
    key.exponent = one;
    key.exponent_len = 1u;
    bad_key(&key);
    key.exponent = two;
    bad_key(&key);
    key.exponent = g_modulus;
    key.exponent_len = 256u;
    bad_key(&key);
}

// RFC 8017 sec 9.1.2 step 1 has a limit of 2^61 - 1 octets for the message.
void test_a_message_with_no_hash_is_refused(void)
{
    const RsaKey key = key_of(0u, EMBED_FALSE);
    uint8_t out[LEN];
    from_hex(g_sig, GOOD[0].sig);
    RsaMessage message = message_of(20u);
    refused(&key, &message, 256u);
    TEST_ASSERT_FALSE(rsa.pkcs1_sign(WORK, &key, &message, out));
    TEST_ASSERT_FALSE(rsa.pss_sign(WORK, &key, &message, count_up, out));
    message = message_of(32u);
    // The high three bits of the length are zeros in each message that fits. A size of 32 bits has no such length.
    message.len = ((size_t)-1 >> (sizeof(size_t) > 4u ? 0u : 32u)) & (size_t)0xE000000000000000u;
    if (message.len != 0u)
    {
        refused(&key, &message, 256u);
        TEST_ASSERT_FALSE(rsa.pkcs1_sign(WORK, &key, &message, out));
    }
}

void test_the_wipe_leaves_zeros(void)
{
    const RsaMessage message = message_of(32u);
    const RsaKey key = key_of(0u, EMBED_TRUE);
    TEST_ASSERT_TRUE(rsa.pkcs1_sign(WORK, &key, &message, g_sig));
    rsa.wipe(WORK);
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK, IDEMIP_RSA_SIGN_BYTES);
}
