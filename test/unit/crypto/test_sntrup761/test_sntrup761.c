// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// sntrup761 of Streamlined NTRU Prime. The first vector and the digests come from the reference that OpenSSH has. SSH
// has no other definition of the octets.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/common.h"
#include "src/crypto/pqc/sntrup761.h"
#include "src/sha256.h"
#include "support/hex.h"

#include <unity.h>

// The working sets, on eight octets so their words are aligned.
static embed_u64 g_work[IDEMIP_SNTRUP761_WORK_BYTES / 8u];
static embed_u64 g_hash[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_work)
#define HASH ((embed_u8 *)(void *)g_hash)

static embed_u8 g_key[IDEMIP_SNTRUP761_PUBLIC_LEN];
static embed_u8 g_secret[IDEMIP_SNTRUP761_SECRET_LEN];
static embed_u8 g_cipher[IDEMIP_SNTRUP761_CIPHER_LEN];
static embed_u8 g_shared[IDEMIP_SNTRUP761_SHARED_LEN];
static embed_u8 g_again[IDEMIP_SNTRUP761_SHARED_LEN];

static const char VECTOR_SECRET[] =
    "45965152969695555969954564519694158659115251594551a55659580929656211a5495995944414945565465146594958544669015451"
    "525555515515a694a425411665295455559552965555a554515595455955951514a049515455159994544a54651956255541645192564918"
    "4155512525a911955555a695541566995469951059a55555425996541a55585a5a5526545655595445541558551191044424945952551601"
    "51555555462092195940651815625568944954561685010a4989a965504aa99a12101aa51a409594112055415689809115221962429591aa"
    "12a9968a812006290aa5551629690944556a049194129550a89a5159aa90a85915108161a801989598161421a5aaa0226055821018420508"
    "9920424614120959140488014429586892252102401005218491196102205a4909006aa81956154621610411a55856201000a15292924568"
    "aa1025496245668522941211a910808aa24849a08510002240a11940089829a58a69249129469a41a0a42815610098fdc35bd81de57da1e5"
    "9efaf25aa85106c60b198dbdd2d86dd2762ff4f78aed73af0d315dc45bd53e6e67f78e61a9b9ff011b28c4205573a09baa1d1f06768d8f02"
    "9c3d5f0fc30b2de320860aa51282b1d29f37825163d2f188f0d89c15ec90a1dba25323963ea3d919465b98ff96af64c467094f6e9d775923"
    "036332e07933d764418767c807710842aae77c7d5c2e7299b5479871b5b656d35312f6d206b23abfd0dfb809aa30ce4e319fccf5458c2e3e"
    "1323cf0a122f1262458645c47a9f8f5ea6981b8091d7695595c5f46b5a8c1ce4055ee48063d88958a0420ad1467f51433a6c3329f34c5f1b"
    "ff4badfd812c9159fcd90546294f2328b5cfcf6e04fbe12386971f4b5de3f5d061ae223b786fc0d78cfaf48fc40f5d08fb135fceed4ce505"
    "40b2df99c1dab1803f4f24ee539daf2587d7e1d94193b7ab0bf5fc0e3aaa0ae509050b59fc51d3182a82ade89ddbad9070f059745525b11e"
    "8de408172c33a011f7186b3a508e15dc70ed2d9f2c2befcaec454d9d2c1fc45cc38ebc0abed66757722131e93da4a5bbbc56c79e39dce468"
    "38e207bcd286be8c64b39ef181690c6773d9e0792722cfab417117383e4ee1b897ef13b28b305d71bb2d3b42caaf849d4c7c7bbc2a319bc5"
    "30aaffe14ced30094be80a2c4bc76467ca4d4a7d9277264e15ee5c6bd4c5443a69af1ee3139c1366ba861e1e4be8189dfe439c7a64983fd3"
    "24947bd2170a33732371092db9fe574e0078acc8761798ce523e18bab329dce3ced844f8529345ef4eb5f281023981777c9fa74da8ba7dee"
    "08fbcecb84ffcfea2c1168262ddec4dd1081d67aec895087e80a6416cccf8c73799d45f298bbaf95e0ff0ae5f191909f70d44884e712db97"
    "a4a2147b62e120697ef740869256f7f4f188bbfe086673ae752d499f6fd1d66a7f4b0263667f6ccfb587986716b904fdf1ec7f24c1d3c554"
    "d1578f9e6b3b67f9b7ea4992933da33ddd41c4f456184a53651791aeb3a8a77a98c3217e7cde85a29fb9dcdfa977bc8a5b526920066b329a"
    "cadc6d4151709b6ff08d11f90cde2d448359966df454fbab4579bfb610798a10dfdaed7fcbaf93688670acd6da4524166c375ec1f33cacaa"
    "bc6690232f9393c505f12b30705d3b0e14a22a715c35af5e3bab19cff1c0c83fe453f65532162a1ea99a9f5b3e6a7c77472034601d7e1b24"
    "65de5655f5d1ccd53e48dee90ae5bf7026c1f698a9aafe22c08174d1f41242d30752decb43a4d383550d40e91755899f9fcb88c300d1b4ce"
    "420ff82ba8fe61ace05e42f9438e22f6d938df778494959125c369745e62fe3b330fdbddf7024ca7ada7fb153d704595fe5e329f44d77d06"
    "414a06f51e1b9671be270a3a581c62e6e2db3c321ab1de6304b77186d90c8c2871685f227273a141dc977e4952c588653fb9f1069e02f314"
    "9b3dd7ced0afb6194262f72ac585281024c8ec3515ecc46335d6f73e31ba05e001c4e52638a309001edf270736a5635d643599073696b5e8"
    "124b5708e8380e9b53904749314b018355018c8424c8f36ce1ccc44274ff911adb86f511675fc909f2e111a37b0edfbbfe319766b6eb0de7"
    "5d0f4bad7219be416999721675b15c1b35491c1b16ea2bd409122e039b83b7f0b67aa5d3ee498b66316110daba5ac80fae79511beaf0c50a"
    "0134d8fa1d2de50f33770e4a805e340a70be551c2af7debf6c8c139b726004f3c6480a64c886dc46567a8942ec0174cb8a19faa58c41f79b"
    "d340ce0b95941882dd40b6344c414503f6ed0ef417e20af11fdffbbb12117bb198f1e5faa689f2901f9d1c14f125ce59b51976f9fbc716e0"
    "9ab7978c09f87e4839482f04c184719a576411fc36a0fa826f56b9baeaebaae76b32260dbce06a9b186b738eddeccd374c6a0d5c453ee6bd"
    "eb6a5f62888e15b307cbc5641791806f4c67248bcef3e73c8c1c7e";
static const char VECTOR_CIPHER[] =
    "5a56ab4979bade85397eaa6b580f2cc9ed192656140cc2fd2c33a41f08876680f215e7bdcdaeade97010d34ac3939426f3e3eeb2f98f2c38"
    "05300f537063a772dbee4e98d81dfa868974654e5c47861f6e72d918068110aab27e8787291f69f28eb5e12c2a368da1763eda270f079566"
    "da9acbcefa66283536e2cec19036758033b8b0320026dc08c69227b89d2f7581b2f13af5b8595657c8e19ea6a32c6f8e340863f4cd9f97c5"
    "0539499e54901372a5ab1279d19c7ff9948661b78ca13b1341389ca11132579663fdf2bbbb8ad5682c3cce30ceeda09a0f74b5d4527e2138"
    "b6d95f6f97daeccd3884e99e641d19b0f11bc66eae60caecb98874cd24dff9d9ed378618bdd48a29c6fc4d3bbd48d2e3d8c712d887f5e77e"
    "8dbea8e022abd8811a718b6c5c2f8792b656073d204bb21cba8a9dc1906458f6abcbb4adb081b7f32bb14bda4ee43dae4ebc6e7b08bcc9f6"
    "4839e1600e6ad91e73d8a6729a2748c24d1f512d05cd0af3a19532ca16bea515da150097afdb9817c6cbcd103b476703134de00122e7b4e5"
    "02efe1b51270177ab3b6f4a3de64c0994582142a21c855914d1965b6d9c77678d5a3c370d59a284a8b77151825e5d64f7944960ff389e147"
    "8ae46bb924594efe76777df7b56d80f7f2333064b1ee806a030f39d560b62751cfe819db1c1d99c717191dc30d4b9500d175a984f628a0a5"
    "6e2cc9a730c62e7d961b0bfc4899db9ad4f344733bae7d2fb0c0facfadef8c1aaea5f84d6e79e1a61df54e37ee02c695885278f367e84420"
    "d01db758a94d639747b5e7ad87a403edd0b54e3b983ef06bcc494956c231ee51fea35033c6054789874fc62a5bec796cede0f3eede691d35"
    "7e90b03edd21724faf8dad91a1d8466e0fce91973498f78718574ac5571300a684d400ad45ab41202b35f49f493dc8bf0444a83c56ec63bd"
    "3084bdebc56a96697d283084f73bdfed68bbef6dcc933f9fc1e9b45db13ad58b70bc96923668ff301ee7d43f46036058344192be17146865"
    "b291580adca4b2ff64c42d6698c4086907657d42864f32f9f035c680f2675f0eb4bd20d4f0d97e6fa057eee195bf3c614a39873e2720bbff"
    "e5002f889821a7d9122162d7be1e5fcd0c07c9e34cd2b79b55f47e2f47cfdf348c46afb7d9f295298ce14eac3d7bae40c188b02ab6536b6a"
    "163fa5b82e47420241f72109e47ec646112a1fc6d82f6202db86f8f33898e80f50e609084c004219390255db883ed90bd5646f6dc5df0627"
    "3bc87890a6a7e95770c0ee9213c9499d258c6164293bc2cb487776bf34d6c6bfd4fb2010a4381d103a1e925089523c685eb8c4d9eef52499"
    "f0db6ef56b471db1f11ba0b74c7023b28ef39f7b6e68eb1c16de3c4be5fc811cee6cb4685e4fc9679aac5caa52899b2c7601f32a960f09f3"
    "a0ba33d945498239ee480d865215aa00e6f563c27455910ea93b7ca36b528a";
static const char VECTOR_SHARED[] = "285d79c660db8928613826dac9d2eb1ebb6fea88854ef12716b43701472f1ba1";

// The state of the source, the count of the draws that are left, and the count of the first draws that give a
// polynomial with zeros alone.
static embed_u32 g_state;
static embed_u32 g_left;
static embed_u32 g_zeros;

void setUp(void)
{
    g_state = 0xA5A5F00Du;
    g_left = 0xFFFFFFFFu;
    g_zeros = 0u;
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

static void fill(embed_u8 *out, embed_word len)
{
    for (embed_word at = 0u; at < len; at++)
    {
        g_state = (g_state * 1103515245u) + 12345u;
        out[at] = (embed_u8)(g_state >> 16);
    }
}

static embed_bool draw(embed_u8 *out, embed_word len)
{
    if (g_left == 0u)
    {
        return EMBED_FALSE;
    }
    g_left--;
    fill(out, len);
    if (g_zeros > 0u)
    {
        g_zeros--;
        for (embed_word at = 0u; at < len; at++)
        {
            // A word of 0x20000000 gives the coefficient 0.
            out[at] = (embed_u8)(((at & 3u) == 3u) ? 0x20u : 0u);
        }
    }
    return EMBED_TRUE;
}

static void set_octets(void *at, embed_u8 value, embed_word len)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = at, .val = value, .bytes = len);
}

static embed_bool all(const embed_u8 *at, embed_u8 value, embed_word len)
{
    embed_u8 differs = 0u;
    for (embed_word index = 0u; index < len; index++)
    {
        differs |= (embed_u8)(at[index] ^ value);
    }
    return (embed_bool)(differs == 0u);
}

static embed_bool encaps(void)
{
    return sntrup761.encaps(WORK, draw, g_key, EMBED_SIZEOF(g_key), g_cipher, g_shared);
}

static embed_bool decaps(void)
{
    return sntrup761.decaps(WORK, g_secret, EMBED_SIZEOF(g_secret), g_cipher, EMBED_SIZEOF(g_cipher), g_again);
}

void test_the_vector_of_openssh(void)
{
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(g_secret), from_hex(g_secret, VECTOR_SECRET));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(g_cipher), from_hex(g_cipher, VECTOR_CIPHER));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(g_shared), from_hex(g_shared, VECTOR_SHARED));
    TEST_ASSERT_TRUE(decaps());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_shared, g_again, EMBED_SIZEOF(g_shared));
}

// Each digest has a key pair, a ciphertext and the shared secrets of the two sides. Then come the shared secrets of a
// ciphertext with random octets, and of a private key with random polynomials. Each third ciphertext is for a key with
// random octets, which encode numbers above the modulus too.
static const char *const DIGESTS[] = {
    "b3e08dc31238e6fa1f67e2cd9b6aaae9890cc5ea6e8d98b9e4c23928ae561601",
    "24632c0016d357051ea737f0aca550f03ce6234962695169e9b3576ed35b5b89",
    "86e0ee6c70517dcba773ae1f1ec1662aab8e142f8cf622c835f063ab452348ef",
    "44cecfe99a51b3e80b844b245f800e421daf29c4862ae364ef1016d3961f882c",
    "2dd80889659dea5f7faeb0d924117b1fc834092f3a4a423b830e3e23ab7a1848",
    "a0192d832b8b93c8c0ba9bc571dc4c1a972c2d24987827c49cc9c0fa21f309b0",
    "412fe5287e7dbd155bd3baa6b25b38b661c0a1273f9ff568c3f88c40598cc00a",
    "7c0dde924449a7142e6e0ce801075d6763bf588c27110d6bce332a2abbe54509",
    "2dcb19a3ed2626f97f915cfa3c16edc63e14678289d4606c6ca7133ec8cbfbfa",
    "799f9c36b688841f2d783e1d16b2d55dd43a7fa1acf3633e3c83cce0b3705361",
    "b9374e5fadfe8772b233714cc53462e24766ebcee99a1f3e1f9c4eb320322b8a",
    "7978a7f5b671c419a24a3c8bb47e6954f8842fadd71719da5b9635f670954b8c",
};

void test_the_octets_of_the_reference(void)
{
    for (embed_u32 row = 0u; row < (EMBED_SIZEOF(DIGESTS) / EMBED_SIZEOF(DIGESTS[0])); row++)
    {
        embed_u8 digest[IDEMIP_SHA256_LEN];
        g_state = 0xA5A5F00Du + (row * 7919u);
        sha256.begin(HASH);
        TEST_ASSERT_TRUE(sntrup761.generate(WORK, draw, g_key, g_secret));
        sha256.take(HASH, g_key, EMBED_SIZEOF(g_key));
        sha256.take(HASH, g_secret, EMBED_SIZEOF(g_secret));
        if ((row % 3u) == 2u)
        {
            fill(g_key, EMBED_SIZEOF(g_key));
        }
        TEST_ASSERT_TRUE(encaps());
        sha256.take(HASH, g_cipher, EMBED_SIZEOF(g_cipher));
        sha256.take(HASH, g_shared, EMBED_SIZEOF(g_shared));
        TEST_ASSERT_TRUE(decaps());
        TEST_ASSERT_EQUAL((row % 3u) != 2u, span.eq(g_shared, g_again, EMBED_SIZEOF(g_shared)));
        sha256.take(HASH, g_again, EMBED_SIZEOF(g_again));
        fill(g_cipher, EMBED_SIZEOF(g_cipher));
        TEST_ASSERT_TRUE(decaps());
        sha256.take(HASH, g_again, EMBED_SIZEOF(g_again));
        fill(g_secret, IDEMIP_SNTRUP761_SECRET_AT_PUBLIC);
        TEST_ASSERT_TRUE(decaps());
        sha256.take(HASH, g_again, EMBED_SIZEOF(g_again));
        from_hex(digest, DIGESTS[row]);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(digest, sha256.finish(HASH), EMBED_SIZEOF(digest));
    }
}

void test_the_key_in_the_private_key(void)
{
    TEST_ASSERT_TRUE(sntrup761.generate(WORK, draw, g_key, g_secret));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_key, g_secret + IDEMIP_SNTRUP761_SECRET_AT_PUBLIC, EMBED_SIZEOF(g_key));
}

// A change of each part of the ciphertext gives a different secret, and it is the same one each time.
void test_a_changed_ciphertext(void)
{
    static const embed_word PLACES[] = {0u, 500u, 1006u, 1007u, IDEMIP_SNTRUP761_CIPHER_LEN - 1u};
    TEST_ASSERT_TRUE(sntrup761.generate(WORK, draw, g_key, g_secret));
    TEST_ASSERT_TRUE(encaps());
    for (embed_word row = 0u; row < (EMBED_SIZEOF(PLACES) / EMBED_SIZEOF(PLACES[0])); row++)
    {
        embed_u8 first[IDEMIP_SNTRUP761_SHARED_LEN];
        g_cipher[PLACES[row]] ^= 1u;
        TEST_ASSERT_TRUE(decaps());
        TEST_ASSERT_FALSE(span.eq(g_shared, g_again, EMBED_SIZEOF(g_shared)));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = first, .src = g_again, .bytes = EMBED_SIZEOF(first));
        TEST_ASSERT_TRUE(decaps());
        TEST_ASSERT_EQUAL_HEX8_ARRAY(first, g_again, EMBED_SIZEOF(first));
        g_cipher[PLACES[row]] ^= 1u;
    }
    TEST_ASSERT_TRUE(decaps());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_shared, g_again, EMBED_SIZEOF(g_shared));
}

// The polynomial with zeros alone has no inverse, so the next one takes its place.
void test_a_polynomial_with_no_inverse(void)
{
    g_zeros = 15u;
    TEST_ASSERT_TRUE(sntrup761.generate(WORK, draw, g_key, g_secret));
    TEST_ASSERT_EQUAL_UINT32(0u, g_zeros);
    TEST_ASSERT_TRUE(encaps());
    TEST_ASSERT_TRUE(decaps());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_shared, g_again, EMBED_SIZEOF(g_shared));
    g_zeros = 16u;
    set_octets(g_key, 0xA5u, EMBED_SIZEOF(g_key));
    set_octets(g_secret, 0xA5u, EMBED_SIZEOF(g_secret));
    TEST_ASSERT_FALSE(sntrup761.generate(WORK, draw, g_key, g_secret));
    TEST_ASSERT_TRUE(all(g_key, 0xA5u, EMBED_SIZEOF(g_key)));
    TEST_ASSERT_TRUE(all(g_secret, 0xA5u, EMBED_SIZEOF(g_secret)));
}

void test_a_source_with_no_octets(void)
{
    set_octets(g_key, 0xA5u, EMBED_SIZEOF(g_key));
    set_octets(g_secret, 0xA5u, EMBED_SIZEOF(g_secret));
    set_octets(g_cipher, 0xA5u, EMBED_SIZEOF(g_cipher));
    set_octets(g_shared, 0xA5u, EMBED_SIZEOF(g_shared));
    for (embed_u32 draws = 0u; draws < 3u; draws++)
    {
        g_left = draws;
        TEST_ASSERT_FALSE(sntrup761.generate(WORK, draw, g_key, g_secret));
    }
    g_left = 0u;
    TEST_ASSERT_FALSE(encaps());
    TEST_ASSERT_TRUE(all(g_key, 0xA5u, EMBED_SIZEOF(g_key)));
    TEST_ASSERT_TRUE(all(g_secret, 0xA5u, EMBED_SIZEOF(g_secret)));
    TEST_ASSERT_TRUE(all(g_cipher, 0xA5u, EMBED_SIZEOF(g_cipher)));
    TEST_ASSERT_TRUE(all(g_shared, 0xA5u, EMBED_SIZEOF(g_shared)));
}

void test_a_wrong_length(void)
{
    set_octets(g_shared, 0xA5u, EMBED_SIZEOF(g_shared));
    for (embed_word change = 0u; change < 3u; change += 2u)
    {
        TEST_ASSERT_FALSE(sntrup761.encaps(WORK, draw, g_key, EMBED_SIZEOF(g_key) - 1u + change, g_cipher, g_shared));
        TEST_ASSERT_FALSE(sntrup761.decaps(WORK, g_secret, EMBED_SIZEOF(g_secret) - 1u + change, g_cipher,
                                           EMBED_SIZEOF(g_cipher), g_shared));
        TEST_ASSERT_FALSE(sntrup761.decaps(WORK, g_secret, EMBED_SIZEOF(g_secret), g_cipher,
                                           EMBED_SIZEOF(g_cipher) - 1u + change, g_shared));
    }
    TEST_ASSERT_TRUE(all(g_shared, 0xA5u, EMBED_SIZEOF(g_shared)));
}
