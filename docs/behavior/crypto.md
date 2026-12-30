# What `crypto` does

The cases of `test/` make this page, and `tools/dev_env/behavior.py --write` writes it.

## `test_aes`

| Behavior | More | Rule |
| --- | --- | --- |
| The examples of fips 197. | FIPS 197 sec 5.1 Algorithm 1 steps 1 to 14 with the steps of sec 5.1.1, sec 5.1.2, sec 5.1.3 and sec 5.1.4. FIPS 197 sec 5.2 Algorithm 2 steps 1 to 18, the key expansion, for 128 bits and for 256 bits. The values come out only where each step is right, with the state of sec 3.4 and the arithmetic of sec 4. FIPS 197 sec B has the first value. | FIPS197-5.1-ALG-1-STEP-1 FIPS197-5.1-ALG-1-STEP-2 FIPS197-5.1-ALG-1-STEP-3 FIPS197-5.1-ALG-1-STEP-4 FIPS197-5.1-ALG-1-STEP-5 FIPS197-5.1-ALG-1-STEP-6 FIPS197-5.1-ALG-1-STEP-7 FIPS197-5.1-ALG-1-STEP-8 FIPS197-5.1-ALG-1-STEP-9 FIPS197-5.1-ALG-1-STEP-10 FIPS197-5.1-ALG-1-STEP-11 FIPS197-5.1-ALG-1-STEP-12 FIPS197-5.1-ALG-1-STEP-13 FIPS197-5.1-ALG-1-STEP-14 FIPS197-5.2-ALG-2-STEP-1 FIPS197-5.2-ALG-2-STEP-2 FIPS197-5.2-ALG-2-STEP-3 FIPS197-5.2-ALG-2-STEP-4 FIPS197-5.2-ALG-2-STEP-5 FIPS197-5.2-ALG-2-STEP-6 FIPS197-5.2-ALG-2-STEP-7 FIPS197-5.2-ALG-2-STEP-8 FIPS197-5.2-ALG-2-STEP-9 FIPS197-5.2-ALG-2-STEP-10 FIPS197-5.2-ALG-2-STEP-11 FIPS197-5.2-ALG-2-STEP-12 FIPS197-5.2-ALG-2-STEP-13 FIPS197-5.2-ALG-2-STEP-14 FIPS197-5.2-ALG-2-STEP-15 FIPS197-5.2-ALG-2-STEP-16 FIPS197-5.2-ALG-2-STEP-17 FIPS197-5.2-ALG-2-STEP-18 FIPS197-6.1-SHALL-1 FIPS197-B-DEF-1 FIPS197-C-DEF-1 |
| The blocks do not change each other. | The cipher on planes gives the output of the standard. SP 800-38A sec F.1.1 and sec F.1.5. One pass does two blocks, so each count of blocks up to four gives the first ones. | FIPS197-6.4-SHOULD-1 FIPS197-6.4-DEF-1 FIPS197-A.3-DEF-1 SP800-38A-F.1.1-DEF-1 SP800-38A-F.1.5-DEF-1 |
| A key of another length is refused. | A key of another length is a refusal, and the key before it stays. |  |
| A short key stays in its short working set. | A key of AES-128 stays inside IDEMIP_AES128_WORK_BYTES. |  |

## `test_aes_ccm`

| Behavior | More | Rule |
| --- | --- | --- |
| The operands of the examples. | SP 800-38C sec 6.1 steps 1 to 8 and SP 800-38C sec 6.2 steps 2 to 10. The vectors also prove the formatting of They are | SP800-38C-5.1-SHALL-1 SP800-38C-5.1-SHALL-6 SP800-38C-5.3-SHALL-3 SP800-38C-5.4-SHALL-1 SP800-38C-5.4-SHALL-2 SP800-38C-5.4-SHALL-3 SP800-38C-5.4-STEP-1 SP800-38C-5.4-STEP-2 SP800-38C-5.4-STEP-3 SP800-38C-6.1-STEP-1 SP800-38C-6.1-STEP-2 SP800-38C-6.1-STEP-3 SP800-38C-6.1-STEP-4 SP800-38C-6.1-STEP-5 SP800-38C-6.1-STEP-6 SP800-38C-6.1-STEP-7 SP800-38C-6.1-STEP-8 SP800-38C-6.2-STEP-2 SP800-38C-6.2-STEP-3 SP800-38C-6.2-STEP-4 SP800-38C-6.2-STEP-5 SP800-38C-6.2-STEP-6 SP800-38C-6.2-STEP-7 SP800-38C-6.2-STEP-8 SP800-38C-6.2-STEP-9 SP800-38C-6.2-STEP-10 SP800-38C-A.2.1-SHALL-1 SP800-38C-A.2.3-DEF-1 SP800-38C-A.3-SHALL-1 SP800-38C-A.3-SHALL-2 SP800-38C-B.2-SHALL-1 SP800-38C-B.2-SHOULD-1 SP800-38C-B.2-SHOULD-4 |
| Long associated data. | SP 800-38C sec A.2.2: from 65280 octets, the length of the associated data goes in six octets and not in two. | RFC5116-4-MUST-6 RFC5116-4-SHOULD-2 SP800-38C-A.2.2-DEF-1 |
| Each length gives the values of openssl. |  | RFC5116-4-MUST-3 RFC5116-4-MUST-5 |
| A record that is not right does not open. | Each bit of the tag, and a bit of the nonce, the associated data and the ciphertext. The output has zeros. | RFC5116-2.1-MUST-9 SP800-38C-6.2-SHALL-1 SP800-38C-6.2-SHALL-2 |
| The length in front of the associated data. | SP 800-38C sec A.2.2: the length of the associated data goes in two octets, in six or in ten. | RFC5116-2.1-SHOULD-3 RFC5116-4-MUST-4 RFC5116-4-SHOULD-1 RFC5116-4-MUST-6 RFC5116-4-SHOULD-2 RFC5116-4-MUST-7 RFC5116-4-SHOULD-3 SP800-38C-A.2.2-DEF-1 |
| A key has a last call. | The count is in the first eight octets of the working set, and a new key starts it again. | SP800-38C-5.1-SHALL-5 |
| A tag alone does not open. | SP 800-38C sec 6.2 step 1: a ciphertext that is a tag alone does not open, and its tag is the right one here. RFC 5116 sec 4: "Each AEAD algorithm MUST accept any plaintext with a length between zero and P_MAX octets", so it does seal. | RFC5116-4-MUST-3 SP800-38C-6.2-STEP-1 |
| A record that ccm does not have. | The nonce has 7 to 13 octets, and the length of the text goes in the octets that it leaves. | RFC5116-2.1-MUST-7 RFC5116-2.1-MUST-8 SP800-38C-6-SHALL-1 SP800-38C-A.1-SHALL-1 SP800-38C-A.1-SHALL-2 |
| A key of another length is a refusal. | A key of another length is a refusal. | RFC5116-2.1-MUST-3 RFC5116-4-MUST-1 RFC5116-4-MUST-2 |

## `test_aes_ctr`

| Behavior | More | Rule |
| --- | --- | --- |
| The vectors of sp 800 38a. | The call leaves the next block at the counter. SP 800-38A sec 6.5, with the vectors of SP 800-38A sec F.5.1, SP 800-38A sec F.5.2, SP 800-38A sec F.5.5 and SP 800-38A sec F.5.6. | SP800-38A-B.2-SHOULD-1 SP800-38A-F.5.1-DEF-1 SP800-38A-F.5.2-DEF-1 SP800-38A-F.5.5-DEF-1 SP800-38A-F.5.6-DEF-1 |
| A counter turns in its own octets. | SP 800-38A sec B.1 and SP 800-38D sec 6.2. The counter turns to zero in its own octets, and the octets in front of it stay. | SP800-38A-B.1-DEF-1 SP800-38D-6.2-DEF-1 |
| A text with too many blocks is a refusal. | A counter of one octet has 255 blocks at most. | SP800-38A-6.5-MUST-1 SP800-38A-B.2-MUST-3 |
| The block and the refusal. | The one block of the encrypt entry is the cipher (FIPS 197 appendix B). A key of another length is a refusal. |  |

## `test_aes_engine`

| Behavior | More | Rule |
| --- | --- | --- |
| The cipher is that of the engine. | FIPS 197 appendix C.1 and appendix C.3, by the engine. |  |
| The cmac takes its blocks from the engine. | RFC 4493 sec 4, example 3: 40 octets. The MAC has three blocks of the message and the zero block of the subkeys. |  |
| The counter mode gives the engine runs of blocks. | SP 800-38A sec F.5.1: four blocks of the counter mode are one call. A text of 40 blocks and 5 octets has three calls: two runs of 16 blocks, and one of 9. Its octets are those of the same text in parts of one block. | SP800-38A-F.5.1-DEF-1 |

## `test_aes_gcm`

| Behavior | More | Rule |
| --- | --- | --- |
| The cases of the specification. | SP 800-38D sec 7.1 steps 1 to 7 and SP 800-38D sec 7.2 steps 1 to 8. The vectors also prove the parts: SP 800-38D sec 6.2, SP 800-38D sec 6.3 steps 1 to 4, SP 800-38D sec 6.4 steps 1 to 4 and | SP800-38D-5.1-SHALL-1 SP800-38D-5.1-SHALL-2 SP800-38D-5.1-SHALL-3 SP800-38D-5.2.1-SHALL-3 SP800-38D-5.2.1-SHALL-4 SP800-38D-6.2-DEF-1 SP800-38D-6.3-STEP-1 SP800-38D-6.3-STEP-2 SP800-38D-6.3-STEP-3 SP800-38D-6.3-STEP-4 SP800-38D-6.4-STEP-1 SP800-38D-6.4-STEP-2 SP800-38D-6.4-STEP-3 SP800-38D-6.4-STEP-4 SP800-38D-6.5-STEP-1 SP800-38D-6.5-STEP-2 SP800-38D-6.5-STEP-3 SP800-38D-6.5-STEP-4 SP800-38D-6.5-STEP-5 SP800-38D-6.5-STEP-6 SP800-38D-6.5-STEP-7 SP800-38D-6.5-STEP-8 SP800-38D-6.5-STEP-9 SP800-38D-7.1-STEP-1 SP800-38D-7.1-STEP-2 SP800-38D-7.1-STEP-3 SP800-38D-7.1-STEP-4 SP800-38D-7.1-STEP-5 SP800-38D-7.1-STEP-6 SP800-38D-7.1-STEP-7 SP800-38D-7.2-STEP-1 SP800-38D-7.2-STEP-2 SP800-38D-7.2-STEP-3 SP800-38D-7.2-STEP-4 SP800-38D-7.2-STEP-5 SP800-38D-7.2-STEP-6 SP800-38D-7.2-STEP-7 SP800-38D-7.2-STEP-8 |
| Each length gives the values of openssl. |  | RFC5116-4-MUST-3 RFC5116-4-MUST-5 |
| A record that is not right does not open. | Each bit of the tag, and a bit of the nonce, the associated data and the ciphertext. The output stays as it was. | RFC5116-2.1-MUST-9 SP800-38D-5.2.2-SHALL-1 |
| A record that gcm does not have. | SP 800-38D sec 7.2 step 1 is the refusal, and | RFC5116-2.1-SHOULD-3 RFC5116-2.1-MUST-7 RFC5116-2.1-MUST-8 RFC5116-4-MUST-4 RFC5116-4-SHOULD-1 RFC5116-4-MUST-6 RFC5116-4-SHOULD-2 RFC5116-4-MUST-7 RFC5116-4-SHOULD-3 SP800-38D-5.2.1-SHALL-1 SP800-38D-5.2.1-SHALL-2 SP800-38D-5.2.1-SHOULD-2 SP800-38D-7-SHALL-1 SP800-38D-7.2-STEP-1 |
| A key of another length is a refusal. | A key of another length is a refusal. | RFC5116-2.1-MUST-3 RFC5116-4-MUST-1 RFC5116-4-MUST-2 |
| A record in parts opens. | SP 800-38D sec 7.2 steps 1 to 8 for a record in parts. Each length of a text and each size of a part gives the text of the record that is sealed in one call. | SP800-38D-7.2-STEP-1 SP800-38D-7.2-STEP-2 SP800-38D-7.2-STEP-3 SP800-38D-7.2-STEP-4 SP800-38D-7.2-STEP-5 SP800-38D-7.2-STEP-6 SP800-38D-7.2-STEP-7 SP800-38D-7.2-STEP-8 |
| A record in parts that is not right. | SP 800-38D sec 7.2 step 8: each bit of the tag, and a bit of the associated data and of each octet, gives a refusal. No octet of the text comes out behind it. | SP800-38D-7.2-STEP-8 |
| The order of a record in parts. | SP 800-38D sec 7.2 step 8 gives the text behind a right tag only. Thus each call out of its order is a refusal, and the record is over behind it. A record of 40 octets has its right tag here. | SP800-38D-7.2-STEP-8 |
| A part that has no place. | Octets behind a block that is not whole have no place in the record, and neither has a text past the longest one. SP 800-38D sec 7.2 step 1 is the refusal of a nonce that GCM does not have. No tag is right behind a refusal. | SP800-38D-7.2-STEP-1 |

## `test_chacha20`

| Behavior | More | Rule |
| --- | --- | --- |
| The vectors of rfc 8439. | RFC 8439 sec 2.3.2, the block function, and sec 2.4.2, the cipher. RFC 8439 sec 2.1 and sec 2.2 have the quarter round. |  |
| Each length gives the values of openssl. | Each length up to 200 octets, with the counter at the length. No call writes past its octets. |  |
| The end of each counter. | A counter of 32 bits has no block behind 2^32 - 1, and one of 64 bits goes on. |  |
| A nonce of another length is a refusal. |  |  |

## `test_chacha20_poly1305_ssh`

| Behavior | More | Rule |
| --- | --- | --- |
| Each length gives the values of openssl. | Packets with 0 to 150 octets behind the length field. Each one opens again, in place and to another address. The key of the tag is the block 0 of the key stream. | RFC8439-4-MUST-1 |
| A packet that is not right does not open. | Each bit of a packet, its sequence number and each half of the key. The output stays as it was. | RFC8439-4-MUST-2 RFC8439-4-MUST-3 RFC8439-4-MUST-4 |
| A packet in parts opens. | Each length of a packet and each size of a part gives the text of the packet that is sealed in one call. |  |
| A packet in parts that is not right. | Each bit of a packet gives a refusal, its length field and its tag among them, and no octet of the text comes out. | RFC8439-4-MUST-3 |
| The order of a packet in parts. | The text comes behind a right tag only. Thus each call out of its order is a refusal, and the packet is over behind it. |  |
| A part that has no place. | A part behind a shorter one has no place in the packet, and neither has a text that a length field of 32 bits does not count. No tag is right behind a refusal. |  |

## `test_chacha20_rng`

| Behavior | More | Rule |
| --- | --- | --- |
| Each length gives the values of openssl. | Calls of 0 to 199 octets, all of them from one key of the platform. |  |
| The old key is not there. | No octet of the output and none of the old key is in the working set behind a call. |  |
| The octets from one key. | A new key comes at IDEMIP_RNG_RESEED_BYTES octets, for a call that gets there and for one behind it. |  |
| A spent key with no next one. | A key that gave its octets is spent. Where the platform then has nothing, the old key gives no more. |  |
| A platform with no octets. | A platform that gives nothing stops the generator, and what it left there is no key. |  |

## `test_constant_time`

| Behavior | More | Rule |
| --- | --- | --- |
| The time of aes cmac shows no secret. | The vectors are those of RFC 4493 sec 4 for 40 and 64 octets, so both subkeys have a case. | FIPS197-6.4-SHOULD-1 FIPS197-6.4-DEF-1 |
| The time of aes ctr shows no secret. | SP 800-38A sec F.5.1 and sec F.5.5, the first two blocks of the counter mode with the key of each length. | SP800-38A-F.5.1-DEF-1 SP800-38A-F.5.5-DEF-1 |
| The time of aes gcm shows no secret. | The vector of the GCM specification for a key of 256 bits with 60 octets of text and 20 of associated data. |  |
| The time of aes gcm in parts shows no secret. | The same vector, opened in parts. SP 800-38D sec 7.2 steps 1 to 8. | SP800-38D-7.2-STEP-1 SP800-38D-7.2-STEP-2 SP800-38D-7.2-STEP-3 SP800-38D-7.2-STEP-4 SP800-38D-7.2-STEP-5 SP800-38D-7.2-STEP-6 SP800-38D-7.2-STEP-7 SP800-38D-7.2-STEP-8 |
| The time of aes ccm shows no secret. | SP 800-38C sec C.3, with the tag of 128 bits. | SP800-38C-C.3-DEF-1 |
| The time of chacha20 shows no secret. | RFC 8439 sec A.1 test vector 1, the first block of the key stream for a key of zeros. |  |
| The time of poly1305 shows no secret. | RFC 8439 sec 2.5.2. |  |
| The time of an openssh packet shows no secret. | A packet of OpenSSH, with its length field. The open gives the text of the seal, and only the verdict and the length come out. |  |
| The time of hkdf shows no secret. | RFC 5869 sec A.1. |  |
| The time of the counter kdf shows no secret. | SP 800-108 sec 4.1. The first block is the HMAC of the counter 1 and the fixed input data. |  |
| The time of the drbg shows no secret. | The noise is a secret from the source on. The two health tests and the generator give the octets that public noise gives. | SP800-90A-7.1-SHALL-1 |
| The time of the chacha20 generator shows no secret. | The key of the platform is a secret, and the octets of the first and of the second call come from it. |  |
| The time of x25519 shows no secret. | RFC 7748 sec 5.2, the first vector, and sec 6.1, the public key of Alice. The number of the other side is public. |  |
| The time of an ed25519 signature shows no secret. | RFC 8032 sec 7.1 TEST 2. The seed and the message are secrets. | FIPS186-5-7.1-MUST-1 |
| The time of dh group14 shows no secret. | RFC 4253 sec 8. The secret number gives the same numbers with the mark and with no mark. |  |
| The time of ecdh p256 shows no secret. | The key pair comes from the noise, and the common number of the key pair with its own point is the other result. |  |
| The time of an ecdsa signature shows no secret. | RFC 6979 sec A.2.5, SHA-256 and the message "sample". | RFC6979-4-SHOULD-1 |
| The time of an rsa signature shows no secret. | The first key of test_rsa. The private exponent, the message and the salt are secrets, and the modulus is public. |  |
| The time of ml kem shows no secret. | FIPS 203: a key pair, a secret for it, and the two results of the decapsulation. The public key in the private key is no secret. The time does not show which ciphertext was not good. |  |
| The time of sntrup761 shows no secret. | A key pair, a secret for it, and the two results of the decapsulation. The public key in the private key is no secret. |  |
| The time of an ml dsa signature shows no secret. | FIPS 204: a key pair, its check and a signature, for the two sizes of a secret coefficient. The time shows the count of the attempts, and the signature has the last one alone. |  |
| The time of an slh dsa signature shows no secret. | FIPS 205: a key pair, its check and a signature, for the two families of hashes. The digest and the roots are public, because a verification makes them from the signature. |  |
| The time of hmac md5 shows no secret. | RFC 2202 sec 2, test case 2 of HMAC-MD5. |  |
| The time of hmac sha1 shows no secret. | RFC 2202 sec 3, test case 2 of HMAC-SHA-1. |  |
| The time of hmac sha2 shows no secret. | The cases of RFC 4231, which include a key longer than the block of each hash. |  |
| The time of the sponge shows no secret. | SHA3-256 of "abc", from the example values of NIST, and the first 32 octets of SHAKE128 of the same message. |  |
| The time of md4 shows no secret. |  |  |
| The time of a compare shows no secret. | TCP-AO and TCP Fast Open compare a MAC with span.eq. The time does not show which octet differs, and only the verdict comes out. The lengths put a part of the MAC in whole words and a part behind them. |  |

## `test_crypto_kat`

| Behavior | More | Rule |
| --- | --- | --- |
| Hmac sha256. |  |  |
| Hmac sha512. |  |  |
| Aes128gcm. | ---- AEAD_AES_128_GCM ----------------------------------------------------- A valid row: seal must give the ciphertext and the tag again, and open must recover the plaintext. Open must then refuse a flipped tag octet. An invalid row carries the pair that a peer sends. Thus the case gives it to open as it came. A seal of its plaintext gives the correct tag, and the row does not test that. |  |
| Aes128gcm counter carry. | NIST SP 800-38D sec 6.5: GCTR steps the low 32 bits of the counter block once per 16-octet block. None of the table rows reach 256 blocks. Thus the low octet never rolls 0xff -> 0x00 into the one above it. 4200 octets is 263 blocks, which forces that carry inside a single seal. |  |
| X25519. | ---- X25519 --------------------------------------------------------------- RFC 7748 sec 6.1: the all-zero value is the outcome of a point of small order, and the call refuses it. Each other row has its one right answer. That includes the non-canonical u-coordinates that Wycheproof marks. |  |
| Ed25519 verify. | ---- Ed25519 -------------------------------------------------------------- A caller tests the length before the call, which reads 64 octets, and so does this case. A row with a signature of another length is one to refuse. |  |
| Ed25519 sign. | Signing is deterministic (RFC 8032 sec 5.1.6). Thus the derived public key and the signature are both fixed functions of the seed and the message - the SSH host-key signing path. |  |
| Hkdf extract. | ---- HKDF-SHA256 (RFC 5869 Appendix A) ------------------------------------ Extract: PRK = HMAC-SHA256(salt, IKM). |  |
| Hkdf expand. | Expand: OKM = T(1) \| T(2) \| ..., T(i) = HMAC(PRK, T(i-1) \| info \| i). Appendix A.2 asks for 82 octets, three SHA-256 blocks. Of the published vectors, only it runs the T(i) chain. |  |
| Hkdf expand length bound. | RFC 5869 sec 2.3 caps L at 255*HashLen: the block counter is one octet and has no encoding past that. Thus a larger request must produce no key material and not blocks that repeat. |  |
| Chacha20 block. | ---- ChaCha20 (RFC 8439 sec 2.4.2) and Poly1305 (sec 2.5.2) --------------- |  |
| Poly1305. |  |  |
| Vector tables are populated. | The tables are the point of this suite. With an empty table, each case above passes and asserts nothing. Thus this case tests the row counts. |  |

## `test_dh_group14`

| Behavior | More | Rule |
| --- | --- | --- |
| The public number and the shared secret. | RFC 4253 sec 8 has the two numbers of an exchange. |  |
| A public number out of its range is refused. |  | RFC8268-4-MUST-2 RFC8268-4-MUST-3 RFC8268-4-MUST-4 |
| A secret number out of its range is refused. | RFC 4253 sec 8 has 1 &lt; x &lt; q. |  |
| A secret number with few bits is refused. |  | RFC3526-1-MUST-1 |

## `test_ecdh_p256`

| Behavior | More | Rule |
| --- | --- | --- |
| The vector of rfc 5903. |  | RFC5903-7-MUST-1 |
| Twenty exchanges give the secrets of openssl. |  |  |
| A key or a secret out of its range is refused. |  |  |
| A new key comes from the random octets. | FIPS 186-5 sec A.2.2 steps 1c to 6c. FIPS 186-5 sec A.4.2 steps 1b to 6b. The random number x gives the secret x + 1. It is good from 0 to n - 2. FIPS 186-5 sec 6.2.1 has the key pair. FIPS 186-5 sec A.2.2 step 1. FIPS 186-5 sec A.2.2 steps 1b to 2b. They are zeros here. | FIPS186-5-3.1-SHALL-3 FIPS186-5-6.2.1-DEF-1 FIPS186-5-A.2-SHALL-3 FIPS186-5-A.2.1-SHOULD-1 FIPS186-5-A.2.2-SHOULD-1 FIPS186-5-A.2.2-STEP-1 FIPS186-5-A.2.2-STEP-1b FIPS186-5-A.2.2-STEP-2b FIPS186-5-A.2.2-STEP-1c FIPS186-5-A.2.2-STEP-2c FIPS186-5-A.2.2-STEP-3c FIPS186-5-A.2.2-STEP-4c FIPS186-5-A.2.2-STEP-5c FIPS186-5-A.2.2-STEP-6c FIPS186-5-A.4.2-STEP-1 FIPS186-5-A.4.2-STEP-2 FIPS186-5-A.4.2-STEP-1b FIPS186-5-A.4.2-STEP-2b FIPS186-5-A.4.2-STEP-3b FIPS186-5-A.4.2-STEP-4b FIPS186-5-A.4.2-STEP-5b FIPS186-5-A.4.2-STEP-6b |

## `test_ecdsa_p256`

| Behavior | More | Rule |
| --- | --- | --- |
| The published signatures. | FIPS 186-5 sec 6.4.1 steps 1b to 12b. FIPS 186-5 sec A.3.3 steps 1b to 5b. FIPS 186-5 sec A.2.2 steps 5c to 6c. The first two rows are those of RFC 6979 sec A.2.5. The key of the third one has a first candidate that is not less than n, and OpenSSL gives the same signature. FIPS 186-5 sec B.2.4 steps 1 to 2. FIPS 186-5 sec B.2.4 step 1b. SHA-256 and the curve have the same strength, as "should be the same" and "ordinarily should not be used" ask. FIPS 186-5 sec 6.3.2 has the function of the message and of the private key. SHA-256 and the curve have the same strength. FIPS 186-5 sec A.3.3 steps 1 to 3 have the inputs. FIPS 186-5 sec 6.4.1 steps 1 to 3 have the inputs. | FIPS186-5-3-SHALL-3 FIPS186-5-3.2-SHALL-1 FIPS186-5-3.2-SHALL-2 FIPS186-5-3.2-SHALL-3 FIPS186-5-3.2-SHALL-4 FIPS186-5-3.3-SHALL-3 FIPS186-5-6.1.1-SHALL-1 FIPS186-5-6.3-SHALL-1 FIPS186-5-6.3-SHALL-2 FIPS186-5-6.3.2-DEF-1 FIPS186-5-6.4-SHALL-1 FIPS186-5-6.4-SHALL-3 FIPS186-5-6.4-SHOULD-1 FIPS186-5-6.4-SHOULD-2 FIPS186-5-6.4-STEP-1 FIPS186-5-6.4-STEP-2 FIPS186-5-6.4-STEP-3 FIPS186-5-6.4-STEP-4 FIPS186-5-6.4-STEP-5 FIPS186-5-6.4.1-SHALL-1 FIPS186-5-6.4.1-SHALL-2 FIPS186-5-6.4.1-SHOULD-1 FIPS186-5-6.4.1-STEP-1 FIPS186-5-6.4.1-STEP-2 FIPS186-5-6.4.1-STEP-3 FIPS186-5-6.4.1-STEP-1b FIPS186-5-6.4.1-STEP-2b FIPS186-5-6.4.1-STEP-3b FIPS186-5-6.4.1-STEP-4b FIPS186-5-6.4.1-STEP-5b FIPS186-5-6.4.1-STEP-6b FIPS186-5-6.4.1-STEP-7b FIPS186-5-6.4.1-STEP-8b FIPS186-5-6.4.1-STEP-9b FIPS186-5-6.4.1-STEP-10b FIPS186-5-6.4.1-STEP-11b FIPS186-5-6.4.1-STEP-12b FIPS186-5-6.4.2-STEP-1 FIPS186-5-7.7-STEP-1 FIPS186-5-7.8.2-STEP-1 FIPS186-5-A.2.2-STEP-5c FIPS186-5-A.2.2-STEP-6c FIPS186-5-A.3-SHALL-1 FIPS186-5-A.3-SHALL-2 FIPS186-5-A.3.3-SHALL-1 FIPS186-5-A.3.3-STEP-1 FIPS186-5-A.3.3-STEP-2 FIPS186-5-A.3.3-STEP-3 FIPS186-5-A.3.3-STEP-1b FIPS186-5-A.3.3-STEP-2b FIPS186-5-A.3.3-STEP-3b FIPS186-5-A.3.3-STEP-4b FIPS186-5-A.3.3-STEP-5b FIPS186-5-B.2.4-STEP-1 FIPS186-5-B.2.4-STEP-2 FIPS186-5-B.2.4-STEP-1b FIPS186-5-B.2.4-STEP-1c FIPS186-5-B.2.4-STEP-2c FIPS186-5-B.2.4-STEP-3c FIPS186-5-B.2.4-STEP-4c FIPS186-5-B.2.4-STEP-5c FIPS186-5-B.2.4-STEP-6c |
| Forty keys give the signatures of openssl. | FIPS 186-5 sec 6.4.2 steps 1 to 3 have the inputs. | FIPS186-5-3-SHALL-4 FIPS186-5-3.3-SHALL-5 FIPS186-5-3.3-SHALL-6 FIPS186-5-6.4-SHALL-2 FIPS186-5-6.4.2-STEP-1 FIPS186-5-6.4.2-STEP-2 FIPS186-5-6.4.2-STEP-3 FIPS186-5-6.4.2-STEP-1b FIPS186-5-6.4.2-STEP-2b FIPS186-5-6.4.2-STEP-3b FIPS186-5-6.4.2-STEP-4b FIPS186-5-6.4.2-STEP-5b FIPS186-5-6.4.2-STEP-6b FIPS186-5-6.4.2-STEP-7b FIPS186-5-6.4.2-STEP-8b FIPS186-5-6.4.2-STEP-9b |
| A signature and a key out of their range are refused. | FIPS 186-5 sec 6.4.2 step 1b. FIPS 186-5 sec 6.4.2 steps 1 to 3 have the inputs. | FIPS186-5-3-SHALL-4 FIPS186-5-3.3-SHALL-5 FIPS186-5-3.3-SHALL-6 FIPS186-5-6.4-SHALL-2 FIPS186-5-6.4.2-SHOULD-1 FIPS186-5-6.4.2-STEP-1 FIPS186-5-6.4.2-STEP-2 FIPS186-5-6.4.2-STEP-3 FIPS186-5-6.4.2-STEP-1b FIPS186-5-6.4.2-STEP-6b |
| A private key out of its range is refused. | FIPS 186-5 sec 6.4.1 has a private key in the interval from 1 to n - 1. |  |
| A call with a good secret. | FIPS 186-5 sec 6.4.1 steps 1 to 3 have the inputs. | FIPS186-5-3-SHALL-3 FIPS186-5-3.2-SHALL-4 FIPS186-5-6.3-SHALL-2 FIPS186-5-6.4-SHALL-1 FIPS186-5-6.4-STEP-1 FIPS186-5-6.4-STEP-2 FIPS186-5-6.4-STEP-3 FIPS186-5-6.4-STEP-4 FIPS186-5-6.4-STEP-5 FIPS186-5-6.4.1-SHALL-2 FIPS186-5-6.4.1-SHOULD-1 FIPS186-5-6.4.1-STEP-1 FIPS186-5-6.4.1-STEP-2 FIPS186-5-6.4.1-STEP-3 FIPS186-5-6.4.1-STEP-11b |
| A new key comes from the random octets. | FIPS 186-5 sec A.2.2 steps 1c to 6c. FIPS 186-5 sec A.4.2 steps 1b to 6b. The random number x gives the secret x + 1. It is good from 0 to n - 2. FIPS 186-5 sec 6.2.1 has the key pair. FIPS 186-5 sec A.2.2 step 1. FIPS 186-5 sec A.2.2 steps 1b to 2b. They are zeros here. | FIPS186-5-3.1-SHALL-3 FIPS186-5-6.2.1-DEF-1 FIPS186-5-A.2-SHALL-3 FIPS186-5-A.2.1-SHOULD-1 FIPS186-5-A.2.2-SHOULD-1 FIPS186-5-A.2.2-STEP-1 FIPS186-5-A.2.2-STEP-1b FIPS186-5-A.2.2-STEP-2b FIPS186-5-A.2.2-STEP-1c FIPS186-5-A.2.2-STEP-2c FIPS186-5-A.2.2-STEP-3c FIPS186-5-A.2.2-STEP-4c FIPS186-5-A.2.2-STEP-5c FIPS186-5-A.2.2-STEP-6c FIPS186-5-A.4.2-STEP-1 FIPS186-5-A.4.2-STEP-2 FIPS186-5-A.4.2-STEP-1b FIPS186-5-A.4.2-STEP-2b FIPS186-5-A.4.2-STEP-3b FIPS186-5-A.4.2-STEP-4b FIPS186-5-A.4.2-STEP-5b FIPS186-5-A.4.2-STEP-6b |

## `test_ed25519`

| Behavior | More | Rule |
| --- | --- | --- |
| The vectors of rfc 8032. | RFC 8032 sec 5.1.5, sec 5.1.6 and sec 5.1.7, with the vectors of sec 7.1. The vectors have no context. FIPS 186-5 sec A.2.3 steps 2b to 5b. FIPS 186-5 sec 7.6 steps 1b to 6b. FIPS 186-5 sec 7.2 has the octets of a point, and FIPS 186-5 sec A.2.3 step 1. FIPS 186-5 sec A.2.3 step 3. FIPS 186-5 sec 7.6 steps 1 to 3. | RFC8032-5.1-MUST-1 FIPS186-5-7.1-SHALL-1 FIPS186-5-7.1-SHALL-2 FIPS186-5-7.2-DEF-1 FIPS186-5-7.4-DEF-1 FIPS186-5-7.6-STEP-1 FIPS186-5-7.6-STEP-2 FIPS186-5-7.6-STEP-3 FIPS186-5-7.6-STEP-1b FIPS186-5-7.6-STEP-2b FIPS186-5-7.6-STEP-3b FIPS186-5-7.6-STEP-4b FIPS186-5-7.6-STEP-5b FIPS186-5-7.6-STEP-6b FIPS186-5-7.7-STEP-1 FIPS186-5-7.7-STEP-2 FIPS186-5-7.7-STEP-3 FIPS186-5-7.7-STEP-1b FIPS186-5-7.7-STEP-2b FIPS186-5-7.7-STEP-3b FIPS186-5-A.2-SHALL-5 FIPS186-5-A.2.3-STEP-1 FIPS186-5-A.2.3-STEP-3 FIPS186-5-A.2.3-STEP-2b FIPS186-5-A.2.3-STEP-3b FIPS186-5-A.2.3-STEP-4b FIPS186-5-A.2.3-STEP-5b |
| The values of openssl. |  |  |
| A signature that is not right. | RFC 8032 sec 5.1.7 step 1. Each bit of the signature and of the public key. |  |
| A number s that is not in its range. | RFC 8032 sec 5.1.7 step 1: the number S is less than L. The number S + L gives the same point, so the entry must look at the range. |  |
| A public key that is no point. | FIPS 186-5 sec 7.3 steps 1 to 3. RFC 8032 sec 5.1.3 steps 1, 3 and 4. The signature is one that a public key of 0 gives for each message: R is the neutral point and S is 0. | FIPS186-5-7.3-STEP-1 FIPS186-5-7.3-STEP-2 FIPS186-5-7.3-STEP-3 |

## `test_entropy_source`

| Behavior | More | Rule |
| --- | --- | --- |
| The cutoffs. | SP 800-90B sec 4.4.2, the cutoff for each min-entropy of a sample. SP 800-90B sec 4.3 step 3. | SP800-90B-4.2-MUST-2 SP800-90B-4.3-SHALL-8 SP800-90B-4.3-STEP-3 SP800-90B-4.4-SHALL-1 |
| The startup test comes first. | SP 800-90B sec 4.3 item 4: the first call tests 1024 samples, and no caller gets them. SP 800-90C sec 2.6 steps 5 and 7; SP 800-90C sec 3.1 step 5. | SP800-90B-4.2-SHALL-1 SP800-90B-4.2-MUST-1 SP800-90B-4.3-SHALL-9 SP800-90B-4.3-SHALL-10 SP800-90B-4.3-SHALL-11 SP800-90B-4.3-STEP-4 SP800-90B-4.3-STEP-5 SP800-90C-2.6-STEP-5 SP800-90C-2.6-STEP-7 SP800-90C-3.1-SHALL-16 SP800-90C-3.1-STEP-5 |
| A call out of its range takes no sample. |  |  |
| A stuck source stops. | SP 800-90B sec 4.4.1: a source that repeats one value fails at the cutoff. SP 800-90B sec 4.3 item 2 and item 5: it gives nothing until the test on demand passes. SP 800-90B sec 4.1 steps 1, 2 and 3; SP 800-90C sec 3.1 step 4. | SP800-90B-4.1-STEP-1 SP800-90B-4.1-STEP-2 SP800-90B-4.1-STEP-3 SP800-90B-4.2-SHALL-2 SP800-90B-4.3-SHALL-4 SP800-90B-4.3-SHALL-7 SP800-90B-4.3-SHALL-12 SP800-90B-4.3-SHALL-14 SP800-90B-4.3-SHALL-15 SP800-90B-4.3-STEP-2 SP800-90B-4.3-STEP-7 SP800-90C-3.1-SHALL-5 SP800-90C-3.1-SHOULD-1 SP800-90C-3.1-SHALL-7 SP800-90C-3.1-STEP-4 |
| The exact cutoff of the repetitions. | SP 800-90B sec 4.4.1 steps 1, 2, 3, 4 and 5. | SP800-90B-4.4.1-STEP-1 SP800-90B-4.4.1-STEP-2 SP800-90B-4.4.1-STEP-3 SP800-90B-4.4.1-STEP-4 SP800-90B-4.4.1-STEP-5 |
| A source with too many zeros stops. | SP 800-90B sec 4.4.2: three zeros in four samples pass the first test, and stop the source in its first window. SP 800-90B sec 4.3 steps 1 and 6; SP 800-90B sec 4.4.2 steps 1, 2, 3 and 4. | SP800-90B-4.3-SHALL-1 SP800-90B-4.3-SHALL-2 SP800-90B-4.3-SHALL-13 SP800-90B-4.3-STEP-1 SP800-90B-4.3-STEP-6 SP800-90B-4.4.2-SHALL-1 SP800-90B-4.4.2-STEP-1 SP800-90B-4.4.2-STEP-2 SP800-90B-4.4.2-STEP-3 SP800-90B-4.4.2-STEP-4 |
| A source with no samples. | A noise source that gives nothing is no failure of a test, so the source tries again. SP 800-90C sec 2.6 step 10. | SP800-90C-2.6-STEP-10 |

## `test_fe25519`

| Behavior | More | Rule |
| --- | --- | --- |
| Each pair gives the values of plain integers. |  |  |
| A number that is not less than p. | The numbers p to 2^255 - 1 have the rest modulo p as their element, and the bit 255 is no part of a number. |  |
| The swap and the take. | The two functions have one path, and their argument is a mask. | RFC7748-5-SHOULD-1 |

## `test_hkdf`

| Behavior | More | Rule |
| --- | --- | --- |
| The cases of rfc 5869. | RFC 5869 sec 2.2 and sec 2.3, with the vectors of sec A.1 to sec A.3. |  |
| Each hash gives the values of the second program. |  |  |
| What hkdf refuses. | RFC 5869 sec 2.3 has 255 blocks at most, and RFC 8446 sec 7.1 has labels and contexts of 255 octets at most. A hash that the module does not have is a refusal too. |  |

## `test_hmac_drbg`

| Behavior | More | Rule |
| --- | --- | --- |
| Each length gives the values of the second program. | SP 800-90A sec 10.1.2.2 to sec 10.1.2.5, with inputs of many lengths, with and without the additional input. SP 800-90A sec 9.1 steps 5, 9e, 11e and 12e; SP 800-90A sec 7.4 steps 1, 3 and 2; SP 800-90A sec 10.1.2.3 steps 1, 2, 3, 4, 1b, 1c, 2c, 3c, 4c, 5c and 6c; SP 800-90A sec 10.1 step 2; SP 800-90A sec 10.1.2.2 steps 1, 2, 3, 1b, 2b, 1c, 2c, 3c, 4c, 5c and 6c; SP 800-90A sec 7.3; SP 800-90A sec 8.3 step 1; SP 800-90A sec 10.1.2.1 step 1; SP 800-90A sec 8.6.2; SP 800-90A sec 9.2 steps 1, 3, 2b, 3d and 6d; SP 800-90A sec 10.1.2.4 steps 1, 2, 3, 1b, 1c, 2c, 3c and 4c; SP 800-90A sec 9.3 steps 1, 3, 4 and 5; SP 800-90A sec 9.3.1 steps 2, 5, 1b, 2c, 8d, 10d and 11d; SP 800-90A sec 10.1.2.5 steps 2, 3, 1b, 2b, 3b, 2c, 3c, 4c, 5c, 6c, 7c and 8c. SP 800-90C sec 2.8.1 steps 1 and 2; SP 800-90C sec 2.8.1.1; SP 800-90C sec 2.8.1.3; SP 800-90C sec 2.7 steps 2 and 3; SP 800-90C sec 2.8.1.2; SP 800-90C sec 5.3 step 1. | SP800-90A-7.3-DEF-1 SP800-90A-7.4-STEP-1 SP800-90A-7.4-STEP-2 SP800-90A-7.4-STEP-3 SP800-90A-8.3-STEP-1 SP800-90A-8.6.2-DEF-1 SP800-90A-8.6.8-SHALL-3 SP800-90A-9-SHALL-1 SP800-90A-9.1-SHALL-2 SP800-90A-9.1-STEP-5 SP800-90A-9.1-STEP-9e SP800-90A-9.1-STEP-11e SP800-90A-9.1-STEP-12e SP800-90A-9.2-SHALL-1 SP800-90A-9.2-STEP-1 SP800-90A-9.2-STEP-3 SP800-90A-9.2-STEP-2b SP800-90A-9.2-STEP-3d SP800-90A-9.2-STEP-6d SP800-90A-9.3-STEP-1 SP800-90A-9.3-STEP-3 SP800-90A-9.3-STEP-4 SP800-90A-9.3-STEP-5 SP800-90A-9.3.1-SHALL-1 SP800-90A-9.3.1-STEP-2 SP800-90A-9.3.1-STEP-5 SP800-90A-9.3.1-STEP-1b SP800-90A-9.3.1-STEP-2c SP800-90A-9.3.1-STEP-8d SP800-90A-9.3.1-STEP-10d SP800-90A-9.3.1-STEP-11d SP800-90A-10.1-STEP-2 SP800-90A-10.1.1.2-SHALL-1 SP800-90A-10.1.1.3-SHALL-1 SP800-90A-10.1.1.4-SHALL-1 SP800-90A-10.1.2-SHALL-1 SP800-90A-10.1.2.1-STEP-1 SP800-90A-10.1.2.2-SHALL-1 SP800-90A-10.1.2.2-STEP-1 SP800-90A-10.1.2.2-STEP-2 SP800-90A-10.1.2.2-STEP-3 SP800-90A-10.1.2.2-STEP-1b SP800-90A-10.1.2.2-STEP-2b SP800-90A-10.1.2.2-STEP-1c SP800-90A-10.1.2.2-STEP-2c SP800-90A-10.1.2.2-STEP-3c SP800-90A-10.1.2.2-STEP-4c SP800-90A-10.1.2.2-STEP-5c SP800-90A-10.1.2.2-STEP-6c SP800-90A-10.1.2.3-SHALL-1 SP800-90A-10.1.2.3-STEP-1 SP800-90A-10.1.2.3-STEP-2 SP800-90A-10.1.2.3-STEP-3 SP800-90A-10.1.2.3-STEP-4 SP800-90A-10.1.2.3-STEP-1b SP800-90A-10.1.2.3-STEP-1c SP800-90A-10.1.2.3-STEP-2c SP800-90A-10.1.2.3-STEP-3c SP800-90A-10.1.2.3-STEP-4c SP800-90A-10.1.2.3-STEP-5c SP800-90A-10.1.2.3-STEP-6c SP800-90A-10.1.2.4-SHALL-1 SP800-90A-10.1.2.4-STEP-1 SP800-90A-10.1.2.4-STEP-2 SP800-90A-10.1.2.4-STEP-3 SP800-90A-10.1.2.4-STEP-1b SP800-90A-10.1.2.4-STEP-1c SP800-90A-10.1.2.4-STEP-2c SP800-90A-10.1.2.4-STEP-3c SP800-90A-10.1.2.4-STEP-4c SP800-90A-10.1.2.5-SHALL-1 SP800-90A-10.1.2.5-STEP-2 SP800-90A-10.1.2.5-STEP-3 SP800-90A-10.1.2.5-STEP-1b SP800-90A-10.1.2.5-STEP-2b SP800-90A-10.1.2.5-STEP-3b SP800-90A-10.1.2.5-STEP-2c SP800-90A-10.1.2.5-STEP-3c SP800-90A-10.1.2.5-STEP-4c SP800-90A-10.1.2.5-STEP-5c SP800-90A-10.1.2.5-STEP-6c SP800-90A-10.1.2.5-STEP-7c SP800-90A-10.1.2.5-STEP-8c SP800-90A-10.2.1.4-SHALL-1 SP800-90A-10.2.1.5-SHALL-1 SP800-90A-10.2.1.5-SHALL-2 SP800-90A-11.2-SHALL-2 SP800-90A-11.2-SHALL-3 SP800-90C-2.7-STEP-2 SP800-90C-2.7-STEP-3 SP800-90C-2.8.1-STEP-1 SP800-90C-2.8.1-STEP-2 SP800-90C-2.8.1.1-DEF-1 SP800-90C-2.8.1.2-DEF-1 SP800-90C-2.8.1.3-DEF-1 SP800-90C-5.3-SHALL-1 SP800-90C-5.3-STEP-1 |
| The draws take their seeds. | SP 800-90C sec 5.2 and sec 5.3 item 6: the first seed has 384 bits, and one of 256 bits comes behind 2^17 bits of output. SP 800-90A sec 8.6.5; SP 800-90A sec 8.6.7 step 1; SP 800-90A sec 9.1 steps 3, 4, 6e and 8e; SP 800-90A sec 9.2 steps 2 and 4d; SP 800-90A sec 9.3 step 2; SP 800-90A sec 9.3.1 steps 7d and 9d; SP 800-90C sec 2.8.1.4; SP 800-90C sec 2.8.2; SP 800-90C sec 3.1 step 3; SP 800-90C sec 5.2.3 step 2b; SP 800-90C sec 5.3 steps 3, 4, 5 and 8; SP 800-90C sec 5.1 step 1. | SP800-90A-7-SHALL-1 SP800-90A-7.1-SHALL-2 SP800-90A-8.2-SHALL-1 SP800-90A-8.6-SHALL-2 SP800-90A-8.6.3-SHALL-1 SP800-90A-8.6.5-DEF-1 SP800-90A-8.6.7-SHALL-1 SP800-90A-8.6.7-SHALL-2 SP800-90A-8.6.7-SHALL-4 SP800-90A-8.6.7-STEP-1 SP800-90A-8.6.9-SHALL-1 SP800-90A-8.6.9-SHALL-2 SP800-90A-8.8-MUST-1 SP800-90A-9-SHALL-2 SP800-90A-9.1-SHALL-4 SP800-90A-9.1-STEP-3 SP800-90A-9.1-STEP-4 SP800-90A-9.1-STEP-6e SP800-90A-9.1-STEP-8e SP800-90A-9.2-SHALL-3 SP800-90A-9.2-SHALL-4 SP800-90A-9.2-STEP-2 SP800-90A-9.2-STEP-4d SP800-90A-9.3-STEP-2 SP800-90A-9.3.1-STEP-7d SP800-90A-9.3.1-STEP-9d SP800-90A-9.3.2-DEF-1 SP800-90A-11.1-SHALL-1 SP800-90A-11.1-SHALL-2 SP800-90A-11.3.1-SHALL-4 SP800-90A-C.4-SHALL-3 SP800-90C-2.4.2-MUST-1 SP800-90C-2.8.1.4-DEF-1 SP800-90C-2.8.2-DEF-1 SP800-90C-3.1-SHALL-4 SP800-90C-3.1-STEP-3 SP800-90C-5.1-STEP-1 SP800-90C-5.2.1-SHALL-3 SP800-90C-5.2.2-SHALL-1 SP800-90C-5.2.2-SHALL-2 SP800-90C-5.2.3-SHALL-2 SP800-90C-5.2.3-SHALL-5 SP800-90C-5.2.3-STEP-2b SP800-90C-5.3-SHALL-3 SP800-90C-5.3-SHALL-5 SP800-90C-5.3-SHALL-6 SP800-90C-5.3-SHALL-9 SP800-90C-5.3-SHALL-10 SP800-90C-5.3-STEP-3 SP800-90C-5.3-STEP-4 SP800-90C-5.3-STEP-5 SP800-90C-5.3-STEP-8 SP800-90C-6.3-SHALL-8 SP800-90C-8.2-SHALL-1 SP800-90C-8.2-SHALL-2 |
| The number of requests from one seed. | SP 800-90A sec 10.1.2.5 step 1: a generator with too many requests needs a new seed. The draw takes it, and the generate entry has a refusal. SP 800-90A sec 9.3.1 step 1d; SP 800-90A sec 10.1.2.5 step 1c. | SP800-90A-8.1-SHALL-1 SP800-90A-8.6-SHALL-1 SP800-90A-9.1-SHALL-1 SP800-90A-9.3.1-STEP-1d SP800-90A-10.1.2.5-STEP-1 SP800-90A-10.1.2.5-STEP-1c |
| One seed has a limit of output. | SP 800-90C sec 5.2.3 step 2; SP 800-90C sec 5.3 step 6. | SP800-90A-8.6.8-SHALL-1 SP800-90A-8.6.8-SHALL-2 SP800-90C-5.2.3-SHALL-1 SP800-90C-5.2.3-STEP-2 SP800-90C-5.3-SHALL-7 SP800-90C-5.3-STEP-6 SP800-90C-6.4.2-SHALL-3 SP800-90C-6.4.2-STEP-3 |
| No octet of a seed stays. | The seed and the state of the HMAC are zeros after a draw. They are the last octets of the working set. | SP800-90A-7.1-SHALL-1 SP800-90A-8.6.6-SHALL-1 SP800-90A-8.6.6-SHALL-2 SP800-90A-8.6.6-SHALL-3 SP800-90A-8.6.10-SHALL-1 SP800-90C-2.7-STEP-1 SP800-90C-5.3-SHALL-17 SP800-90C-5.3-STEP-11 |
| A new seed on request. | SP 800-90C sec 5.2.3 step 1. | SP800-90C-5.2.3-SHALL-3 SP800-90C-5.2.3-SHALL-4 SP800-90C-5.2.3-STEP-1 |
| The health test reaches the source. | A source that failed gives no seed until the test on demand passes. SP 800-90C sec 5.3 step 12. | SP800-90C-3.1-SHALL-6 SP800-90C-3.1-SHALL-8 SP800-90C-3.1-SHALL-12 SP800-90C-3.1-SHALL-14 SP800-90C-5.3-SHALL-18 SP800-90C-5.3-STEP-12 SP800-90C-8-SHALL-1 SP800-90C-8.1-SHALL-1 SP800-90C-8.1.1-SHALL-1 SP800-90C-8.1.2.1-SHALL-1 |
| A draw uses the personalization string. | SP 800-90A sec 8.7.1: the draws use the personalization string of the begin entry. The same noise gives other output with it, and the output is the one of an instantiate with the string. SP 800-90C sec 2.4.1. | SP800-90A-7.2-SHOULD-2 SP800-90A-7.2-DEF-1 SP800-90A-8.6.1-SHOULD-1 SP800-90C-2.4.1-SHOULD-1 SP800-90C-2.4.1-DEF-1 |
| The known answer test comes again. | The seed behind the test is a first one, with 384 bits. | SP800-90A-11.3.3-SHOULD-2 |
| A draw with no entropy. | A source that gives nothing stops the draw, for a first seed and for a new one. The generator stays as it was. SP 800-90A sec 9.1 step 7e; SP 800-90A sec 9.2 step 5d. | SP800-90A-9.1-STEP-7e SP800-90A-9.2-STEP-5d |
| What the generator refuses. | SP 800-90A sec 10.1 Table 2 and sec 8.6.7: the lengths of the inputs and of a request. SP 800-90A sec 9.1 steps 1, 3b, 1c, 2c, 3e and 1d; SP 800-90A sec 9.2 steps 1b, 1c and 1d; SP 800-90A sec 8.5 step 3; | SP800-90A-8.5-SHALL-4 SP800-90A-8.5-STEP-3 SP800-90A-8.6.1-SHALL-1 SP800-90A-8.6.1-SHALL-2 SP800-90A-8.6.4-SHALL-1 SP800-90A-9-SHALL-3 SP800-90A-9.1-SHALL-3 SP800-90A-9.1-SHALL-5 SP800-90A-9.1-SHALL-6 SP800-90A-9.1-SHALL-7 SP800-90A-9.1-STEP-1 SP800-90A-9.1-STEP-3b SP800-90A-9.1-STEP-1c SP800-90A-9.1-STEP-2c SP800-90A-9.1-STEP-1d SP800-90A-9.1-STEP-3e SP800-90A-9.2-SHALL-2 SP800-90A-9.2-SHALL-5 SP800-90A-9.2-STEP-1b SP800-90A-9.2-STEP-1c SP800-90A-9.2-STEP-1d SP800-90A-9.3.1-SHALL-2 SP800-90A-9.3.1-SHALL-3 SP800-90A-9.3.1-SHALL-4 SP800-90A-9.3.1-STEP-1c SP800-90A-9.3.1-STEP-2d SP800-90A-9.3.1-STEP-4d SP800-90A-10.1-SHALL-1 SP800-90C-2.5-SHALL-1 |
| The self test leaves no instantiation. | SP 800-90A sec 11.3 and sec 9.4. The two leave a generator with no seed. SP 800-90A sec 7.4 step 5; SP 800-90A sec 9.4 step 2. | SP800-90A-7.4-STEP-5 SP800-90A-8.5-SHALL-6 SP800-90A-9.4-STEP-2 SP800-90A-11-SHALL-2 SP800-90A-11-SHALL-4 SP800-90A-11.2-SHALL-5 SP800-90A-11.3-SHALL-1 SP800-90A-11.3-SHALL-2 SP800-90A-11.3-SHALL-5 SP800-90A-11.3.1-SHALL-1 SP800-90A-11.3.1-SHALL-3 SP800-90A-11.3.2-SHALL-1 SP800-90A-11.3.2-SHALL-3 SP800-90A-11.3.2-SHALL-4 SP800-90A-11.3.2-SHOULD-1 SP800-90A-11.3.3-SHALL-1 SP800-90A-11.3.3-SHALL-3 SP800-90A-11.3.3-SHOULD-1 SP800-90A-11.3.4-SHALL-1 SP800-90A-11.3.4-SHALL-2 SP800-90A-11.3.4-SHOULD-1 |

## `test_hmac_drbg_error`

| Behavior | More | Rule |
| --- | --- | --- |
| A self test that fails stops the generator. | SP 800-90A sec 11.4.2: each entry has a refusal then, and no seed ends it. The begin entry starts a new generator. | SP800-90A-11.3-SHALL-3 SP800-90A-11.3-SHALL-4 SP800-90A-11.3.1-SHALL-2 SP800-90A-11.3.1-SHALL-5 SP800-90A-11.4-SHOULD-1 SP800-90A-11.4.1-SHALL-2 SP800-90A-11.4.2-SHALL-1 SP800-90A-11.4.2-SHALL-2 SP800-90A-11.4.2-SHALL-3 SP800-90A-11.4.2-SHALL-4 SP800-90A-11.4.2-SHALL-5 SP800-90A-11.4.2-SHALL-6 SP800-90C-8.1.2.2-SHALL-1 |

## `test_kdf_counter`

| Behavior | More | Rule |
| --- | --- | --- |
| The vectors of the cavp. | SP 800-108 sec 4 steps 1 to 4 and SP 800-108 sec 4 steps 6 to 12 name the operands. The key is KIN, the output is KOUT, and the fixed input data has the label, the zero octet, the context and the length. SP 800-108 sec 4.1 steps 1 to 5. Each length up to the length of the vector gives the first octets of the same output. | SP800-108-4-STEP-1 SP800-108-4-STEP-2 SP800-108-4-STEP-3 SP800-108-4-STEP-4 SP800-108-4-STEP-6 SP800-108-4-STEP-7 SP800-108-4-STEP-8 SP800-108-4-STEP-9 SP800-108-4-STEP-10 SP800-108-4-STEP-11 SP800-108-4-STEP-12 SP800-108-4.1-STEP-1 SP800-108-4.1-STEP-2 SP800-108-4.1-STEP-3 SP800-108-4.1-STEP-4 SP800-108-4.1-STEP-5 SP800-108-6.7-SHOULD-1 SP800-108-6.7-DEF-1 |
| What the kdf refuses. | SP 800-108 sec 4.1 step 2. No octets, and more blocks than IDEMIP_KDF_COUNTER_BLOCKS_MAX. | SP800-108-4-SHALL-2 SP800-108-4.1-STEP-2 |

## `test_lms`

| Behavior | More | Rule |
| --- | --- | --- |
| The signatures of the documents. | RFC 8554 Appendix F and RFC 9858 Appendix A. |  |
| The signatures of nist. |  |  |
| Each type. | Each type of LM-OTS with each type of LMS. The two must have one hash function. NIST NIST NIST NIST NIST NIST NIST NIST NIST | RFC8554-3.1.3-MUST-1 RFC8554-5.1-SHOULD-1 SP800-208-2.3-DEF-1 SP800-208-4-SHALL-2 SP800-208-4-SHALL-3 SP800-208-4.1-SHALL-1 SP800-208-4.2-SHALL-1 SP800-208-4.3-SHALL-1 SP800-208-4.4-SHALL-1 SP800-208-8.1-SHALL-13 SP800-208-8.2-SHALL-1 SP800-208-8.2-SHALL-2 |
| A leaf behind the tree. | The last leaf is there, and the one behind it is not. |  |
| A changed signature. | Each part of an LMS signature: the leaf, the type, the random octets, a chain, the tree type and the path. |  |
| A changed message or key. |  |  |
| A wrong length. |  |  |
| A signature that ends in the next key. | A cut at the key of the next level: the signature of the first level is there, and the key is not. |  |
| Unknown types. |  | RFC8554-9-MUST-2 RFC8554-9-MUST-3 |
| A one time type that the key does not have. | The key has one one-time type, and the signature has a different one of the same hash function. NIST | SP800-208-4-SHALL-1 |
| Each count of levels. |  | RFC8554-6-MUST-3 |
| Two hash functions in one tree. | NIST | SP800-208-4-SHALL-4 |
| A signed key with an unknown type. | The first level signs a key below it, and the type of that key is in no document. |  |

## `test_md4`

| Behavior | More | Rule |
| --- | --- | --- |
| The suite of rfc 1320. | RFC 1320 appendix A.5. The message of 62 octets leaves no room for the length, and the message of 80 passes a block. |  |
| The nt hash of ms nlmp. | MS-NLMP sec 4.2.2.1.1: NTOWFv1 of the password "Password", which is the MD4 of its UTF-16LE text. |  |
| Each cut of a message gives one digest. | The parts of a message do not change its digest, and a part of no octets changes nothing. |  |

## `test_ml_dsa`

| Behavior | More | Rule |
| --- | --- | --- |
| The keys and the signatures agree with openssl. | FIPS 204 sec 4 has the parameter sets. FIPS 204 sec 7.5 has the transform. FIPS 204 sec 7.1 has the octets of a polynomial. FIPS 204 sec 3.7 step 1. FIPS 204 sec 3.7 steps 3b to 6b. FIPS 204 sec 3.7 steps 2 to 4. FIPS 204 sec 3.7 steps 1b to 2b. FIPS 204 sec 3.7 steps 7b to 8b. FIPS 204 sec 6.1 has the key pair of a seed. FIPS 204 sec 5.4.1 Algorithm 4 steps 1 to 25. FIPS 204 sec 5.4.1 Algorithm 5 steps 1 to 19. FIPS 204 sec 7.1 Algorithm 9 steps 1 to 6. FIPS 204 sec 7.1 Algorithm 10 steps 1 to 5. FIPS 204 sec 7.1 Algorithm 11 steps 1 to 6. FIPS 204 sec 7.1 Algorithm 12 steps 1 to 5. FIPS 204 sec 7.1 Algorithm 13 steps 1 to 8. FIPS 204 sec 7.1 Algorithm 14 steps 1 to 8. FIPS 204 sec 7.1 Algorithm 15 steps 1 to 6. FIPS 204 sec 7.1 Algorithm 16 steps 1 to 5. FIPS 204 sec 7.1 Algorithm 17 steps 1 to 5. FIPS 204 sec 7.1 Algorithm 18 steps 1 to 6. FIPS 204 sec 7.1 Algorithm 19 steps 1 to 6. FIPS 204 sec 7.1 Algorithm 20 steps 1 to 12. FIPS 204 sec 7.2 Algorithm 22 steps 1 to 5. FIPS 204 sec 7.2 Algorithm 23 steps 1 to 5. FIPS 204 sec 7.2 Algorithm 24 steps 1 to 11. FIPS 204 sec 7.2 Algorithm 25 steps 1 to 11. FIPS 204 sec 7.2 Algorithm 26 steps 1 to 6. FIPS 204 sec 7.2 Algorithm 27 steps 1 to 6. FIPS 204 sec 7.2 Algorithm 28 steps 1 to 5. FIPS 204 sec 7.3 Algorithm 29 steps 1 to 14. FIPS 204 sec 7.3 Algorithm 30 steps 1 to 11. FIPS 204 sec 7.3 Algorithm 31 steps 1 to 17. FIPS 204 sec 7.3 Algorithm 32 steps 1 to 7. FIPS 204 sec 7.3 Algorithm 33 steps 1 to 7. FIPS 204 sec 7.3 Algorithm 34 steps 1 to 7. FIPS 204 sec 7.4 Algorithm 35 steps 1 to 3. FIPS 204 sec 7.4 Algorithm 36 steps 1 to 8. FIPS 204 sec 7.4 Algorithm 37 steps 1 to 2. FIPS 204 sec 7.4 Algorithm 38 steps 1 to 2. FIPS 204 sec 7.4 Algorithm 39 steps 1 to 3. FIPS 204 sec 7.5 Algorithm 41 steps 1 to 20. FIPS 204 sec 7.5 Algorithm 42 steps 1 to 25. FIPS 204 sec 7.5 Algorithm 43 steps 1 to 7. FIPS 204 sec 7.6 Algorithm 44 steps 1 to 4. FIPS 204 sec 7.6 Algorithm 45 steps 1 to 4. FIPS 204 sec 7.6 Algorithm 46 steps 1 to 4. FIPS 204 sec 7.6 Algorithm 47 steps 1 to 4. FIPS 204 sec 7.6 Algorithm 48 steps 1 to 7. FIPS 204 sec 7.1 Algorithm 21 steps 1 to 20. FIPS 204 sec A Algorithm 49 steps 1 to 4. FIPS 204 sec B has the powers of the root. | FIPS204-3.6.4-SHALL-1 FIPS204-3.7-STEP-1 FIPS204-3.7-STEP-2 FIPS204-3.7-STEP-3 FIPS204-3.7-STEP-4 FIPS204-3.7-STEP-1b FIPS204-3.7-STEP-2b FIPS204-3.7-STEP-3b FIPS204-3.7-STEP-4b FIPS204-3.7-STEP-5b FIPS204-3.7-STEP-6b FIPS204-3.7-STEP-7b FIPS204-3.7-STEP-8b FIPS204-4-DEF-1 FIPS204-5.4.1-ALG-4-STEP-1 FIPS204-5.4.1-ALG-4-STEP-2 FIPS204-5.4.1-ALG-4-STEP-3 FIPS204-5.4.1-ALG-4-STEP-4 FIPS204-5.4.1-ALG-4-STEP-5 FIPS204-5.4.1-ALG-4-STEP-6 FIPS204-5.4.1-ALG-4-STEP-7 FIPS204-5.4.1-ALG-4-STEP-8 FIPS204-5.4.1-ALG-4-STEP-9 FIPS204-5.4.1-ALG-4-STEP-10 FIPS204-5.4.1-ALG-4-STEP-11 FIPS204-5.4.1-ALG-4-STEP-12 FIPS204-5.4.1-ALG-4-STEP-13 FIPS204-5.4.1-ALG-4-STEP-14 FIPS204-5.4.1-ALG-4-STEP-15 FIPS204-5.4.1-ALG-4-STEP-16 FIPS204-5.4.1-ALG-4-STEP-17 FIPS204-5.4.1-ALG-4-STEP-18 FIPS204-5.4.1-ALG-4-STEP-19 FIPS204-5.4.1-ALG-4-STEP-20 FIPS204-5.4.1-ALG-4-STEP-21 FIPS204-5.4.1-ALG-4-STEP-22 FIPS204-5.4.1-ALG-4-STEP-23 FIPS204-5.4.1-ALG-4-STEP-24 FIPS204-5.4.1-ALG-4-STEP-25 FIPS204-5.4.1-ALG-5-STEP-1 FIPS204-5.4.1-ALG-5-STEP-2 FIPS204-5.4.1-ALG-5-STEP-3 FIPS204-5.4.1-ALG-5-STEP-4 FIPS204-5.4.1-ALG-5-STEP-5 FIPS204-5.4.1-ALG-5-STEP-6 FIPS204-5.4.1-ALG-5-STEP-7 FIPS204-5.4.1-ALG-5-STEP-8 FIPS204-5.4.1-ALG-5-STEP-9 FIPS204-5.4.1-ALG-5-STEP-10 FIPS204-5.4.1-ALG-5-STEP-11 FIPS204-5.4.1-ALG-5-STEP-12 FIPS204-5.4.1-ALG-5-STEP-13 FIPS204-5.4.1-ALG-5-STEP-14 FIPS204-5.4.1-ALG-5-STEP-15 FIPS204-5.4.1-ALG-5-STEP-16 FIPS204-5.4.1-ALG-5-STEP-17 FIPS204-5.4.1-ALG-5-STEP-18 FIPS204-5.4.1-ALG-5-STEP-19 FIPS204-7.1-ALG-9-STEP-1 FIPS204-7.1-ALG-9-STEP-2 FIPS204-7.1-ALG-9-STEP-3 FIPS204-7.1-ALG-9-STEP-4 FIPS204-7.1-ALG-9-STEP-5 FIPS204-7.1-ALG-9-STEP-6 FIPS204-7.1-ALG-10-STEP-1 FIPS204-7.1-ALG-10-STEP-2 FIPS204-7.1-ALG-10-STEP-3 FIPS204-7.1-ALG-10-STEP-4 FIPS204-7.1-ALG-10-STEP-5 FIPS204-7.1-ALG-11-STEP-1 FIPS204-7.1-ALG-11-STEP-2 FIPS204-7.1-ALG-11-STEP-3 FIPS204-7.1-ALG-11-STEP-4 FIPS204-7.1-ALG-11-STEP-5 FIPS204-7.1-ALG-11-STEP-6 FIPS204-7.1-ALG-12-STEP-1 FIPS204-7.1-ALG-12-STEP-2 FIPS204-7.1-ALG-12-STEP-3 FIPS204-7.1-ALG-12-STEP-4 FIPS204-7.1-ALG-12-STEP-5 FIPS204-7.1-ALG-13-STEP-1 FIPS204-7.1-ALG-13-STEP-2 FIPS204-7.1-ALG-13-STEP-3 FIPS204-7.1-ALG-13-STEP-4 FIPS204-7.1-ALG-13-STEP-5 FIPS204-7.1-ALG-13-STEP-6 FIPS204-7.1-ALG-13-STEP-7 FIPS204-7.1-ALG-13-STEP-8 FIPS204-7.1-ALG-14-STEP-1 FIPS204-7.1-ALG-14-STEP-2 FIPS204-7.1-ALG-14-STEP-3 FIPS204-7.1-ALG-14-STEP-4 FIPS204-7.1-ALG-14-STEP-5 FIPS204-7.1-ALG-14-STEP-6 FIPS204-7.1-ALG-14-STEP-7 FIPS204-7.1-ALG-14-STEP-8 FIPS204-7.1-ALG-15-STEP-1 FIPS204-7.1-ALG-15-STEP-2 FIPS204-7.1-ALG-15-STEP-3 FIPS204-7.1-ALG-15-STEP-4 FIPS204-7.1-ALG-15-STEP-5 FIPS204-7.1-ALG-15-STEP-6 FIPS204-7.1-ALG-16-STEP-1 FIPS204-7.1-ALG-16-STEP-2 FIPS204-7.1-ALG-16-STEP-3 FIPS204-7.1-ALG-16-STEP-4 FIPS204-7.1-ALG-16-STEP-5 FIPS204-7.1-ALG-17-STEP-1 FIPS204-7.1-ALG-17-STEP-2 FIPS204-7.1-ALG-17-STEP-3 FIPS204-7.1-ALG-17-STEP-4 FIPS204-7.1-ALG-17-STEP-5 FIPS204-7.1-ALG-18-STEP-1 FIPS204-7.1-ALG-18-STEP-2 FIPS204-7.1-ALG-18-STEP-3 FIPS204-7.1-ALG-18-STEP-4 FIPS204-7.1-ALG-18-STEP-5 FIPS204-7.1-ALG-18-STEP-6 FIPS204-7.1-ALG-19-STEP-1 FIPS204-7.1-ALG-19-STEP-2 FIPS204-7.1-ALG-19-STEP-3 FIPS204-7.1-ALG-19-STEP-4 FIPS204-7.1-ALG-19-STEP-5 FIPS204-7.1-ALG-19-STEP-6 FIPS204-7.1-ALG-20-STEP-1 FIPS204-7.1-ALG-20-STEP-2 FIPS204-7.1-ALG-20-STEP-3 FIPS204-7.1-ALG-20-STEP-4 FIPS204-7.1-ALG-20-STEP-5 FIPS204-7.1-ALG-20-STEP-6 FIPS204-7.1-ALG-20-STEP-7 FIPS204-7.1-ALG-20-STEP-8 FIPS204-7.1-ALG-20-STEP-9 FIPS204-7.1-ALG-20-STEP-10 FIPS204-7.1-ALG-20-STEP-11 FIPS204-7.1-ALG-20-STEP-12 FIPS204-7.1-ALG-21-STEP-1 FIPS204-7.1-ALG-21-STEP-2 FIPS204-7.1-ALG-21-STEP-3 FIPS204-7.1-ALG-21-STEP-4 FIPS204-7.1-ALG-21-STEP-5 FIPS204-7.1-ALG-21-STEP-6 FIPS204-7.1-ALG-21-STEP-7 FIPS204-7.1-ALG-21-STEP-8 FIPS204-7.1-ALG-21-STEP-9 FIPS204-7.1-ALG-21-STEP-10 FIPS204-7.1-ALG-21-STEP-11 FIPS204-7.1-ALG-21-STEP-12 FIPS204-7.1-ALG-21-STEP-13 FIPS204-7.1-ALG-21-STEP-14 FIPS204-7.1-ALG-21-STEP-15 FIPS204-7.1-ALG-21-STEP-16 FIPS204-7.1-ALG-21-STEP-17 FIPS204-7.1-ALG-21-STEP-18 FIPS204-7.1-ALG-21-STEP-19 FIPS204-7.1-ALG-21-STEP-20 FIPS204-7.2-ALG-22-STEP-1 FIPS204-7.2-ALG-22-STEP-2 FIPS204-7.2-ALG-22-STEP-3 FIPS204-7.2-ALG-22-STEP-4 FIPS204-7.2-ALG-22-STEP-5 FIPS204-7.2-ALG-23-STEP-1 FIPS204-7.2-ALG-23-STEP-2 FIPS204-7.2-ALG-23-STEP-3 FIPS204-7.2-ALG-23-STEP-4 FIPS204-7.2-ALG-23-STEP-5 FIPS204-7.2-ALG-24-STEP-1 FIPS204-7.2-ALG-24-STEP-2 FIPS204-7.2-ALG-24-STEP-3 FIPS204-7.2-ALG-24-STEP-4 FIPS204-7.2-ALG-24-STEP-5 FIPS204-7.2-ALG-24-STEP-6 FIPS204-7.2-ALG-24-STEP-7 FIPS204-7.2-ALG-24-STEP-8 FIPS204-7.2-ALG-24-STEP-9 FIPS204-7.2-ALG-24-STEP-10 FIPS204-7.2-ALG-24-STEP-11 FIPS204-7.2-ALG-25-STEP-1 FIPS204-7.2-ALG-25-STEP-2 FIPS204-7.2-ALG-25-STEP-3 FIPS204-7.2-ALG-25-STEP-4 FIPS204-7.2-ALG-25-STEP-5 FIPS204-7.2-ALG-25-STEP-6 FIPS204-7.2-ALG-25-STEP-7 FIPS204-7.2-ALG-25-STEP-8 FIPS204-7.2-ALG-25-STEP-9 FIPS204-7.2-ALG-25-STEP-10 FIPS204-7.2-ALG-25-STEP-11 FIPS204-7.2-ALG-26-STEP-1 FIPS204-7.2-ALG-26-STEP-2 FIPS204-7.2-ALG-26-STEP-3 FIPS204-7.2-ALG-26-STEP-4 FIPS204-7.2-ALG-26-STEP-5 FIPS204-7.2-ALG-26-STEP-6 FIPS204-7.2-ALG-27-STEP-1 FIPS204-7.2-ALG-27-STEP-2 FIPS204-7.2-ALG-27-STEP-3 FIPS204-7.2-ALG-27-STEP-4 FIPS204-7.2-ALG-27-STEP-5 FIPS204-7.2-ALG-27-STEP-6 FIPS204-7.2-ALG-28-STEP-1 FIPS204-7.2-ALG-28-STEP-2 FIPS204-7.2-ALG-28-STEP-3 FIPS204-7.2-ALG-28-STEP-4 FIPS204-7.2-ALG-28-STEP-5 FIPS204-7.3-ALG-29-STEP-1 FIPS204-7.3-ALG-29-STEP-2 FIPS204-7.3-ALG-29-STEP-3 FIPS204-7.3-ALG-29-STEP-4 FIPS204-7.3-ALG-29-STEP-5 FIPS204-7.3-ALG-29-STEP-6 FIPS204-7.3-ALG-29-STEP-7 FIPS204-7.3-ALG-29-STEP-8 FIPS204-7.3-ALG-29-STEP-9 FIPS204-7.3-ALG-29-STEP-10 FIPS204-7.3-ALG-29-STEP-11 FIPS204-7.3-ALG-29-STEP-12 FIPS204-7.3-ALG-29-STEP-13 FIPS204-7.3-ALG-29-STEP-14 FIPS204-7.3-ALG-30-STEP-1 FIPS204-7.3-ALG-30-STEP-2 FIPS204-7.3-ALG-30-STEP-3 FIPS204-7.3-ALG-30-STEP-4 FIPS204-7.3-ALG-30-STEP-5 FIPS204-7.3-ALG-30-STEP-6 FIPS204-7.3-ALG-30-STEP-7 FIPS204-7.3-ALG-30-STEP-8 FIPS204-7.3-ALG-30-STEP-9 FIPS204-7.3-ALG-30-STEP-10 FIPS204-7.3-ALG-30-STEP-11 FIPS204-7.3-ALG-31-STEP-1 FIPS204-7.3-ALG-31-STEP-2 FIPS204-7.3-ALG-31-STEP-3 FIPS204-7.3-ALG-31-STEP-4 FIPS204-7.3-ALG-31-STEP-5 FIPS204-7.3-ALG-31-STEP-6 FIPS204-7.3-ALG-31-STEP-7 FIPS204-7.3-ALG-31-STEP-8 FIPS204-7.3-ALG-31-STEP-9 FIPS204-7.3-ALG-31-STEP-10 FIPS204-7.3-ALG-31-STEP-11 FIPS204-7.3-ALG-31-STEP-12 FIPS204-7.3-ALG-31-STEP-13 FIPS204-7.3-ALG-31-STEP-14 FIPS204-7.3-ALG-31-STEP-15 FIPS204-7.3-ALG-31-STEP-16 FIPS204-7.3-ALG-31-STEP-17 FIPS204-7.3-ALG-32-STEP-1 FIPS204-7.3-ALG-32-STEP-2 FIPS204-7.3-ALG-32-STEP-3 FIPS204-7.3-ALG-32-STEP-4 FIPS204-7.3-ALG-32-STEP-5 FIPS204-7.3-ALG-32-STEP-6 FIPS204-7.3-ALG-32-STEP-7 FIPS204-7.3-ALG-33-STEP-1 FIPS204-7.3-ALG-33-STEP-2 FIPS204-7.3-ALG-33-STEP-3 FIPS204-7.3-ALG-33-STEP-4 FIPS204-7.3-ALG-33-STEP-5 FIPS204-7.3-ALG-33-STEP-6 FIPS204-7.3-ALG-33-STEP-7 FIPS204-7.3-ALG-34-STEP-1 FIPS204-7.3-ALG-34-STEP-2 FIPS204-7.3-ALG-34-STEP-3 FIPS204-7.3-ALG-34-STEP-4 FIPS204-7.3-ALG-34-STEP-5 FIPS204-7.3-ALG-34-STEP-6 FIPS204-7.3-ALG-34-STEP-7 FIPS204-7.4-ALG-35-STEP-1 FIPS204-7.4-ALG-35-STEP-2 FIPS204-7.4-ALG-35-STEP-3 FIPS204-7.4-ALG-36-STEP-1 FIPS204-7.4-ALG-36-STEP-2 FIPS204-7.4-ALG-36-STEP-3 FIPS204-7.4-ALG-36-STEP-4 FIPS204-7.4-ALG-36-STEP-5 FIPS204-7.4-ALG-36-STEP-6 FIPS204-7.4-ALG-36-STEP-7 FIPS204-7.4-ALG-36-STEP-8 FIPS204-7.4-ALG-37-STEP-1 FIPS204-7.4-ALG-37-STEP-2 FIPS204-7.4-ALG-38-STEP-1 FIPS204-7.4-ALG-38-STEP-2 FIPS204-7.4-ALG-39-STEP-1 FIPS204-7.4-ALG-39-STEP-2 FIPS204-7.4-ALG-39-STEP-3 FIPS204-7.5-ALG-41-STEP-1 FIPS204-7.5-ALG-41-STEP-2 FIPS204-7.5-ALG-41-STEP-3 FIPS204-7.5-ALG-41-STEP-4 FIPS204-7.5-ALG-41-STEP-5 FIPS204-7.5-ALG-41-STEP-6 FIPS204-7.5-ALG-41-STEP-7 FIPS204-7.5-ALG-41-STEP-8 FIPS204-7.5-ALG-41-STEP-9 FIPS204-7.5-ALG-41-STEP-10 FIPS204-7.5-ALG-41-STEP-11 FIPS204-7.5-ALG-41-STEP-12 FIPS204-7.5-ALG-41-STEP-13 FIPS204-7.5-ALG-41-STEP-14 FIPS204-7.5-ALG-41-STEP-15 FIPS204-7.5-ALG-41-STEP-16 FIPS204-7.5-ALG-41-STEP-17 FIPS204-7.5-ALG-41-STEP-18 FIPS204-7.5-ALG-41-STEP-19 FIPS204-7.5-ALG-41-STEP-20 FIPS204-7.5-ALG-42-STEP-1 FIPS204-7.5-ALG-42-STEP-2 FIPS204-7.5-ALG-42-STEP-3 FIPS204-7.5-ALG-42-STEP-4 FIPS204-7.5-ALG-42-STEP-5 FIPS204-7.5-ALG-42-STEP-6 FIPS204-7.5-ALG-42-STEP-7 FIPS204-7.5-ALG-42-STEP-8 FIPS204-7.5-ALG-42-STEP-9 FIPS204-7.5-ALG-42-STEP-10 FIPS204-7.5-ALG-42-STEP-11 FIPS204-7.5-ALG-42-STEP-12 FIPS204-7.5-ALG-42-STEP-13 FIPS204-7.5-ALG-42-STEP-14 FIPS204-7.5-ALG-42-STEP-15 FIPS204-7.5-ALG-42-STEP-16 FIPS204-7.5-ALG-42-STEP-17 FIPS204-7.5-ALG-42-STEP-18 FIPS204-7.5-ALG-42-STEP-19 FIPS204-7.5-ALG-42-STEP-20 FIPS204-7.5-ALG-42-STEP-21 FIPS204-7.5-ALG-42-STEP-22 FIPS204-7.5-ALG-42-STEP-23 FIPS204-7.5-ALG-42-STEP-24 FIPS204-7.5-ALG-42-STEP-25 FIPS204-7.5-ALG-43-STEP-1 FIPS204-7.5-ALG-43-STEP-2 FIPS204-7.5-ALG-43-STEP-3 FIPS204-7.5-ALG-43-STEP-4 FIPS204-7.5-ALG-43-STEP-5 FIPS204-7.5-ALG-43-STEP-6 FIPS204-7.5-ALG-43-STEP-7 FIPS204-7.6-ALG-44-STEP-1 FIPS204-7.6-ALG-44-STEP-2 FIPS204-7.6-ALG-44-STEP-3 FIPS204-7.6-ALG-44-STEP-4 FIPS204-7.6-ALG-45-STEP-1 FIPS204-7.6-ALG-45-STEP-2 FIPS204-7.6-ALG-45-STEP-3 FIPS204-7.6-ALG-45-STEP-4 FIPS204-7.6-ALG-46-STEP-1 FIPS204-7.6-ALG-46-STEP-2 FIPS204-7.6-ALG-46-STEP-3 FIPS204-7.6-ALG-46-STEP-4 FIPS204-7.6-ALG-47-STEP-1 FIPS204-7.6-ALG-47-STEP-2 FIPS204-7.6-ALG-47-STEP-3 FIPS204-7.6-ALG-47-STEP-4 FIPS204-7.6-ALG-48-STEP-1 FIPS204-7.6-ALG-48-STEP-2 FIPS204-7.6-ALG-48-STEP-3 FIPS204-7.6-ALG-48-STEP-4 FIPS204-7.6-ALG-48-STEP-5 FIPS204-7.6-ALG-48-STEP-6 FIPS204-7.6-ALG-48-STEP-7 FIPS204-A-ALG-49-STEP-1 FIPS204-A-ALG-49-STEP-2 FIPS204-A-ALG-49-STEP-3 FIPS204-A-ALG-49-STEP-4 FIPS204-B-DEF-1 FIPS204-C-SHOULD-1 |
| A stored seed gives the keys. | The seed gives the same two keys, and the private key gives its public key. FIPS 204 sec 3.6.3 step 1. | FIPS204-3.6.3-STEP-1 |
| The parts of a private key must agree. | Change one octet of the private key, and the check must refuse it. K has no other part to agree with. |  |
| A secret coefficient out of its range gives no signature. | Three bits with the value 7 are the coefficient -5, and eta is 2. The library refuses a coefficient out of its range too. | FIPS204-7.2-SHOULD-1 |
| The attempts end with no signature. | Each coefficient of this t0 is 4096 or -4095. The top bit of a xorshift generator gives its sign. With this start of the generator each attempt has too many hints, and the masks end after 65536 of them. | FIPS204-6.2-SHALL-1 |
| The random octets. | The random octets go into the signature, and a source that has none gives no key and no signature. It is the deterministic one, and the library does not have it. | FIPS204-3.4-MUST-1 FIPS204-3.4-MUST-2 FIPS204-3.4-SHOULD-1 FIPS204-3.6.1-SHALL-1 FIPS204-3.6.1-SHOULD-2 FIPS204-3.6.1-SHOULD-3 FIPS204-5.4-SHALL-1 FIPS204-6-SHOULD-1 FIPS204-6-SHALL-1 |
| A message representative. | A signer with the representative makes the signature of the message itself. |  |
| A message that is not permitted. |  |  |
| A weak hash. | A hash that is weaker than the set gives no signature. Neither does a number that is no hash. |  |
| An unknown set and a wrong length. | An unknown set and a length of a different set. | FIPS204-3.6.2-SHALL-1 FIPS204-6.3-SHALL-1 |
| A changed signature. | One octet that changes in each part of the signature, in the public key and in the message. | FIPS204-6.3-SHOULD-1 |
| A response out of its range. | The first coefficient of the response becomes gamma1, which is out of the range. |  |
| A list of hints that is malformed. |  | FIPS204-7.1-SHOULD-1 |
| A hint on a low part of zero. | The key and the response have zeros alone, and thus each low part is 0. A hint there takes 1 from the high part, and 0 goes to 43. Python gives the hash of these high parts. FIPS 204 sec 7.4 Algorithm 40 steps 1 to 5. | FIPS204-7.4-ALG-40-STEP-1 FIPS204-7.4-ALG-40-STEP-2 FIPS204-7.4-ALG-40-STEP-3 FIPS204-7.4-ALG-40-STEP-4 FIPS204-7.4-ALG-40-STEP-5 |

## `test_ml_dsa_fault`

| Behavior | More | Rule |
| --- | --- | --- |
| A signature with no fault. |  |  |
| A fault of one load. | A glitch at one load. The first load of an entry is the witness, which has a case of its own. |  |
| A fault of one place. | Gupta, arXiv 2610.30383 sec 2.3: one wrong number at each use of a twiddle. Zero, a number near it and its negative. |  |
| A fault in each layer. | The same paper, sec 4: one fault in each layer leaves 1 of the 256 coefficients of a secret polynomial unknown. |  |
| Each twiddle at zero. | Ravi and others, IACR ePrint 2022/824: one fault of the address gives zero for each twiddle, and a verification that has it can take a forged signature. |  |
| The negatives of a pair. | Two faults of the last layer that keep the order of each root, and the square of each one. |  |
| The table of a different root. | The full table of a different root of the same order. It obeys the law of the table at each place. |  |
| Two faults that agree. | Two faults that agree: the first root is the square of a wrong number, and the check loads the same wrong number. The square of the first root is then not -1, and nothing else of the check shows it. |  |
| A witness that proves nothing. | A witness that gives no -1 proves nothing of the modulus, so no entry goes on. |  |
| The key that does not go out. | What the check keeps back: a fault of the first twiddle gives a public key that is not the one of the seed. The two keys together are the equations of the attack, and the flag is up before the key can go out. |  |

## `test_ml_kem`

| Behavior | More | Rule |
| --- | --- | --- |
| The vectors of nist. | FIPS 203 sec 7.1 Algorithm 19 steps 1 to 7. FIPS 203 sec 6.1 Algorithm 16 steps 1 to 4. FIPS 203 sec 5.1 Algorithm 13 steps 1 to 21. FIPS 203 sec 7.2 Algorithm 20 steps 1 to 6. FIPS 203 sec 6.2 Algorithm 17 steps 1 to 3. FIPS 203 sec 5.2 Algorithm 14 steps 1 to 24. FIPS 203 sec 7.3 Algorithm 21 steps 1 to 2. FIPS 203 sec 6.3 Algorithm 18 steps 1 to 12. FIPS 203 sec 5 step 1. FIPS 203 sec 5 step 2. FIPS 203 sec 5 step 3. FIPS 203 sec 4.1 Algorithm 2 steps 1 to 8. FIPS 203 sec 4.2.1 Algorithm 3 steps 1 to 5. FIPS 203 sec 4.2.1 Algorithm 4 steps 1 to 8. FIPS 203 sec 4.2.1 Algorithm 5 steps 1 to 9. FIPS 203 sec 4.2.1 Algorithm 6 steps 1 to 5. FIPS 203 sec 4.2.2 Algorithm 7 steps 1 to 17. FIPS 203 sec 4.2.2 Algorithm 8 steps 1 to 7. FIPS 203 sec 4.3 Algorithm 10 steps 1 to 15. FIPS 203 sec 4.3.1 Algorithm 11 steps 1 to 4. FIPS 203 sec 4.3.1 Algorithm 12 steps 1 to 3. | FIPS203-3.2-SHALL-1 FIPS203-3.3-SHALL-1 FIPS203-4.1-SHALL-1 FIPS203-4.1-SHALL-3 FIPS203-4.1-SHALL-4 FIPS203-4.1-ALG-2-STEP-1 FIPS203-4.1-ALG-2-STEP-2 FIPS203-4.1-ALG-2-STEP-3 FIPS203-4.1-ALG-2-STEP-4 FIPS203-4.1-ALG-2-STEP-5 FIPS203-4.1-ALG-2-STEP-6 FIPS203-4.1-ALG-2-STEP-7 FIPS203-4.1-ALG-2-STEP-8 FIPS203-4.2.1-ALG-3-STEP-1 FIPS203-4.2.1-ALG-3-STEP-2 FIPS203-4.2.1-ALG-3-STEP-3 FIPS203-4.2.1-ALG-3-STEP-4 FIPS203-4.2.1-ALG-3-STEP-5 FIPS203-4.2.1-ALG-4-STEP-1 FIPS203-4.2.1-ALG-4-STEP-2 FIPS203-4.2.1-ALG-4-STEP-3 FIPS203-4.2.1-ALG-4-STEP-4 FIPS203-4.2.1-ALG-4-STEP-5 FIPS203-4.2.1-ALG-4-STEP-6 FIPS203-4.2.1-ALG-4-STEP-7 FIPS203-4.2.1-ALG-4-STEP-8 FIPS203-4.2.1-ALG-5-STEP-1 FIPS203-4.2.1-ALG-5-STEP-2 FIPS203-4.2.1-ALG-5-STEP-3 FIPS203-4.2.1-ALG-5-STEP-4 FIPS203-4.2.1-ALG-5-STEP-5 FIPS203-4.2.1-ALG-5-STEP-6 FIPS203-4.2.1-ALG-5-STEP-7 FIPS203-4.2.1-ALG-5-STEP-8 FIPS203-4.2.1-ALG-5-STEP-9 FIPS203-4.2.1-ALG-6-STEP-1 FIPS203-4.2.1-ALG-6-STEP-2 FIPS203-4.2.1-ALG-6-STEP-3 FIPS203-4.2.1-ALG-6-STEP-4 FIPS203-4.2.1-ALG-6-STEP-5 FIPS203-4.2.2-ALG-7-STEP-1 FIPS203-4.2.2-ALG-7-STEP-2 FIPS203-4.2.2-ALG-7-STEP-3 FIPS203-4.2.2-ALG-7-STEP-4 FIPS203-4.2.2-ALG-7-STEP-5 FIPS203-4.2.2-ALG-7-STEP-6 FIPS203-4.2.2-ALG-7-STEP-7 FIPS203-4.2.2-ALG-7-STEP-8 FIPS203-4.2.2-ALG-7-STEP-9 FIPS203-4.2.2-ALG-7-STEP-10 FIPS203-4.2.2-ALG-7-STEP-11 FIPS203-4.2.2-ALG-7-STEP-12 FIPS203-4.2.2-ALG-7-STEP-13 FIPS203-4.2.2-ALG-7-STEP-14 FIPS203-4.2.2-ALG-7-STEP-15 FIPS203-4.2.2-ALG-7-STEP-16 FIPS203-4.2.2-ALG-7-STEP-17 FIPS203-4.2.2-ALG-8-STEP-1 FIPS203-4.2.2-ALG-8-STEP-2 FIPS203-4.2.2-ALG-8-STEP-3 FIPS203-4.2.2-ALG-8-STEP-4 FIPS203-4.2.2-ALG-8-STEP-5 FIPS203-4.2.2-ALG-8-STEP-6 FIPS203-4.2.2-ALG-8-STEP-7 FIPS203-4.3-ALG-10-STEP-1 FIPS203-4.3-ALG-10-STEP-2 FIPS203-4.3-ALG-10-STEP-3 FIPS203-4.3-ALG-10-STEP-4 FIPS203-4.3-ALG-10-STEP-5 FIPS203-4.3-ALG-10-STEP-6 FIPS203-4.3-ALG-10-STEP-7 FIPS203-4.3-ALG-10-STEP-8 FIPS203-4.3-ALG-10-STEP-9 FIPS203-4.3-ALG-10-STEP-10 FIPS203-4.3-ALG-10-STEP-11 FIPS203-4.3-ALG-10-STEP-12 FIPS203-4.3-ALG-10-STEP-13 FIPS203-4.3-ALG-10-STEP-14 FIPS203-4.3-ALG-10-STEP-15 FIPS203-4.3.1-ALG-11-STEP-1 FIPS203-4.3.1-ALG-11-STEP-2 FIPS203-4.3.1-ALG-11-STEP-3 FIPS203-4.3.1-ALG-11-STEP-4 FIPS203-4.3.1-ALG-12-STEP-1 FIPS203-4.3.1-ALG-12-STEP-2 FIPS203-4.3.1-ALG-12-STEP-3 FIPS203-5-STEP-1 FIPS203-5-STEP-2 FIPS203-5-STEP-3 FIPS203-5.1-ALG-13-STEP-1 FIPS203-5.1-ALG-13-STEP-2 FIPS203-5.1-ALG-13-STEP-3 FIPS203-5.1-ALG-13-STEP-4 FIPS203-5.1-ALG-13-STEP-5 FIPS203-5.1-ALG-13-STEP-6 FIPS203-5.1-ALG-13-STEP-7 FIPS203-5.1-ALG-13-STEP-8 FIPS203-5.1-ALG-13-STEP-9 FIPS203-5.1-ALG-13-STEP-10 FIPS203-5.1-ALG-13-STEP-11 FIPS203-5.1-ALG-13-STEP-12 FIPS203-5.1-ALG-13-STEP-13 FIPS203-5.1-ALG-13-STEP-14 FIPS203-5.1-ALG-13-STEP-15 FIPS203-5.1-ALG-13-STEP-16 FIPS203-5.1-ALG-13-STEP-17 FIPS203-5.1-ALG-13-STEP-18 FIPS203-5.1-ALG-13-STEP-19 FIPS203-5.1-ALG-13-STEP-20 FIPS203-5.1-ALG-13-STEP-21 FIPS203-5.2-ALG-14-STEP-1 FIPS203-5.2-ALG-14-STEP-2 FIPS203-5.2-ALG-14-STEP-3 FIPS203-5.2-ALG-14-STEP-4 FIPS203-5.2-ALG-14-STEP-5 FIPS203-5.2-ALG-14-STEP-6 FIPS203-5.2-ALG-14-STEP-7 FIPS203-5.2-ALG-14-STEP-8 FIPS203-5.2-ALG-14-STEP-9 FIPS203-5.2-ALG-14-STEP-10 FIPS203-5.2-ALG-14-STEP-11 FIPS203-5.2-ALG-14-STEP-12 FIPS203-5.2-ALG-14-STEP-13 FIPS203-5.2-ALG-14-STEP-14 FIPS203-5.2-ALG-14-STEP-15 FIPS203-5.2-ALG-14-STEP-16 FIPS203-5.2-ALG-14-STEP-17 FIPS203-5.2-ALG-14-STEP-18 FIPS203-5.2-ALG-14-STEP-19 FIPS203-5.2-ALG-14-STEP-20 FIPS203-5.2-ALG-14-STEP-21 FIPS203-5.2-ALG-14-STEP-22 FIPS203-5.2-ALG-14-STEP-23 FIPS203-5.2-ALG-14-STEP-24 FIPS203-5.3-ALG-15-STEP-1 FIPS203-5.3-ALG-15-STEP-2 FIPS203-5.3-ALG-15-STEP-3 FIPS203-5.3-ALG-15-STEP-4 FIPS203-5.3-ALG-15-STEP-5 FIPS203-5.3-ALG-15-STEP-6 FIPS203-5.3-ALG-15-STEP-7 FIPS203-5.3-ALG-15-STEP-8 FIPS203-6.1-ALG-16-STEP-1 FIPS203-6.1-ALG-16-STEP-2 FIPS203-6.1-ALG-16-STEP-3 FIPS203-6.1-ALG-16-STEP-4 FIPS203-6.2-ALG-17-STEP-1 FIPS203-6.2-ALG-17-STEP-2 FIPS203-6.2-ALG-17-STEP-3 FIPS203-6.3-ALG-18-STEP-1 FIPS203-6.3-ALG-18-STEP-2 FIPS203-6.3-ALG-18-STEP-3 FIPS203-6.3-ALG-18-STEP-4 FIPS203-6.3-ALG-18-STEP-5 FIPS203-6.3-ALG-18-STEP-6 FIPS203-6.3-ALG-18-STEP-7 FIPS203-6.3-ALG-18-STEP-8 FIPS203-6.3-ALG-18-STEP-9 FIPS203-6.3-ALG-18-STEP-10 FIPS203-6.3-ALG-18-STEP-11 FIPS203-6.3-ALG-18-STEP-12 FIPS203-7.1-ALG-19-STEP-1 FIPS203-7.1-ALG-19-STEP-2 FIPS203-7.1-ALG-19-STEP-3 FIPS203-7.1-ALG-19-STEP-4 FIPS203-7.1-ALG-19-STEP-5 FIPS203-7.1-ALG-19-STEP-6 FIPS203-7.1-ALG-19-STEP-7 FIPS203-7.2-ALG-20-STEP-1 FIPS203-7.2-ALG-20-STEP-2 FIPS203-7.2-ALG-20-STEP-3 FIPS203-7.2-ALG-20-STEP-4 FIPS203-7.2-ALG-20-STEP-5 FIPS203-7.2-ALG-20-STEP-6 FIPS203-7.3-ALG-21-STEP-1 FIPS203-7.3-ALG-21-STEP-2 |
| The values of kyber py. | The last value of a row is the secret of a ciphertext with one wrong bit. FIPS 203 sec 4.3 Algorithm 9 steps 1 to 14. FIPS 203 sec 4.3.1 has the product of two polynomials. FIPS 203 sec 4.1 steps 1 to 3. FIPS 203 sec A has the powers of the root. | FIPS203-3.3-SHALL-10 FIPS203-4.1-SHALL-2 FIPS203-4.1-STEP-1 FIPS203-4.1-STEP-2 FIPS203-4.1-STEP-3 FIPS203-4.2.1-SHALL-1 FIPS203-4.3-ALG-9-STEP-1 FIPS203-4.3-ALG-9-STEP-2 FIPS203-4.3-ALG-9-STEP-3 FIPS203-4.3-ALG-9-STEP-4 FIPS203-4.3-ALG-9-STEP-5 FIPS203-4.3-ALG-9-STEP-6 FIPS203-4.3-ALG-9-STEP-7 FIPS203-4.3-ALG-9-STEP-8 FIPS203-4.3-ALG-9-STEP-9 FIPS203-4.3-ALG-9-STEP-10 FIPS203-4.3-ALG-9-STEP-11 FIPS203-4.3-ALG-9-STEP-12 FIPS203-4.3-ALG-9-STEP-13 FIPS203-4.3-ALG-9-STEP-14 FIPS203-8-DEF-1 FIPS203-A-DEF-1 FIPS203-B-SHOULD-1 |
| An encapsulation key that is not valid is refused. |  | FIPS203-3.3-SHALL-6 FIPS203-7-SHALL-2 FIPS203-7-STEP-2 FIPS203-7.2-SHALL-1 FIPS203-7.2-STEP-1 FIPS203-7.2-STEP-2 |
| A decapsulation key or a ciphertext that is not valid is refused. |  | FIPS203-3.3-SHALL-6 FIPS203-7-STEP-3 FIPS203-7.3-SHALL-1 FIPS203-7.3-SHALL-2 FIPS203-7.3-STEP-1 FIPS203-7.3-STEP-2 FIPS203-7.3-STEP-3 |
| Each part of a ciphertext is in the compare. | A wrong octet anywhere in the ciphertext gives another secret, and the return is the same. | FIPS203-6.3-SHOULD-1 |
| A source with no octets gives no key and no secret. | FIPS 203 sec 7.1 Algorithm 19 steps 3 to 5. A key generation and an encapsulation "shall be performed by the cryptographic module." | FIPS203-3.3-SHOULD-1 FIPS203-3.3-SHALL-2 FIPS203-3.3-MUST-2 FIPS203-3.3-SHALL-4 FIPS203-6-SHOULD-1 FIPS203-6-SHALL-1 FIPS203-7-STEP-1 FIPS203-7.1-ALG-19-STEP-3 FIPS203-7.1-ALG-19-STEP-4 FIPS203-7.1-ALG-19-STEP-5 FIPS203-7.2-ALG-20-STEP-2 FIPS203-7.2-ALG-20-STEP-3 FIPS203-7.2-ALG-20-STEP-4 |
| The check of a key pair. | A key pair from a different source: the two keys must be good, and must belong together. FIPS 203 sec 7.1 steps 2 to 4. | FIPS203-7.1-STEP-2 FIPS203-7.1-STEP-3 FIPS203-7.1-STEP-4 |

## `test_ml_kem_fault`

| Behavior | More | Rule |
| --- | --- | --- |
| An exchange with no fault. |  |  |
| A fault of one load. | A glitch at one load. The first load of an entry is the witness, which has a case of its own. |  |
| A fault of one place. | Gupta, arXiv 2610.30383 sec 2.3: one wrong number at each use of a twiddle. Zero, a number near it and its negative. |  |
| A fault in each layer. | The same paper, sec 4: one fault in each layer leaves 2 of the 256 coefficients of a secret polynomial unknown. |  |
| Each twiddle at zero. | Ravi and others, IACR ePrint 2022/824: one fault of the address gives zero for each twiddle. |  |
| The negatives of a pair. | Two faults of the last layer that keep the order of each root, and the square of each one. |  |
| The table of a different root. | The full table of a different root of the same order. It obeys the law of the table at each place. |  |
| Two faults that agree. | Two faults that agree: the first root is the square of a wrong number, and the check loads the same wrong number. The square of the first root is then not -1, and nothing else of the check shows it. |  |
| A witness that proves nothing. | A witness that gives 1 and not -1 proves nothing of the modulus, so no entry goes on. The number 1 is such a witness. |  |
| The key that does not go out. | What the check keeps back: a fault of the first twiddle gives a public key that is not the one of the seed. The two keys together are the equations of the attack, and the flag is up before the key can go out. |  |

## `test_modn`

| Behavior | More | Rule |
| --- | --- | --- |
| Each modulus gives the values of plain integers. |  |  |
| An even number and a number with a zero word are no modulus. |  |  |
| The octets of a number. | A field that is shorter than the number has the low octets, and the words above a short field are zeros. FIPS 186-5 sec B.2.1 step 1. FIPS 186-5 sec B.2.1 step 1b. FIPS 186-5 sec B.2.1 steps 1c to 3c. FIPS 186-5 sec B.2.2 step 1. FIPS 186-5 sec B.2.2 step 1b. FIPS 186-5 sec B.2.2 steps 1c to 3c. FIPS 186-5 sec B.2.3 step 1. FIPS 186-5 sec B.2.3 step 1b. | FIPS186-5-B.2.1-STEP-1 FIPS186-5-B.2.1-STEP-1b FIPS186-5-B.2.1-STEP-1c FIPS186-5-B.2.1-STEP-2c FIPS186-5-B.2.1-STEP-3c FIPS186-5-B.2.2-SHALL-1 FIPS186-5-B.2.2-STEP-1 FIPS186-5-B.2.2-STEP-1b FIPS186-5-B.2.2-STEP-1c FIPS186-5-B.2.2-STEP-2c FIPS186-5-B.2.2-STEP-3c FIPS186-5-B.2.3-STEP-1 FIPS186-5-B.2.3-STEP-1b FIPS186-5-B.2.3-STEP-1c FIPS186-5-B.2.3-STEP-2c FIPS186-5-B.2.3-STEP-3c |
| The take and the subtract of the modulus. |  |  |

## `test_modn_engine`

| Behavior | More | Rule |
| --- | --- | --- |
| Group 14 takes its products from the engine. |  |  |
| Rsa takes its products from the engine. |  |  |
| P256 takes its products from the engine. |  |  |
| A fault of the engine gives no signature. |  | FIPS186-5-6-MUST-1 |

## `test_p256`

| Behavior | More | Rule |
| --- | --- | --- |
| The multiplications give the points of the affine formulas. | The parameters are constants of the library, and a key can have no others. | RFC5903-3.1-SHOULD-1 RFC5903-3.2-SHOULD-1 RFC5903-3.3-SHOULD-1 FIPS186-5-3.1-SHALL-1 FIPS186-5-3.1-SHALL-2 FIPS186-5-3.3-SHALL-2 FIPS186-5-6.1.2-SHALL-1 FIPS186-5-6.1.2-SHALL-2 FIPS186-5-6.2.2-SHALL-1 FIPS186-5-6.2.2-SHALL-2 FIPS186-5-6.2.2-SHALL-3 FIPS186-5-6.2.2-STEP-1 FIPS186-5-6.2.2-STEP-2 FIPS186-5-6.2.2-STEP-3 FIPS186-5-6.4.2-SHALL-1 FIPS186-5-A.2-SHALL-4 |
| A point with a fault is no point of the curve. | A point with another number is no point of the curve, and the return tells it. | FIPS186-5-6-MUST-1 |

## `test_poly1305`

| Behavior | More | Rule |
| --- | --- | --- |
| The vectors of rfc 8439. |  |  |
| Each length gives the values of openssl. | Each length up to 130 octets, in one part, in two parts at each cut, and in single octets. |  |
| All ones. | The largest numbers in each place. |  |

## `test_prehash`

| Behavior | More | Rule |
| --- | --- | --- |
| The identifier and the digest of each hash. |  |  |
| The strength of each hash. |  |  |
| A number that is no hash. |  |  |

## `test_rsa`

| Behavior | More | Rule |
| --- | --- | --- |
| Pkcs1 gives the signatures of openssl. | RFC 8017 sec 8.2.1 steps 1 to 3. RFC 8017 sec 8.2.2 steps 1 to 4. RFC 8017 sec 9.2 steps 1 to 6. RFC 8017 sec 5.2.1 steps 1 to 3. An identifier or a length that is not the right one makes other octets. | RFC8017-B.1-SHOULD-1 RFC8017-B.1-SHOULD-2 RFC8017-B.1-SHOULD-4 RFC8017-C-MUST-14 FIPS186-5-5.1-SHALL-3 FIPS186-5-5.4-SHALL-2 FIPS186-5-5.4-SHALL-4 FIPS186-5-5.4-SHALL-10 FIPS186-5-5.4-SHALL-11 FIPS186-5-5.4-SHALL-12 FIPS186-5-5.4-SHALL-13 FIPS186-5-5.4-SHALL-14 FIPS186-5-5.4-SHALL-15 FIPS186-5-5.4-STEP-1 FIPS186-5-5.4-STEP-2 |
| Pss gives the signatures of a known salt. | RFC 8017 sec 8.1.1 steps 1 to 3. The salt has the octets of the digest. | RFC8017-8-MUST-1 RFC8017-B.1-SHOULD-1 RFC8017-B.1-SHOULD-2 RFC8017-B.1-SHOULD-4 FIPS186-5-5.1-SHALL-3 FIPS186-5-5.4-SHALL-2 FIPS186-5-5.4-SHALL-4 FIPS186-5-5.4-SHALL-7 FIPS186-5-5.4-SHALL-8 |
| Pss takes a signature and refuses each fault. | RFC 8017 sec 8.1.2 steps 1 to 4. RFC 8017 sec 9.1.2 steps 1 to 14. | RFC8017-8.1-SHOULD-1 RFC8017-9.1-SHOULD-1 FIPS186-5-5.4-SHALL-9 FIPS186-5-5.4-SHOULD-1 FIPS186-5-5.4.1-DEF-1 FIPS186-5-B.6-STEP-18c FIPS186-5-B.10-STEP-10c |
| A signature out of its range is refused. | RFC 8017 sec 8.1.2 step 1 and sec 5.2.2 step 1: the length of a signature, and a number that is not less than the modulus. |  |
| A right signature of a key that is not permitted is refused. | FIPS 186-5 sec 5.1 has an even count of the bits of a modulus. | FIPS186-5-5.4-SHALL-6 |
| The limits of a private exponent. | FIPS 186-5 sec A.1.1 has a private exponent of more than 2^(bits / 2). The octet @p from has the bit of that limit. |  |
| A key that is not valid is refused. |  |  |
| A message with no hash is refused. | RFC 8017 sec 9.1.2 step 1 has a limit of 2^61 - 1 octets for the message. |  |

## `test_rsa_kat`

| Behavior | More | Rule |
| --- | --- | --- |
| Rsa verify sha256 wycheproof. |  |  |
| Rsa verify sha512 wycheproof. |  |  |
| The tables have a small exponent. | Each table has a valid row with the exponent 3. Thus the refusal of it has a test. |  |
| Rsa verify pss sha256 openssl. | RSASSA-PSS (RFC 8017 sec 8.1.2): openssl signed these, and PSS draws a random salt. Thus only a verify can check them. |  |
| The two padding modes do not accept each other. | A PSS signature must not verify as PKCS#1 v1.5, and a v1.5 signature must not verify as PSS. |  |
| Rsa verify rejects the wrong digest. | A SHA-256 row under SHA-512 gives the same block, and the verify expects a different one. Thus no valid vector verifies under the other digest. |  |
| Rsa verify rejects a tampered message. | One flipped message octet must break every valid signature. |  |
| Rsa verify rejects a signature at or above the modulus. | RFC 8017 sec 5.2.2: a signature representative out of range is an error. s + n is congruent to s mod n. Thus a verify that reduces it finds the same block and accepts it. |  |
| Rsa verify refuses a signature of another length. | RFC 8017 sec 8.2.2 step 1: a signature of another length than the modulus is no signature. |  |
| Rsa sign matches openssl. | ---- sign (openssl) -------------------------------------------------------- PKCS#1 v1.5 signing is deterministic in the key, the message and the digest. Thus the signature must be the one openssl produced, octet for octet. The verify then takes it, and it takes none with one flipped octet. |  |
| Vector tables are populated. | The tables have rows of each outcome. Thus no case above passes over an empty table. |  |

## `test_secure_release`

| Behavior | More | Rule |
| --- | --- | --- |
| The release takes the key of a mac. |  | FIPS198-1-6-SHALL-1 SP800-38B-5.3-SHALL-1 |
| The release takes the state of a generator. | The release is the end of an instantiation. SP 800-90A sec 7.4 step 4; SP 800-90A sec 9.4 steps 1d and 2e. | SP800-90A-7.4-STEP-4 SP800-90A-9.4-SHALL-1 SP800-90A-9.4-STEP-1d SP800-90A-9.4-STEP-2e SP800-90A-11.2-SHALL-6 |
| The work of a call is at the other end from the key. | The key is the first take, so it is at the start of the pool. The work of a call is at the end, above each other cell, and the release of that work leaves the key as it was. |  |

## `test_sha3`

| Behavior | More | Rule |
| --- | --- | --- |
| The four digests. | FIPS 202 sec 6.1. The rows of the four digests, and one message of three blocks. A digest comes out right only where each part of the sponge is right: FIPS 202 sec 3.1.2, sec 3.1.3, sec 3.2.1 steps 1 to 3, sec 3.2.2 steps 1 to 4, sec 3.2.3 steps 1 and 2, sec 3.2.4 steps 1 and 2, sec 3.2.5 steps 1 to 4, sec 3.2.5 steps 1b to 5b, sec 3.3 steps 1 to 4, sec 3.4, sec 4 steps 1 to 10, sec 5.1 steps 1 and 2, sec 5.2 and sec B.2. | FIPS202-3.1.2-DEF-1 FIPS202-3.1.3-DEF-1 FIPS202-3.2.1-STEP-1 FIPS202-3.2.1-STEP-2 FIPS202-3.2.1-STEP-3 FIPS202-3.2.2-STEP-1 FIPS202-3.2.2-STEP-2 FIPS202-3.2.2-STEP-3 FIPS202-3.2.2-STEP-4 FIPS202-3.2.3-STEP-1 FIPS202-3.2.3-STEP-2 FIPS202-3.2.4-STEP-1 FIPS202-3.2.4-STEP-2 FIPS202-3.2.5-STEP-1 FIPS202-3.2.5-STEP-2 FIPS202-3.2.5-STEP-3 FIPS202-3.2.5-STEP-4 FIPS202-3.2.5-STEP-1b FIPS202-3.2.5-STEP-2b FIPS202-3.2.5-STEP-3b FIPS202-3.2.5-STEP-4b FIPS202-3.2.5-STEP-5b FIPS202-3.3-STEP-1 FIPS202-3.3-STEP-2 FIPS202-3.3-STEP-3 FIPS202-3.3-STEP-4 FIPS202-3.4-DEF-1 FIPS202-4-STEP-1 FIPS202-4-STEP-2 FIPS202-4-STEP-3 FIPS202-4-STEP-4 FIPS202-4-STEP-5 FIPS202-4-STEP-6 FIPS202-4-STEP-7 FIPS202-4-STEP-8 FIPS202-4-STEP-9 FIPS202-4-STEP-10 FIPS202-5.1-STEP-1 FIPS202-5.1-STEP-2 FIPS202-5.2-DEF-1 FIPS202-6.1-DEF-1 FIPS202-B.2-DEF-1 |
| The two extendable functions. | FIPS 202 sec 6.2. | FIPS202-6.2-DEF-1 |
| A length or a rate of no function is refused. | A length that no hash of sec 6.1 has, and a rate that is not one of the two of sec 6.2. |  |
| A message in parts gives the same digest. | FIPS 202 sec 4 steps 4 and 6: the parts of a message do not change its digest. The parts end before a block edge, on it and past it, and a part of no octets adds nothing. | FIPS202-4-STEP-4 FIPS202-4-STEP-6 |
| A message of one block in single octets. | FIPS 202 sec 4 steps 1 and 2: one octet in each call, for a message of one whole block. The padding then has a block of its own. | FIPS202-4-STEP-1 FIPS202-4-STEP-2 |
| The output in parts is the same output. | FIPS 202 sec 4 steps 8 to 10: three octets in each call, as the sampler of FIPS 203 takes them, give the octets of one long call. The output passes two block edges. | FIPS202-4-STEP-8 FIPS202-4-STEP-9 FIPS202-4-STEP-10 |
| Begin refuses a rate and changes nothing. | A rate of zero, one that leaves no capacity, and one that is not in whole lanes. |  |
| A call out of order is refused. | No output comes before the padding, and no octet goes in behind it. Neither refusal changes the output. |  |
| A working set with no begin takes nothing. |  |  |

## `test_sha512`

| Behavior | More | Rule |
| --- | --- | --- |
| Sha512. | FIPS 180-4 sec 6.4.1 steps 1 and 2, and sec 6.4.2 steps 1 to 4. RFC 6234 sec 8.5, the SHA512 rows. The rows put the padding on each side of its edges. Sec 5.1.2: "The length of the padded message should now be a multiple of 1024 bits." Sec 5.2: "The message and its padding must be parsed into N m-bit blocks." Sec 5.3.5: "For SHA-512, the initial hash value, H(0), shall consist of the following eight 64-bit words". | FIPS180-4-5.1.2-SHOULD-1 FIPS180-4-5.2-MUST-1 FIPS180-4-5.3.5-SHALL-1 FIPS180-4-6.4.1-STEP-1 FIPS180-4-6.4.1-STEP-2 FIPS180-4-6.4.2-STEP-1 FIPS180-4-6.4.2-STEP-2 FIPS180-4-6.4.2-STEP-3 FIPS180-4-6.4.2-STEP-4 |
| Sha384. | Sec 5.3.4: "For SHA-384, the initial hash value, H(0), shall consist of the following eight 64-bit words". RFC 6234 sec 8.5, the SHA384 rows, with the rows of 1, 16 and 227 octets. | FIPS180-4-5.3.4-SHALL-1 FIPS180-4-6.5-SHALL-1 FIPS180-4-6.5-STEP-1 FIPS180-4-6.5-STEP-2 |
| Sha512 224. | Sec 5.3.6: "For SHA-512/224, the initial hash value, H(0), shall consist of the following eight 64-bit words". | FIPS180-4-5.3.6-SHALL-2 FIPS180-4-6.6-SHALL-1 FIPS180-4-6.6-STEP-1 FIPS180-4-6.6-STEP-2 |
| Sha512 256. | Sec 5.3.6: "For SHA-512/256, the initial hash value, H(0), shall consist of the following eight 64-bit words". | FIPS180-4-5.3.6-SHALL-3 FIPS180-4-6.7-SHALL-1 FIPS180-4-6.7-STEP-1 FIPS180-4-6.7-STEP-2 |
| Each cut of a message gives one digest. | The parts of a message do not change its digest. TEST10 has a whole block and a tail, so a cut falls before the block edge, on it and past it. A part of no octets changes nothing. |  |
| Finish leaves the hash open. | The finish entry leaves the running hash as it was: the same digest comes again, and the hash takes the rest of the message. |  |
| Hmac finish after a plain begin stays in the working set. | A digest has no key. Its hmac_finish gives a value of no use, and it stays in the working set, whatever the memory had before begin. |  |
| Hmac sha512 gives the macs of rfc 4231. | RFC 2104 sec 2 and FIPS 198-1 sec 4, with SHA-512. The seven cases of The fifth case has a MAC of 128 bits. | FIPS198-1-1-SHALL-1 FIPS198-1-4-DEF-1 FIPS198-1-5-SHALL-1 |
| Hmac sha512 hashes a key above one block. | A key of one block stays as it is, and one more octet makes the digest of the key the key. | FIPS198-1-3-SHALL-1 |
| Hmac sha512 takes its text in parts. | The text in two parts gives the MAC of the text in one part, and hmac_finish leaves the MAC open. |  |
| Hmac sha384 gives the macs of rfc 4231. | RFC 2104 sec 2 and FIPS 198-1 sec 4, with SHA-384. The seven cases of The fifth case has a MAC of 128 bits. | FIPS198-1-1-SHALL-1 FIPS198-1-4-DEF-1 FIPS198-1-5-SHALL-1 |
| Hmac sha384 hashes a key above one block. | A key of one block stays as it is, and one more octet makes the digest of the key the key. | FIPS198-1-3-SHALL-1 |
| Hmac sha384 takes its text in parts. | The text in two parts gives the MAC of the text in one part, and hmac_finish leaves the MAC open. |  |

## `test_sha_engine`

| Behavior | More | Rule |
| --- | --- | --- |
| Sha1 takes its blocks from the engine. | RFC 6234 sec 8.5, TEST2_1 of SHA-1, and RFC 2202 sec 3, test case 2 of HMAC-SHA-1. The HMAC has two key blocks, one block of the text and one of the inner digest. |  |
| The digest takes its blocks from the engine. | The digest entry gives each block to the engine, and it gives no other block. |  |
| The stream takes its blocks from the engine. |  |  |
| The whole blocks of a message are one call. | The whole blocks of a message are one call, and the padded block is one more. | FIPS180-4-5.2-MUST-1 |
| A block at an odd address gives the same digest. | A block of the message goes to the engine at the address where it lies, which can be odd. |  |
| Sha512 takes its blocks from the engine. | RFC 6234 sec 8.5, TEST2_2 of SHA-512: 112 octets, which take two blocks. |  |

## `test_slh_dsa`

| Behavior | More | Rule |
| --- | --- | --- |
| The keys. | The keys of each set. The check takes a good private key, and it refuses one with a change in each of the three parts that make the root, and in the root. The sets with the letter s take 64 times as long, so two of them are here, and test/acvp has all of them. FIPS 205 sec 4.2 has the types of an address. | FIPS205-3.1-SHALL-5 FIPS205-3.1-SHALL-6 FIPS205-4.2-DEF-1 FIPS205-4.3-DEF-1 FIPS205-5.1-MUST-1 FIPS205-5.1-MUST-2 FIPS205-6.1-MUST-1 FIPS205-6.1-MUST-2 FIPS205-8.2-MUST-1 FIPS205-8.2-MUST-2 FIPS205-8.3-MUST-1 FIPS205-8.4-MUST-1 |
| The signatures agree with openssl. | FIPS 205 sec 7.2 has the check of the layers. FIPS 205 sec 10.2.2 has the hash in front of a signature. FIPS 205 sec 9.3 selects the tree and the key pair too. FIPS 205 sec 4.4 Algorithm 2 steps 1 to 5. FIPS 205 sec 4.4 Algorithm 3 steps 1 to 6. FIPS 205 sec 4.4 Algorithm 4 steps 1 to 13. FIPS 205 sec 5 Algorithm 5 steps 1 to 6. FIPS 205 sec 5.1 Algorithm 6 steps 1 to 14. FIPS 205 sec 5.2 Algorithm 7 steps 1 to 17. FIPS 205 sec 5.3 Algorithm 8 steps 1 to 16. FIPS 205 sec 6.1 Algorithm 9 steps 1 to 13. FIPS 205 sec 6.2 Algorithm 10 steps 1 to 9. FIPS 205 sec 6.3 Algorithm 11 steps 1 to 19. FIPS 205 sec 7.1 Algorithm 12 steps 1 to 17. FIPS 205 sec 7.2 Algorithm 13 steps 1 to 17. FIPS 205 sec 8.1 Algorithm 14 steps 1 to 5. FIPS 205 sec 8.2 Algorithm 15 steps 1 to 13. FIPS 205 sec 8.3 Algorithm 16 steps 1 to 11. FIPS 205 sec 8.4 Algorithm 17 steps 1 to 25. | FIPS205-3.1-SHALL-7 FIPS205-3.2-SHOULD-1 FIPS205-4.1-DEF-1 FIPS205-4.4-MUST-1 FIPS205-4.4-ALG-2-STEP-1 FIPS205-4.4-ALG-2-STEP-2 FIPS205-4.4-ALG-2-STEP-3 FIPS205-4.4-ALG-2-STEP-4 FIPS205-4.4-ALG-2-STEP-5 FIPS205-4.4-ALG-3-STEP-1 FIPS205-4.4-ALG-3-STEP-2 FIPS205-4.4-ALG-3-STEP-3 FIPS205-4.4-ALG-3-STEP-4 FIPS205-4.4-ALG-3-STEP-5 FIPS205-4.4-ALG-3-STEP-6 FIPS205-4.4-ALG-4-STEP-1 FIPS205-4.4-ALG-4-STEP-2 FIPS205-4.4-ALG-4-STEP-3 FIPS205-4.4-ALG-4-STEP-4 FIPS205-4.4-ALG-4-STEP-5 FIPS205-4.4-ALG-4-STEP-6 FIPS205-4.4-ALG-4-STEP-7 FIPS205-4.4-ALG-4-STEP-8 FIPS205-4.4-ALG-4-STEP-9 FIPS205-4.4-ALG-4-STEP-10 FIPS205-4.4-ALG-4-STEP-11 FIPS205-4.4-ALG-4-STEP-12 FIPS205-4.4-ALG-4-STEP-13 FIPS205-5-MUST-1 FIPS205-5-MUST-2 FIPS205-5-ALG-5-STEP-1 FIPS205-5-ALG-5-STEP-2 FIPS205-5-ALG-5-STEP-3 FIPS205-5-ALG-5-STEP-4 FIPS205-5-ALG-5-STEP-5 FIPS205-5-ALG-5-STEP-6 FIPS205-5.1-ALG-6-STEP-1 FIPS205-5.1-ALG-6-STEP-2 FIPS205-5.1-ALG-6-STEP-3 FIPS205-5.1-ALG-6-STEP-4 FIPS205-5.1-ALG-6-STEP-5 FIPS205-5.1-ALG-6-STEP-6 FIPS205-5.1-ALG-6-STEP-7 FIPS205-5.1-ALG-6-STEP-8 FIPS205-5.1-ALG-6-STEP-9 FIPS205-5.1-ALG-6-STEP-10 FIPS205-5.1-ALG-6-STEP-11 FIPS205-5.1-ALG-6-STEP-12 FIPS205-5.1-ALG-6-STEP-13 FIPS205-5.1-ALG-6-STEP-14 FIPS205-5.2-MUST-1 FIPS205-5.2-MUST-2 FIPS205-5.2-ALG-7-STEP-1 FIPS205-5.2-ALG-7-STEP-2 FIPS205-5.2-ALG-7-STEP-3 FIPS205-5.2-ALG-7-STEP-4 FIPS205-5.2-ALG-7-STEP-5 FIPS205-5.2-ALG-7-STEP-6 FIPS205-5.2-ALG-7-STEP-7 FIPS205-5.2-ALG-7-STEP-8 FIPS205-5.2-ALG-7-STEP-9 FIPS205-5.2-ALG-7-STEP-10 FIPS205-5.2-ALG-7-STEP-11 FIPS205-5.2-ALG-7-STEP-12 FIPS205-5.2-ALG-7-STEP-13 FIPS205-5.2-ALG-7-STEP-14 FIPS205-5.2-ALG-7-STEP-15 FIPS205-5.2-ALG-7-STEP-16 FIPS205-5.2-ALG-7-STEP-17 FIPS205-5.3-MUST-1 FIPS205-5.3-MUST-2 FIPS205-5.3-ALG-8-STEP-1 FIPS205-5.3-ALG-8-STEP-2 FIPS205-5.3-ALG-8-STEP-3 FIPS205-5.3-ALG-8-STEP-4 FIPS205-5.3-ALG-8-STEP-5 FIPS205-5.3-ALG-8-STEP-6 FIPS205-5.3-ALG-8-STEP-7 FIPS205-5.3-ALG-8-STEP-8 FIPS205-5.3-ALG-8-STEP-9 FIPS205-5.3-ALG-8-STEP-10 FIPS205-5.3-ALG-8-STEP-11 FIPS205-5.3-ALG-8-STEP-12 FIPS205-5.3-ALG-8-STEP-13 FIPS205-5.3-ALG-8-STEP-14 FIPS205-5.3-ALG-8-STEP-15 FIPS205-5.3-ALG-8-STEP-16 FIPS205-6.1-MUST-1 FIPS205-6.1-MUST-2 FIPS205-6.1-ALG-9-STEP-1 FIPS205-6.1-ALG-9-STEP-2 FIPS205-6.1-ALG-9-STEP-3 FIPS205-6.1-ALG-9-STEP-4 FIPS205-6.1-ALG-9-STEP-5 FIPS205-6.1-ALG-9-STEP-6 FIPS205-6.1-ALG-9-STEP-7 FIPS205-6.1-ALG-9-STEP-8 FIPS205-6.1-ALG-9-STEP-9 FIPS205-6.1-ALG-9-STEP-10 FIPS205-6.1-ALG-9-STEP-11 FIPS205-6.1-ALG-9-STEP-12 FIPS205-6.1-ALG-9-STEP-13 FIPS205-6.2-MUST-1 FIPS205-6.2-MUST-2 FIPS205-6.2-ALG-10-STEP-1 FIPS205-6.2-ALG-10-STEP-2 FIPS205-6.2-ALG-10-STEP-3 FIPS205-6.2-ALG-10-STEP-4 FIPS205-6.2-ALG-10-STEP-5 FIPS205-6.2-ALG-10-STEP-6 FIPS205-6.2-ALG-10-STEP-7 FIPS205-6.2-ALG-10-STEP-8 FIPS205-6.2-ALG-10-STEP-9 FIPS205-6.3-MUST-1 FIPS205-6.3-MUST-2 FIPS205-6.3-ALG-11-STEP-1 FIPS205-6.3-ALG-11-STEP-2 FIPS205-6.3-ALG-11-STEP-3 FIPS205-6.3-ALG-11-STEP-4 FIPS205-6.3-ALG-11-STEP-5 FIPS205-6.3-ALG-11-STEP-6 FIPS205-6.3-ALG-11-STEP-7 FIPS205-6.3-ALG-11-STEP-8 FIPS205-6.3-ALG-11-STEP-9 FIPS205-6.3-ALG-11-STEP-10 FIPS205-6.3-ALG-11-STEP-11 FIPS205-6.3-ALG-11-STEP-12 FIPS205-6.3-ALG-11-STEP-13 FIPS205-6.3-ALG-11-STEP-14 FIPS205-6.3-ALG-11-STEP-15 FIPS205-6.3-ALG-11-STEP-16 FIPS205-6.3-ALG-11-STEP-17 FIPS205-6.3-ALG-11-STEP-18 FIPS205-6.3-ALG-11-STEP-19 FIPS205-7.1-ALG-12-STEP-1 FIPS205-7.1-ALG-12-STEP-2 FIPS205-7.1-ALG-12-STEP-3 FIPS205-7.1-ALG-12-STEP-4 FIPS205-7.1-ALG-12-STEP-5 FIPS205-7.1-ALG-12-STEP-6 FIPS205-7.1-ALG-12-STEP-7 FIPS205-7.1-ALG-12-STEP-8 FIPS205-7.1-ALG-12-STEP-9 FIPS205-7.1-ALG-12-STEP-10 FIPS205-7.1-ALG-12-STEP-11 FIPS205-7.1-ALG-12-STEP-12 FIPS205-7.1-ALG-12-STEP-13 FIPS205-7.1-ALG-12-STEP-14 FIPS205-7.1-ALG-12-STEP-15 FIPS205-7.1-ALG-12-STEP-16 FIPS205-7.1-ALG-12-STEP-17 FIPS205-7.2-ALG-13-STEP-1 FIPS205-7.2-ALG-13-STEP-2 FIPS205-7.2-ALG-13-STEP-3 FIPS205-7.2-ALG-13-STEP-4 FIPS205-7.2-ALG-13-STEP-5 FIPS205-7.2-ALG-13-STEP-6 FIPS205-7.2-ALG-13-STEP-7 FIPS205-7.2-ALG-13-STEP-8 FIPS205-7.2-ALG-13-STEP-9 FIPS205-7.2-ALG-13-STEP-10 FIPS205-7.2-ALG-13-STEP-11 FIPS205-7.2-ALG-13-STEP-12 FIPS205-7.2-ALG-13-STEP-13 FIPS205-7.2-ALG-13-STEP-14 FIPS205-7.2-ALG-13-STEP-15 FIPS205-7.2-ALG-13-STEP-16 FIPS205-7.2-ALG-13-STEP-17 FIPS205-8.1-MUST-1 FIPS205-8.1-MUST-2 FIPS205-8.1-MUST-3 FIPS205-8.1-ALG-14-STEP-1 FIPS205-8.1-ALG-14-STEP-2 FIPS205-8.1-ALG-14-STEP-3 FIPS205-8.1-ALG-14-STEP-4 FIPS205-8.1-ALG-14-STEP-5 FIPS205-8.2-MUST-1 FIPS205-8.2-MUST-2 FIPS205-8.2-ALG-15-STEP-1 FIPS205-8.2-ALG-15-STEP-2 FIPS205-8.2-ALG-15-STEP-3 FIPS205-8.2-ALG-15-STEP-4 FIPS205-8.2-ALG-15-STEP-5 FIPS205-8.2-ALG-15-STEP-6 FIPS205-8.2-ALG-15-STEP-7 FIPS205-8.2-ALG-15-STEP-8 FIPS205-8.2-ALG-15-STEP-9 FIPS205-8.2-ALG-15-STEP-10 FIPS205-8.2-ALG-15-STEP-11 FIPS205-8.2-ALG-15-STEP-12 FIPS205-8.2-ALG-15-STEP-13 FIPS205-8.3-MUST-1 FIPS205-8.3-ALG-16-STEP-1 FIPS205-8.3-ALG-16-STEP-2 FIPS205-8.3-ALG-16-STEP-3 FIPS205-8.3-ALG-16-STEP-4 FIPS205-8.3-ALG-16-STEP-5 FIPS205-8.3-ALG-16-STEP-6 FIPS205-8.3-ALG-16-STEP-7 FIPS205-8.3-ALG-16-STEP-8 FIPS205-8.3-ALG-16-STEP-9 FIPS205-8.3-ALG-16-STEP-10 FIPS205-8.3-ALG-16-STEP-11 FIPS205-8.4-MUST-1 FIPS205-8.4-ALG-17-STEP-1 FIPS205-8.4-ALG-17-STEP-2 FIPS205-8.4-ALG-17-STEP-3 FIPS205-8.4-ALG-17-STEP-4 FIPS205-8.4-ALG-17-STEP-5 FIPS205-8.4-ALG-17-STEP-6 FIPS205-8.4-ALG-17-STEP-7 FIPS205-8.4-ALG-17-STEP-8 FIPS205-8.4-ALG-17-STEP-9 FIPS205-8.4-ALG-17-STEP-10 FIPS205-8.4-ALG-17-STEP-11 FIPS205-8.4-ALG-17-STEP-12 FIPS205-8.4-ALG-17-STEP-13 FIPS205-8.4-ALG-17-STEP-14 FIPS205-8.4-ALG-17-STEP-15 FIPS205-8.4-ALG-17-STEP-16 FIPS205-8.4-ALG-17-STEP-17 FIPS205-8.4-ALG-17-STEP-18 FIPS205-8.4-ALG-17-STEP-19 FIPS205-8.4-ALG-17-STEP-20 FIPS205-8.4-ALG-17-STEP-21 FIPS205-8.4-ALG-17-STEP-22 FIPS205-8.4-ALG-17-STEP-23 FIPS205-8.4-ALG-17-STEP-24 FIPS205-8.4-ALG-17-STEP-25 FIPS205-11-SHALL-1 FIPS205-11-SHALL-2 FIPS205-11-SHALL-3 FIPS205-11.1-SHALL-1 FIPS205-11.2.1-SHALL-1 FIPS205-11.2.2-SHALL-1 |
| A changed signature. | One octet that changes in each part of the signature and in each part of the public key. |  |
| The random octets. | The random octets go into the signature, and a source that has none gives no key and no signature. The library has the hedged ones alone. | FIPS205-3.1-SHALL-1 FIPS205-3.2-MUST-1 FIPS205-9-SHOULD-1 FIPS205-9-SHALL-1 FIPS205-9.1-SHALL-1 FIPS205-9.1-SHALL-2 FIPS205-9.1-SHOULD-1 FIPS205-9.2-SHOULD-1 FIPS205-9.2-SHALL-1 FIPS205-9.2-SHOULD-2 FIPS205-10-SHOULD-1 FIPS205-10.1-SHALL-1 FIPS205-10.2-SHALL-1 |
| A message that is not permitted. | An unknown form, a context that is too long, a hash that is weaker than the set, and a number that is no hash. |  |
| An unknown set and a wrong length. | An unknown set and a length of a different set. | FIPS205-3.1-SHALL-4 |
| The largest sizes. | The largest sizes are those of the sets. |  |

## `test_sntrup761`

| Behavior | More | Rule |
| --- | --- | --- |
| The vector of openssh. |  |  |
| The octets of the reference. |  |  |
| The key in the private key. |  |  |
| A changed ciphertext. | A change of each part of the ciphertext gives a different secret, and it is the same one each time. |  |
| A polynomial with no inverse. | The polynomial with zeros alone has no inverse, so the next one takes its place. |  |
| A source with no octets. |  |  |
| A wrong length. |  |  |

## `test_x25519`

| Behavior | More | Rule |
| --- | --- | --- |
| The vectors of rfc 7748. | The second vector has that bit. "For X25519, the unused, most significant bit MUST be zero." | RFC7748-5-MUST-1 RFC7748-5-MUST-3 |
| A thousand turns. | The chain of RFC 7748 sec 5.2, where each result is the next scalar and the scalar is the next point. |  |
| The exchange of rfc 7748. |  |  |
| The values of openssl. |  |  |
| A point that is not canonical. | The number p + 9 is the base point. | RFC7748-5-MUST-2 |
| A point of small order. | RFC 7748 sec 6.1: a point of small order gives zeros, and the entry says so. |  |
