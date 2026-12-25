# The NIST documents

The text of each NIST document that the crypto of `src/` obeys. `tools/dev_env/rfc.py --audit` compares each quotation in a
comment with these files, and `tools/dev_env/tracematrix.py` takes its clauses from them.

| Document | Title | File | SHA-256 of the PDF |
| --- | --- | --- | --- |
| [FIPS 180-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf) | Secure Hash Standard (SHS), August 2015 | `fips180-4.txt` | `0455b406d89648d20cbde375561e19c245b9815e894164c2670772e3d54deb82` |
| [FIPS 197](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf) | Advanced Encryption Standard (AES), update 1, May 2023 | `fips197.txt` | `62c86eb567f13edb8f71826e985da870b04ef6381634f303cdb16e84d47becd1` |
| [SP 800-38B](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38B.pdf) | The CMAC Mode for Authentication, May 2005, with the updates of October 2016 | `sp800-38b.txt` | `da9dc0f1e1f08af917caf4a831a7497cf18997b8046353af89570a812f1ec5a2` |
| [SP 800-38G](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38G.pdf) | Methods for Format-Preserving Encryption, March 2016 | `sp800-38g.txt` | `27b192209e600e1b43d24f3aff6b23f0b118faeb0fe9fb2b18179b9b58669bda` |
| [FIPS 202](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf) | SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions, August 2015 | `fips202.txt` | `1592607831ff0908cc590632ce371c6c95e94025bb1a0c8ae90a4d0ec1ed025e` |
| [FIPS 198-1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.198-1.pdf) | The Keyed-Hash Message Authentication Code (HMAC), July 2008 | `fips198-1.txt` | `67661ba1407b391c799ff407471de18f36697af51d78a777e817c067ac30da23` |
| [SP 800-38A](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf) | Recommendation for Block Cipher Modes of Operation: Methods and Techniques, December 2001 | `sp800-38a.txt` | `66821162de1e7130c5fb5eedb22140d8d6d013ec51af4550bb095c2a9481a00e` |
| [SP 800-38C](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38c.pdf) | The CCM Mode for Authentication and Confidentiality, May 2004, with the updates of July 2007 | `sp800-38c.txt` | `16ec6f99424192757b5b9928a7dcf41817be3aaf85d48366740dfdf7c16db250` |
| [SP 800-38D](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf) | Galois/Counter Mode (GCM) and GMAC, November 2007 | `sp800-38d.txt` | `d99f3921ccebca049e7522426553aba071dae14ec3d5b6041e8c111a6cb57bba` |
| [SP 800-108](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf) | Recommendation for Key Derivation Using Pseudorandom Functions, revision 1, August 2022, update 1 | `sp800-108.txt` | `7f7603e92a69590acd4330a5c6193b6b3093b87a5387b124a1050f4d25a10e07` |
| [SP 800-90A](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf) | Random Number Generation Using Deterministic Random Bit Generators, revision 1, June 2015 | `sp800-90a.txt` | `d58e3dac4aaa5971c9a6a20a9bd5c13e2f1930cd1a199c0c00f768e7327355e2` |
| [SP 800-90B](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90B.pdf) | Recommendation for the Entropy Sources Used for Random Bit Generation, January 2018 | `sp800-90b.txt` | `9b0dd77131ade3617a91cd8457fa09e0dc354c273bb2220a6afeaca16e5defe7` |
| [SP 800-90C](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90C.pdf) | Recommendation for Random Bit Generator (RBG) Constructions, September 2025 | `sp800-90c.txt` | `22dc2de903b2fe602fa0729c38b9512927ad96ef5669a3da8a0ffb4d22c8e6d8` |
| [FIPS 186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf) | Digital Signature Standard (DSS), February 2023 | `fips186-5.txt` | `fbb9c7c2ba442f03c57b63b43c888311903c9d0f29f89b06efdebd9b619140c5` |
| [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) | Module-Lattice-Based Key-Encapsulation Mechanism Standard, August 2024 | `fips203.txt` | `fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac` |
| [FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) | Module-Lattice-Based Digital Signature Standard, August 2024 | `fips204.txt` | `57239b9f84c03227eda3ca0991204dc7764c79af9ce2e6824eda774918d46b6b` |
| [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) | Stateless Hash-Based Digital Signature Standard, August 2024 | `fips205.txt` | `8ef34228276f3386d23cb0da8c14592b8cfb0db3358016bba64df7a004f8d13d` |
| [SP 800-208](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf) | Recommendation for Stateful Hash-Based Signature Schemes, October 2020 | `sp800-208.txt` | `9ac6bee3da878e883874847b40f80d2265d6268385d8201f866581437533465f` |

NIST publishes a PDF and no text. Each file here is the PDF in its reading order, by `pdftotext -raw`, with no page number
and no running title. That text has no superscript: 2<sup>32</sup> is `232`, and K<sub>1</sub> is `K1`. For a formula, read
the PDF. The words and the numbers of the steps are the ones of the PDF.

The PDF of FIPS 197 maps its glyph for "fi" to the letter "f" alone, so each reader gives "defned" for "defined". The file
here has the word that the page shows.
