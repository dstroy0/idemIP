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

NIST publishes a PDF and no text. Each file here is the PDF in its reading order, by `pdftotext -raw`, with no page number
and no running title. That text has no superscript: 2<sup>32</sup> is `232`, and K<sub>1</sub> is `K1`. For a formula, read
the PDF. The words and the numbers of the steps are the ones of the PDF.

The PDF of FIPS 197 maps its glyph for "fi" to the letter "f" alone, so each reader gives "defned" for "defined". The file
here has the word that the page shows.
