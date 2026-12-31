# What `base` does

The cases of `test/` make this page, and `tools/dev_env/behavior.py --write` writes it.

## `test_aes_cmac`

| Behavior | More | Rule |
| --- | --- | --- |
| Rfc4493 sec4 the four examples. | RFC 4493 sec 4: no octet, one full block, a short last block, and four full blocks. The parts that a message comes in do not change its MAC. The key is the one that | RFC4493-2.2-MUST-1 RFC4493-2.2-MUST-2 RFC4493-2.4-MUST-1 RFC4493-2.4-MUST-2 FIPS197-A.1-DEF-1 |
| Other keys and lengths match openssl. |  |  |

## `test_checksum`

| Behavior | More | Rule |
| --- | --- | --- |
| Rfc1071 section3 example. | RFC 1071 sec 3, the "Normal Order" column: Sum1 is 2ddf0 before the carries fold, Sum2 is ddf2 after, and the checksum is Sum2's complement. sec 1's end-around carry adds "any overflows from the most significant bits ... into the least significant bits", and repeating that until there are none left makes the two one number written two ways; the accumulator reports it folded, which is what makes the value the same however a span was split or whichever route a call took through it. | RFC1071-1-MUST-1 |
| Rfc1071 byte order independence. | RFC 1071 sec 3 also sums the same octets byte-swapped and reaches f2dd, whose final swap is ddf2 again. Section 2(B): "consistently swapping bytes simply rotates the bits within the sum". |  |
| Checksum over itself is zero. | RFC 1071 sec 1: a span carrying its own checksum sums to all ones, whose complement is zero. |  |
| Checksum over a changed span is not valid. | A span whose checksum does not match its octets does not sum to all ones, so it does not verify. |  |
| Odd length pads high half. | RFC 1071 sec 1: an odd count takes the final byte as [Z,0]. The pad completes the word and is never sent, so a trailing zero byte cannot change the result. |  |
| Accumulation splits. | The sum is order independent over 16-bit words (RFC 1071 sec 1, "byte order independence" and the associativity of the one's complement add), so accumulating in two calls matches one. |  |
| Empty span. | An empty span contributes nothing, so the complement of zero is all ones. |  |
| The word path matches the section 1 definition. | sec 2 (C)'s parallel sum is only the same number if it agrees with sec 1 for every length and at every address a span can begin at. A word covers eight octets at most, so a run of nine start offsets crosses every alignment a word load can meet, and lengths through 96 cross the word loop's entry, its body and its tail. The bytes are a fixed pattern with a 0xFF run and a zero run in it, so a carry lands inside the loop rather than only at the fold. | RFC1071-2-MUST-1 |
| A split sum matches a whole one at every cut. | A running sum is the same number however the span was cut, which is what lets a pseudo-header and a payload be summed in two calls. Every cut point of a span is taken, so a cut that lands mid-word is covered as well as one that lands on a word boundary. |  |
| A sealed span verifies at every length. | sec 1: a span carrying its own checksum sums to all ones, whose complement is zero. Run over every length the word path takes, so a sealed span verifies whichever route the sum went. |  |

## `test_clock`

| Behavior | More | Rule |
| --- | --- | --- |
| A refresh reports the reading it was handed. |  |  |
| The epoch climbs through a reading that wraps. | The whole point of the epoch: a reading that turns over goes on climbing. |  |
| Now and the epoch disagree once the reading has wrapped. | now() is the reading verbatim and is NOT the epoch: past one wrap they disagree, which is the confusion the header exists to stop. |  |
| Many wraps each raise the epoch by one period. |  |  |
| A refresh leaves the stamp where it was. | Refreshing is every pass; taking a stamp is a separate decision, so a refresh must not move one. |  |
| Opening a pass takes the reading standing now. |  |  |
| Elapsed survives a wrap between the stamp and the reading. | The elapsed difference is taken unsigned between two of the caller's own readings, so a wrap between the stamp and the reading subtracts out. |  |
| A lifetime in seconds scales exactly. |  |  |
| The widest lifetime still lands ahead of a stamp. | RFC 8106 sec 5.1 and RFC 4862 sec 5.5.3 both state a lifetime in a 32-bit seconds field. The widest finite one has to land ahead of a stamp taken now, or a deadline would sit behind it. |  |
| A split epoch rejoins to itself. |  |  |
| The loose word extension matches a refresh. | idemip_ms_extend is the same wrap rule over two words a module keeps itself, so it must answer what a refresh answers. |  |
| The configured window is a window. | The window is a window, and its ceiling fits the thirty bits of a pad. |  |
| A cleared slot holds the default pad and no result. | clear sets each slot to the default pad, with no result held. |  |
| The entry runs once for each held result. | The entry runs on the first call. The calls after it run no entry until the result goes. |  |
| The release never comes before the pad. | The release comes on the first call at or past the pad, and on no call before it. |  |
| Two costs inside the pad release at the same reading. | Two bodies of different cost inside the pad give their results at the same reading. |  |
| A late call reports over and keeps the pad. | A late call gives the result with OVER, and the pad stays: the gap is the caller's, not the body's. |  |
| An overrun raises the pad to the cost of the body. | A body that overruns its pad gives its result at once. The pad walks up to its cost, except at LITERAL. |  |
| The pad never walks down. | A pad never walks down, however many bodies fit it with room to spare. |  |
| The pad never passes the ceiling. | A pad never passes the ceiling. |  |
| A held result waits out the pad across a wrap. | The difference of two readings subtracts a wrap out, so a held call across the wrap still waits. |  |
| A busy body runs again after its release. | An entry that answers IDEMIP_BUSY itself gives it at the release. The next call runs the entry again, as for an entry with no pad. |  |
| A call writes the slot of its own thread. | A call writes the slot of its own thread place and no other slot. |  |
| A slot with no pad gives its result at once. | A pad of zero is no pad. The first call gives the result of the body at once, with UNSET, and a later overrun does not walk a pad that is not set. |  |
| The state and the pad share no bit. | The state of a release sits in the top of the word, and the pad in the low bits never reaches it. |  |
| The sooner of two waits. | A wait is a distance on a clock that wraps: a deadline behind the clock is due, and the smaller of two waits stays. |  |
| A span gives its whole seconds. | The same for a clock of 64 bits. A deadline that is far has a wait with a bound, so a unit sees each wrap of the clock of 32 bits. |  |
| The nearer of two waits. |  |  |

## `test_md5`

| Behavior | More | Rule |
| --- | --- | --- |
| Rfc1321 a5 the test suite. | RFC 1321 Appendix A.5. The sixth message leaves no room for the length in its block, and the seventh spans more than one block. |  |
| The parts of a message do not change its digest. | The digest is over the message, and not over the parts it came in. |  |
| Rfc2202 sec2 the cases with a short key. | RFC 2202 sec 2, test cases 1 to 5: a key no longer than the block. |  |
| Rfc2202 sec2 the cases with a key past the block. | RFC 2202 sec 2, test cases 6 and 7: a key of 80 octets, which RFC 2104 sec 2 hashes first. |  |

## `test_permute`

| Behavior | More | Rule |
| --- | --- | --- |
| The places match the independent model. |  |  |
| Each value has its own place. | Each value of a width has its own place below 2^width, for an even width and an odd one. |  |
| The key and the tweak each select the permutation. | SP 800-38G Appendix C: another tweak is another permutation, and so is another key. |  |

## `test_refusals`

| Behavior | More | Rule |
| --- | --- | --- |
| Each entry takes a null borrow. |  |  |
| Each entry refuses a borrow with no clear. |  |  |
| Each entry takes operands of zero. |  |  |

## `test_scale`

| Behavior | More | Rule |
| --- | --- | --- |
| A product past 32 bits keeps each octet. |  |  |
| The remainder of one call goes into the next. |  |  |
| A quotient past 32 bits is the largest one. |  |  |
| A guess that is too high comes down. | The top half of the divisor gives the first guess of a digit, and the guess can be one or two too high. |  |
| Each edge times each edge over each edge. |  |  |
| A sum past 32 bits is the largest one. |  |  |

## `test_sha1`

| Behavior | More | Rule |
| --- | --- | --- |
| The digests that nist publishes. | The message of no octet, of one block, of two blocks where the length has no room in the first, and of one million octets. |  |
| The parts of a message do not change its digest. | The digest is over the message, and not over the parts it came in. |  |
| Rfc2202 sec3 the cases with a short key. | RFC 2202 sec 3, cases 1 to 5: a key no longer than the block. |  |
| Rfc2202 sec3 the cases with a key past the block. | RFC 2202 sec 3, cases 6 and 7: a key of 80 octets, which RFC 2104 sec 2 hashes first. |  |

## `test_sha256`

| Behavior | More | Rule |
| --- | --- | --- |
| The empty message. | The empty message: no whole block, and the padded block holds only the mark and the length. |  |
| The one block message. | The example of NIST with one block, the message abc. |  |
| The two block message. | The example of NIST with two blocks: 56 octets leave no room for the 64-bit length in the same block, so the length takes a block of its own (FIPS 180-4 sec 5.1.1). | FIPS180-4-5.1.1-DEF-1 |
| Fifty five octets fit one block. | 55 octets are the most that the mark and the length still fit behind in one block. |  |
| A whole block leaves no tail. | A whole block compresses where it lies, and nothing of the message is left for the padded block. |  |
| A message past one block. | A whole block, then a tail of 48 octets. |  |
| A word past the digest reads zero. | The digest is eight words. An index past H(7) names none of them. |  |
| The stream gives the digests of rfc 6234. | RFC 6234 sec 8.5, the SHA256 rows. TEST3 is one million 'a', and TEST4 is 64 octets ten times. |  |
| The stream gives the sha224 digests of rfc 6234. | Sec 5.3.2: "For SHA-224, the initial hash value, H(0), shall consist of the following eight 32-bit words". RFC 6234 sec 8.5, the SHA224 rows, and the digest of the empty message. | FIPS180-4-5.3.2-SHALL-1 FIPS180-4-6.3-SHALL-1 FIPS180-4-6.3-STEP-1 FIPS180-4-6.3-STEP-2 |
| Each cut of a message gives one digest. | The parts of a message do not change its digest. The message has two blocks and a tail, so a cut falls before a block edge, on it and past it. A part of no octets changes nothing. |  |
| Finish leaves the stream open. | The finish entry leaves the running hash as it was: the same digest comes again, and the stream takes the rest of the message. |  |
| Hmac sha256 gives the macs of rfc 4231. | RFC 2104 sec 2 and FIPS 198-1 sec 4, with SHA-256. The seven cases of The fifth case has a MAC of 128 bits. | FIPS198-1-1-SHALL-1 FIPS198-1-4-DEF-1 FIPS198-1-5-SHALL-1 |
| Hmac sha256 hashes a key above one block. | A key of one block stays as it is, and one more octet makes the digest of the key the key. | FIPS198-1-3-SHALL-1 |
| Hmac sha256 takes its text in parts. | The text in two parts gives the MAC of the text in one part, and hmac_finish leaves the MAC open. |  |

## `test_shuffle`

| Behavior | More | Rule |
| --- | --- | --- |
| A list of one or none stays as it is. | A list of no code or of one code has one order, and no octet of it is read or written. |  |
| Each order comes equally often. | Each of the six orders of three codes comes about as often as another, and no code goes missing. |  |

## `test_span`

| Behavior | More | Rule |
| --- | --- | --- |
| A zeroed span reads zero at every length and alignment. | A zeroed span is zero at every length and from every address a span can begin at. |  |
| One set octet anywhere makes a span not zero. | One octet set anywhere in a span is what makes it not zero, wherever the span begins and whichever side of the word loop's boundary that octet falls on. The octet outside the span must not be read. |  |
| Equality matches the definition at every length and alignment. | Two spans are the same exactly when every octet is, and one octet apart anywhere is what makes them differ. |  |
| An empty span is zero and equal. | An empty span holds no octet that could differ, so it is zero and it equals anything. |  |
| The address widths the call sites use. | The two spans a stack actually hands them: RFC 4291 sec 2 addresses are sixteen octets and RFC 791 sec 3.1 ones are four, and both are what a word loop plus its tail has to cover exactly. |  |

## `test_wire_audit`

| Behavior | More | Rule |
| --- | --- | --- |
| The audit catches a timestamp option. |  |  |
| The audit catches an unknown ipv4 option. |  |  |
| The audit catches a routing header. |  |  |
| The audit reads the packet in a tunnel. | A packet in a tunnel of protocol 41 is read as one on a link is. |  |
| The audit reads the datagram in a packet of ipv6. | A datagram in a packet of IPv6 has the same rules. One in a fragment has no whole header, so no rule reads it. |  |
| The audit catches a retired icmp message. |  |  |
| The audit catches an experimental tcp option. |  |  |
| The audit catches ecn on a segment with no data. |  |  |
| The audit catches the udp options that are not sent. |  |  |
| The audit finds the udp options behind an odd length. | RFC 9868 sec 9 puts a zero ahead of the OCS where the user data has an odd length. |  |
| The audit reads the options of a udp fragment and not its data. | The data of a user has any octet, and an option ahead of it is still one of the library. |  |
| The audit catches the name of a host in dhcp. |  |  |
| The audit catches an option of dhcpv6 that is not sent. |  |  |
| The audit catches an edns option. |  |  |
| The audit catches a frame of 802 3. |  |  |
| The audit catches a redirect for a network. |  |  |
| The audit catches an extension structure. |  |  |
| The audit catches an experimental number. |  |  |
| The audit catches a hop by hop option. |  |  |
| The audit catches the other fields of dhcp. |  |  |
| The audit catches another question. |  |  |
| The audit catches a question to a group. |  |  |
| The audit reads a tagged frame and no later fragment. | A tag of 802.1Q moves the packet, and a later fragment has no header of its protocol. |  |
