# What `udp` does

The cases of `test/` make this page, and `tools/dev_env/behavior.py --write` writes it.

## `test_udp`

| Behavior | More | Rule |
| --- | --- | --- |
| Field offsets are the rfc 768 figure. | RFC 768, Format: Source Port at bits 0-15, Destination Port at 16-31, then Length and Checksum in the second 32-bit word. Eight octets, four fields, none packed. |  |
| Accessors read the figure fields. |  |  |
| Accessors read at an odd address. | The header sits 20 bytes into an option-free IPv4 header that itself starts 14 bytes into an Ethernet frame, so it is read at an odd address in the frame it arrived in. |  |
| Two headers side by side do not read each other. | Two datagrams back to back: each accessor reads its own eight octets and never the next one's. |  |
| Length of eight is the minimum. |  |  |
| Length below eight is refused. |  |  |
| Payload len is length less the header. |  |  |
| A short length cannot wrap the payload len. | A Length of one would underflow to 65529 if the subtraction were unguarded. |  |
| Build writes the four fields and clears the checksum. |  |  |
| Build round trips through the accessors. |  |  |
| Each setter writes only its own field. | Each setter writes two octets at its own offset and leaves the other three fields alone. |  |
| An unused source port is zero. | RFC 768: Source Port is optional, "If not used, a value of zero is inserted." |  |
| Checksum over an odd length datagram. | Odd payload: RFC 768's "padded with zero octets at the end (if necessary) to make a multiple of two octets" is the pad, and it is summed rather than sent. |  |
| Checksum over an even length datagram. |  |  |
| Checksum over a bare header. |  |  |
| A computed zero is transmitted as all ones. | Without that substitution this datagram would go out claiming no checksum at all. |  |
| All zero means no checksum was generated. | So the two representations of zero are not interchangeable on the wire. |  |
| Compute never returns the no checksum value. | A computed checksum never comes back as the value that means "none", so the two cases can never collide however the datagram is built. |  |
| The pseudo header covers the addresses the protocol and the length. | RFC 768: the pseudo-header "contains the source address, the destination address, the protocol, and the UDP length. This information gives protection against misrouted datagrams." Each of the four therefore has to move the result. |  |
| Udp is protocol seventeen. |  |  |
| Cksum write stores what compute returned. |  |  |
| Cksum write repeats. | The field is cleared before the sum, so writing it a second time over an already-checksummed datagram lands on the same value rather than folding the old one in. |  |
| A carried checksum verifies and a flipped bit does not. | RFC 1071 sec 1: a span that already carries its checksum sums to all ones, which complements to zero. One flipped bit anywhere in the datagram breaks it. |  |
| A misrouted datagram does not verify. | A datagram delivered to the wrong address fails on the pseudo-header alone, which is the protection RFC 768 names. |  |
| The all ones substitution verifies. | The all-ones substitution has to verify too, or the sender's own datagram would be dropped. |  |
| Coverage replaces length in place. | Same offset, same width, same eight-octet header. |  |
| Udplite is protocol one hundred thirty six. |  |  |
| Coverage of zero covers the whole packet. |  |  |
| Coverage of one through seven is discarded. |  | RFC3828-3.1-MUST-3 |
| Coverage past the ip length is discarded. |  | RFC3828-3.1-MUST-5 |
| A payload shorter than the header is discarded. | A payload shorter than the header cannot satisfy that at any Coverage, zero included. | RFC3828-3.1-MUST-1 |
| Udplite build writes coverage and clears the checksum. |  | RFC3828-3.1-MUST-6 |
| Checksum at coverage eight. | Coverage 8 covers the header and nothing else. | RFC3828-3.1-MUST-4 |
| Octets past the coverage do not enter the sum. | The whole point of the field: octets past the coverage are not summed, so corrupting them leaves the checksum where it was. |  |
| Coverage of twelve covers four payload octets. | Coverage 12 pulls the first four payload octets in, so those do move it and the rest still do not. |  |
| Checksum at full coverage. |  |  |
| The pseudo header length comes from the ip module. | RFC 3828 sec 3.2: the pseudo-header Length "is not taken from the UDP-Lite header, but rather from information provided by the IP module". So it moves the checksum while the coverage stays at eight. |  |
| A computed zero at partial coverage is all ones. |  |  |
| Udplite cksum write stores what compute returned. |  |  |
| Udplite verifies over its coverage only. | A received UDP-Lite datagram verifies over its coverage: a bit flipped inside fails, the same flip outside is delivered as RFC 3828 intends. |  |
| Udplite never transmits an all zero checksum. |  | RFC3828-3.1-MUST-7 |
| Coverage eight still covers the coverage field. | RFC 3828 sec 3.1: an application wanting no payload protection "should use a Checksum Coverage value of 8", which still covers the header including the Coverage field itself. | RFC3828-3.1-MUST-7 |
| Coverage is sixteen bits. |  |  |

## `test_udp_group`

| Behavior | More | Rule |
| --- | --- | --- |
| Two bindings have their own sources. |  | RFC4607-4.2-MUST-1 RFC4607-4.2-MUST-2 RFC4607-4.2-MUST-3 |
| A binding that excludes sources. | The example of sec 3.2 with three bindings in EXCLUDE and INCLUDE mode. RFC 5790 keeps the list of the interface empty, so the interface takes each source, and each binding still has its own list. | RFC9776-3.2-MUST-1 RFC9777-4.2-MUST-1 |
| A record is of its group and its interface. | A record is of one group on one interface. |  |
| Each binding takes the group of all systems. | RFC 1112 sec 7.2 has each host in the all-hosts group, and RFC 4291 sec 2.8 each node in the all-nodes groups. No binding asks for one, and each one gets its datagrams. |  |
| A list that no interface has room for changes nothing. |  | RFC9776-3.2-MUST-2 RFC9777-4.2-MUST-2 |
| A list longer than the one of the interface is refused. | A list that is too long for the interface by itself is refused, whether the group has another binding or not. |  |
| A binding can always leave. | The interface takes each source while one binding excludes, so it has no list then. The lists of the others still need room, because that binding can leave at any time and no leave is refused. |  |
| A record with no room is refused. | A binding whose list is too long, and a table with no row. |  |
| A full group table holds a listen up. | The group table of the interface can be full too, and a retry can then work. |  |
| A channel needs its source. |  | RFC4607-4.1-SHOULD-1 RFC4607-4.2-MUST-4 |
| A binding that closes leaves its groups. |  |  |
| Operands that no record can have. |  |  |
| A version with no group table. | A version whose group table is not bound has no record. |  |
| A borrow that is not ready is refused. |  |  |

## `test_udp_options`

| Behavior | More | Rule |
| --- | --- | --- |
| The crc32c has the values of rfc 7143. | RFC 7143 sec A.4 has CRC32c examples with their octets on the wire: aa 36 91 8a, 43 ab a8 62, 4e 79 dd 46 and 5c db 3f 11. RFC 9868 sec 11.3 has the CRC of the APC "as used for iSCSI". |  |
| A datagram with no surplus area has no options. | RFC 9868 sec 7: the surplus area is what the IP payload has past the UDP Length. With none, nothing changes. |  |
| Each option is read. | RFC 9868 sec 11: each option, for user data of an even and of an odd count. An odd one has a zero octet ahead of the OCS. | RFC9868-10-MUST-8 RFC9868-14-MUST-1 |
| An area that fails its checksum is ignored. | RFC 9868 sec 9 and sec 14: a bad OCS, a zero OCS with a UDP checksum, and an octet of alignment that is not zero have the options ignored. The user data still goes to the application. A zero OCS is good with a zero UDP checksum. | RFC9868-8-MUST-1 RFC9868-8-MUST-2 RFC9868-9-MUST-3 |
| A length that cannot be discards all options. | RFC 9868 sec 10: a Length that underruns the option or overruns the area, and one "smaller than the minimum for the corresponding Kind", have all options discarded. Octets after EOL that are not zero have the same (sec 11.1). | RFC9868-10-MUST-3 RFC9868-10-MUST-4 RFC9868-10-MUST-11 RFC9868-10-MUST-12 RFC9868-11.1-MUST-3 RFC9868-11.1-MUST-4 RFC9868-11.1-MUST-5 RFC9868-11.10-MUST-1 RFC9868-14-SHOULD-1 |
| An unknown a malformed and a repeated option are passed over. | The ones around them still count, in both formats. Of an option that comes two times, "a receiver MUST interpret only the first". | RFC9868-10-MUST-6 RFC9868-10-MUST-7 RFC9868-10-MUST-9 RFC9868-10-MUST-17 RFC9868-10-MUST-18 RFC9868-14-MUST-2 RFC9868-19-MUST-1 |
| Eight nops in succession are reported. | RFC 9868 sec 11.2: "UDP packets SHOULD NOT use more than seven consecutive NOPs", and a receiver logs ones that persist. | RFC9868-11.2-SHOULD-1 |
| The apc is checked over the user data. |  | RFC9868-11.3-SHOULD-1 RFC9868-11.3-MUST-2 |
| A fragment gives its place and its data. | RFC 9868 sec 11.4, Figures 10 and 11 (erratum 8708 corrects the caption of the second to the terminal format). |  |
| A fragment that contradicts itself is ignored. | RFC 9868 sec 11.4: a FRAG option behind user data has all options ignored. Sec 10 has the same for a second one. The data starts after the option and in the area, the options of a fragment stop where it starts, and the RDOS of the terminal one is in the datagram. A FRAG in a datagram that came from fragments has no meaning. | RFC9868-10-MUST-19 RFC9868-10-MUST-20 RFC9868-11.4-MUST-2 RFC9868-11.4-MUST-3 |
| An unsafe option drops the user data. | RFC 9868 sec 10 and sec 12: an UNSAFE option that a receiver does not support ends the options, and the user data does not go to the application. In a fragment, the datagram that it is a part of goes too. "A malformed FRAG Option ... SHALL be treated as an unsupported UNSAFE Option." | RFC9868-10-MUST-10 RFC9868-10-MUST-15 RFC9868-10-MUST-16 |
| Built options are the ones that a receiver reads. |  | RFC9868-10-MUST-5 RFC9868-10-SHOULD-2 RFC9868-10-MUST-8 RFC9868-10-SHOULD-4 RFC9868-10-MUST-21 RFC9868-10-MUST-24 RFC9868-11.2-SHOULD-1 RFC9868-25.2-SHOULD-1 |
| The ocs is zero only when it is not used. |  | RFC9868-9-MUST-1 RFC9868-9-MUST-2 |
| A least length is filled behind eol. | RFC 9868 sec 11.1 and sec 15: a datagram with a least length ends its options with EOL, and the rest is zero. | RFC9868-11.1-MUST-1 RFC9868-11.1-SHOULD-1 RFC9868-11.1-MUST-2 RFC9868-11.2-SHOULD-2 |
| A built fragment is the one that a receiver reads. | RFC 9868 sec 11.4: a fragment has no user data, and its data comes after its options. | RFC9868-11.4-SHOULD-1 |
| Options with no room leave the buffer. | Options that do not fit change no octet. |  |
| A datagram with too many options has none. |  | RFC9868-25.2-SHOULD-2 RFC9868-25.3-SHOULD-1 RFC9868-25.3-MUST-1 RFC9868-25.3-SHOULD-2 |

## `test_udp_out`

| Behavior | More | Rule |
| --- | --- | --- |
| A sum of zero goes as all ones. |  | RFC6935-5-MUST-2 RFC6935-5-MUST-3 RFC8200-8.1-MUST-2 RFC8200-8.1-MUST-3 |
| A datagram goes from one binding to another. |  | RFC1122-4.1.3.4-MUST-1 |
| A connected binding has its destination. | A send with no destination goes to the one of the connect. |  |
| A datagram has the options of its binding. | RFC 1122 sec 4.1.4 has the application set the TTL and the TOS of a datagram, and RFC 1112 sec 6.1 the interface of a group. |  |
| A zero checksum needs the permission of the binding. | RFC 6936 sec 4 item 3 has the zero Checksum off until the application permits it for a port. | RFC6936-4-SHOULD-1 RFC6936-4-MUST-2 RFC6936-4-MUST-3 RFC8200-8.1-MUST-5 |
| A lite binding sends with its coverage. | RFC 3828 sec 3.1 has the Checksum Coverage of the binding in the header. |  |
| A datagram goes with its options. | RFC 9868 sec 15 has the send function "indicate the options to be added to the corresponding sent datagram", with "a minimum datagram length, such that the options list ends in EOL and additional space is zero-filled as needed". | RFC9868-11.4-SHOULD-9 RFC9868-11.5-MUST-1 |
| A long datagram goes in udp fragments. | Each datagram has an Identification that "SHOULD be generated in a manner similar to that of the IPv6 Fragment ID". | RFC9868-11.4-SHOULD-1 RFC9868-11.4-MUST-1 RFC9868-11.4-MUST-4 RFC9868-11.4-MUST-5 RFC9868-11.4-SHOULD-2 RFC9868-11.4-MUST-6 RFC9868-11.4-MUST-11 RFC9868-11.4-SHOULD-6 RFC9868-11.4-SHOULD-7 |
| A datagram is no longer than the peer takes. |  | RFC4821-9-MUST-1 RFC9868-11.6-MUST-3 |
| A datagram goes on where the send path was full. | The loopback interface and the rows of the send path have room for a part of the fragments. The rest goes when they have room again. |  |
| A sender with no key sends no fragment. | The Identification comes from the key, so a program with no key sends no UDP fragment. |  |
| A binding to a group sends from the host. | RFC 1122 sec 3.2.1.3 has a group in no Source Address, so a binding to a group sends from an address of the host. |  |
| A bad operand sends nothing. |  |  |
| A sender that is not bound sends nothing. |  |  |

## `test_udp_pcb`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| The published offsets are ordered and do not overlap. | The map is public, so a reader can place every region without opening the .c. Each region starts where the one before it ends, and the last one ends inside the borrow. |  |
| An uncleared borrow is refused. | Zeroed, never cleared: every entry must refuse rather than read a table that was never zeroed. |  |
| Clear zeroes the table. |  |  |
| Clear repeats. | A second clear is the same call on the same bytes, so it reports the same thing. |  |
| Clear leaves the operands alone. | The operand block is the caller's. clear reports through the result members and leaves the operands where they were. |  |
| Two borrows share no byte. | The borrow IS the table, and the operand block is in it, so two tables share no byte at all. This is the property the whole storage model rests on. |  |
| A clear on one borrow leaves the other table untouched. | A clear on one borrow reaches no byte of the other's table. |  |
| An index past the table is refused. | An index no entry has is refused, and reporting it as BUSY would have the caller retry a call that can never succeed. |  |
| A missing address operand is refused. | A bind and a connect read IDEMIP_UDP_PCB_ADDR_BYTES from the operand, so a null one is refused rather than dereferenced. |  |
| A refused load reports no binding. | A load that reports nothing leaves nothing of a former load behind. |  |
| Open takes a free entry and reports it. | RFC 768's user interface allows "the creation of new receive ports". Each open takes a different entry, and reports which. | RFC768-0-MUST-1 |
| Open refuses a version that is not 4 or 6. | RFC 791 sec 3.1's Version is 4 and RFC 8200 sec 3's is 6. No other value is a binding, and no retry makes it one, so it is ERR. |  |
| Open stamps the rfc1112 multicast ttl default of one. | RFC 1112 sec 6.1: a multicast time-to-live "should default to 1 for all multicast IP datagrams". RFC 3828 sec 3.3 recommends UDP-Lite default to "mimic UDP", which sec 3.1 makes a Checksum Coverage of zero. |  |
| A full table is busy and a close makes the retry succeed. | Every entry open is BUSY, not ERR: a close frees one and the same call then succeeds. Reported as ERR the caller would abandon a table that is about to have room. |  |
| Close frees the entry and a load then refuses it. |  |  |
| An entry that is not open is refused. | An entry no open took is ERR everywhere: no retry opens it. |  |
| Bind reports the port it was given. | RFC 768's Source Port, as given. A load reports it back with the address it belongs to. |  |
| Bind of port any settles in the rfc6335 dynamic range. | RFC 768: a Source Port of zero is "not used", so a bind of it asks for one. |  |
| Two binds of port any settle on different ports. |  |  |
| The ephemeral draw follows the callers random word. | RFC 6056 sec 3.3: "Ephemeral port selection algorithms SHOULD obfuscate the selection of their ephemeral ports, since this helps to mitigate a number of attacks that depend on the attacker's ability to guess or know the five-tuple that identifies the transport-protocol instance to be attacked", and sec 1 names UDP and UDP-Lite among the protocols it covers. sec 3.3.1 Algorithm 1 places the first candidate at "min_ephemeral + (random() % num_ephemeral)", so the caller's word is what places it and a counter from a fixed origin is what it replaces. | RFC6056-3.3-SHOULD-1 |
| Bind refuses an endpoint another binding carries. | An endpoint another binding already carries is ERR: no retry frees it, and reported as BUSY the caller would spin on a port that is not coming back. |  |
| Bind admits the same port on two different addresses. | RFC 768: a Destination Port "has a meaning within the context of a particular internet destination address", so the same port on two addresses is two bindings. |  |
| A wildcard and a named address are two bindings of one port. | The wild address of RFC 1122 sec 4.1.3.5 and a named one are two local endpoints on one port, and a find ranks them, so both binds stand. |  |
| Two wildcard binds of one port are refused. | Two wild binds of one port are the same endpoint, and nothing in a find separates them. |  |
| One endpoint on two interfaces is two bindings. | One endpoint on two interfaces is two bindings; one of them pinned to none overlaps both. |  |
| Two connects off one local endpoint are two bindings. | Two connects to different destinations off one local endpoint are two bindings; a second connect to a destination another binding already names is refused. |  |
| Two versions do not conflict on one port. | A version-4 binding and a version-6 one share no address space, so they share no port. |  |
| Connect sets the remote pair. |  |  |
| Connect refuses a destination port of zero. | RFC 768 gives the "not used, a value of zero" reading to the Source Port alone. A Destination Port of zero names no port, and no retry changes the operand, so it is ERR. |  |
| Connect refuses an unspecified destination address. | RFC 4291 sec 2.5.2: the unspecified address "must not be used as the destination address of IPv6 packets". RFC 1122 sec 3.2.1.3 gives { 0, 0 } the same reading over version 4. | RFC4291-2.5.2-MUST-2 |
| Disconnect clears the remote pair and keeps the local one. |  |  |
| Set opts stores the rfc1122 mechanisms. | RFC 1112 sec 6.1 adds the multicast time-to-live and the outgoing interface. | RFC1122-3.4-MUST-2 RFC1122-4.1.4-MUST-1 RFC1122-4.1.4-MUST-2 |
| Set opts refuses a time to live of zero. |  | RFC1122-3.2.1.7-MUST-1 |
| Set opts refuses a coverage of one through seven. |  | RFC3828-3.1-MUST-2 |
| Set opts admits a coverage of zero and eight on a lite binding. | Eight is the header RFC 3828 sec 3.1 says "MUST always be covered"; zero is the whole packet. |  |
| Set opts refuses a coverage on a binding that is not lite. | RFC 768 carries a Length in the octets RFC 3828 sec 3 replaces with a Checksum Coverage, so a binding that is not UDP-Lite has no coverage to set. |  |
| Find delivers to the only binding. |  |  |
| Find prefers a specific local address over the wildcard. | RFC 1122 sec 4.1.3.5 has an application either name a local address or leave it unspecified. The named one is the more specific binding, so it takes the datagram. |  |
| Find prefers a connected binding over an unconnected one. | A connect names the RFC 768 Destination Port and the address it belongs to, which is two more constraints than the local pair, so a connected binding is the more specific one. |  |
| Find passes over a connected binding whose remote pair differs. | A connected binding takes only the source its connect named. Another source falls to the unconnected binding on the same port. |  |
| Find reports no binding when the port is unbound. | No binding is ERR, not BUSY: nothing frees later, and RFC 1122 sec 4.1.3.1 makes it the case where "UDP SHOULD send an ICMP Port Unreachable message". | RFC1122-4.1.3.1-SHOULD-1 |
| Find passes over an open entry that was never bound. | RFC 768 reads a Source Port of zero as "not used", so an open entry no bind has named is not a receive port and no datagram reaches it. |  |
| Find honors the interface a binding is pinned to. | A binding pinned to an interface takes only what arrived on it; one pinned to none takes either. |  |
| Find discards a coverage of one through seven. |  | RFC3828-3.1-MUST-3 RFC3828-3.3-SHOULD-1 |
| Find blocks a coverage under the bindings minimum. | RFC 3828 sec 3.3: an application may "block delivery of packets with coverage values less than a value provided by the application". A coverage of zero is the whole packet (sec 3.1), so it always meets the minimum. |  |
| Find keeps a partial coverage off a binding that is not lite. | RFC 3828 sec 7 gives UDP-Lite protocol 136, its own protocol beside RFC 768's 17, so a partially covered datagram is not an RFC 768 binding's. |  |
| Find compares four octets for version 4. | An RFC 791 sec 3.1 address is four octets, so the twelve after it are no part of the compare and no part of what a bind stored. |  |
| Find compares sixteen octets for version 6. | An RFC 4291 sec 2 address is sixteen octets. Two that differ in the last one are two addresses. |  |
| Find separates two zones of one address. | RFC 4007 sec 6 has "all internal uses of an address to be qualified by a zone index", so the same octets on two links are two local endpoints. The pin has the interface, which is the zone index of a link. |  |
| Find refuses a version the binding does not carry. | A version-6 datagram is no version-4 binding's. |  |
| Find repeats. | The same call on the same bytes reports the same binding. |  |
| A find is a function of its borrow alone. | A table is a borrow, so a binding in one is no binding in the other, and a find interleaved on the second cannot change what the first reports. |  |
| Two tables do not share a port. | A bind in one table leaves the other's ports free. |  |
| A connect claims the whole five tuple and not a part of it. | RFC 768 names a datagram by its Source Port, destination address and Destination Port, and a connected binding claims one whole five-tuple. Two bindings differing in any part of it stand together; two claiming the same one do not. A connect on a binding that has not been bound has no local half to claim the tuple with, so nothing is claimed and nothing conflicts. |  |
| A connect pins the interface the caller names. | A connect names the interface the binding sends and receives on where the caller gives one, and keeps the one the bind set where it does not. Two bindings that are otherwise the same tuple but pinned to interfaces that admit no common datagram are not the same binding. |  |
| A zone is part of the endpoint a connect names. | RFC 4007 sec 6: an address is meaningful only inside its zone, so two bindings connected to the same address in different zones are connected to different endpoints - and a datagram from one zone does not answer the binding waiting on the other. |  |
| The most specific binding takes a datagram whatever order the table holds them. | A datagram reaching more than one binding goes to the most specific: RFC 1122 sec 4.1.3.5 has the connected binding take it over the listening one, and a binding on the address it arrived for take it over one on the wildcard. The walk keeps the best it has seen rather than the last. |  |
| A lookup with no source address is refused. | A lookup is over a datagram, and a datagram has a source as well as a destination: without one there is nothing for RFC 1122 sec 4.1.3.5's connected binding to be matched against. |  |
| A binding that is not udp lite takes no partial coverage at either end. | RFC 3828 sec 3.1: "A Checksum Coverage of zero indicates that the entire UDP-Lite packet is covered by the checksum", which is what an RFC 768 datagram reports too. A binding that is not UDP-Lite has no partial coverage to set at either end of it, and sec 3.3's minimum is a UDP-Lite option. |  |
| A rebind of a connected binding is refused only where the whole tuple would repeat. | A bind names a local endpoint, and a binding that is already connected keeps the remote half it connected to. So a rebind is refused only where the five-tuple it would land on is one another binding already holds: the same local endpoint with a different remote is not that, and the same remote on a different local address was not that either until the rebind moved it. |  |
| The connect scan passes over what cannot be the same tuple. | The scan a connect makes is over the bindings that could be the same tuple, and it passes over the ones that cannot: a binding of the other IP version is not on the same address at all, and one that is not connected has no remote half to be the same as. RFC 4007 sec 6 keeps a pinned interface part of the endpoint, so two bindings pinned to one interface share what two pinned to different interfaces do not. |  |
| A binding opens with both zero checksum modes off. | Item 5 makes discard the default for reception. A binding opens with both modes off. | RFC6936-4-SHOULD-1 |
| Set opts enables both zero checksum modes on an ipv6 binding. | Items 3 and 6: the application names the ports that send and receive a zero Checksum. A second set_opts with both off restores the default. |  |
| Set opts takes only the transmission mode on an ipv4 binding. | RFC 768 over IPv4 accepts a zero Checksum on every port, so a reception mode there is refused and leaves the binding as it was. | RFC1122-4.1.3.4-MUST-2 |
| Set opts refuses a zero checksum mode on a udp lite binding. | RFC 3828 sec 3.1: "the transmitted checksum MUST NOT be all zeroes", so a UDP-Lite binding takes neither mode, over either version. | RFC3828-3.1-MUST-7 |
| A binding keeps what it does with options. |  | RFC9868-11.4-SHOULD-5 RFC9868-15-MUST-2 |
| Udp and udp lite have ports of their own. |  |  |
| Two bindings share a port where both say so. | RFC 4607 sec 4.2 has "all sockets that have indicated (via Subscribe) a desire", so two of them can have one port. Both must say so, and a datagram to a host goes to the lower one of them. | RFC4607-4.2-MUST-1 |
| A find gives each binding in turn. | With each, a find goes over the bindings that admit a datagram in the order of the table, and it ranks none. |  |

## `test_udp_reass`

| Behavior | More | Rule |
| --- | --- | --- |
| The least datagram that each endpoint takes goes through. |  | RFC9868-11.6-MUST-1 RFC9868-11.6-MUST-2 |
| Fragments come in each order. | Each order of three fragments gives one datagram, and nothing before the last one. |  |
| A single and an empty fragment. | A terminal fragment can have no data, and one that is not terminal and has none adds nothing. |  |
| An exact duplicate is dropped. | A copy of a fragment of a whole datagram does not start another. |  |
| Fragments that disagree abandon the datagram. | A copy with other octets, and one that is terminal where the first is not, are not exact duplicates. Each row is the fragment that is here, then the one that comes. | RFC9868-11.4-MUST-7 RFC9868-11.4-MUST-8 |
| An rdos outside the datagram abandons it. | An RDOS that is in the header or past the end of the datagram makes no datagram, for an operand that read did not give. |  |
| A datagram past the mrds is abandoned. | RFC 9868 sec 11.6: the MRDS has a size and a count, and a datagram past one of them cannot be whole here. |  |
| An unsafe fragment drops the datagram. | It can come first or last. | RFC9868-12-MUST-3 |
| Each part of the name makes another datagram. | RFC 9868 sec 11.4: the Identification with the two addresses and the two ports "uniquely identifies the original UDP datagram". One that differs in one of them is another datagram, and a full borrow takes no more of them. |  |
| A full borrow is busy. |  | RFC9868-11.4-SHOULD-4 RFC9868-25.4-SHOULD-1 |
| A datagram that is not whole expires. |  | RFC9868-11.4-SHOULD-3 |
| The options of the fragments are reported together. | RFC 9868 sec 11.5 to sec 11.8: of the options that the fragments have, the report is the least MDS and MRDS, "the most recently received token", and "the minimum and maximum of each of the timestamp values". Sec 11.8 has zero as no value. | RFC9868-11.8-MUST-1 RFC9868-11.8-SHOULD-1 RFC9868-15-SHOULD-2 |
| A call with no operand changes nothing. |  |  |
| The wait is the time to the first row that expires. | The wait is the time to the first row that a tick frees. A whole datagram stays, so it has no time. |  |

## `test_udplite`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| An uncleared borrow refuses work. | A borrow that was never cleared carries no mark, so every entry refuses it rather than reading bytes nothing wrote. |  |
| Clear zeroes the operand block. |  |  |
| Two borrows share no byte. | The borrow IS the instance, and the operand block is in it, so two of these share no byte at all. |  |
| A call is a function of its borrow alone. | An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change what this one reports. This is the determinism the design is named for. |  |
| Check repeats on the same bytes. | The same call on the same bytes repeats, so a check may run twice with no difference. |  |
| Coverage of zero covers the entire packet. | "A Checksum Coverage of zero indicates that the entire UDP-Lite packet is covered by the checksum." |  |
| Coverage one to seven is discarded. | "A UDP-Lite packet with a Checksum Coverage value of 1 to 7 MUST be discarded by the receiver." | RFC3828-3.1-MUST-3 |
| Coverage of eight is the smallest one kept. | "the value of the Checksum Coverage field MUST be either 0 or at least 8", eight being the header that "MUST always be covered by the checksum". | RFC3828-3.1-MUST-1 RFC3828-3.1-MUST-2 |
| Coverage past the ip length is discarded. | "UDP-Lite packets with a Checksum Coverage greater than the IP length MUST also be discarded." | RFC3828-3.1-MUST-5 |
| An ip payload under the header is discarded. | "The UDP-Lite header MUST always be covered by the checksum", which an IP payload shorter than the header cannot satisfy at any Coverage, the zero value included. | RFC3828-3.1-MUST-1 |
| An ip payload of exactly the header is kept. | An IP payload of exactly the header is the shortest one kept, and it carries no payload octet. |  |
| Coverage equal to the ip length covers the whole packet. | RFC 3828 sec 3.3 recommends a default that mimics UDP "by having the Checksum Coverage field match the length of the UDP-Lite packet and verify the entire packet". That reaches the same octets as sec 3.1's zero, so both report full coverage, and they are two different datagrams because the field itself is inside the span. | RFC3828-3.3-SHOULD-1 |
| Cover reads the coverage out of the datagram. | RFC 3828 sec 3 puts Checksum Coverage where RFC 768 puts Length, so a check reads it out of the datagram rather than being told it. |  |
| Cover runs no sum and needs no addresses. | cover applies the sec 3.1 rules alone: no address is read and no sum is run, so a datagram whose Checksum is wrong still passes it. |  |
| Rfc 1071 prints the one worked sum. | The one worked sum any of these RFCs prints. RFC 1071 sec 3 lists the octets 00 01 f2 03 f4 f5 f6 f7 and carries them to Sum2 dd f2, the end-around carries folded in. This is the arithmetic every case below rests on: the checksum is that sum complemented. |  |
| Build matches the independent ipv4 vectors. |  |  |
| Build matches the independent ipv6 vectors. |  |  |
| The pseudo header length is the ip payload not the coverage. | THE SUBTLETY. So holding the Coverage at eight and moving only the IP payload length moves the checksum, which it could not do if the pseudo-header carried the Coverage instead. |  |
| The pseudo header length is the ip payload over ipv6 too. |  |  |
| Check refuses a datagram summed at another ip payload length. | The same reading from the receive side: a datagram built at one IP payload length does not verify when the IP module reports another, even though the Coverage is untouched. |  |
| The pseudo header protocol is one hundred thirty six. | The pseudo-header carries that rather than RFC 768's 17, so a datagram summed as UDP does not verify as UDP-Lite even with identical octets, addresses and length. |  |
| Check accepts what build wrote. | What build wrote, check accepts, at every Coverage and over both IP versions. |  |
| A flip inside the coverage is caught and one past it is delivered. | A flip inside the coverage is caught; the same flip past it is delivered. |  |
| A computed zero is transmitted as all ones. | The Destination Port below was searched for so the covered eight octets and the IPv6 pseudo-header sum to all ones. |  |
| An all zero checksum is refused. | No conforming sender emits one, so a datagram carrying it is refused before the sum runs. | RFC3828-3.1-MUST-7 |
| Check reports how far the coverage reaches. |  | RFC3828-3.4-MUST-1 |
| Build writes the header and no payload octet. | RFC 3828 sec 3.1 keeps RFC 768's two ports and puts Coverage in the third field, so a build writes exactly those eight octets and no payload octet. |  |
| No refusal is ever busy. | Nothing here holds a resource a later call frees, so no refusal is a retry. Every rule above, gathered: the status is ERR each time and IDEMIP_BUSY appears nowhere. |  |
| A version that names no pseudo header is refused. | A version that is neither names no pseudo-header, and no later call makes one appear. |  |
| A refused build leaves the datagram alone. | A refused build writes nothing: the datagram is left exactly as it arrived. |  |
| An ipv4 payload past the total length field is refused. | RFC 791 sec 3.1 Total Length is 16 bits, so an IPv4 payload past 65535 cannot exist and the pseudo-header has no field to carry it. |  |
| A jumbogram is covered whole only through the zero value. | The IPv6 pseudo-header's Upper-Layer Packet Length is 32 bits (RFC 8200 sec 8.1), so the whole payload is summable while the field itself is not wide enough to name it. |  |
| The borrow map is compile time. | The map is public and every offset is a constant, so a reader sees where each region sits without opening the .c. |  |
| The entries refuse a call that names no datagram or no address. | Each entry works over a datagram the caller holds and the two addresses RFC 3828 sec 3.1's checksum is taken over, so a call missing any of the three has nothing to sum. |  |
| A packet shorter than its own header carries no coverage. | RFC 3828 sec 3.1: "the value of the Checksum Coverage field MUST be either 0 or at least 8", so a packet shorter than the eight octets of its own header carries no coverage this rule can read. | RFC3828-3.1-MUST-2 |
