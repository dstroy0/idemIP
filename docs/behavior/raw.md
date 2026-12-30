# What `raw` does

The cases of `test/` make this page, and `tools/dev_env/behavior.py --write` writes it.

## `test_raw_pcb`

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
| A missing address operand is refused. | A bind and a connect read IDEMIP_RAW_PCB_ADDR_BYTES from the operand, so a null one is refused rather than dereferenced. |  |
| A refused load reports no binding. | A load that reports nothing leaves nothing of a former load behind. |  |
| Open takes an entry and reports it. | RFC 1122 sec 3.4 SEND(src, dst, prot, ...): an open names the prot and gets the entry that answers on it. |  |
| Two opens take two entries. | A second open takes a different entry, so two protocol numbers coexist. |  |
| A new binding carries the rfc defaults. | RFC 1122 sec 3.2.1.6: TOS's "default is all zero bits". Sec 3.2.1.7: "A host MUST NOT send a datagram with a Time-to-Live (TTL) value of zero", so the default TTL is not zero. RFC 3542 sec 3.1: "By default, this socket option is disabled", and -1 is how that is spelled. | RFC1122-3.2.1.6-MUST-1 RFC1122-3.2.1.7-MUST-1 |
| Open refuses a version that is not 4 or 6. | RFC 791 sec 3.1 is Version 4 and RFC 8200 sec 3 is Version 6. Nothing else has an IP layer here, and no later call gives it one, so it is ERR and never BUSY. |  |
| A full table is busy and a close frees an entry. | A table with every entry held is BUSY, since a close frees one and the same call then succeeds. |  |
| Close refuses an entry no open holds. | An entry no open holds cannot be released. Only another open changes that, so it is ERR. |  |
| A closed binding matches nothing. | A closed entry answers no datagram, and reports nothing on a load. |  |
| Bind sets the send src and load reports it. | RFC 1122 sec 3.4 SEND's src, read back through load. The address the entry reports is the entry's own storage, so the octets survive the operand going away. |  |
| Bind accepts the all zero wildcard. | RFC 1122 sec 3.2.1.3 (a) { 0, 0 }: the all-zero address names none, and it is the wildcard a find matches against any destination. |  |
| Bind refuses a broadcast or multicast source. | RFC 1122 sec 3.2.1.3: "the IP source address MUST be one of its own IP addresses (but not a broadcast or multicast address)". (c) { -1, -1 } "MUST NOT be used as a source address", and a Class D address is that section's multicast. No later call makes either sendable, so both are ERR. | RFC1122-3.2.1.3-MUST-3 RFC1122-3.2.1.3-MUST-4 RFC1122-3.2.1.3-MUST-5 RFC1122-3.2.1.3-MUST-6 RFC1122-3.2.1.3-MUST-9 |
| Bind refuses an ipv6 multicast source. | RFC 4291 sec 2.7: "Multicast addresses must not be used as source addresses in IPv6 packets", which that section's figure identifies by a leading 11111111. | RFC4291-2.7-MUST-3 |
| Bind and connect refuse an entry no open holds. | An entry no open holds carries no version, so there is nothing to write a src into. |  |
| Connect sets the send dst and disconnect clears it. | RFC 1122 sec 3.4 SEND's dst, and the flag that says it is significant. |  |
| Disconnect repeats. | A second disconnect on the same open entry is the same call on the same bytes, so it reports the same thing. |  |
| Connect refuses the unspecified destination. | RFC 1122 sec 3.2.1.3 (a): { 0, 0 } "MUST NOT be sent, except as a source address". RFC 4291 sec 2.5.2: "The unspecified address must not be used as the destination address of IPv6 packets." disconnect is the entry that leaves a binding with no dst. | RFC1122-3.2.1.3-MUST-1 RFC1122-3.2.1.3-MUST-2 RFC4291-2.5.2-MUST-2 |
| Set opts writes the tos ttl and flags. | RFC 1122 sec 3.4: the interface "MUST provide full access to all the mechanisms of the IP layer, including options, Type-of-Service, and Time-to-Live". | RFC1122-3.4-MUST-1 |
| Set opts refuses a zero ttl. | The operand is what is wrong and the same operand fails on any later tick, so it is ERR. | RFC1122-3.2.1.7-MUST-1 |
| Set opts takes the rfc 3542 offset of two. | It "specifies an integer offset into the user data of where the checksum is located". |  |
| Set opts refuses an odd checksum offset. | RFC 3542 sec 3.1: the option "assumes ... that the checksum field is aligned on a 16-bit boundary. Thus, specifying a positive odd value as offset is invalid". |  |
| Minus one disables the checksum and no other negative is an offset. | No other negative value is an offset, so it is refused. |  |
| Set opts refuses a checksum offset on an ipv4 binding. | An RFC 791 binding is not an IPv6 one, so only the disabling -1 is accepted on it. |  |
| Set opts refuses a checksum offset on an icmpv6 binding. |  |  |
| Find matches on the protocol number. | RFC 1122 sec 3.4 RECV(BufPTR, prot => ...): prot selects the binding. RFC 791 sec 3.1's Protocol field "indicates the next level protocol used in the data portion of the internet datagram". |  |
| A wildcard binding matches any local address. | RFC 1122 sec 3.2.1.3 (a) { 0, 0 } names no address, so the binding holding it answers whatever destination the datagram carried, including the section's broadcast forms. |  |
| A specific binding matches only its own local address. | A binding that named a src answers only the datagram addressed to it. |  |
| A v4 binding compares four octets. | Only four octets are an RFC 791 sec 3.1 address, so two addresses that agree on them match however the twelve behind them differ. |  |
| A connected binding matches only its own remote address. | A binding with a dst answers only a datagram from it. |  |
| A specific binding outranks a wildcard. | RFC 1122 sec 3.4 leaves the precedence unstated. The more specific binding takes the datagram. |  |
| A connected binding outranks an unconnected one. | A binding connected to the remote address outranks an unconnected one. Where none is connected, the first unconnected binding gets the datagram. |  |
| Find is the same call on the same table. | Two candidates of equal rank go to the lower index, so the same table answers the same way twice. |  |
| Find matches only the version the binding was opened on. | RFC 791 sec 3.1 Version 4 and RFC 8200 sec 3 Version 6 are different address spaces, so a binding answers only the version it was opened on. |  |
| Find refuses a version that is not 4 or 6. | A version with no IP layer in this build, and a version that is neither 4 nor 6, match nothing. |  |
| A netif pinned binding answers only that interface. | The interface a binding is pinned to is a filter and not a rank. A binding pinned to none answers whatever interface the datagram arrived on. |  |
| The rfc 4007 zone index qualifies a link local address. | RFC 4007 sec 6: "the same non-global address may be in use in more than one zone of the same scope", so the zone index qualifies the address. The pin has the interface, which is the zone index of a link. A binding with no pin is on each link. |  |
| The rfc 4007 zone index qualifies a connected remote. | The zone of a connected dst qualifies it the same way. |  |
| No binding is err and not busy. | An empty table is ERR and never BUSY: the table is the whole answer, so waiting changes nothing. |  |
| A binding on one borrow matches nothing on the other. | The borrow IS the table, so a binding opened on one is invisible to the other. |  |
| A binding takes no broadcast source and no index past the table. | RFC 1122 sec 3.2.1.3 (c) makes 255.255.255.255 "Limited broadcast", which sec 3.2.1.3 bars as a source address the same way it bars a multicast one, so neither is an address a binding sends from. And an index past the table names no binding, whichever entry is given it. |  |
| A lookup with no destination address is refused. | A lookup is over a datagram, and a datagram has a destination as well as a source: without one there is nothing for a binding's own address to be matched against. |  |
