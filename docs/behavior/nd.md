# What `nd` does

The cases of `test/` make this page, and `tools/dev_env/behavior.py --write` writes it.

## `test_dad`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the interface, and the operand block is in it, so two interfaces share no byte at all. This is the property the whole storage model rests on. |  |
| Clear on one borrow leaves the other untouched. | A call on one borrow reaches no byte of another, clear included, which is the widest-reaching entry this module has. |  |
| A call is a function of its borrow alone. | An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change what this one reports. This is the determinism the design is named for. |  |
| The published offsets are ordered and do not overlap. |  |  |
| Every published offset is aligned. |  |  |
| The io macro reaches the operand block. |  |  |
| Clear reports ok. |  |  |
| Clear zeroes the table. |  |  |
| Clear zeroes the context apart from the mark. | The context comes out zeroed apart from the four octets of the mark that says these bytes were cleared, so no bound configuration survives into the next use of the borrow. |  |
| Clear leaves the operand block alone. | The operand block is the caller's, so clear does not touch what the caller put there. |  |
| An uncleared borrow is refused. | A borrow no one cleared holds no mark, so every entry but clear refuses it. Retrying cannot help, so it is ERR. |  |
| Bind refuses a null configuration. |  |  |
| Start refuses an unbound borrow. | sec 5.1 makes the variables a per-interface setting, so nothing runs until one is bound. |  |
| Start refuses a multicast address. | sec 5.4: the procedure runs "on all unicast addresses prior to assigning them to an interface". A multicast address is not one being assigned, so no retry can make it one. |  |
| Start refuses an anycast address. | sec 5.4: "Duplicate Address Detection MUST NOT be performed on anycast addresses (note that anycast addresses cannot syntactically be distinguished from unicast addresses)." The octets cannot say which it is, so the caller does, and the same address is taken as a unicast one. | RFC4862-5.4-MUST-2 |
| A retrans timer past a 32 bit deadline is served whole. | A router may put any 32-bit millisecond value there, and the wait sec 5.4 measures with it is that value, not a bound. | RFC4861-6.3.4-SHOULD-6 |
| Start refuses the unspecified address. |  |  |
| Start refuses a null address. |  |  |
| Start refuses an address already in the table. | One address is in the machine once. A second open on it is the wrong state, and a retry stays wrong, so it is ERR. |  |
| A full table is busy and a stop frees a slot. | A table with no free slot is BUSY, because a stop frees one and the same call then succeeds. |  |
| Stop refuses an address that is not in the table. |  |  |
| Find refuses an address that is not in the table. |  |  |
| Zero transmits skips the procedure. | sec 5.4: "An interface whose DupAddrDetectTransmits variable is set to zero does not perform Duplicate Address Detection." | RFC4862-5.1-MUST-1 |
| The first tick joins and solicits. | sec 5.4.2: "Before sending a Neighbor Solicitation, an interface MUST join the all-nodes multicast address and the solicited-node multicast address of the tentative address." | RFC4862-5.4.2-MUST-1 |
| The solicitation target is the address being checked. | sec 5.4.2: "the solicitation's Target Address is set to the address being checked". |  |
| The solicited node address is the prefix and the low 24 bits. | RFC 4291 sec 2.7.1: a solicited-node address "is formed by taking the low-order 24 bits of an address (unicast or anycast) and appending those bits to the prefix FF02:0:0:0:0:1:FF00::/104". RFC 4862 sec 5.4.2 sets the solicitation's "IP destination ... to the solicited-node multicast address of the target address". |  |
| The solicited node address lies in the printed range. | The same section prints the range the result must lie in: FF02:0:0:0:0:1:FF00:0000 through FF02:0:0:0:0:1:FFFF:FFFF. |  |
| The delay is drawn between zero and max rtr solicitation delay. | RFC 4862 sec 5.4.2: the node "SHOULD delay joining the solicited-node multicast address by a random delay between 0 and MAX_RTR_SOLICITATION_DELAY", which RFC 4861 sec 10 puts at 1 second. | RFC4862-5.4.2-SHOULD-1 RFC4862-5.4.2-SHOULD-2 |
| The delay holds the first solicitation back. | The delay holds the join and the solicitation back until it is due, and nothing else is due meanwhile, which is BUSY and not a fault. |  |
| No delay solicits on the next tick. | Without the sec 5.4.2 delay the first solicitation is due on the next tick. |  |
| Solicitations are spaced by retrans timer. | sec 5.4.2: "a node sends DupAddrDetectTransmits Neighbor Solicitations, each separated by RetransTimer milliseconds". | RFC4862-5.4.2-MUST-1 RFC4862-5.4.3-MUST-1 |
| The procedure ends one retrans timer after the last solicitation. | RFC 4862 sec 5.4: the address is unique when no test fires "within RetransTimer milliseconds after having sent DupAddrDetectTransmits Neighbor Solicitations", which sec 5.1 states as "the time a node waits after sending the last Neighbor Solicitation before ending the Duplicate Address Detection process". | RFC9131-5-MUST-1 |
| A retrans timer past the deadline span still waits. | The same wait, with a RetransTimer no deadline can hold. RFC 4861 sec 6.3.4 lets a Router Advertisement set that timer, so the value reaching start is a remote party's. A deadline is an absolute stamp read as a span below half the clock's range, so a value past that bound arms one already due and RFC 4862 sec 5.4's "within RetransTimer milliseconds after having sent DupAddrDetectTransmits Neighbor Solicitations" collapses to the next tick - the address is declared unique a millisecond after the single solicitation, before any defence could arrive. |  |
| A zero retrans timer takes the rfc 4861 default. | RFC 4861 sec 6.3.4: an unspecified field "should be ignored and the host should continue using whatever value it is already using", so a zero RetransTimer takes RFC 4861 sec 10's 1,000 ms. |  |
| A tick with nothing due is busy. | A tick with no deadline reached is BUSY: nothing is wrong, and a later tick makes progress. |  |
| A tick reports one event per call. | One event per call, so two machines due at once take two ticks and neither is lost. |  |
| A solicitation received before one is sent is a duplicate. | sec 5.4.3: "If a Neighbor Solicitation for a tentative address is received before one is sent, the tentative address is a duplicate." |  |
| A solicitation beyond the loopback expectation is a duplicate. | sec 5.4.3: "If the actual number of Neighbor Solicitations received exceeds the number expected based on the loopback semantics (e.g., the interface does not loop back the packet, yet one or more solicitations was received), the tentative address is a duplicate." |  |
| A looped back solicitation is not a duplicate. | The same rule the other way: an interface that loops its own multicast back expects the ones it sent, so the first one is not a duplicate. Without RFC 7527 the one past it is. With it, the nonce says the copy is this node's own, and sec 4.2 drops it. |  |
| A solicitation from a unicast source is ignored. | sec 5.4.3: "If the target address is tentative, and the source address is a unicast address, the solicitation's sender is performing address resolution on the target; the solicitation should be silently ignored." | RFC4862-5.4.3-MUST-1 RFC9131-8.5-SHOULD-1 |
| A solicitation for an unknown target is not tentative. | RFC 4862 sec 5.4.3: "If the target address is not tentative (i.e., it is assigned to the receiving interface), the solicitation is processed as described in [RFC4861]", which is what a false tentative reports. |  |
| A solicitation for a unique address is not tentative. | An address the procedure already declared unique is assigned, so a solicitation for it is RFC 4861's to process and not a sec 5.4.3 test. |  |
| An advertisement for a tentative address is a duplicate. | sec 5.4.4 (1): "If the target address is tentative, the tentative address is not unique." |  |
| An advertisement for an unknown target is not tentative. |  |  |
| A duplicate hardware derived link local disables ip. | sec 5.4.5: "If the address is a link-local address formed from an interface identifier based on the hardware address, which is supposed to be uniquely assigned (e.g., EUI-64 for an Ethernet interface), IP operation on the interface SHOULD be disabled." | RFC4862-5.4.5-SHOULD-2 |
| A duplicate link local that is not hardware derived leaves ip up. | sec 5.4.5: "if the duplicate link-local address is not formed from an interface identifier based on the hardware address, which is supposed to be uniquely assigned, IP operation on the interface MAY be continued." |  |
| A duplicate global address does not disable ip. | The rule is about a link-local address, so a duplicate global address formed from the same hardware identifier does not disable IP operation. |  |
| A duplicate never becomes unique. | sec 5.4.5: a duplicate "MUST NOT be assigned to an interface", so no later tick ever declares it unique. | RFC4862-5.4.5-MUST-1 |
| A duplicate holds its answer until it is stopped. | A duplicate holds its slot until the caller stops it, so find keeps reporting the same answer. |  |
| Two borrows run independent machines. | Two interfaces run their own machines: a duplicate on one says nothing about the other. |  |
| A global address that passes announces itself retrans timer apart. |  | RFC4861-7.2.6-MUST-1 RFC9131-6.1.2-SHOULD-1 RFC9131-6.1.2-MUST-2 RFC9131-6.1.2-SHOULD-4 |
| The advertisements take the machine s retrans timer. | The interval is the RetransTimer the machine was opened with, which RFC 4861 sec 6.3.4 lets a Router Advertisement set. |  |
| Only a global address announces itself. | "notify its first-hop routers when it configures a new global IPv6 address": a link-local address sends none. With IDEMIP_ENABLE_ND6_GRATUITOUS_NA off, a global one sends none either. |  |
| The entries refuse a call that names no address. | Every entry works over an address the caller holds, and one naming none has nothing to look up. A borrow clear has not run on is not a table either, and neither is one nobody bound a configuration to: RFC 4862 sec 5.4 counts the solicitations by DupAddrDetectTransmits, which the configuration carries. |  |
| The link local test is the first ten bits. | RFC 4291 sec 2.5.6: the link-local prefix is ten bits, so FEC0::/10 shares the first octet and is not link-local. RFC 4862 sec 5.4.5 stops an interface whose link-local address is a duplicate, and that is the address the rule reads. |  |
| An advertisement about an address already unique is not a duplicate. | RFC 4862 sec 5.4.3: an advertisement whose Target Address is one this node holds is a duplicate only while that address is tentative. Once sec 5.4.4 has made it unique the advertisement says nothing about it - the two hosts are the same host, or the neighbour is confused - and RFC 4861 sec 7.2.5 is where a reply to it belongs. |  |
| The count of looped back solicitations holds at the top of its width. | RFC 4862 sec 5.4.3's second test is on "the actual number of Neighbor Solicitations received exceeds the number expected based on the loopback semantics", so an interface that loops its own back expects every one it sent. DupAddrDetectTransmits is one octet, so an interface can be asked for as many solicitations as the count of received ones can hold - and the count holds there rather than turning over and reading as fewer than were sent. |  |
| The sweep passes over an address it has already decided. | RFC 4862 sec 5.4.5: an address the detection found a duplicate for "MUST NOT be assigned to an interface", and the sweep that runs the detection has nothing left to do for it - the same way it has nothing left for one already unique. Both are passed over, and the entry behind them is not. | RFC4862-5.4.5-MUST-1 |
| An advertisement inside the last interval is still about a tentative address. | RFC 4862 sec 5.4: the address is unique once no advertisement for it comes over the whole of the detection, which includes the interval after the last solicitation goes out. An advertisement arriving inside that interval is still about a tentative address. |  |
| An advertisement between two solicitations is about a tentative address. | RFC 4862 sec 5.4 sends DupAddrDetectTransmits solicitations, and the address is tentative for all of them: an advertisement arriving between two of them is about a tentative address as much as one arriving after the last. |  |
| Each solicitation carries the nonce of its tick. | RFC 7527 sec 4.1: the sender "MUST generate a random nonce associated with the interface address, MUST store the nonce internally, and MUST include the nonce in the Nonce option included in the NS(DAD)", and | RFC3971-5.3.2-MUST-1 RFC7527-4.1-MUST-1 RFC7527-4.1-MUST-2 RFC7527-4.1-MUST-3 |
| A tick without a nonce is refused. | A solicitation needs a nonce, so a tick with no random octets is refused and sends nothing. |  |
| A solicitation with a nonce this node sent is its own come back. | The address stays tentative. | RFC3971-5.3.3-MUST-2 RFC7527-4.2-SHOULD-1 RFC7527-4.2-SHOULD-2 RFC7527-4.2-MUST-1 |
| A solicitation without a nonce this node sent is a duplicate. | sec 4.2: "If the received NS(DAD) message includes a nonce and no match is found with any stored nonce, the node SHOULD log a system management message for a DAD-failed state". A nonce of another length, or none, is not one this node sent either. | RFC7527-4.2-SHOULD-3 RFC7527-4.2-SHOULD-4 |
| A come back adds a round of max multicast solicit solicitations. | sec 4.1: "If any probe is looped back within RetransTimer milliseconds after having sent DupAddrDetectTransmits NS(DAD) messages, the interface continues with another MAX_MULTICAST_SOLICIT number of NS(DAD) messages transmitted RetransTimer milliseconds apart." "If no probe is looped back within RetransTimer milliseconds after MAX_MULTICAST_SOLICIT NS(DAD) messages are sent, the probing stops." |  |
| An interface that loops back expects one copy per solicitation. | An interface that loops its own multicast back returns one copy of each solicitation, which RFC 4862 sec 5.4.3 expects, so only a copy past those starts another round. |  |
| A nonce older than the kept ones is another node s. | The entry keeps the nonces of its last IDEMIP_DAD_NONCES solicitations, so one older than those reads as another node's. |  |
| The counts of a link that keeps looping hold at their ceilings. | The rounds go on while the link loops the solicitations back, so the counts of solicitations sent and of copies come back hold at the top of their octets. |  |
| Start takes an optimistic address only with rfc 4429. | sec 3.3: "A host MAY choose to configure a new address as an Optimistic Address." A build without RFC 4429 holds no such address and refuses it. |  |
| An optimistic address solicits without the delay. | sec 3.3: "The host SHOULD NOT delay before sending Neighbor Solicitation messages." The start asks for the longest sec 5.4.2 delay, and the first tick still joins and solicits. | RFC4429-3.3-MUST-1 RFC4429-3.3-SHOULD-3 |
| A solicitation from a unicast source for an optimistic address is answered. | sec 3.3: "The node MUST reply to a Neighbor Solicitation for an Optimistic Address from a unicast address, but the reply MUST have the Override flag cleared (O=0)." So the address is not tentative, and it is not a duplicate. | RFC4429-3.3-MUST-5 RFC4429-3.3-MUST-6 |
| A solicitation from the unspecified address for an optimistic address is a duplicate. | sec 3.3: "The node MUST NOT reply to a Neighbor Solicitation for an Optimistic Address from the unspecified address. Receipt of such an NS indicates that the address is a duplicate". | RFC4429-3.3-MUST-3 RFC4429-3.3-MUST-4 |
| An advertisement for an optimistic address is a duplicate. | sec 4.2: "When an NA is received from the collidee defending the address, the ON immediately stops using the address and deconfigures it." |  |
| An optimistic address stops being optimistic when the procedure ends. | sec 3.3: "When DAD completes for an Optimistic Address, the address is no longer Optimistic". |  |
| An optimistic global address announces itself with its solicitations. | RFC 9131 sec 6.1.2: the first advertisement goes when "A new Optimistic Address is assigned to the node interface", and the next ones RetransTimer apart, so each goes with a solicitation. The pass sends the ones still owed. | RFC9131-6.1.2-SHOULD-4 |
| An optimistic address sends no more than max neighbor advertisement. | More solicitations than MAX_NEIGHBOR_ADVERTISEMENT: the advertisements stop at that count, and the pass sends none. |  |
| An optimistic link local address does not announce itself. | RFC 9131 is for "a new global IPv6 address", so an optimistic link-local address sends none. |  |
| The wait ends at the next step. | The wait ends when the tick has its next step, and an address that passed its test has none. |  |
| A solicitation that did not go out is due again. | One that did not go out does not count, so the same solicitation is due again and RetransTimer starts with it. |  |

## `test_dnssl`

| Behavior | More | Rule |
| --- | --- | --- |
| The names of an option go first. | The names go in the order of the option, ahead of those that are there. | RFC8106-5.3.1-SHOULD-1 |
| No read goes past an option. | The name goes up to the last octet that the call can read. The second option is the first one again. |  |
| A lifetime of zero takes a name out. |  | RFC8106-5.2-MUST-1 |
| A full list loses the name that expires first. | RFC 8106 sec 6.2 step (d): the name that expires first gives its place to a new one. One with no end goes last. | RFC8106-5.3.1-SHOULD-3 |
| A name ends with its lifetime. |  |  |
| An option with a fault changes nothing. | Each option has one fault, and the list stays as it was. The last one has none. |  |
| A call with a missing part is refused. |  |  |

## `test_iid`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. |  |  |
| An uncleared borrow is refused. | A borrow clear never ran on carries no mark, so nothing takes it. |  |
| An identifier before a seed is refused. | RFC 7217 sec 5's F() needs the secret_key, so a call before a seed is refused. |  |
| A seed needs two keys that differ. |  | RFC7217-5-SHOULD-3 RFC8981-3.3.2-SHOULD-3 RFC8981-3.3.2-MUST-4 RFC8981-3.3.2-MUST-5 |
| Clear drops the keys. | Clear zeroes the keys, so a seeded borrow that is cleared again gives nothing. |  |
| The stable identifier is the low 64 bits of f. | "RID = F(Prefix, Net_Iface, Network_ID, DAD_Counter, secret_key)", and the identifier is the bits of the RID "starting from the least significant bit". | RFC7217-5-MUST-4 RFC7217-5-SHOULD-2 RFC8504-6.3-SHOULD-1 |
| Only the prefix bits reach f. | The bits past the prefix length are not part of the prefix, so they do not move the identifier. A length that is not whole octets keeps only its leading bits of the last octet. |  |
| Each parameter moves the stable identifier. | The same parameters give the same identifier, which is what makes it stable. A change in any one of them gives another. sec 5: "Including the SLAAC prefix in the PRF computation causes the Interface Identifier to vary across each prefix". | RFC7217-5-MUST-3 |
| A dad counter past the limit is refused. | sec 6: "hosts MUST limit the number of tentative addresses that are tried". A DAD_Counter past IDGEN_RETRIES is refused. | RFC7217-6-MUST-1 |
| A parameter out of range is refused. | Every parameter out of its range is refused: no prefix, a prefix past 128 bits, no Net_Iface, an empty or an overlong one, an overlong Network_ID, and a Network_ID length with no octets. |  |
| The temporary identifier reads the clock and its own key. | "RID = F(Prefix, Net_Iface, Network_ID, Time, DAD_Counter, secret_key)", under the temporary key. The addition of Time "results in (statistically) different IIDs over time". | RFC7217-5-MUST-5 RFC8981-3.3.2-MUST-1 RFC8981-3.3.2-MUST-2 RFC8981-3.3.2-SHOULD-1 RFC8981-3.3.2-SHOULD-2 |
| The reserved ranges. | RFC 5453 sec 3, Table 1, and | RFC2526-2-MUST-3 RFC5453-2-MUST-1 RFC7217-5-SHOULD-4 |

## `test_nat64`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. |  |  |
| An uncleared borrow is refused. |  |  |
| The map is ordered aligned and in the borrow. |  |  |
| Two borrows share no prefix. |  | RFC8781-5.1-SHOULD-4 |
| A null operand is refused. |  |  |
| Each prefix length gives the address of rfc 6052 table 1. | Table 1: one IPv4 address behind a prefix of each length. The codes are those of RFC 8781 sec 4, so the option gives the prefix, the synth gives the address, and the extract gives the IPv4 address back. | RFC6052-2.2-MUST-1 RFC6052-2.2-MUST-3 RFC6052-3.3-MUST-1 |
| The well known prefix takes global addresses alone. | Sec 3.1: "The Well-Known Prefix MUST NOT be used to represent non-global IPv4 addresses". A prefix of the network can. | RFC6052-3.1-MUST-1 |
| The bits of a suffix are ignored. | Sec 2.2: the bits of the suffix "are reserved for future extensions". A bit there changes nothing for the receiver, for each prefix that leaves a suffix. | RFC6052-2.2-SHOULD-1 RFC6052-2.2-SHOULD-2 |
| Extract takes the longest prefix that the address has. | An address of another prefix and one with a bit in the octet "u" are not synthetic. Of two prefixes that an address has, the longer one is its own. | RFC7050-3-SHOULD-1 RFC8781-5-SHOULD-1 RFC8781-5.1-SHOULD-1 |
| An unusable option is ignored. | Sec 4: the receiver "MUST ignore the PREF64 option if the Length field value is not 2" and for a Prefix Length Code past 5. A prefix that makes no unicast address, and one with a bit in the octet "u", are not usable either. | RFC6052-2.2-MUST-2 RFC8781-4-MUST-2 RFC8781-4-MUST-3 |
| The lifetime of a prefix runs and ends. | Sec 4.1: the lifetime is in units of 8 seconds, 65528 seconds at most. A second option starts it again, and one with a lifetime of 0 takes the prefix out. | RFC8781-4.1-MUST-1 RFC8781-4.1-SHOULD-2 |
| A full list gives up the prefix that expires first. | The list keeps the order in which the prefixes came. A full one gives up the prefix that expires first. |  |
| A record gives a prefix of each length. | Sec 3: "the node SHALL determine the used address format by searching the received IPv6 addresses for the WKN's well-known IPv4 addresses." Each length, with each of the two. | RFC7050-3-MUST-4 RFC7050-3-MUST-5 |
| A well known address that is there twice does not mark the prefix. | Sec 3: a value that "is present only once in an IPv6 address" marks the prefix. With the first address there twice, "the node SHALL repeat the search with the other well-known IPv4 address." | RFC7050-3-MUST-6 RFC7050-3-MUST-7 |
| A record asks for a new query before it expires. | Sec 3: a node "SHOULD repeat the discovery process ten seconds before the TTL of the Well-Known Name's synthetic AAAA resource record expires." The call reports it once, and once more when the prefix goes with no new answer. | RFC7050-3-SHOULD-4 |
| The last record of an answer ends the answer before it. | RFC 2181 sec 5.4 has a new answer take the place of the old one. With its last record, each prefix that the answer does not have leaves the list, and one record with no use in it does not change that. |  |
| The prefix of a router comes before that of a record. | RFC 8781 sec 5.1: hosts "SHOULD select one source of information only", and the option comes before the name. | RFC8781-5.1-SHOULD-2 RFC8781-5.1-SHOULD-3 |
| The wait ends with a prefix. | The wait ends when the lifetime of a prefix does. For the prefix of an AAAA record it ends before that, at the time of the next query (RFC 7050 sec 3). |  |
| An option that repeats the list changes nothing. | The caller hears of a list that changed, and of nothing where an option repeats what the list has. |  |

## `test_nd6`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the interface, and the operand block is in it, so two interfaces share no byte at all. This is the property the whole storage model rests on. |  |
| Clear on one borrow leaves the other untouched. | A call on one borrow reaches no byte of another, clear included, which is the widest-reaching entry this module has. |  |
| The published offsets are ordered and do not overlap. | The map is public so a reader can place every region from the header alone. Each of the six tables starts where the one before it ends, so nothing overlaps and nothing is unreachable. |  |
| Every published offset is aligned. | Every table starts at the end of the region before it, so a misaligned offset would misalign the whole table behind it. |  |
| The io macro reaches the operand block. | The operand block is reached at its published offset and nowhere else. |  |
| Clear reports ok. |  |  |
| Clear zeroes the tables. | The six tables come out of clear zeroed whatever was in them, so no stale neighbor, destination, prefix, router, route or queued frame survives into the next use of the borrow. |  |
| Clear zeroes the context apart from the cleared mark. | The context comes out zeroed too, apart from the one octet nd6.h says clear leaves as the mark that these bytes were cleared. The RFC 4862 sec 5.4 state dad.c and slaac.c keep in this region is zeroed with it. |  |
| Clear leaves the operand block alone. | The operand block is the caller's, so clear does not touch what the caller put there. |  |
| Clear is idempotent. | An entry is a function of its borrow alone, so clearing twice leaves the same bytes as clearing once. |  |
| An uncleared borrow is refused. | A borrow no one cleared is not this module's, so every entry that reads the tables refuses it rather than reading whatever the caller's memory held. |  |
| Clearing one borrow does not ready the other. | Clearing one borrow does not make another one cleared: the mark is in the borrow, not in the module. |  |
| None is outside every table. | Every index a result member carries is one octet, so no table may be as wide as the value that means "none of them". |  |
| The five reachability states are distinct and one octet. | RFC 4861 sec 5.1 names five reachability states and sec 7.3.2 defines each. They are distinct, and they fit one octet so a cache entry can hold one. |  |
| The infinite lifetime is all one bits. | RFC 4861 sec 4.6.2: a Valid Lifetime "of all one bits (0xffffffff) represents infinity". |  |
| The random factors are shifts of base reachable time. | RFC 4861 sec 6.3.2 draws ReachableTime between MIN_RANDOM_FACTOR and MAX_RANDOM_FACTOR times BaseReachableTime. sec 10 prints those as .5 and 1.5, which are a shift and an add. |  |
| A full destination cache gives up the one that is oldest. | sec 5.3 has a node "garbage-collect old entries" by a "Least Recently Used (LRU)-based policy". No timer ends a destination, so a full cache gives the place of the oldest one to the new one. A lookup is a use. |  |
| A destination with no next hop is not recorded. | sec 5.1's Destination Cache "maps a destination IP address to the IP address of the next-hop neighbor", so an entry that names no next hop is not one this cache can hold. Nothing is written and the call reports nothing, which is what tells it from the full case above. |  |
| A full prefix list is busy. |  |  |
| A full default router list is busy. |  | RFC4861-6.3.4-MUST-3 RFC4861-6.3.4-SHOULD-1 |
| An l clear option does not cancel an on link indication. |  | RFC4861-4.6.2-MUST-1 RFC4861-4.6.2-MUST-2 RFC7084-4.2-MUST-12 |
| An l clear option takes no prefix list slot. | The same option must not take a Prefix List slot either, or a later L=1 option finds the list full. |  |
| A zero router lifetime still records the link layer address. |  | RFC4861-6.3.4-SHOULD-7 RFC4861-6.3.4-MUST-4 |
| Dropping a default router leaves is router alone. | Appendix D: "when there is no host vs. router information in the ND message, the receipt of the message MUST NOT cause a change to the IsRouter state." Timing a router out of the Default Router List is sec 6.3.5, which asks only that the entry go and the Destination Cache be updated. | RFC4861-D-MUST-1 |
| A full neighbor cache gives up the stale one that is oldest. | The Neighbor Cache has the same rule. A STALE entry has no timer (sec 7.3.2), so the one that no packet used for the longest time gives up its place. One that a packet uses, or that a frame waits on, does not. |  |
| A prefix length that is not a whole number of octets matches on its bits. | RFC 4861 sec 4.6.2's Prefix Length is "The number of leading bits in the Prefix that are valid", and it is a number of bits: any of 0 through 128, not just the multiples of eight. sec 5.2's longest prefix match over one of them compares the whole octets exactly and the leftover bits under a mask, and the two halves have to agree for the address to be on-link. |  |
| A shorter prefix matching the same address does not displace the longer. | The other end of the same field: a Prefix Length of zero has no valid bits, so every address is on-link under it. RFC 4861 sec 2.1 defines longest prefix match as "the process of determining which prefix (if any) in a set of prefixes covers a target address ... When multiple prefixes cover an address, the longest prefix is the one that matches." A shorter prefix listed after a longer one that already matched does not displace it, and it is still there for what the longer does not cover. |  |
| A router advertisement with no neighbor slot left is busy. | The same paragraph ends "If a Neighbor Cache entry is created for the router, its reachability state MUST be set to STALE". Creating one takes a Neighbor Cache slot, and with every slot taken there is none: BUSY, because sec 7.3.3 deletes an entry whose solicitations go unanswered and the room arrives on a later tick. | RFC4861-6.3.4-SHOULD-7 RFC4861-6.3.4-MUST-4 RFC4861-6.3.4-MUST-6 |
| A router advertising a new link layer address takes the entry to stale. | The other half of sec 6.3.4, over an entry that already exists: "If a cache entry already exists and is updated with a different link-layer address, the reachability state MUST also be set to STALE." The router moved to another interface, and everything this host knew about reaching it is no longer known. | RFC4861-6.3.4-MUST-7 |
| An advertisement with no address marks its router. |  | RFC4861-6.3.4-MUST-5 |
| A push with every queue entry held elsewhere is busy. | That is per neighbor, and the entries come out of one table: with every entry held by other neighbors, this one's queue is empty and there is no oldest of its own to replace. BUSY, because another neighbor's resolution completing or timing out hands one back. | RFC4861-7.2.2-MUST-2 RFC4861-7.2.2-SHOULD-4 |
| Deleting a neighbor takes its destinations and its queue and leaves its router. | The entry, the Destination Cache entries reached through it and the frames queued in front of it all go together - a queued frame first, so its descriptor comes back to be unpinned, which is what sec 7.2.2 answers a failed resolution with: "The sender MUST return ICMP destination unreachable indications with code 3 (Address Unreachable) for each packet queued awaiting address resolution." The Default Router List row stays: sec 6.3.5 removes it when its lifetime runs out, and sec 6.3.6 ranks a router "for which no Neighbor Cache entry exists". | RFC4861-6.3.6-SHOULD-1 RFC4861-7.2.2-MUST-5 |
| A neighbor that stops being a router off the list drops its destinations. | RFC 4861 sec 7.2.5: when IsRouter goes from TRUE to FALSE the node MUST "update the Destination Cache entries for all destinations using that neighbor as a router". A neighbor that is not on the Default Router List still takes its destinations with it. | RFC4861-7.2.5-MUST-7 |
| The sweep frees a destination whose next hop was deleted. | The same deletion reached the other way: sec 7.3.3 has the tick delete an entry whose solicitations go unanswered, and a Destination Cache entry naming it is freed by the sweep rather than by the call. Nothing else in the cache is disturbed. |  |
| A queued frame released from the middle of its list leaves the rest threaded. | A queue entry that is not the head of its neighbor's list. Entries come off one table and are handed out lowest free first, so a pop followed by a push puts the freed entry back at the tail: the neighbor's list runs high index to low, and the sweep, which walks the table in index order, meets the tail first. The list has to be re-threaded around it rather than truncated at it. |  |
| The sweep frees a destination naming a neighbor row that is gone. | RFC 4861 sec 5.1's Destination Cache entry names a next hop, and the caller says which: the index comes in through the operand block, so it can name a Neighbor Cache entry that sec 7.3.3 has since deleted. The sweep is what catches that - "Neighbor Unreachability Detection signals the need for next-hop determination by deleting a Neighbor Cache entry" - and the destination goes with it however it came to name a row that is gone. |  |
| The reachable time is drawn over the default base until a router names one. | RFC 4861 sec 6.3.2: "BaseReachableTime ... Default: REACHABLE_TIME milliseconds", and sec 10 puts REACHABLE_TIME at 30,000 milliseconds. A host that has heard no Router Advertisement has never been told another value, so the draw sec 6.3.2 asks for - "a uniformly distributed random value between MIN_RANDOM_FACTOR and MAX_RANDOM_FACTOR times BaseReachableTime" - is taken over the default. |  |
| An address matching only the first octet is not link local. | RFC 4291 sec 2.5.6 gives a link-local address the prefix FE80::/10: the first ten bits are 1111111010, so the first octet is 0xFE and the top two bits of the second are 10. RFC 4861 sec 6.1.2 requires a Router Advertisement's source to be one, and an address matching the first octet but not the two bits - a site-local FEC0::/10, which RFC 3879 deprecated - is not one. |  |
| A prefix length below one octet matches on its bits alone. | A Prefix Length below eight has no whole octets at all, so sec 5.2's match is the masked bits alone. 2000::/3 is the range RFC 4291 sec 2.4 gives to global unicast. |  |
| A prefix without the on link bit is not matched against. | sec 4.6.2's L bit: "When set, indicates that this prefix can be used for on-link determination." A prefix whose L bit is clear is not on the list an address is matched against, so an address it covers is on-link only if some other prefix says so. |  |
| A destination update naming no next hop leaves the one it has. | sec 5.1's Destination Cache entry holds a next hop, a path MTU and a Neighbor Cache index, and a caller updating one of them leaves the others as they stand: a Packet Too Big carries a MTU and no next hop, and next-hop determination carries a next hop and no MTU. |  |
| Every entry that takes an address refuses a null one. | Every entry that names an address takes it as a pointer, and the caller can have none to give: a Neighbor Solicitation with no Target Address, a Router Advertisement read out of a message that stopped short. RFC 4861 sec 5.1 keys every table on an address, so an entry given none has no key to look under and refuses rather than reading the sixteen octets that are not there. |  |
| Every entry that names a row refuses one that is not in use. | The other half of the same contract: an index inside a table naming a row nobody opened. A caller reaches one by holding an index across the deletion sec 7.3.3 makes, and every entry that reads a row by index has to refuse it rather than read a free row's fields. A cleared borrow has no row in use, so index zero is inside every table and open in none of them. |  |
| The node constants are the ones section 10 prints. | RFC 4861 sec 10, page 78, read from the downloaded text: the node constants this unit's machine is built on. |  |
| An entry is keyed on the neighbors address. | RFC 4861 sec 5.1 keys an entry "on the neighbor's on-link unicast IP address", so a lookup on that address finds it and a lookup on another does not. |  |
| A created entry takes the state the caller names. | RFC 4861 sec 7.3.3: an entry "enters the STALE state when created as a result of receiving packets other than solicited Neighbor Advertisements", and sec 5.2 creates one INCOMPLETE when address resolution starts. The created state is the caller's, so both arrive as asked. |  |
| An advertisement resolving an incomplete entry uses the solicited flag. |  |  |
| An advertisement with no link layer address leaves an incomplete entry alone. | RFC 4861 sec 7.2.5: on an INCOMPLETE entry, "If the link layer has addresses and no Target Link-Layer Address option is included, the receiving node SHOULD silently discard the received advertisement." | RFC4861-7.2.5-SHOULD-2 |
| An override clear advertisement makes a reachable entry stale and keeps the address. | RFC 4861 sec 7.2.5 rule I.a: with the Override flag clear and a differing link-layer address, "If the state of the entry is REACHABLE, set it to STALE, but do not update the entry in any other way." |  |
| An override clear advertisement is ignored outside reachable. | RFC 4861 sec 7.2.5 rule I.b: with the Override flag clear, a differing link-layer address and any state other than REACHABLE, "the received advertisement should be ignored and MUST NOT update the cache." | RFC4861-7.2.5-MUST-1 |
| An override set solicited advertisement replaces the address and makes it reachable. | RFC 4861 sec 7.2.5 rule II: with the Override flag set "The link-layer address in the Target Link-Layer Address option MUST be inserted in the cache", and "If the Solicited flag is set, the state of the entry MUST be set to REACHABLE." | RFC4861-7.2.5-MUST-2 RFC4861-7.2.5-MUST-3 RFC4861-7.2.5-MUST-4 |
| An unsolicited advertisement changes the state only when the address changes. |  | RFC4861-7.2.5-MUST-5 RFC4861-7.3.1-MUST-1 RFC4861-7.3.3-SHOULD-3 |
| The router flag going false removes the router from the default router list. |  | RFC4861-7.2.5-MUST-6 RFC4861-7.3.3-MUST-2 RFC4861-7.3.3-MUST-3 |
| A full neighbor cache is busy. | A cache with no STALE entry reports BUSY, since RFC 4861 sec 7.3.3 deletes an entry whose solicitations go unanswered and frees a slot. |  |
| Confirm makes an entry reachable but not an incomplete one. |  |  |
| A packet to a stale neighbor makes it delay and leaves reachable alone. |  |  |
| Reachable becomes stale after reachable time. |  |  |
| Delay becomes probe and sends a unicast solicitation. |  | RFC8504-5.4-MUST-4 |
| An incomplete entry multicasts a solicitation once per retrans timer. | RFC 4861 sec 7.2.2: address resolution "entails creating a Neighbor Cache entry in the INCOMPLETE state and transmitting a Neighbor Solicitation message... sent to the solicited-node multicast address corresponding to the target address", retransmitted "approximately every RetransTimer milliseconds". sec 7.3.3: "A node MUST NOT send Neighbor Solicitations to the same neighbor more frequently than once every RetransTimer milliseconds." | RFC4861-7.2.2-SHOULD-5 RFC4861-7.2.2-MUST-4 RFC4861-7.3.3-MUST-1 |
| An unanswered incomplete entry is deleted after max multicast solicit. |  | RFC4861-7.3.3-SHOULD-1 |
| A retrans timer past the deadline span still rate limits. | RFC 4861 sec 7.3.3: "Note that all Neighbor Solicitations are rate-limited on a per-neighbor basis. A node MUST NOT send Neighbor Solicitations to the same neighbor more frequently than once every RetransTimer milliseconds." sec 6.3.4 lets a Router Advertisement set that timer, so the value is a remote party's. A deadline is one absolute stamp read as a span below half the clock's range, so a RetransTimer past that bound arms a deadline that is already past and the rate limit inverts into a solicitation on every tick - one Router Advertisement turning the node into a solicitation source. | RFC4861-7.3.3-MUST-1 |
| A probe stops after max unicast solicit and a confirmation returns it to reachable. | A probe is answered by a confirmation, which returns the entry to REACHABLE. | RFC4861-7.3.3-SHOULD-2 |
| An unanswered probe deletes the entry or marks it unreachable. | RFC 4861 sec 7.3.3: the entry "SHOULD be deleted" once the probes go unanswered. RFC 7048 sec 3 replaces the deletion with "a transition to the UNREACHABLE state", in which the entry "retains the link-layer address". |  |
| An unreachable entry multicasts with a backoff to the max retrans timer. | The state table of RFC 7048 sec 3 moves PROBE to UNREACHABLE on a retransmit timeout, and each later timeout increases the timeout and sends a multicast solicitation. "The exponential backoff SHOULD be clamped at some reasonable maximum retransmit timeout, such as 60 seconds". | RFC7048-3-SHOULD-1 RFC7048-3-SHOULD-3 RFC7048-3-MUST-1 RFC7048-4-SHOULD-1 RFC8504-5.4-SHOULD-1 |
| An unused unreachable entry stops soliciting until a packet uses it. | sec 3: "If there is no IPv6 packet sent using the UNREACHABLE NCE, then it is RECOMMENDED to stop the retransmits of the multicast NS until either the NCE is garbage collected or there are IPv6 packets sent using the NCE." | RFC7048-3-SHOULD-4 |
| The unreachable solicitation count holds at its ceiling. | The count of solicitations holds at the octet's ceiling, since an UNREACHABLE entry has no last one. |  |
| A retrans timer above the max retrans timer is the backoff ceiling. | RFC 4861 sec 7.3.3: "A node MUST NOT send Neighbor Solicitations to the same neighbor more frequently than once every RetransTimer milliseconds", so a RetransTimer above MAX_RETRANS_TIMER is the ceiling. | RFC4861-7.3.3-MUST-1 |
| An unreachable router that answers gets its destinations back. | A router in the UNREACHABLE state answers, or a transport says that it works. A destination that went past it is looked at again with its next packet. |  |
| An unreachable router is not known to be reachable. | sec 3: "if the NCE for the router is in the UNREACHABLE state, it is not known to be reachable", so a router the host knows nothing of goes ahead of it. |  |
| An entry that goes unreachable drops the destinations through it. | sec 4: the entry goes UNREACHABLE "and as a result explore alternate next hops", so the Destination Cache entries through it go and next-hop determination runs again. |  |
| A full cache reclaims an unreachable entry that holds no frame. | sec 3: "An implementation MAY prefer garbage collecting UNREACHABLE NCEs over other NCEs." One that holds a queued frame keeps it, so a full cache with only that one is BUSY. |  |
| An unreachable entry takes advertisements as probe does. | sec 3: "Apart from the use of multicast NS instead of unicast NS, and the exponential backoff of the timer, the UNREACHABLE state works the same as the current PROBE state." For "NA, Solicited=1, Override=0. Different link-layer address than cached" "the NCE would be unchanged", and a solicited advertisement makes it REACHABLE. |  |
| Queued frames come back in arrival order. | The queue is in arrival order, and an empty one ends the drain. | RFC4861-7.2.2-MUST-2 |
| A full queue replaces the oldest and hands its descriptor back. | The replaced descriptor comes back so the caller unpins it. | RFC4861-7.2.2-SHOULD-3 RFC4861-7.2.2-SHOULD-4 |
| Removing a neighbor hands back every queued descriptor first. | RFC 4861 sec 7.2.2: on failed resolution the sender "MUST return ICMP destination unreachable indications with code 3 (Address Unreachable) for each packet queued awaiting address resolution", so every queued descriptor comes back before the entry goes. | RFC4861-7.2.2-MUST-5 |
| A failed resolution releases its queued descriptor before deleting the entry. | A sweep that fails address resolution hands back each queued descriptor before it deletes the entry, so no pinned descriptor is lost (RFC 4861 sec 7.2.2, PLAN sec 3.5). |  |
| A prefix with a non zero lifetime is installed and makes its addresses on link. |  |  |
| A zero lifetime on an unlisted prefix is silently ignored. |  |  |
| A zero lifetime times out a listed prefix. | RFC 4861 sec 6.3.4: a prefix already listed has its timer reset, and "If the new Lifetime value is zero, time-out the prefix immediately (see Section 6.3.5)." |  |
| A second advertisement resets the invalidation timer. |  |  |
| An expired prefix makes its addresses off link again. |  | RFC5942-4-MUST-3 RFC5942-4-MUST-4 |
| The prefix list tells of a change. |  |  |
| An infinite lifetime prefix never expires. | RFC 4861 sec 5.1: the Prefix List has "a special 'infinity' timer value" that "specifies that a prefix remains valid forever", and sec 4.6.2 spells it as all one bits. |  |
| The link local prefix is ignored as an option and on link regardless. |  | RFC4861-4.6.2-SHOULD-1 RFC4861-4.6.2-SHOULD-2 RFC4861-5.1-SHOULD-1 |
| The longest matching prefix wins. |  |  |
| An address with no on link information is off link. |  | RFC5942-4-MUST-1 RFC5942-4-MUST-5 RFC5942-4-MUST-6 |
| A prefix without the l flag conveys no on link information. |  | RFC4861-6.3.4-MUST-8 RFC7084-4.2-MUST-12 |
| A multicast destination is on link. |  |  |
| A prefix length past 128 is refused. | RFC 4861 sec 4.6.2: the Prefix Length "value ranges from 0 to 128". A wider one is a bad argument. |  |
| A router advertising its link layer address is listed and cached stale. | With a Source Link-Layer Address option the same section reaches the Neighbor Cache too: "the link-layer address SHOULD be recorded in the Neighbor Cache entry for the router (creating an entry if necessary) and the IsRouter flag in the Neighbor Cache entry MUST be set to TRUE... If a Neighbor Cache entry is created for the router, its reachability state MUST be set to STALE." | RFC4861-6.3.4-SHOULD-7 RFC4861-6.3.4-MUST-4 RFC4861-6.3.4-MUST-6 |
| A router advertising no link layer address is listed without a cache entry. | Without this, one advertisement per source fills the Neighbor Cache with entries that hold no link-layer address. | RFC4861-7.2-MUST-1 |
| A later advertisement with a link layer address fills the cache entry. | A later advertisement that does carry the option fills in the cache entry sec 7.2 held back. |  |
| A zero lifetime on an unlisted router creates nothing. | RFC 4861 sec 6.3.4 conditions creation on a non-zero Router Lifetime, so a zero one on a router that is not listed creates nothing at all. | RFC4861-4.2-SHOULD-1 |
| A zero lifetime times out a listed router. |  |  |
| A router lifetime expires the entry. |  |  |
| Removing a router makes its destinations redo next hop determination. |  | RFC4861-6.3.5-MUST-1 |
| Select prefers a router that is not incomplete. |  | RFC4861-6.3.6-SHOULD-1 |
| Select prefers a reachable router over a stale one. | RFC 4861 sec 6.3.6 rule 1 also prefers the one known reachable, since REACHABLE is the only state that means "Positive confirmation was received within the last ReachableTime milliseconds" (sec 7.3.2). |  |
| Select round robins among routers of unknown reachability. |  | RFC4861-6.3.6-SHOULD-2 |
| The load goes to each of two equivalent routers. | RFC 4311 sec 2: a host "SHOULD support choosing using some method that distributes load for different destinations among the equivalent routers", and "traffic for a given destination address will use the same router over time". A REACHABLE router and a STALE one are equivalent, as | RFC4311-2-SHOULD-1 RFC4311-2-SHOULD-2 RFC8504-5.4-SHOULD-4 |
| The share key moves the destinations. | sec 3: "the more unpredictable the hash is, the harder it becomes" to load one router. Another key divides the destinations another way. |  |
| Routers that do not tie share nothing. | Only routers that tie share the load: a router of a higher preference, or the one that is not suspect, takes each destination. |  |
| Select on an empty default router list is an error. | RFC 5942 sec 4 rule 4c: with an empty Default Router List and no other on-link information "the host should send an ICMPv6 Destination Unreachable indication", which is an answer rather than a condition to retry. |  |
| A destination maps to its next hop and path mtu. |  |  |
| A redirect revises the next hop and keeps the path mtu. |  | RFC4861-8.3-SHOULD-1 |
| A valid redirect to a router revises the next hop. | sec 8.3: a valid Redirect to a router sends the destination to that router, and sets IsRouter for it. The PMTU stays. | RFC4861-8.3-SHOULD-1 |
| A redirect to the destination itself makes it on link. | sec 8.3: "If the Target and Destination Addresses are the same, the host MUST treat the Target as on-link." The Target is then no router that the Redirect can name. | RFC4861-8.1-MUST-4 RFC4861-8.3-MUST-3 |
| A redirect that fails a validity check changes nothing. | sec 8.1: "A host MUST silently discard any received Redirect message that does not satisfy all of the following validity checks". Each case below fails one check, and the cache keeps its next hop. | RFC4861-6.1.2-MUST-1 RFC4861-8.1-MUST-1 |
| A redirect for an unrouted destination or a short one is refused. | A destination with no Destination Cache entry and no router has no first hop, so a Redirect for it fails the first-hop check. A short Redirect fails before any field is read. |  |
| A redirect with no source or no message is refused. | A Redirect with no source address or no message gives the entry nothing to check, so it is refused. |  |
| A redirect passes over the entry of another destination. | A Redirect for one destination changes the Destination Cache entry of that destination, and no entry for another destination ahead of it in the cache. |  |
| Finding an unknown destination is an error. |  |  |
| An unspecified field leaves the host variable alone. |  | RFC4861-6.3.4-SHOULD-2 RFC4862-5.6-SHOULD-1 |
| Reachable time is drawn between the two random factors. | RFC 4861 sec 6.3.2: ReachableTime "should be a uniformly distributed random value between MIN_RANDOM_FACTOR and MAX_RANDOM_FACTOR times BaseReachableTime milliseconds". sec 10 prints those as .5 and 1.5, so the low end of the draw is the base halved and the high end is one base above it. |  |
| A repeated reachable time does not redraw. | An unchanged BaseReachableTime is not a new value. | RFC4861-6.3.4-SHOULD-4 |
| An mtu option outside the link bounds is not copied. | RFC 4861 sec 6.3.4: the MTU option is copied "so long as the value is greater than or equal to the minimum link MTU [IPv6] and does not exceed the maximum LinkMTU value specified in the link-type- specific document". RFC 8200 sec 5 fixes the minimum at 1280, and RFC 2464 sec 2 fixes the Ethernet maximum at 1500: an option "specifying an MTU larger than 1500... must be otherwise ignored". | RFC4861-6.3.4-SHOULD-8 |
| The advertised retrans timer governs the solicitation interval. | RFC 4861 sec 6.3.4: "The RetransTimer variable SHOULD be copied from the Retrans Timer field", and sec 7.2.2 retransmits "approximately every RetransTimer milliseconds", so an advertised value governs the interval the sweep uses. | RFC4861-6.3.4-SHOULD-6 RFC4861-7.2.2-SHOULD-5 |
| A sweep with nothing due is busy. | A sweep with nothing due reports BUSY, since the caller comes back on a later tick rather than treating an idle table as a failure (PLAN sec 3.4a). |  |
| A sweep reports the soonest deadline. | The sweep reports when the next Neighbor Unreachability Detection event is due (RFC 4861 sec 5.1, "the time the next Neighbor Unreachability Detection event is scheduled to take place"). |  |
| The machine on one borrow reaches no byte of another. | Two interfaces are two borrows, so a neighbor learned on one is unknown on the other even after both have run the whole machine (RFC 4861 sec 5.1 keeps this state "for each interface"). |  |
| A router advertised from a global address names no router. | RFC 4861 sec 6.1.2 opens a MUST-silently-discard list for Router Advertisements, and its first entry is "IP Source Address is a link-local address. Routers must use their link-local address as the source for Router Advertisement and Redirect messages so that hosts can uniquely identify routers." A message failing it is not a "valid advertisement", which is the term sec 6.3.4 uses for what reaches the Default Router List, so an address outside FE80::/10 names no router. Every other case here offers one that is link-local, so nothing asked. |  |
| A router advertised from a link local address names one. | The same source on the entry that would otherwise be identical, so the pair says which half of the rule refused it. |  |
| The entries refuse an index past a table and a state with no name. | Every entry that names a row by index reads that index out of the operand block and uses it to reach one, so each holds it against its own table's count first. RFC 4861 sec 7.3.2 gives a neighbor one of five states and no more, and a frame of no octets is not a frame to queue. |  |
| A router advertised reachable time replaces the default. | RFC 4861 sec 6.3.4: "The RetransTimer variable SHOULD be copied from the Retrans Timer field, if the received value is non-zero", and ReachableTime is drawn from the Reachable Time the router advertised where that is non-zero too. The default of sec 10 stands until a router names one. | RFC4861-6.3.4-SHOULD-6 |
| A prefix advertised without the on link flag puts nothing on link. | So a Prefix Information option without it neither puts an address on-link nor takes it off, and the one with it is what the on-link test answers from. |  |
| The selection keeps the first probable router and the round robin wraps. | The walk keeps the first probable router it meets rather than the last, and the round-robin starts where the last selection left off. | RFC4861-6.3.6-SHOULD-1 RFC4861-6.3.6-SHOULD-2 |
| The round robin comes back round from the last router in the list. | RFC 4861 sec 6.3.6 (2) has a request for a default router not "return the same router until all other routers have been selected", so the cursor the last selection left off at comes back round to the start once it reaches the end of the list rather than running past it. | RFC4861-6.3.6-SHOULD-2 |
| A router whose neighbor is incomplete is not a probable one. | RFC 4861 sec 6.3.6 (1) counts a router as probably reachable when its neighbor is "in any state other than INCOMPLETE", so a router whose address resolution is still running is one whose "reachability is unknown or suspect" - the round-robin is what reaches it. | RFC4861-6.3.6-SHOULD-1 |
| A destination with no neighbor behind it survives the sweep. | RFC 4861 sec 5.1: a Destination Cache entry names "the next-hop neighbor", and sec 5.2 says the next hop for an on-link destination is the destination itself - which nothing has resolved yet. An entry with no neighbor behind it is left alone by the sweep that clears entries whose neighbor has gone: there is none to have gone. |  |
| Dropping a neighbor takes only the router that named it. | A neighbor that goes takes the default router that named it, and only that one: RFC 4861 sec 7.3.3 deletes the cache entry, and sec 6.3.4's Default Router List entry is the one whose next hop it was. The walk that finds it passes over the routers that named somebody else. |  |
| A route needs a cleared borrow a link local router and an option. | RFC 4191 sec 3.1 takes a route from a Router Advertisement, and RFC 4861 sec 6.1.2 makes a link-local source the first check of a valid one. route_set needs a cleared borrow, a router and an option. |  |
| A malformed route information option is refused. | Prefix Length: "The value ranges from 0 to 128." An option that breaks one of them, or that the message does not hold whole, is no option. |  |
| A route of each length has its own destinations. | A route of each length takes the destinations of its prefix, and one that differs in the last bit of the prefix goes to the default router. | RFC7608-2-MUST-1 RFC7608-2-MUST-2 RFC7608-2-MUST-3 |
| A reserved route preference drops the option. |  | RFC4191-2.3-MUST-1 |
| A route to the default prefix is the default router entry. | The ::/0 route is the router's Default Router List entry. |  |
| A default prefix route on a full router list is busy. | The ::/0 route of a router the full Default Router List has no slot for is BUSY, as router_set is. |  |
| A router advertisement carries its preference. | RFC 4191 sec 2.2 carries a Default Router Preference in the advertisement header, and sec 3.2 ranks the default routers by it. "If the Reserved (10) value is received, the receiver MUST treat the value as if it were (00)." | RFC4191-2.2-MUST-1 RFC4191-2.2-MUST-2 RFC4191-2.2-MUST-3 |
| The reserved bits of a route option change nothing. |  | RFC4191-2.3-MUST-2 RFC4191-2.3-MUST-3 RFC4861-4.6.3-MUST-1 RFC4861-4.6.3-MUST-2 |
| A more specific route wins over the default router. | A route under the destination is longer than ::/0, so it wins over the default router whatever their preferences. | RFC8504-5.9-MUST-1 RFC8504-5.9-SHOULD-1 |
| The longest prefix wins and the preference breaks a tie. | RFC 4191 sec 3.2 uses "route preference values as a tie-breaker if multiple matching routes have the same prefix length". The prefix length comes first. | RFC8504-14.4-MUST-1 RFC8504-14.4-MUST-2 |
| A route is found by prefix prefix length and router. | sec 3.1: "A route is located in the Routing Table based on the prefix, prefix length, and next-hop router." A full table is BUSY, since a slot frees when a route's lifetime runs out. |  |
| The bits past the prefix length are ignored. | sec 2.3: "The bits in the prefix after the prefix length (if any) are reserved and MUST be initialized to zero by the sender and ignored by the receiver." | RFC4191-2.3-MUST-4 |
| A route change sends its destinations back to next hop determination. | sec 3.3: "it MUST invalidate or remove Destination Cache Entries and redo next-hop determination for destinations affected by the Routing Table changes". A new route, a new preference and a removal each change the routes to the destinations under the prefix. An on-link destination and one outside the prefix stay. | RFC4191-3.3-MUST-1 |
| A route lifetime expires and an infinite one stays. | sec 2.3: the Route Lifetime is "the length of time in seconds ... that the prefix is valid for route determination", and all one bits "represents infinity". The sweep expires a finite route and keeps an infinite route or router, and only the finite one sets the next deadline. |  |
| An unreachable preferable route is skipped and its router probed. | sec 3.2: "If the best route points to a non-reachable router, this router is remembered for the algorithm described in Section 3.5 below, and the next best route is consulted." sec 3.5 probes it, at most "one per minute per router". | RFC4191-3.5-MUST-2 |
| An unreachable preferable default router is probed. | sec 3.5 probes a default router too: here the high preference one, which is INCOMPLETE, while the low preference one carries the traffic. A suspect router of no higher preference is no probe. |  |
| The minute of a probe is one for each row of a router. | A router can be a default router and the router of routes. Its probe is one for all of them, and the row that comes inside the minute has no probe of its own. | RFC4191-3.5-MUST-2 |
| The minute of a probe is of one router. | The minute of one router is not the one of another router, in the Default Router List and in a route. |  |
| A destination past a better router is looked at again. | A destination that went past a better router asks for another choice after a minute, and at once when a router that did not answer answers. The path MTU of the entry stays. A choice with nothing better, and a Redirect, ask for none. |  |
| With no reachable router a matching route still wins. | With no reachable router at all, a route under the destination still names its router. It is a longer match than any default router, and the address resolution on its neighbor entry runs on. |  |
| The round robin keeps to the best routers of unknown reachability. | RFC 4861 sec 6.3.6 rule 2 turns the round robin over the routers that the host knows nothing of. Here it keeps to the ones of the best preference, and passes over a suspect one of the same preference. |  |
| The first router solicitation waits a random delay. | sec 6.3.7: "Before a host sends an initial solicitation, it SHOULD delay the transmission for a random amount of time between 0 and MAX_RTR_SOLICITATION_DELAY." A delay that already ran, as DAD's does, means "there is no need to delay again". | RFC4861-6.3.7-SHOULD-3 |
| Router solicitations go past max rtr solicitations only by rfc 7559. | With IDEMIP_ENABLE_ND6_RS_RETRANSMIT off, that is all. With it on, RFC 7559 sec 2 doubles the interval with RAND at zero, and the solicitations go on past MAX_RTR_SOLICITATIONS. | RFC4861-6.3.7-SHOULD-1 |
| Router solicitations back off to the mrt and go on. |  | RFC7559-2-MUST-1 RFC7559-2-SHOULD-1 RFC7559-3-MUST-1 RFC8504-5.4-MUST-7 |
| The router solicitation rt takes a rand term either side. | RFC 9915 sec 15: RAND is "a random number chosen with a uniform distribution between -0.1 and +0.1". The tick's random word, turned by half its width, gives the side in its low bit and the fraction in the rest. |  |
| A router lifetime ends the router solicitations. | RFC 7559 sec 2.1: with a zero Router Lifetime, "the host MUST continue retransmitting the RSs". | RFC4861-6.3.7-MUST-1 RFC7559-2.1-SHOULD-1 RFC7559-2.1-MUST-1 |
| An advertisement before the first solicitation lets one go out. | sec 6.3.7: "a host SHOULD send at least one solicitation in the case where an advertisement is received prior to having sent a solicitation. Responses to solicited advertisements may contain more information than unsolicited advertisements." One goes out, and the schedule then ends. | RFC4861-6.3.7-SHOULD-4 |
| A router solicitation waits for a neighbor solicitation of the same tick. | A tick reports one event. A Neighbor Solicitation due in the same tick goes first, and the Router Solicitation goes on the next tick. |  |
| The records of the routers while they are valid. | Each record while its lifetime runs: the routes come first, and the prefixes of the routers come behind them. No sweep runs here. | RFC10076-3.3-MUST-9 |
| The router prefix record needs a cleared borrow a router and a prefix. | The record needs a cleared borrow, a router, a prefix and a Prefix Length "from 0 to 128" (RFC 4861 sec 4.6.2). A build without the feature keeps no record: router_prefix_set is ERR on a request it would take, and router_prefix_find answers that no router advertised the address. |  |
| A router that advertised the prefix of the source goes first. | A source in no advertised prefix, and no source at all, leave the preference to rule. | RFC8028-3.1-SHOULD-1 RFC8028-3.2-SHOULD-1 RFC8028-3.2-SHOULD-2 RFC8028-3.2-SHOULD-3 RFC8504-5.10-SHOULD-1 |
| The router of the source prefix goes before a longer route. | RFC 8028 sec 3.1: when the routers of the source prefix have no route that includes the destination "but router Bob-B has, it is irrelevant". The route of another router is longer, and the router of the source prefix still goes first. |  |
| An unreachable router of the source prefix is probed. | RFC 4191 sec 3.2 still skips a router that is not reachable, and sec 3.5 probes it: the router of the source prefix is the router X of "the host would have used router X if router X were reachable". | RFC4191-3.5-SHOULD-1 |
| The round robin keeps to the routers of the source prefix. | RFC 4861 sec 6.3.6 rule 2's round robin over the routers the host knows nothing of keeps to the routers of the source prefix when the best one is one of them. |  |
| With no router reachable the round robin keeps to the routers of the source prefix. | With no router reachable, sec 6.3.6 rule 2 goes round every router, and RFC 8028 sec 3.2 keeps the turn among the routers of the source prefix. For a source in no advertised prefix, "normal routing metrics will apply", so the turn goes round all of them. |  |
| A router prefix takes the valid lifetime and a zero one removes it. | The record takes the Valid Lifetime of the option, and a zero one removes it. A prefix of another length from the same router is another entry, an infinite one stays, and RFC 4861 sec 6.3.4 says to "silently ignore" a link-local prefix. |  |
| A full router prefix record gives up an entry of a router on no list. | A full record gives up an entry whose router is on neither the Default Router List nor the Routing Table, since such an entry steers no packet. With every entry from a listed router or a routed one, it is BUSY. |  |
| The destination cache keys on the source and the destination. | Two sources to one destination hold two entries, each with its own next hop. | RFC8028-3.4-SHOULD-1 RFC8028-3.5-SHOULD-1 |
| An off link redirect moves only its pair. | A Redirect that names no source names no pair. | RFC8028-3.4-SHOULD-1 |
| An on link redirect moves every pair of the destination through its router. | An on-link Redirect is no off-link one: RFC 4861 sec 8.3 makes the destination on-link, whatever the source. Every pair of the destination through the router that sent it moves, and a pair through another router does not. |  |
| A redirect makes the entry that the cache does not have. | The first hop of such a destination is the router that next-hop determination gives. | RFC4861-8.3-SHOULD-2 |
| A redirect of a more specific route makes an entry. | The route of RFC 4191 sec 2.3 gives the first hop of the destinations in its prefix. |  |
| A redirect from a node that is not the first hop makes no entry. | No entry comes from a node that is not that router. |  |
| A redirect comes from the router that the load sharing gives. | RFC 4311 sec 3 has a hash give the router of a destination. A Redirect from the other router is not from its first hop. |  |
| A prefix keeps the lifetimes of the router that still has it. | The example of RFC 8028 erratum 6035: router A withdraws the prefix, and router B has it with lifetimes of X and Z. The prefix has X and Z, in either order of the options. When B withdraws it too, nothing remains. |  |
| Each flag takes the lifetimes of the routers that set it. | The L flag and the A flag each have their own routers, and a lifetime of all one bits is the longest. |  |
| An option with its lifetimes the wrong way round says nothing of addresses. | RFC 4862 sec 5.5.3 (c) ignores an option whose Preferred Lifetime is above its Valid Lifetime, so it gives no lifetime to an address, now or from the record. |  |
| Only a live record of the same prefix has a say. | A router that is known to be unreachable, a lapsed record, and another prefix each have no say. |  |
| A change to the record sends the sources under the prefix back to next hop determination. | A new record, a removed one and an expired one each change which router goes first for the sources under the prefix, so those pairs redo next-hop determination. An on-link pair and a pair from a source outside the prefix stay. |  |
| A read of the host variables changes none. | RFC 4861 sec 6.3.2 gives each host variable a default, and sec 6.3.4 has an advertisement change it. A read changes none. |  |
| An estimate ends after its time. | RFC 8201 sec 4: an attempt to detect an increase "must not be done less than 5 minutes after a Packet Too Big message has been received for the given path", and sec 5.3 has the estimate end after 10 minutes. The next hop stays. | RFC8201-4-MUST-7 RFC8201-4-MUST-8 |
| The wait reaches each solicitation. | RFC 4861 sec 6.3.2 has a new ReachableTime "at least every few hours", so that is the wait of a host with no other work. The solicitations go RetransTimer apart, and the neighbor that does not answer ends after the last of them. A destination through a neighbor that is gone has next-hop determination at once (sec 7.3.3). | RFC4861-6.3.4-SHOULD-5 |
| The wait reaches each lifetime. | The estimate of a path MTU ends after IDEMIP_PMTU6_PROBE_MS (RFC 8201 sec 5.3), and each lifetime at its second. |  |

## `test_ndp`

| Behavior | More | Rule |
| --- | --- | --- |
| A unit that is not ready refuses each call. |  |  |
| A bind with a wrong operand is refused. |  |  |
| A message with a wrong operand is refused. |  |  |
| An address with a wrong operand is refused. |  |  |
| An interface that is down does nothing. | An interface with no IPv6 takes no message, gives no address and sends nothing. |  |
| A link that comes late starts the configuration. | RFC 4862 sec 5.3 has a new link as the start of the configuration, and a test needs a link. |  |
| An interface that is off needs a new start. | RFC 4862 sec 5.4.5 turns IPv6 off on the interface. A link that comes back is no new start, and the person who takes the interface down and up again is. |  |
| An interface that the table lost is down. | An interface table that has no such interface any more is one whose interface is down, and it bars no packet. |  |
| A full table takes no more addresses. |  |  |
| The groups wait for the ring. | RFC 4862 sec 5.4.2 has the group before the test. With no room for the Report, the group and the test wait, and an address that goes keeps its group until its message goes. |  |
| The next identifier comes after a random delay. |  | RFC7217-6-SHOULD-2 |
| The next identifier waits for the ring. | The next identifier of a duplicate waits for the group of the one before it. |  |
| An interface that comes up waits for a row. | Each row waits to leave its group when the interface comes up, because the Report of another interface has no room. The link-local address then waits for a row, and it is not lost. |  |
| Two addresses share a group. | Two addresses with the same last 24 bits have one group, and the group stays with the last of them. | RFC4861-7.2.1-MUST-3 |
| The messages that wait have a bound. | The messages that find no room have a bound. One past it is a message that the link lost. |  |
| A duplicate of the caller ends that address alone. | RFC 4862 sec 5.4.5 disables IP for the hardware address in a link-local address, and for no other address. |  |
| An advertisement reaches an address that waits. | A prefix goes on while its address waits for the next identifier: the lifetimes of the last advertisement count. |  |
| The wait gives its clock to each list. | The wait of the unit gives its clock to each list that has a lifetime. |  |
| The name of the network is in the identifier. | RFC 7217 sec 5 has the Network_ID in the hash of a stable identifier. |  |
| The preference of a router decides. | RFC 4191 sec 2.1: the preference of a router decides between two that a host can use. |  |
| A lifetime ends in the wait. | A lifetime that ends in that wait leaves nothing to make, and a later advertisement starts again. |  |
| A temporary address has a last try. | RFC 8981 sec 3.4 step 7: after the last identifier the prefix gets no more temporary address, whatever its router says. | RFC8981-3.4-MUST-6 RFC8981-3.4-MUST-7 RFC8981-3.4-MUST-8 RFC8981-3.4-SHOULD-2 |
| Each prefix has its own temporary address. | The wait of one prefix says nothing of another one, and a prefix with no preferred lifetime gets no temporary address (RFC 8981 sec 3.4 step 5). |  |
| A rule for a prefix overrides the general one. |  | RFC8981-3.7-SHOULD-2 RFC8981-3.7-SHOULD-3 |
| A prefix with no rule has the general setting. |  | RFC8981-3.7-MUST-1 RFC8981-3.7-SHOULD-1 |
| A rule that is not valid is refused. |  |  |
| Two duplicates of one prefix both come back. | A temporary address has the lifetimes of the stable one, so it needs it. Whichever of two duplicates tries first, both addresses come. |  |
| An identifier in use is not taken again. | The next temporary address compares its identifier with those in use, and it takes the one after an equal one (RFC 8981 sec 3.3.1 step 3). The unit makes the successor at one known time, so the case knows its identifier. | RFC7217-5-SHOULD-5 |
| An interface with no key has no address. | An identifier needs its key. Without one there is no address, and the host asks for a router from no address. |  |
| A prefix gives an address by its flag and length. | RFC 4862 sec 5.5.3 has an address for a prefix of 64 bits with the A flag, and RFC 4861 sec 6.3.4 has the L flag alone say what is on the link. |  |
| Each prefix has its address. | A second prefix gives a second address, and the advertisement of one of them leaves the other as it is. | RFC8064-3-SHOULD-1 RFC8064-3-SHOULD-3 |
| A route of a router gives the next hop. | RFC 4191 sec 2.3: a router that is no default router can have a route. |  |
| Rfc10076 a local prefix counts while a router has it. | A prefix with neither flag, and a route. Each one counts while its lifetime runs. | RFC8028-2.1-SHOULD-3 RFC10076-3.3-MUST-1 RFC10076-3.3-MUST-9 |
| Rfc10076 the prefixes of a snac router do not count. | The address of a prefix that a SNAC router alone advertises makes no known-local prefix either. RA header flag bit [RFC10075] is set MUST be ignored when considering the following rules." | RFC10076-3.3-MUST-2 RFC10076-3.3-MUST-7 |
| A unit runs without the lists. | The lists and the group table are for a node that wants them. |  |
| The application hears of each change once. | The M flag has news of its own, and a list that has no change has none. |  |
| A prefix for delegation has an end. | RFC 9762 sec 7.1: the list of the prefixes with the P flag changes with an option and with the end of a lifetime. |  |
| An unknown router gives no optimistic address. |  | RFC4429-3.2-MUST-3 RFC4429-3.3-SHOULD-1 |
| An address of the caller is not optimistic. |  | RFC4429-3.1-SHOULD-2 |
| A router makes no optimistic address. |  | RFC4429-3.3-SHOULD-2 |
| Rfc7527 a link that gives a solicitation back is an event. |  | RFC7527-4.2-SHOULD-1 RFC7527-4.2-SHOULD-2 RFC7527-4.2-MUST-1 |
| An optimistic address does not answer itself. | RFC 7527 sec 4.2 has a node drop its own solicitation, and an optimistic address gives no answer to it. The test ends after the link gives none back. |  |
| An interface with no test has its address at once. | RFC 4862 sec 5.1: a DupAddrDetectTransmits of zero has no test, and the address is there at once. | RFC7527-3.1-SHOULD-1 |
| Find tells where an address is. | The state of an address: in its test, in use, or not there. |  |
| The changes of the prefixes have a count. | RFC 9915 sec 18.2.12 has a DHCPv6 client hear of an on-link prefix that comes and of one that is deprecated. |  |
| A redirect with no options changes the next hop. | RFC 4861 sec 4.5 has each option of a Redirect as a possible one. One to the destination itself needs none. One to another router needs the packet that it is about, since it is for that source alone (RFC 8028 sec 3.4). |  |
| A router keeps its next hop after a redirect. | The same message changes the next hop of a host. | RFC4861-8.2-MUST-4 |
| A router learns from a solicitation and from no redirect. | RFC 4861 sec 6.1.1 and sec 6.2.6 for a Router Solicitation, and sec 8.2 for a Redirect. A host learns from neither what a router does. | RFC4861-6.1.1-MUST-1 RFC4861-6.2.6-MUST-1 |
| A solicitation says that its sender is no router. |  | RFC4861-6.2.6-MUST-5 RFC4861-6.2.6-SHOULD-1 RFC4861-6.2.6-MUST-6 RFC4861-6.2.6-MUST-7 |
| What a message does not use changes nothing. | The reserved bits of each message are set too. | RFC4861-4.1-MUST-4 RFC4861-4.2-MUST-4 RFC4861-4.3-MUST-6 RFC4861-4.4-MUST-7 RFC4861-4.6.1-MUST-1 RFC4861-4.6.2-MUST-9 RFC4861-4.6.3-MUST-1 RFC4861-4.6.3-MUST-2 RFC4861-4.6.3-MUST-3 RFC4861-4.6.4-MUST-3 RFC4861-6.1.1-MUST-3 RFC4861-6.1.1-MUST-4 RFC4861-6.1.2-MUST-2 RFC4861-6.1.2-MUST-3 RFC4861-7.1.1-MUST-2 RFC4861-7.1.1-MUST-3 RFC4861-7.1.2-MUST-2 RFC4861-7.1.2-MUST-3 RFC4861-8.1-MUST-2 RFC4861-8.1-MUST-3 RFC4861-9-MUST-1 RFC4861-9-MUST-2 RFC4861-9-MUST-3 RFC4861-9-MUST-6 RFC4861-9-MUST-9 |
| A message goes out with its reserved field at zero. |  | RFC4861-4.1-MUST-1 RFC4861-4.1-MUST-2 RFC4861-4.2-MUST-2 RFC4861-4.2-MUST-3 RFC4861-4.3-MUST-1 RFC4861-4.3-MUST-2 RFC4861-4.4-MUST-2 RFC4861-4.4-MUST-3 RFC4861-4.5-MUST-2 RFC4861-4.5-MUST-3 RFC4861-4.6.2-MUST-3 RFC4861-4.6.2-MUST-4 RFC4861-4.6.2-MUST-6 RFC4861-4.6.2-MUST-7 RFC4861-4.6.4-MUST-1 RFC4861-4.6.4-MUST-2 |
| A solicitation keeps the router flag. | A solicitation gives the hardware address of its sender, and says nothing of whether it is a router. | RFC4861-7.2.3-MUST-2 RFC4861-7.2.3-SHOULD-3 RFC4861-7.2.3-MUST-3 |
| The target of a redirect is a stale router. | RFC 4861 sec 8.3 has the neighbor of a target as STALE, whether the Redirect makes its entry or changes it. | RFC4861-8.3-MUST-1 RFC4861-8.3-MUST-2 RFC4861-8.3-MUST-4 |
| An advertisement takes nothing of another back. |  | RFC4861-6.3.4-MUST-1 RFC4861-6.3.4-MUST-2 RFC4861-6.3.4-SHOULD-3 RFC4861-9-MUST-5 |
| The router flag goes with the configuration. |  | RFC4861-6.2.5-MUST-1 RFC4861-7.2.4-MUST-2 RFC4861-7.2.4-MUST-3 |
| A router uses the values that it advertises. |  | RFC4861-6.2.1-MUST-8 |
| The answers of an anycast address. | RFC 4861 sec 7.2.7 has a delay for each answer of an anycast address. The answers that wait have a bound, one past it goes now, and an address that goes takes its answers with it. | RFC4291-2.6-MUST-1 RFC4861-7.2.4-SHOULD-3 RFC4861-7.2.7-SHOULD-1 |
| An advertisement of our address. | RFC 4862 sec 5.4.4 for an address that is there. An advertisement of this interface that comes back, and one of another node with the same anycast address, are no news. |  |
| Rfc9131 a new address goes to the routers. | The first one of an optimistic address goes during its test, and that of another one goes after it. | RFC9131-6.1.2-SHOULD-2 RFC9131-6.1.2-MUST-1 RFC9131-6.1.2-SHOULD-3 |
| An address alone puts no prefix on the link. |  | RFC5942-4-MUST-2 |
| A router takes a new neighbor from its advertisement. | An advertisement about an address that the cache does not have. A router makes an entry from its option, and a host makes none. | RFC5942-3-MUST-1 RFC9131-6.1.1-SHOULD-2 RFC9131-6.1.1-SHOULD-3 RFC9131-6.1.1-MUST-1 RFC9131-6.1.1-SHOULD-4 |
| The answer goes straight to the neighbor. | RFC 4861 sec 7.1.1 has the hop limit of 255 as the proof that the sender is on the link. So the answer goes straight to it, with no route to its address. | RFC4861-4.4-SHOULD-3 |
| An entry of another owner changes no row. | An entry that no row of the unit has: its end is no event, and its test sends nothing. |  |
| A tick without the unit asks for no router. | The tick of an interface with no unit bound sends no Router Solicitation. |  |
| A subnet has a prefix or a route. | Each part of a subnet can be there alone. |  |
| A subnet with no room is busy. | A table that is full keeps its part out, and the other parts go in. |  |
| A subnet whose address is a duplicate. | RFC 7217 sec 6: another node has the address, and the next identifier has its time. New lifetimes can come before it. |  |
| A subnet with no identifier. | A generator with no key makes no identifier. The prefix is in the messages, and the row makes no other try. |  |
| A host does not advertise. | Router Advertisements come from a router alone. | RFC4861-6.2.4-MUST-1 |
| The first message waits for the link local address. | RFC 4861 sec 4.2 has a link-local address as the source, so the first message waits for the end of its test. | RFC4861-2.3-MUST-1 |
| A full ring does not lose an advertisement. | A message that finds the ring full waits, and it goes whole when the ring has room. |  |
| A router advertises again when its link comes back. | One that comes up is such an interface, and sec 6.2.4 has its first messages soon. |  |
| The group of the routers waits for the ring. | RFC 4861 sec 6.2.2 has the group of the routers. With no room for the Report before it, the join waits. |  |
| A router with a configuration that is not valid is silent. | A configuration that RFC 4861 sec 6.2.1 does not allow gives no message, and the unit does not try without an end. |  |
| A message that is due goes out. | A message that the caller has due already goes out too. |  |

## `test_pd_preferred`

| Behavior | More | Rule |
| --- | --- | --- |
| The list starts and stops the client. | A second prefix, and the loss of one of two, only change the list. An option that comes again changes nothing. | RFC9762-7.1-SHOULD-1 RFC9762-7.1-SHOULD-2 |
| An option without the flag adds nothing. | RFC 9762 sec 7.1: the list has the prefixes "received from a PIO with the P flag set". An option with no P flag adds none and refreshes none. "the client receives a PIO for the prefix with a zero preferred lifetime" names no flag, so such an option removes the prefix. | RFC9762-7.1-MUST-3 RFC9762-7.1-MUST-4 |
| A prefix without the flag is in use until its end. | RFC 9762 sec 7.1 has a rule for a client where "all PIOs processed by the client have the P bit set". A prefix with no P flag is in use until the longest preferred lifetime of one ends. The link-local prefix has no word on it. |  |
| A preferred lifetime that ends removes the prefix. | RFC 9762 sec 7.1: "When a prefix's preferred lifetime becomes zero, either because the preferred lifetime expires" or by an option. The prefixes that expire at one time are one change, since each change is a Rebind. | RFC9762-7.1-MUST-4 |
| An infinite lifetime outlasts the wrap of the clock. | The clock of the caller has 32 bits, and it wraps after 49 days. |  |
| The prefix field is read at its length. | RFC 4861 sec 4.6.2 has the Prefix Length "from 0 to 128", and the bits past it "ignored by the receiver". | RFC4861-4.6.2-MUST-8 RFC9762-7.1-MUST-2 |
| An option that is not a prefix information option is ignored. | An option of another type, one with another Length, and one that the message cuts short say nothing. |  |
| A full list stays as it is. | A full list takes no new prefix, and it still refreshes and removes its own. A prefix that takes the place of another makes each advertisement a change, and each change a Rebind. |  |
| A borrow that is not cleared and a null operand are refused. |  |  |
| The wait ends with the first lifetime. | The wait ends when the first preferred lifetime does, and a lifetime of infinity has no end. |  |

## `test_ra`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry refuses a null and an unbound borrow. |  |  |
| The map is ordered and in the borrow. |  |  |
| Bind holds the configuration to the bounds of the rfc. | The bounds of RFC 4861 sec 6.2.1, with the 65535 of | RFC4861-6.2.1-MUST-3 RFC4861-6.2.1-MUST-4 RFC4861-6.2.1-MUST-5 RFC4861-6.2.1-MUST-6 RFC8319-3-MUST-1 |
| The first messages come sooner than the others. | Sec 6.2.4: the first three messages come after 16 seconds at most, and then the interval is from MinRtrAdvInterval to MaxRtrAdvInterval, 198 and 600 seconds by default. | RFC4861-6.2.2-MUST-1 RFC4861-6.2.4-SHOULD-1 RFC4861-6.2.6-MUST-4 |
| The default least interval goes with the greatest. | Sec 6.2.1: MinRtrAdvInterval is .33 of the other from 9 seconds up, and .75 of it below (RFC 4861 erratum 3154). It is 3 seconds at least. |  |
| A solicitation is answered within the limits. | Sec 6.2.6: the answer comes within half a second. Within 3 seconds of the last message, it comes after those 3 seconds and the delay. A message that is due sooner is the answer. | RFC4861-6.2.6-MUST-2 RFC4861-6.2.6-MUST-3 |
| A solicitation that the rfc discards is refused. | Sec 6.1.1, each check but that of the Checksum. | RFC4861-6.1.1-MUST-2 |
| A router that stops tells its hosts. | Sec 6.2.5: three final messages with a Router Lifetime of 0, 3 seconds apart, and then nothing. |  |
| A router that stops takes its routes back. | RFC 4191 sec 4: a router that ceases "SHOULD also set the Route Lifetime to zero in all Route Information Options". The other items stay out of the final messages, and each item is in the list for the next start. | RFC4191-4-SHOULD-8 |
| A change goes out soon. | Sec 6.2.4: "The information contained in Router Advertisements may change through actions of system management." |  |
| The message has each field of the configuration. | Sec 6.2.3, each field from the configuration, and the Checksum of the whole message. | RFC4191-2.2-MUST-1 RFC4191-2.2-MUST-2 RFC4191-2.2-MUST-4 RFC4191-2.2-MUST-5 RFC4861-4.1-MUST-1 RFC4861-4.1-MUST-2 RFC4861-4.2-MUST-2 RFC4861-4.2-MUST-3 RFC4861-4.3-MUST-1 RFC4861-4.3-MUST-2 RFC4861-4.4-MUST-2 RFC4861-4.4-MUST-3 RFC4861-4.5-MUST-2 RFC4861-4.5-MUST-3 RFC4861-4.6.2-MUST-3 RFC4861-4.6.2-MUST-4 RFC4861-4.6.2-MUST-6 RFC4861-4.6.2-MUST-7 RFC4861-4.6.4-MUST-1 RFC4861-4.6.4-MUST-2 RFC4861-6.2.1-MUST-1 |
| The search list goes out as its option. | Two names, and three octets of padding. The lifetime is three times the greatest interval of 600 seconds, or the one of the configuration, and no more than the largest of the configuration. | RFC7084-4.3-MUST-12 RFC8106-5.1-SHOULD-1 RFC8106-5.2-SHOULD-1 RFC8106-5.2-MUST-1 RFC8106-5.2-MUST-2 RFC8106-5.2-MUST-4 RFC8106-5.2-MUST-5 |
| A search list that is not valid is refused. | RFC 1035 sec 3.1 has 63 octets for a label and 255 for a name. | RFC8106-5.2-MUST-3 |
| A buffer with no room for the first options is refused. | The caller's options can be too long for a buffer that has room for an item. |  |
| The source of a message is a link local address. | RFC 4861 sec 4.2 has the source as "the link-local address assigned to the interface from which this message is sent". The address is the one of the send, because an interface can get another one after a duplicate. | RFC4861-4.2-MUST-1 RFC4861-4.5-MUST-1 |
| A message with a configuration that is not valid does not go. | A configuration that a bind refuses gives no message, also where the caller changed it after the bind. |  |
| The wait ends with the next message. | The wait ends when the next message is due, and a message that is due has none. |  |
| Each kind of item goes out as its option. | One item of each kind, with the fields of RFC 4861 sec 4.6.2, RFC 4191 sec 2.3, | RFC4191-2.2-MUST-4 RFC4191-2.2-MUST-5 RFC4191-2.3-MUST-2 RFC4191-2.3-MUST-3 RFC4861-4.1-MUST-1 RFC4861-4.1-MUST-2 RFC4861-4.2-MUST-2 RFC4861-4.2-MUST-3 RFC4861-4.3-MUST-1 RFC4861-4.3-MUST-2 RFC4861-4.4-MUST-2 RFC4861-4.4-MUST-3 RFC4861-4.5-MUST-2 RFC4861-4.5-MUST-3 RFC4861-4.6.2-MUST-3 RFC4861-4.6.2-MUST-4 RFC4861-4.6.2-MUST-6 RFC4861-4.6.2-MUST-7 RFC4861-4.6.2-MUST-8 RFC4861-4.6.3-MUST-1 RFC4861-4.6.3-MUST-2 RFC4861-4.6.4-MUST-1 RFC4861-4.6.4-MUST-2 RFC7084-4.3-MUST-12 RFC8781-4-MUST-1 RFC8781-4.1-SHOULD-4 RFC8781-4.1-SHOULD-5 RFC8781-4.1-SHOULD-6 |
| The items that do not fit go in more messages. | Sec 6.2.3: "multiple advertisements can be sent, each containing a subset of the options." Together they have each prefix once, and the first alone has the link-layer address. | RFC4861-6.2.3-SHOULD-1 RFC4861-9-MUST-8 |
| An item that no message can carry is refused. |  | RFC4191-2.1-MUST-1 RFC4861-4.6.2-MUST-5 RFC4861-4.6.2-SHOULD-1 RFC4861-4.6.2-SHOULD-2 RFC4861-6.2.1-SHOULD-1 RFC4861-6.2.1-MUST-7 |
| A prefix with neither flag goes out. | A prefix that is not on the link and makes no address still tells the hosts of its router. | RFC8028-2.1-SHOULD-4 |
| A route goes out one time. | The bits past the Prefix Length do not make another route. The last values go out. | RFC4191-2.3-MUST-5 |
| The lifetimes of a delegated prefix run down. | Sec 3.3: the lifetimes "MUST NOT span past the remaining preferred and valid lifetimes" of the delegated prefix, and sec 3.4 holds them to ND_VALID_LIMIT and ND_PREFERRED_LIMIT. At its end the prefix leaves the messages. | RFC9096-3-MUST-3 RFC9096-3-SHOULD-2 RFC9096-3.3-MUST-1 RFC9096-3.3-MUST-2 RFC9096-3.3-MUST-3 RFC9096-3.4-SHOULD-1 RFC9096-3.4-SHOULD-3 RFC9096-3.4-SHOULD-4 RFC9096-3.4-SHOULD-7 |
| A stale prefix goes out until no host holds it. | Sec 3.5: a stale prefix goes out with both lifetimes at 0 and its flags as they were, until no host can hold it. | RFC9096-3-MUST-2 RFC9096-3.5-MUST-2 RFC9096-3.5-MUST-3 |
| A stale prefix from before a restart goes out. | Sec 3.5 has this "after bootstrapping" also. The caller gives the prefix that its storage has, with the time that a host can hold it, or with none for the greatest lifetime of the configuration. |  |
| A new lifetime alone does not hurry a message. | A renewal of the same prefix is no news, so it does not bring the message forward. A change of its flags does. |  |
| A check finds each field that conflicts. |  | RFC4861-6.2.7-SHOULD-3 |
| A check compares the lifetimes of a prefix. | The lifetimes of a prefix that both have are the same, with some skew for one that runs down in real time. | RFC4861-6.2.7-SHOULD-4 RFC4861-6.2.7-SHOULD-5 |
| A check compares the nat64 prefixes. | RFC 8781 sec 5.2, for a router that has a NAT64 prefix. | RFC8781-5.2-SHOULD-1 RFC8781-5.2-SHOULD-3 |
| Rfc9762 the p flag is separate from the a flag. |  | RFC9762-6-SHOULD-1 RFC9762-6-SHOULD-2 RFC9762-6-MUST-1 RFC9762-6-MUST-2 |
| Rfc7772 a host has its own answer. | RFC 7772 sec 5.1: the router responds "with unicast Router Advertisements". RFC 4861 sec 6.2.6 has the random delay "in all cases", and resets the interval timer for the answer to the group alone. | RFC7772-5.1-SHOULD-1 |
| Rfc7772 the other solicitations have the usual answer. | The conditions of An option of 16 octets is not the one of Ethernet. | RFC7772-5.1-SHOULD-1 |
| Rfc7772 a unicast answer is not a multicast for the limit. | RFC 4861 sec 6.2.6 has the limit of one message each 3 seconds for the all-nodes group alone. |  |
| Rfc7772 a multicast answers each host that waits. | RFC 4861 sec 6.2.6: a delay that ends later than the next multicast is ignored, and that message is the answer. It is also the answer of each host that waits. |  |
| Rfc7772 each host has its own time. | Each host has its own deadline. One tick gives one message, and the next one gives the other. |  |
| Rfc7772 an answer that went out leaves its slot. | The slot of a host is free when its message is whole, so as many hosts as there are slots can wait again. |  |
| Rfc7772 each part of an answer goes to the host. | RFC 4861 sec 6.2.3 lets one advertisement go out in parts, and each part goes to the host. |  |
| Rfc7772 a router that stops tells a host with a unicast answer. | RFC 4861 sec 6.2.5: the final messages are multicast. A host with a unicast answer alone knows the router, so they go out, and no host that waits has an answer from a router that stops. |  |

## `test_rdnss`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the interface, and the operand block is in it, so two interfaces share no byte at all. This is the property the whole storage model rests on. |  |
| Clear on one borrow leaves the other untouched. | A call on one borrow reaches no byte of another, clear included, which is the widest-reaching entry this module has. |  |
| A call is a function of its borrow alone. | An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change what this one reports. |  |
| The published offsets are ordered and do not overlap. |  |  |
| Every published offset is aligned. |  |  |
| The io macro reaches the operand block. |  |  |
| Clear reports ok. |  |  |
| Clear zeroes the list. |  |  |
| Clear zeroes the context apart from the mark. |  |  |
| Clear leaves the operand block alone. |  |  |
| An uncleared borrow is refused. | A borrow no one cleared holds no mark, so every entry but clear refuses it. |  |
| Option in refuses a null option. |  |  |
| Option in refuses fewer octets than the header. | Fewer octets than the fields Figure 1 puts ahead of the addresses is not an option at all. |  |
| Another option type is discarded. | sec 5.1: "Type 8-bit identifier of the RDNSS option type as assigned by IANA: 25." |  |
| A length below three is discarded. | sec 5.3.1: "the value of the Length field in the RDNSS option is greater than or equal to the minimum value (3)". |  |
| An even length is discarded. | sec 5.3.1: the Length "satisfies the requirement that (Length - 1) % 2 == 0", so an even Length is not one this option can carry. |  |
| An option longer than the octets available is discarded. | RFC 4861 sec 4.6 states the Length "in units of 8 octets", so an option claiming more octets than the caller can read is discarded rather than read past. |  |
| A multicast address discards the whole option. | sec 5.3.1: "the validity of the RDNSS option is checked with the 'Addresses of IPv6 Recursive DNS Servers' field; that is, the addresses should be unicast addresses", and "Otherwise, the host MUST discard the options", so one bad address discards the whole option. | RFC8106-5.3.1-MUST-1 |
| The unspecified address discards the option. |  |  |
| The address count comes from the length field. | sec 5.1: "the number of addresses is equal to (Length - 1) / 2". |  |
| The list holds at least three. | sec 5.3.1 RECOMMENDS room for at least three addresses. |  |
| The expiration is the lifetime plus the current time. | sec 6.1: "Expiration-time is set to the value of the Lifetime field of the RDNSS option ... plus the current time." |  |
| An infinite lifetime never expires. | sec 5.1: "A value of all one bits (0xffffffff) represents infinity." |  |
| A repeated address updates the expiration. | sec 6.2 step (c): an address already held "and the RDNSS option's Lifetime field is not set to zero, then just update the value of the Expiration-time field". |  |
| A zero lifetime deletes a held address. | sec 6.2 step (b): an address already held with a zero Lifetime is deleted "in order to prevent the RDNSS address from being used any more". |  |
| A zero lifetime registers nothing for an address not held. | sec 5.1: "A value of zero means that the RDNSS addresses MUST no longer be used", so an address that is not in the list and carries a zero Lifetime is not registered by step (d) either. | RFC8106-5.1-MUST-1 |
| The option order is the list order. | sec 6.2 step (d): "position the first RDNSS address in the RDNSS option as the first one in the Resolver Repository, the second RDNSS address in the option as the second one in the repository, and so on." |  |
| A new address is inserted at the head. | sec 6.2 step (d) inserts a newly registered address "as the first one in the Resolver Repository", so a later option's server is asked before the ones already held. |  |
| A full list evicts the entry that expires first. | sec 6.2 step (d): "In the case where the data structure for the DNS Server List is full of RDNSS entries ... delete from the DNS Server List the entry with the shortest Expiration-time (i.e., the entry that will expire first)." |  |
| Eviction prefers a finite entry over an infinite one. | An infinite entry expires last, so it is not the one a full list drops while a finite one stands. |  |
| An expired entry is deleted. | sec 6.1: "When the current time becomes larger than Expiration-time, this entry is regarded as expired", and sec 6.2 deletes it. |  |
| An entry stamped before the clock wraps still expires. | The caller's reading is 32 bits and its wrap is not an event sec 6.1 knows about: "When the current time becomes larger than Expiration-time, this entry is regarded as expired" is one comparison on one clock, and the clock the entry was stamped on has to be the clock the sweep reads. A ten-second lifetime taken 4096 ms before the wrap expires 5904 ms after it. |  |
| A lifetime past the thirty two bit millisecond range still expires. | sec 5.1 makes Lifetime "32-bit unsigned integer" in seconds and reserves only "all one bits (0xffffffff)" for infinity, so 5,000,000 seconds is a finite lifetime that has to expire. Its deadline is 5e9 milliseconds, which is past what 32 bits of milliseconds can count, so a sweep reading the caller's 32-bit clock can never reach it. |  |
| A tick reports one expiry per call. | One expiry per call, so two entries due at once take two ticks and neither is lost. |  |
| A tick with nothing expired is busy. | A tick with nothing expired is BUSY: nothing is wrong, and a later tick makes progress. |  |
| An expiry closes the gap. | An expiry closes the gap, so the order the survivors are asked in is the order they were in. |  |
| Get refuses a slot that holds nothing. |  |  |
| Find refuses an address that is not held. |  |  |
| Remove deletes one entry. |  |  |
| Remove refuses an address that is not held. |  |  |
| The address entries refuse what names no address. | A lookup and a removal each work over an address the caller holds, so a call naming none has nothing to look for, and bytes clear has not run on are not a list to look in. |  |
| The eviction takes the server with the least left on it. | RFC 8106 sec 5.1: "A value of all one bits (0xffffffff) represents infinity", and a server advertised with it stays until an advertisement takes it away. sec 5.3.1 has a full list "delete from the DNS Server List the entry with the shortest" lifetime, so an infinite one is the last to go - and one whose lifetime is already behind it is the first, with nothing left on it at all. |  |
| A server already in the list can be updated to infinity. | sec 5.1 again: an advertisement for a server already in the list "updates" its lifetime, and the infinite value is one of the lifetimes it may be updated to. |  |
| The place the next address goes follows an eviction in front of it. | RFC 8106 sec 5.1 puts "one or more IPv6 addresses of RDNSSes" in one option, and sec 5.3.1 keeps the list in the order they arrived. The place the next address of that option goes walks along with them, so where one of them evicts a server standing in front of that place, the place moves back with it and the addresses behind it still land in order. |  |
| The wait ends with the first lifetime. | The wait ends when the first entry expires, and a lifetime of infinity has no end ( |  |

## `test_slaac`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the interface, and the operand block is in it, so two interfaces share no byte at all. This is the property the whole storage model rests on. |  |
| Clear on one borrow leaves the other untouched. | A call on one borrow reaches no byte of another, clear included, which is the widest-reaching entry this module has. |  |
| A call is a function of its borrow alone. | An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change what this one reports. |  |
| The published offsets are ordered and do not overlap. |  |  |
| Every published offset is aligned. |  |  |
| The io macro reaches the operand block. |  |  |
| Clear reports ok. |  |  |
| Clear zeroes the list. |  |  |
| Clear zeroes the context apart from the mark. |  |  |
| Clear leaves the operand block alone. |  |  |
| An uncleared borrow is refused. | A borrow no one cleared holds no mark, so every entry but clear refuses it. |  |
| The link local address is the rfc 2464 example. | RFC 2464 sec 4 and sec 5, the one printed vector: the identifier for 34-56-78-9A-BC-DE appended to FE80::/64. |  |
| The link local address has infinite lifetimes. | sec 5.3: "A link-local address has an infinite preferred and valid lifetime; it is never timed out." |  |
| The link local address carries the prefix and zeroes between. | RFC 4862 sec 5.3 step 1: "The left-most 'prefix length' bits of the address are those of the link-local prefix", which RFC 4291 sec 2.5.6 gives as 1111111010, and step 2 zeroes what lies between. |  |
| Link local refuses a null identifier. |  |  |
| Link local refuses an identifier that is not whole octets. | An identifier that is not whole octets cannot be laid into an address held as octets, and a retry with the same length cannot change that. |  |
| Link local refuses an identifier the prefix has no room for. | sec 5.3: "If the sum of the link-local prefix length and N is larger than 128, autoconfiguration fails and manual configuration is required." |  |
| Link local twice holds one address. | The same interface enabled twice holds one address, not two. |  |
| A prefix without the autonomous flag is ignored. | (a) "If the Autonomous flag is not set, silently ignore the Prefix Information option." |  |
| Rfc9762 a prefix with the p flag forms no address. | An address that the prefix has keeps its lifetimes: "The client MAY continue to use addresses that are already configured" (sec 7.1). | RFC9762-9.2-SHOULD-1 |
| The link local prefix is ignored. | (b) "If the prefix is the link-local prefix, silently ignore the Prefix Information option." | RFC9762-9.2-SHOULD-1 |
| A preferred lifetime above the valid lifetime is ignored. | (c) "If the preferred lifetime is greater than the valid lifetime, silently ignore the Prefix Information option." | RFC9762-9.2-SHOULD-1 |
| A new prefix forms the address from the prefix and the identifier. | (d) forms the address by "combining the advertised prefix with an interface identifier of the link", the prefix over the left 128 - N bits and the identifier over the right N. | RFC4862-5.5.3-MUST-1 RFC7084-4.2-MUST-11 RFC9762-9.2-SHOULD-1 |
| The lifetimes are initialized from the option. | (d) "initializing its preferred and valid lifetime values from the Prefix Information option". |  |
| A new prefix with a zero valid lifetime is ignored. | (d) forms an address only "if the Valid Lifetime is not 0". | RFC4862-5.5.3-MUST-1 |
| A prefix length that does not sum to 128 is ignored. | (d) "If the sum of the prefix length and interface identifier length does not equal 128 bits, the Prefix Information option MUST be ignored." | RFC4862-5.5.3-MUST-1 |
| A prefix length past 128 is refused. | RFC 4861 sec 4.6.2 puts Prefix Length "from 0 to 128", so a field above that is not one this unit can match or form on, and a retry cannot fix it. |  |
| A full list is busy and a removal frees a slot. | A list with no free slot is BUSY, because a removal or an expiry frees one and the same call then succeeds. |  |
| Two prefixes are two addresses. | Two prefixes are two addresses, and neither disturbs the other. |  |
| The same prefix updates rather than adding. | (e) opens: "If the advertised prefix is equal to the prefix of an address configured by stateless autoconfiguration in the list", which is the same prefix length and the same leading bits, so the second advertisement updates rather than adding. |  |
| A lifetime past a 32 bit millisecond deadline is kept whole. | RFC 4862 sec 5.5.3 (d) initializes the lifetimes "from the Prefix Information option", and RFC 4861 sec 4.6.2 reserves only all-ones for infinity, so every other 32-bit value is a finite lifetime a router may advertise. The sec 6.2.1 defaults are 2592000 s valid and 604800 s preferred, both past what a 32-bit millisecond deadline could hold, and both must be kept whole. |  |
| The preferred lifetime is always reset. | (e): "the preferred lifetime of the corresponding address is always reset to the Preferred Lifetime in the received Prefix Information option, regardless of whether the valid lifetime is also reset or ignored". |  |
| Rule 1 a valid lifetime above two hours is taken. | (e) 1: "If the received Valid Lifetime is greater than 2 hours ... set the valid lifetime of the corresponding address to the advertised Valid Lifetime." |  |
| Rule 1 a valid lifetime above the remaining lifetime is taken. | (e) 1, the other half: "or greater than RemainingLifetime". One hour is under two hours, but it is more than the ten minutes left, so it is taken. |  |
| Rule 2 a shorter lifetime is ignored when under two hours remain. | (e) 2: "If RemainingLifetime is less than or equal to 2 hours, ignore the Prefix Information option with regards to the valid lifetime". Ten minutes remain and five are advertised, so the five are ignored. |  |
| Rule 2 an authenticated advertisement sets the shorter lifetime. | (e) 2's one exception: "unless the Router Advertisement from which this option was obtained has been authenticated ... the valid lifetime of the corresponding address should be set to the Valid Lifetime in the received option." |  |
| Rule 3 a short lifetime against a long one resets to two hours. | (e) 3: "Otherwise, reset the valid lifetime of the corresponding address to 2 hours." Ten hours remain, five minutes are advertised, and neither rule 1 nor rule 2 applies. |  |
| Rule 3 holds at exactly two hours. | (e) 3 again with the boundary the section names: a valid lifetime of exactly 2 hours is not "greater than 2 hours", so rule 1's first half does not fire. |  |
| The two hour rule stops an advertisement expiring an address early. | The rules exist for this: "a bogus advertisement could contain prefixes with very small Valid Lifetimes ... could cause all of a node's addresses to expire prematurely". A single unauthenticated advertisement of one second must not bring a ten-hour address down to one second. |  |
| Rule 1 an infinite valid lifetime is taken. | RFC 4861 sec 4.6.2: a Valid Lifetime "of all one bits (0xffffffff) represents infinity", which is greater than 2 hours and so takes rule 1. |  |
| A short lifetime against an infinite one resets to two hours. | An infinite RemainingLifetime is neither below a finite received lifetime nor at or under 2 hours, so a short advertisement against it lands on rule 3, which is what the section states. |  |
| A zero valid lifetime on a held prefix takes the two hour rule. | A zero Valid Lifetime on a prefix already in the list is not (d)'s "not 0" test: it is (e), and it takes the same three rules, so it cannot invalidate the address on the spot. |  |
| A preferred lifetime expiry deprecates the address. | "A preferred address becomes deprecated when its preferred lifetime expires." |  |
| A valid lifetime expiry invalidates the address and frees the slot. | "An address (and its association with an interface) becomes invalid when its valid lifetime expires", and sec 2 makes an invalid address "an address that is not assigned to any interface". |  |
| A tick with nothing due is busy. | A tick with no lifetime reached is BUSY: nothing is wrong, and a later tick makes progress. |  |
| A tick reports one event per call. | One event per call, so two addresses due at once take two ticks and neither is lost. |  |
| Both lifetimes expired invalidates rather than deprecating. | sec 5.5.4 makes the valid lifetime the outer one, so a slot with both expired is invalidated rather than deprecated. |  |
| Find refuses an address that is not in the list. |  |  |
| Get walks the list. |  |  |
| Get refuses a slot that holds nothing. |  |  |
| Remove refuses an address that is not in the list. |  |  |
| Remove frees the slot. | A removed address is gone, and its prefix forms it again from scratch. |  |
| Two interfaces form their own addresses. | A different interface identifier on the same prefix is a different address, which is what (d) forms, so the two lists hold different addresses from the same advertisement. |  |
| A prefix option outside its own fields is refused. | RFC 4861 sec 4.6.2 puts Prefix Length "from 0 to 128", so a longer one is not that field at all, and an option with no prefix in it is not a Prefix Information option. Neither can become one on a later advertisement, so both are ERR rather than sec 5.5.3's silent ignore. |  |
| The link local prefix is the first ten bits and not the first octet. | RFC 4291 sec 2.5.6: the link-local prefix is "1111111010" followed by 54 zero bits, so the ten bits are the test and not the first octet alone. FEC0::/10 carries the same first octet and is not it. |  |
| An identifier this unit cannot lay into an address forms none. | An identifier this unit can lay into an address arrives as whole octets and is not nothing, so a prefix that leaves room for one but names none, or names one measured in bits that are not octets, forms no address. |  |
| An address already in the list is reported rather than added twice. | One that is already there is the address it already is, so it is reported rather than added twice - and two options can form it, since the prefix length and the identifier length only have to sum to 128. |  |
| A full list is busy for a link local address. | The list is finite, and RFC 4862 sec 5.5.3 (e) frees a slot when a valid lifetime runs out, so a full list is BUSY rather than ERR: the room the caller asked for arrives on a later tick. |  |
| A prefix is compared over the bits its length names. | RFC 4862 sec 5.5.3 (d) looks for the prefix "in the list", and the list holds the link-local prefix of RFC 4291 sec 2.5.6 too - which is ten bits, so the comparison is over one whole octet and two bits of the next. A prefix that shares the octet and differs inside those two bits is not the same prefix. |  |
| An identifier of no bits forms no address. | RFC 4862 sec 5.3 needs an identifier to form an address with, and one of no bits is none. |  |
| The address entries refuse what names no address. | An address is looked up by the address, a slot by its index, and a removal by the address again: each entry reads what it was given, so a call that names nothing is refused rather than answered from whatever slot was there. |  |
| The address entries refuse an uncleared borrow. | Bytes clear has not run on are not a list, so every entry refuses them rather than reading an address out of whatever was there. |  |
| An advertisement meeting an address with nothing left takes the two hour rule. | RFC 4862 sec 5.5.3 (e) compares the received Valid Lifetime against "the remaining time to the valid lifetime expiration of the previously autoconfigured address", which it calls "RemainingLifetime". An address whose lifetime is already behind it has none left. A tick removes such an address, so an advertisement that arrives before that tick meets it still in the list with nothing left. That is at or under two hours, so rule 3 is what the option takes. |  |
| A prefix with no temporary address wants one. | Once one is there, the next option wants none. | RFC8981-3.4-MUST-1 RFC8981-3.4-SHOULD-1 |
| A temporary address takes the lower lifetimes. | sec 3.4 step 6: "New temporary addresses MUST be created by appending a randomized IID to the prefix that was received." Step 4 bounds its lifetimes: the lower of the prefix's and TEMP_VALID_LIFETIME, and the lower of the prefix's and TEMP_PREFERRED_LIFETIME - DESYNC_FACTOR. | RFC8981-3.4-MUST-3 RFC8981-3.4-MUST-4 RFC8981-3.4-MUST-5 RFC8981-3.6-SHOULD-2 RFC8981-3.6-SHOULD-3 RFC8981-3.8-MUST-1 |
| Desync factor spans its range and an infinite prefix leaves the bound. | sec 3.8: DESYNC_FACTOR is "A random value within the range 0 - MAX_DESYNC_FACTOR". The top random word gives the top of that range, and an infinite prefix lifetime leaves the bound. | RFC8981-3.4-MUST-2 RFC8981-3.8-MUST-2 |
| A preferred lifetime of regen advance or less forms nothing. | sec 3.4 step 5: "A temporary address is created only if this calculated preferred lifetime is greater than REGEN_ADVANCE time units. In particular, an implementation MUST NOT create a temporary address with a zero preferred lifetime." | RFC8981-3.4-MUST-4 |
| Temporary in refuses what it cannot form. | A temporary address needs a prefix the list holds a stable address for, its operands, and a cleared borrow. The prefix and the identifier must sum to the whole address. |  |
| An identifier already on the prefix is refused. | sec 3.3.1 step 3 compares the identifier "against those IIDs already employed in an address of the same network interface and the same network prefix". One already in the list is ERR, and the result names it. | RFC8981-3.3.1-MUST-1 RFC8981-3.3.2-MUST-6 |
| A full list is busy for a temporary address. | A full list frees a slot on a lifetime or a removal, so it is a retry. |  |
| A tick asks for a successor regen advance before deprecation. | sec 3.5: "The host SHOULD start the process of address regeneration REGEN_ADVANCE time units before a temporary address is deprecated." The tick asks once, and the address deprecates on its own deadline. | RFC8981-3.5-SHOULD-1 RFC8981-3.5-SHOULD-2 |
| A successor is asked for before a late deprecation. | sec 3.5: "When a temporary address becomes deprecated, a new one MUST be generated." A deadline that an option pulled in past REGEN_ADVANCE still asks for the successor first. The stable address sits first in the list, so its deprecation comes before both. | RFC8981-3.5-MUST-1 |
| An option bounds a temporary address by its creation time. | sec 3.4 step 2: an update sets the preferred lifetime "to expire at whichever time is earlier: the time indicated by the received lifetime or (CREATION_TIME + TEMP_PREFERRED_LIFETIME - DESYNC_FACTOR). A similar approach can be used with the valid lifetime." |  |
| A zero preferred lifetime deprecates the temporary address and wants none. | sec 3.5: "if a temporary address becomes deprecated as result of processing a Prefix Information option with a zero preferred lifetime, then a new temporary address MUST NOT be generated (in response to the same Prefix Information option)". A later option once the bound has passed finds the prefix with no preferred temporary address, and wants one. | RFC8981-3.5-MUST-2 |
| Each prefix has its own temporary address. | An option on one prefix leaves the temporary addresses on another as they are, and each prefix keeps count of its own. |  |
| A temporary address does not stand in for the stable one. | A stable address removed while its temporary address stays is formed again by the next option, and the temporary address does not stand in for it. |  |
| A temporary address invalidates on its valid lifetime. | A temporary address invalidates on its valid lifetime as any address does. |  |
| Drop temporaries removes only the temporary addresses. | sec 3.6: "when an interface connects to a new (different) link, existing temporary addresses for the corresponding interface MUST be removed". The stable addresses stay. | RFC8981-3.6-MUST-2 RFC8981-3.6-MUST-3 |
| The wait ends at the next step. | The wait ends when the tick has its next step: the successor of a temporary address, the end of a preferred lifetime, and the end of a valid one. A lifetime of infinity has no end. |  |
