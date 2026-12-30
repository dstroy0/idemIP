# What `ip` does

The cases of `test/` make this page, and `tools/dev_env/behavior.py --write` writes it.

## `test_flow6`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. |  |  |
| A label needs a cleared seeded borrow and both addresses. | A borrow clear never ran on, a label before a seed, and a missing key or address are refused. |  |
| One flow has one label. | sec 3: "setting the flow label field for all packets of a given flow to the same value". The label is the low 20 bits of the keyed hash. | RFC6437-3-SHOULD-2 RFC8504-5.1-SHOULD-3 |
| Each member of the five tuple and the key move the label. | The flow is the whole 5-tuple, so a change in any member is another flow. sec 6: the hash "SHOULD include a step that makes the flow label value significantly difficult to predict", and a label under another key is another label. | RFC6437-3-SHOULD-1 RFC6437-3-SHOULD-3 RFC6437-3-SHOULD-4 RFC6437-6-SHOULD-1 |
| A hash of zero gives label one. | Appendix A step 6: "In the highly unlikely event that the result is exactly zero, set the flow label arbitrarily to the value 1." This 5-tuple hashes to zero under g_key. |  |
| Clear drops the key. | Clear zeroes the key, so a label after it is refused. |  |

## `test_ip4_addr`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the instance, and the operand block is in it, so two callers share no byte at all. This is the property the whole storage model rests on. |  |
| A call is a function of its borrow alone. | An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change what this one reports. This is the determinism the design is named for. |  |
| Uncleared borrow refuses work. | Zeroed, never cleared: every entry must refuse rather than answer out of whatever was in the bytes. ERR and not BUSY, because no later tick clears the borrow for the caller. |  |
| Clear admits the borrow. |  |  |
| Rfc791 class a is the leading zero bit. |  |  |
| Rfc791 class b is the leading 10 bits. |  |  |
| Rfc791 class c is the leading 110 bits. |  |  |
| Rfc1122 splits the 791 escape into class d and e. |  |  |
| Rfc1112 class d spans 224 through 239. |  |  |
| Limited broadcast is its own type inside class e. | Case (c) "{ -1, -1 } Limited broadcast" carries class E's high-order bits and must not be reported as reserved space. |  |
| Case a and case b are separate. | Case (a) "{ 0, 0 } This host on this network" and case (b) "{ 0, &lt;Host-number> }". |  |
| Case g loopback is 127 slash 8. | Case (g) "{ 127, &lt;any> } Internal host loopback address", which sits inside class A. |  |
| Rfc3927 link local is the whole 169 254 slash 16. |  |  |
| Rfc3927 link local broadcast. | sec 2.6.2 names 169.254.255.255 "the broadcast address for the Link-Local prefix", so the address classifies link-local and the netmask test calls it that prefix's directed broadcast. | RFC3927-2.6.2-MUST-1 |
| Rfc919 directed broadcast of net 36. | The RFC's own worked example: "a host on net 36, for example, may ... broadcast to all of net 36 by using 36.255.255.255", and "36.0.0.0 means 'network number 36'". |  |
| Limited broadcast is a broadcast under every mask. | The limited broadcast of case (c) is a broadcast against any subnet at all. |  |
| Match reports network host and prefix len. |  |  |
| Match reports an address off the subnet. |  |  |
| A slash 32 has no directed broadcast. | RFC 1122 sec 3.2.1.3: each of the host, network and subnet fields "will be at least two bits long", so a mask with no host field leaves no directed broadcast. |  |
| A slash 31 has two host addresses and no directed broadcast. | Both endpoints are hosts, so neither is the subnet's broadcast. | RFC3021-2.1-MUST-1 RFC3021-2.2-MUST-1 |
| The address of a network is no host. | RFC 3021 sec 2.1 has it as a host where the mask has 31 bits, and a mask of 32 bits has one host and no network. |  |
| A slash 0 covers everything. | A mask of all zeros puts every address on the subnet, and its directed broadcast is the limited one. |  |
| A non contiguous mask is reported not refused. | RFC 1122 sec 3.2.1.3: the notation "is not intended to imply that the 1-bits in an address mask need be contiguous", so a mask with a hole is tested and reported rather than refused. |  |
| Rfc1112 map places the low 23 bits under 01 00 5e. |  |  |
| Rfc1112 map keeps the 24th bit clear. |  |  |
| Rfc1112 map aliases groups that differ above 23 bits. | sec 6.4: "Because there are 28 significant bits in an IP host group address, more than one host group address may map to the same Ethernet multicast address." |  |
| Map refuses an address outside class d. | sec 6.4 maps "an IP host group address", which sec 4 fixes at class D. An address outside it has no mapping at all, so it is ERR and not BUSY: no later tick gives it one. |  |
| No entry ever reports busy. | Nothing here defers, so no entry ever reports BUSY on a well-formed call. |  |

## `test_ip4_forward`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the forwarder, and the operand block is in it, so two forwarders share no byte. |  |
| A decision is a function of its borrow alone. | A decision is a function of its borrow alone, so a call interleaved on another borrow cannot change what this one reports. |  |
| An uncleared borrow is refused. | A borrow clear has not run on carries no switches, so every entry but clear refuses it. |  |
| Clear raises the address checks alone. | RFC 1812 sec 5.3.7 has the address checks on by default. RFC 2644 sec 3 has the directed broadcast off by default, and it replaces the paragraph of | RFC1812-5.3.7-MUST-1 RFC1812-5.3.7-MUST-2 |
| Clear leaves the operand block alone. | The operand block is the caller's, so clear touches nothing in it but the status. |  |
| The offset map is ordered and fits. | The published map is ordered, the context lies past the operand block, and the whole map fits. |  |
| A routed datagram is forwarded. | RFC 1812 sec 5.2.1.2: with a next hop from step (5), the checks of steps (6), (7) and (9) all pass and the datagram is queued for output on the interface step (5) chose. |  |
| The ttl is decremented by one. | One hop, one decrement. | RFC791-3.1-MUST-4 RFC791-3.2-MUST-14 RFC791-3.2-MUST-15 RFC791-3.2-MUST-16 RFC1122-3.3.5-MUST-2 RFC1812-5.3.1-MUST-1 RFC1812-11-MUST-2 |
| A ttl of one expires with time exceeded. |  | RFC1812-5.2.7.3-MUST-1 RFC1812-5.3.1-MUST-3 RFC1812-5.3.1-MUST-4 |
| A ttl of zero is never forwarded. |  | RFC791-3.1-MUST-3 RFC791-3.2-MUST-13 RFC792-0-MUST-6 RFC1812-4.2.2.9-MUST-2 |
| A multicast destination gets no time exceeded. | RFC 1812 sec 5.3.1 sends Time Exceeded only "if the destination is not a multicast address", and sec 4.3.2.7 forbids any ICMP error to "A packet destined to an IP broadcast or IP multicast address". Class D is 224.0.0.0 upward, sec 4.2.2.11. | RFC1812-4.3.2.7-MUST-1 |
| No route answers network unreachable. |  | RFC1812-4.3.3.1-MUST-1 |
| Oversize with df answers fragmentation needed and the next hop mtu. | RFC 791 sec 3.1 Don't Fragment with a datagram past the outgoing MTU, which RFC 1191 sec 4 answers with Destination Unreachable Code 4 carrying "the MTU of that next-hop network". | RFC792-0-MUST-4 RFC792-0-MUST-5 RFC1191-4-MUST-1 |
| Oversize without df asks for fragmentation. | With Don't Fragment clear the datagram is still forwarded, and the fragmentation step is reported. |  |
| A datagram the size of the mtu is not fragmented. | A datagram that exactly fills the outgoing MTU is not oversized. |  |
| A wrong version is silently discarded. | A failing header "MUST be silently discarded", and sec 4.3.2.7 forbids an ICMP error in answer to it. | RFC1122-3.2.1.1-MUST-1 RFC1122-3.2.2-MUST-1 RFC1812-5.2.2-MUST-2 |
| A bad checksum is silently discarded. |  | RFC1812-5.2.1-MUST-1 |
| A truncated datagram is silently discarded. |  |  |
| A link layer broadcast is not forwarded. |  | RFC1812-5.3.4-MUST-1 RFC1812-5.3.4-SHOULD-1 |
| A link layer broadcast to a multicast destination passes the check. | The same sentence's exception: "unless it is directed to an IP Multicast address. In this latter case, one would presume that link layer broadcast was used due to the lack of an effective multicast service." |  |
| A link layer multicast to a unicast destination is not forwarded. |  | RFC1812-5.3.4-MUST-2 |
| A source on network zero is not forwarded. | "A router SHOULD NOT forward any packet that has an invalid IP source address or a source address on network 0." sec 4.2.2.11 (a) is { 0, 0 } and (b) is { 0, &lt;Host-number> }. | RFC1812-5.3.7-SHOULD-1 |
| A source on network 127 is not forwarded. | "A router SHOULD NOT forward, except over a loopback interface, any packet that has a source address on network 127." sec 4.2.2.11 (e): "{ 127, &lt;any> } Internal host loopback address. Addresses of this form MUST NOT appear outside a host." | RFC1812-4.2.2.11-MUST-11 RFC1812-5.3.7-SHOULD-2 |
| A multicast source is not forwarded. | Class D is multicast, sec 4.2.2.11. |  |
| The limited broadcast as a source is not forwarded. | sec 4.2.2.11 (c): "{ -1, -1 } Limited broadcast. It MUST NOT be used as a source address." | RFC1812-4.2.2.11-MUST-7 RFC1812-4.2.2.11-MUST-8 |
| A destination on network zero is not forwarded. | "A router SHOULD NOT forward any packet that has an invalid IP destination address or a destination address on network 0." sec 4.2.3.1 (2) makes 0.0.0.0 "an obsolete form of the limited broadcast address". | RFC1812-5.3.7-SHOULD-3 |
| A class e destination is not forwarded. | "An IP destination address is invalid if it is ... a Class E address (except 255.255.255.255)." |  |
| The limited broadcast destination is not a martian. | The same parenthesis: 255.255.255.255 is Class E and is NOT an invalid destination. It is stopped one rule later, by sec 5.3.5.1, so the reason separates the two. |  |
| The martian switch can be lowered. | sec 5.3.7: "A router MAY have a switch that allows the network manager to disable these checks." |  |
| The limited broadcast is not forwarded. | The second half of that sentence, "Limited broadcasts MUST NOT be discarded", is the caller's local delivery and is not this decision. | RFC919-7-MUST-2 RFC1812-5.3.5.1-MUST-1 RFC1812-5.3.5.1-MUST-2 |
| The directed broadcast switch permits it. | RFC 2644 sec 3: a router "MAY have an option to enable forwarding network-prefix-directed broadcasts". The switch is that option. RFC 1812 sec 5.3.5 forms one as "{ &lt;Network-prefix>, -1 }", which for the Class C sized TEST-NET-1 is 192.0.2.255. |  |
| A directed broadcast is blocked by default. | One echo request to a network draws an answer from each host of it, which is the smurf attack (CVE-1999-0513), so no error goes back either. | RFC1812-4.2.3.1-MUST-1 RFC1812-5.3.5.2-MUST-1 RFC2644-3-MUST-4 RFC3021-3.3-MUST-5 |
| A broadcast form through a gateway is forwarded but draws no icmp error. | sec 5.3.5.2: the forwarding decision "is by definition only possible in the last hop router", so a route through a gateway does not put the same address under that section's switch. sec 4.2.3.1 (1) carries no such condition though: a router "MUST treat as IP broadcasts packets addressed to 255.255.255.255 or { &lt;Network-prefix>, -1 }" whenever it holds the prefix, so sec 4.3.2.7 still forbids "An ICMP error message ... as the result of receiving ... A packet destined to an IP broadcast or IP multicast address". | RFC1812-4.2.3.1-MUST-1 RFC1812-4.3.2.7-MUST-1 |
| A directed broadcast gets no icmp error. | sec 4.3.2.7 forbids an ICMP error to "A packet destined to an IP broadcast or IP multicast address", and a directed broadcast is one. | RFC1812-4.3.2.7-MUST-1 |
| A link local source or destination is never forwarded. | RFC 6890 Table 5 records 169.254.0.0/16 as "Forwardable \| False". | RFC3927-1.4-SHOULD-2 RFC3927-2.7-MUST-2 RFC3927-2.7-MUST-4 RFC3927-7-MUST-1 RFC3927-7-MUST-2 |
| A directed broadcast source is discarded and draws no icmp error. |  | RFC1812-4.2.2.11-MUST-1 RFC1812-4.2.2.11-MUST-7 RFC1812-4.2.2.11-MUST-8 RFC1812-4.2.2.11-MUST-15 RFC2644-3-MUST-1 RFC3021-3.1-MUST-1 RFC3021-3.1-SHOULD-1 RFC3021-3.3-MUST-1 RFC3021-3.3-SHOULD-1 |
| The obsolete broadcast destination is treated as a broadcast. |  | RFC1812-5.3.5-SHOULD-1 RFC1812-5.3.5-MUST-1 |
| A 31 bit prefix endpoint is not a directed broadcast. | RFC 3021 sec 2.2.1: a directed broadcast to a 31-bit prefix "is not possible", sec 3.3 adding that { &lt;Network-prefix>, -1 } on such a link "MUST be treated as directed to the router on which the address is applied". The far endpoint is an ordinary unicast destination. | RFC3021-3.3-MUST-6 RFC3021-3.3-MUST-8 |
| An unusable type of service draws the unreachable for tos codes. | RFC 1812 sec 4.3.3.1: Code 0 when the router "has no routes at all (including no default route) to the destination", Code 11 when "the router does have routes to the destination network specified in the packet but the TOS specified for the routes is neither the default TOS (0000) nor the TOS of the packet", and Code 12 for the same on "a network that is directly connected to the router". | RFC1812-4.3.3.1-MUST-1 RFC1812-4.3.3.1-MUST-2 RFC1812-4.3.3.1-MUST-3 RFC1812-4.3.3.1-MUST-4 |
| A strict source route answers parameter problem. |  | RFC1812-5.2.2-SHOULD-6 RFC1812-5.2.2-SHOULD-8 |
| A source route goes on or fails with code 5. |  | RFC1122-3.3.5-MUST-3 RFC1812-5.2.4.3-MUST-1 RFC1812-11-MUST-3 |
| A loose source route is forwarded and suppresses the redirect. | RFC 791 sec 3.1 numbers Loose Source Routing 131. sec 5.2.2 names only the strict form, so a loose source route is forwarded; sec 5.2.7.2's third condition still stops the Redirect. |  |
| A redirect is owed when the next hop shares the source subnet. | All three conditions met: forwarded out the interface it arrived on, the source on the same logical subnet as the next hop, and no source route option. "Routers MUST be able to generate the Redirect for Host message (Code 1)." | RFC1812-5.2.7.2-MUST-2 |
| No redirect when the datagram leaves another interface. | First condition: "The packet is being forwarded out the same physical interface that it was received from." | RFC1812-5.2.7.2-MUST-6 |
| No redirect when the next hop is off the source subnet. | Second condition: "The IP source address in the packet is on the same Logical IP (sub)network as the next-hop IP address." | RFC1812-5.2.7.2-MUST-6 |
| An icmp error draws no icmp error. | "An ICMP error message MUST NOT be sent as the result of receiving ... An ICMP error message." RFC 1122 sec 3.2.2 counts Time Exceeded among them. | RFC1122-3.2.2-MUST-4 RFC1812-4.3.2.7-MUST-1 |
| An icmp echo still draws the error. | An ICMP query is not an error message, so the answer is not suppressed. RFC 1122 sec 3.2.2 puts Echo among the queries. |  |
| A later fragment draws no icmp error. | "Any fragment of a datagram other then the first fragment (i.e., a packet for which the fragment offset in the IP header is nonzero)." | RFC1812-4.3.2.7-MUST-1 |
| The first fragment still draws the error. | The first fragment carries offset zero, so it is not suppressed. |  |
| A link layer broadcast draws no icmp error. | "A packet sent as a Link Layer broadcast or multicast." The datagram here is an IP multicast, so sec 5.3.4 lets it through and only the ICMP is stopped. | RFC1812-4.3.2.7-MUST-1 |
| An invalid source draws no icmp error. | "A packet whose source address ... is an invalid source address (as defined in Section [5.3.7])." Reached with the martian switch lowered, so the datagram is still forwarded far enough to hit the TTL rule. | RFC1812-4.3.2.7-MUST-1 |
| An mtu below the minimum forward size is refused. | A link under that can never carry a forwarded datagram, so it is ERR and not BUSY: no retry makes it fit. | RFC791-3.2-MUST-10 |
| A null datagram is refused. |  |  |
| An interface index past the count is refused. |  |  |
| Set policy refuses a reserved bit. | A bit outside IDEMIP_IP4_FORWARD_P_MASK names no switch, so no later call gives it one. |  |
| Set policy lowers after it raises. | set_policy raises first and lowers second, so a bit in both ends lowered. |  |
| Nothing is ever busy. | A decision is a function of the operands it was handed, so no shape of it can succeed on a later tick. Reporting BUSY would spin the caller on a datagram the RFC already decided. |  |
| A destination on the loopback network is not forwarded. | RFC 1812 sec 5.3.7 makes "a destination address on network 127" invalid, the same way network 0 is. | RFC1812-5.3.7-SHOULD-4 |
| A directed broadcast needs a prefix to be directed under. | RFC 1812 sec 5.3.5.2 classifies a broadcast under "the router's understanding (if any) of the subnet structure of the destination network", and a router with no understanding of it has none to make: a mask of zero, a mask of all ones, and RFC 3021 sec 3.1's 31-bit prefix, where "the two addresses above MUST be interpreted as host addresses", each leave it a host address. So does one outside the prefix the mask names. | RFC3021-2.1-MUST-1 |
| A source broadcast needs a prefix on the receiving side too. | The same classification on the receiving side, which sec 5.3.7 makes a source test: a source address is invalid where it is that interface's broadcast, and where the interface has no prefix to make it one it is a source like any other. |  |
| The option walk takes each form the area can carry. | RFC 791 sec 3.1: type 1 "occupies only 1 octet" and has no length behind it, type 0 "indicates the end of the option list", and every other option carries "the option length which includes the option type code and the length octet". A walk over the area has to take each of those, and stop where the area cannot carry what the option claims. What the walk found is read by RFC 1812 sec 5.2.7.2's third condition, "The packet does not contain an IP source route option", so the Redirect is where the finding shows. | RFC1812-4.2.2.6-MUST-2 RFC1812-5.2.7.2-MUST-6 |
| The icmp error test reads the type the datagram carries. | RFC 1122 sec 3.2.2's five error types are what sec 4.3.2.7 keeps a router from answering with another error. A datagram carrying one of them is that; one carrying a query, one that is not ICMP at all, a later fragment of one, and one with no octet to read the Type from are not. | RFC1812-4.3.2.7-MUST-1 |
| A redirect needs every one of its conditions. | RFC 1812 sec 5.2.7.2's conditions for a Redirect are all three at once, and sec 4.3.2.7 keeps the router from sending one about a datagram carrying an ICMP error. An interface with no prefix of its own cannot say whether the source is "on the same Logical IP (sub)network as the next-hop IP address", so there is nothing to redirect against. | RFC1812-5.2.7.2-MUST-6 |
| A source that failed the validation is discarded in silence. |  | RFC1812-5.3.8-MUST-1 RFC1812-5.3.8-MUST-2 |

## `test_ip4_forward_options`

| Behavior | More | Rule |
| --- | --- | --- |
| The next step of a route is the address at the pointer. | RFC 1812 sec 5.2.4.1: "the next IP Destination Address is the address pointed at by the pointer in that option", and a pointer past the end has the datagram at its last destination. |  |
| A source route takes its next step. |  |  |
| A step to this router is one that it takes at once. | RFC 1812 sec 5.2.4.1 has the next step decide the route of the datagram. A step to this router is one that it takes at once, so the route goes by the first step to another host. |  |
| A route through another host does not change. | A router that the route does not name leaves it alone: "the address in destination address field has been reached" is what starts the step. |  |
| Record route takes the address of the outgoing interface. | A full one goes on without an address. | RFC1122-3.3.5-MUST-4 RFC1812-4.2.2.2-MUST-1 RFC1812-5.2.1-MUST-2 RFC1812-5.3.13.5-MUST-1 RFC1812-11-MUST-4 |
| A timestamp goes in and a full area counts an overflow. | A full area counts an overflow. | RFC1122-3.3.5-MUST-5 RFC1812-5.3.13.6-MUST-1 RFC1812-11-MUST-5 |
| A timestamp with the address of the router. | Flag 1: "each timestamp is preceded with internet address of the registering entity". |  |
| A timestamp for an address that the sender chose. | HERE is not the address of the outgoing interface, and it still matches. | RFC1812-5.3.13.6-MUST-3 |
| An option that the router does not know does not change. | Sec 5.3.13.3 has the same for the Stream Identifier. The Record Route behind them still takes its address. | RFC791-3.2-MUST-18 RFC1812-4.2.2.6-MUST-1 RFC1812-5.3.13.1-MUST-1 RFC1812-5.3.13.3-MUST-1 RFC7126-4.1.5-SHOULD-1 RFC7126-4.2.5-SHOULD-1 RFC7126-4.8.5-SHOULD-3 RFC7126-4.12.5-SHOULD-1 RFC7126-4.13.5-SHOULD-1 RFC7126-4.14.5-SHOULD-1 RFC7126-4.14.5-SHOULD-2 RFC7126-4.21.5-SHOULD-1 RFC7126-4.23.1-MUST-2 RFC7126-4.23.4-MUST-1 |
| Three options in one datagram. | One datagram with each of the three options, in two orders. Each one gets its own entry. | RFC791-3.1-MUST-6 |
| A link local address is a host. | The next host can have a Link-Local address (RFC 3927). Ip4Forward.decide has the rule for one that must go further. |  |
| Each error names its octet. | The octet that each error names. RFC 1812 sec 5.2.4.1 has two source routes in one datagram as an error "whose pointer points at the beginning of the second source route option". RFC 791 sec 3.1 has each option at most once, and RFC 6274 sec 3.13.2 has the tests of the lengths and the pointers. | RFC1812-4.3.3.5-MUST-1 RFC1812-5.2.4.1-SHOULD-1 |
| Each option has its own rule. | The three settings of | RFC7126-4.3.5-SHOULD-1 RFC7126-4.4.5-SHOULD-1 RFC7126-4.5.5-SHOULD-1 |
| A reply has the record with this host in it. | Each option keeps the room that is left, for the way back. | RFC1122-3.2.2.6-SHOULD-2 RFC1812-4.3.3.6-SHOULD-2 |
| A reply has both options and no other. | Two options keep their order, and each other option of the request stays out of the reply. |  |
| A full option goes back whole. | "without 'truncation'": a full option goes back whole. A pre-specified address of another host takes no timestamp. | RFC1812-4.2.2.1-MUST-11 |
| An area in error gives the reply no option. | The tests of RFC 6274 sec 3.13.2.5 and sec 3.13.2.7. The Echo is still answered, without an option. |  |
| A rule leaves an option out of the reply. | The settings of RFC 7126 sec 4.7.5: a host that does not give its clock away leaves the Timestamp out. |  |
| The options go behind the return route. | The return route of sec 3.2.2.6 and the two options share the 40 octets. A request that held them has a reply that holds them. |  |
| A reply with no room stays as it was. | Nothing goes behind an End of Option List, where no host reads it, and a datagram has at most 65535 octets. |  |

## `test_ip4_frag`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. |  |  |
| An uncleared borrow refuses work. |  |  |
| Clear reports ok. |  |  |
| Two borrows share no byte. | The borrow IS the split, and the operand block is in it, so two splits share no byte at all. |  |
| A call is a function of its borrow alone. | An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change what this one reports. |  |
| Clear drops an open split. |  |  |
| A datagram at or under the mtu is written unchanged. | "IF TL =&lt; MTU THEN Submit this datagram to the next step in datagram processing". |  |
| The mtu boundary is where the cut starts. | The boundary of the same test: Total Length exactly the MTU is still "=&lt; MTU", and one octet over it is not. |  |
| Df on an oversized datagram is refused. |  | RFC6864-4.3-MUST-2 |
| Df on a datagram that fits is carried through. | The MTU test comes first in the procedure, so DF on a datagram that fits changes nothing. |  |
| An mtu below the 68 octet floor is refused. | "Every internet module must be able to forward a datagram of 68 octets without further fragmentation", so an MTU under that floor cannot be split to. | RFC791-3.2-MUST-10 |
| A malformed datagram is refused. |  |  |
| A span longer than total length is accepted. | RFC 894 pads a short frame and that padding "is not included in the total length field", so a span longer than Total Length is still the same datagram. |  |
| The first fragment is nfb times eight octets with mf set. | "(3) NFB &lt;- (MTU-IHL*4)/8; (4) Attach the first NFB*8 data octets; (5) MF &lt;- 1; TL &lt;- (IHL*4)+(NFB*8)". |  |
| Every fragment but the last carries a multiple of eight. | "If an internet datagram is fragmented, its data portion must be broken on 8 octet boundaries." The MTU is one that "NFB &lt;- (MTU-IHL*4)/8" then "NFB*8" has to round down, so a fragmenter that filled the MTU instead would be caught here: 301 - 20 is 281, and NFB*8 is 280. | RFC791-2.3-MUST-6 RFC791-3.2-MUST-9 |
| Every fragment but the last fills the mtu. | Maximal is one more 8-octet unit not fitting the MTU, which is a test neither the MTU nor either header width enters, so it covers the first fragment behind the whole option area and the ones behind the reduced header alike. The options are what put those two widths apart: 36 octets carried, 28 kept. | RFC1812-4.2.2.7-SHOULD-1 RFC1812-4.2.2.7-SHOULD-3 |
| Offsets are contiguous in units of eight. | "FO &lt;- OFO + NFB": each fragment starts where the one before it ended, in units of eight octets. | RFC1812-4.2.2.7-SHOULD-2 |
| Every fragment verifies and fits the mtu. | Every fragment is a datagram in its own right, so every one of them verifies. |  |
| The fragments carry the whole datagram. | The fragments carry the original data, in order and entire. |  |
| The untouched header fields are carried. | The fixed fields the fragmentation does not touch stay as they were. |  |
| Each fragment has the reserved bit of the datagram. | The one in the Flags field is not for this host to clear. | RFC1812-5.2.5-MUST-4 |
| A fragment of a fragment carries ofo and omf. | A datagram that is itself a fragment keeps where it sat: "FO &lt;- OFO + NFB; MF &lt;- OMF". |  |
| An unaligned fragment input is refused. | A datagram already carrying MF is one such portion, so a data length off that boundary is not a datagram this can have received, and splitting it would emit a fragment with MF set whose successor's offset the 13-bit field cannot name. | RFC791-3.2-MUST-9 |
| No emitted fragment carries mf off the boundary. | Every emitted fragment that is not the last of the datagram ends on an 8-octet boundary, checked on an input that itself carries MF so the tail inherits it. |  |
| A split past the thirteen bit offset is refused. | "This format allows 2**13 = 8192 fragments of 8 octets each": a split that would run the Fragment Offset past its 13 bits is refused rather than wrapped. |  |
| The widest header at the floor still advances. | The 68-octet floor against the 60-octet maximal header leaves exactly one 8-octet unit. |  |
| The first fragment keeps the whole option area. | "(1) Copy the original internet header": the first fragment keeps every option it had. |  |
| Only copied options reach the later fragments. | "The copied flag indicates that this option is copied into all fragments on fragmentation", and "(9) IHL &lt;- (((OIHL*4)-(length of options not copied))+3)/4". | RFC791-3.2-MUST-19 |
| A header of only uncopied options reduces to twenty. | An option area of nothing but not-copied options leaves the twenty fixed octets alone. |  |
| An option length past the header is not followed. | A copied option whose length octet runs past the header stops the walk rather than reading on. |  |
| An option behind end of option list is not copied. | End of Option List ends the walk, so a copied option behind one is not carried. |  |
| A four octet copied option needs no padding. | Stream Identifier, type 136, "Must be copied on fragmentation". |  |
| Next before begin is refused. |  |  |
| Next past the last fragment is refused. | The split is finished, and no repeat of the call can produce another fragment, so it is ERR and never BUSY: a caller told to come back on a later tick would come back forever. |  |
| A short buffer is refused and consumes nothing. | A buffer that cannot hold the fragment is refused, and the cursor does not move: the same call on a wide enough buffer still hands back the fragment that was refused. |  |
| Begin restarts an open split. | A second begin restarts the walk from the first fragment. |  |
| The report agrees with the fragment. | What a call reports about the fragment it just wrote agrees with the fragment's own header. |  |
| The option walk stops where the header does and a bad fragment is refused. | RFC 791 sec 3.1: an option that is not End of Option List or No Operation carries "the option length which includes the option type code and the length octet", so an option area that ends before that octet, or an option claiming more than the header holds, is where the walk stops. RFC 791 sec 3.2 breaks a datagram "on 8 octet boundaries", so one already carrying More Fragments whose data is not a multiple of eight is not one this can split further. |  |

## `test_ip4_gateway`

| Behavior | More | Rule |
| --- | --- | --- |
| A gateway with no good news gets a probe. | sec 3.3.1.4: pinging "MUST be used only when traffic is being sent to the gateway and when there is no other positive indication to suggest that the gateway is functioning." | RFC1122-3.3.1.4-MUST-2 RFC1122-3.3.1.4-MUST-3 |
| A gateway that answers no probe is dead. | sec 3.3.1.4: "The IP layer MUST be able to detect the failure of a "next-hop" gateway", and sec 3.3.1.5: it "MUST select a different default gateway (assuming more than one default is known)". | RFC1122-3.3.1.4-MUST-1 RFC1122-3.3.1.4-SHOULD-1 RFC1122-3.3.1.5-MUST-1 |
| Advice without a probe ends no gateway. | Bad advice alone does not end a gateway, and a caller that sends no probe never gets a dead one. | RFC1122-3.2.2.1-MUST-4 |
| A better dead gateway gets a slow probe. | sec 3.3.1.5: "when the current default gateway is not the highest priority one, to "ping" the higher-priority gateways slowly to detect when they return to service." |  |
| The best gateway stays when each one is dead. | With each gateway dead, a datagram still goes to the best one: there is no other way to learn that it came back. |  |
| Each row of a dead gateway goes to another. | sec 3.3.1.4, the algorithm: "a new first-hop gateway would be chosen for all cache entries pointing to the failed gateway." sec 3.3.1.5 has a failed one that is not the default switch to a default gateway. |  |
| A redirect is good news of its sender alone. | A Redirect "from a particular gateway should be used as positive advice about that gateway" (sec 3.3.1.4), and it can point back to one that is dead (sec 3.3.1.5). The dead one gets no traffic for it. |  |
| A redirect to a new gateway starts its timer. | A Redirect to a gateway that no row had starts its timer at the time of the Redirect. |  |
| A new row knows that its gateway is dead. | A row that comes in after the news has the news, and the same address on another interface is another gateway. |  |
| A dead gateway stays where the others have no type of service. | The rows that a dead gateway leaves can have no route for the Type of Service. The dead one is then the only route. |  |
| An advice that the table cannot take. |  |  |

## `test_ip4_ident`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. |  |  |
| Take refuses a borrow that clear never marked. | A borrow that clear never marked gives no value: a counter it never started could repeat one. |  |
| Two borrows share no counter. | Two counters are two borrows, and a take on one leaves the other where it was. |  |
| The first pass gives every value once in order. | The counter goes in order from its start, and wraps from 65535 to 0. A first pass that starts on a block boundary waits on no block, so every one of the 65536 values goes at one millisecond. |  |
| A value comes back only one mdl after it went. | sec 4.3 and sec 5.2: a value comes back no earlier than one MDL after it went. Until then the take is BUSY and the counter stays, so the take that the rate limit held back gives that value later. | RFC791-2.3-MUST-5 RFC791-3.2-MUST-12 RFC6864-5.2-MUST-1 |
| Each block waits on its own last value. | The first value of a block waits on the last value of that block, so a block that went later comes back later. The values inside a block wait on nothing. |  |
| A block that the first pass began inside waits as a whole. | A start inside a block leaves the values below it unused in the first pass. The block waits as a whole, so the counter reaches those values only one MDL after the block went. |  |
| The age of a block holds across a clock wrap. | The age of a block is the 32-bit difference of two readings, so a clock that wraps past zero still reads the age right. |  |
| Clear starts again and forgets every block. | A clear starts the counter again at its start, and no block waits. |  |
| Clear needs a key. | Without a key the values are predictable, so clear refuses, and no take runs. |  |
| The values match the independent model. | The values against the independent model of permute.c that test_permute uses: two of the first block, the first of the second block, and the first of the second pass. |  |
| The next value does not follow from the last. | RFC 9416 sec 4: a node that samples a value must not have the next one from it. The step from one value to the next is one at most by chance. |  |

## `test_ip4_link`

| Behavior | More | Rule |
| --- | --- | --- |
| The routes of an interface go with it and come back. | sec 5.3.12.3: "If other routes to the same destination and TOS are learned or remembered by the router, the router MUST choose the best alternate". sec 5.3.12.4: "a router MUST reenable any static routes that use that interface." | RFC1812-3.3.6-MUST-2 RFC1812-3.3.6-MUST-3 RFC1812-5.3.12.3-MUST-2 RFC1812-5.3.12.3-MUST-3 RFC1812-5.3.12.4-MUST-1 |
| A row that the table made goes for good. | "a router MUST remove and stop advertising all routes in its forwarding database that make use of that interface." A row that the table made from a Redirect or for a path MTU does not come back with the interface. | RFC1812-5.3.12.3-MUST-1 |
| A row of the caller replaces one that the table made. | The caller can write a row over one that the table made. It is a row of the caller then. |  |
| A new route of an interface that is down waits. | A route that comes in while its interface is down waits for the interface. | RFC1812-5.3.12.4-MUST-2 RFC1812-5.3.12.4-MUST-3 |
| A link that comes back raises its dead gateways. | A gateway that left its probes with no answer because the link was down gets a new start with the link. |  |
| A link that the table cannot take. |  |  |

## `test_ip4_path`

| Behavior | More | Rule |
| --- | --- | --- |
| Operands that no path can have. |  |  |
| A neighbor is its own next hop and a far host is not. | RFC 1122 sec 3.3.1.1 and sec 3.3.1.2. RFC 950 sec 2.2 has the module "decide if a datagram can be sent directly to the destination on the local network or if it must be sent to a gateway". | RFC950-2.2-MUST-1 RFC1122-3.2.1.3-MUST-8 RFC1812-5.2.4.2-MUST-1 |
| No datagram goes to the address of a network. | It goes on: "In a point-to-point link with a 31-bit mask, the configuration of such a mask SHOULD allow for the generation of datagrams addressed to { &lt;Network-prefix>, 0 }." | RFC1812-4.2.3.1-SHOULD-4 RFC1812-4.2.3.1-SHOULD-5 RFC3021-3.3-SHOULD-5 RFC3021-3.3-SHOULD-6 RFC3021-3.3-SHOULD-7 |
| The loopback record is no link. | RFC 1122 sec 3.2.1.3 (g) keeps the loopback interface inside the host, so its record is no link. A group and the limited broadcast go out on the first link behind it. |  |
| An interface with a second address alone. | A second address runs IPv4 on an interface that has no first one, so the default gateway stays in use. The limited broadcast is from the first address. |  |
| A datagram of another host takes the longest prefix. | The source of the datagram is an address of no interface here. | RFC950-2.2-MUST-2 RFC1812-4.2.1-MUST-2 RFC1812-4.2.3.1-MUST-2 RFC1812-5.2.4.2-MUST-1 RFC1812-5.3.5-MUST-1 RFC3021-3.1-MUST-2 RFC3021-3.3-MUST-4 RFC3021-3.3-MUST-7 |
| A datagram of another host with no route. | RFC 1812 sec 4.3.3.1 has one code for a destination that no route has, and two for one whose routes have another Type of Service. An address of this node is no way for another host. |  |
| A source address has its way back. | RFC 1812 sec 5.3.8 has the discard "if the interface on which the packet was received is not the interface on which a packet would be forwarded to reach the address contained in the source address". That interface can be the one of a connected network, which the routing table has no row for. | RFC1812-5.3.8-MUST-1 |

## `test_ip4_reass`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the reassembler, and the operand block is in it, so two of them share no byte. |  |
| Clear on one borrow leaves the other alone. | clear writes every byte of one borrow's context and tables, and still reaches no byte of the other. |  |
| Clear reports ok. |  |  |
| Clear zeroes the tables. | Every datagram row, every held fragment and every hole descriptor is the zero state. |  |
| Clear leaves the operand block alone. |  |  |
| An uncleared borrow is refused. | A zeroed borrow is not an empty reassembler: every list link in it reads as row zero rather than as IDEMIP_IP4_REASS_INDEX_NONE, so an entry that has not seen clear must refuse rather than walk it. |  |
| The published offsets are ordered and do not overlap. |  |  |
| The borrow covers the published map. |  |  |
| A row index fits the published terminator. |  |  |
| Every region starts aligned. |  |  |
| The hole table matches rfc 815. | RFC 815 sec 3 opens a datagram with one hole reaching to infinity, and RFC 815 sec 4 sizes a hole descriptor at eight octets. |  |
| The total length counts the header of the first fragment. | RFC 791 sec 3.2 step (14) as RFC 791 erratum 6356 corrects it: the first fragment has a header of 60 octets and the last one of 20, and it is the first that counts. A TDL of 65475 fits, and one of 65476 does not, in either order. |  |
| A refused hold reports no row. | A hold that took nothing in says so with the published terminator, and claims no completion. The borrow is cleared first and the fragment is a real one, so the refusal comes from the hold logic and not from the ready gate: RFC 791 sec 3.2 counts fragments "in units of 8 octets", so a non-final fragment of nine octets fills no whole unit and cannot be placed. |  |
| A 576 octet datagram reassembles from its smallest fragments. | RFC 791 sec 3.2 puts the smallest link an internet module must forward at 68 octets, so those 556 data octets can arrive as twelve fragments of 48, and every one of them must be held. | RFC791-3.1-MUST-1 RFC791-3.2-MUST-11 RFC1122-3.3.2-MUST-2 |
| Two fragments in order complete the datagram. | The two-fragment case, in order. The list opens at one hole from zero to infinity, the first fragment leaves a hole reaching to infinity because More Fragments is set, and the last fragment empties the list, which is step 8: "the datagram is now complete". |  |
| Fragments out of order complete the datagram. | RFC 815 sec 1: the algorithm "can reassemble a datagram from any number of fragments arriving in any order". The last fragment first, then the first. | RFC815-1-MUST-1 RFC815-4-MUST-1 RFC815-5-MUST-1 |
| The last fragment alone leaves the leading hole. | RFC 815 sec 3 step 5 makes a hole for "the first part of the original hole [that] is not filled by this fragment", so a last fragment at a nonzero offset leaves the list non-empty. |  |
| A fragment in the middle of a hole leaves a hole at each end. | RFC 815 sec 3: a fragment "can lie in the middle of an existing hole, breaking the hole in half and leaving a smaller hole at each end". Steps 5 and 6 both fire on the one hole, and neither of the two pieces alone completes the datagram. |  |
| Step six makes no hole past the last fragment. | RFC 815 sec 3 step 6 tests More Fragments so that the hole "from the end of the datagram to infinity" is never created. Without that test the list never empties, so this is the case that separates a datagram that completes from one that hangs. |  |
| A duplicate fragment is refused and pins nothing. | RFC 815 sec 3 steps 2 and 3: a fragment that "does not overlap with the hole in any way" leaves the list alone. A fragment overlapping no hole at all is octets the row already holds, so it pins nothing and cannot be made to fit by a retry. |  |
| A partially overlapping fragment abandons the datagram. | A fragment that fills some of a hole and rewrites octets the row already holds is RFC 1858 sec 3.2's overlapping fragment. A sender that fragmented one datagram produces disjoint pieces, so two pieces that disagree about an octet did not come from one datagram, and there is no reading of the pair that IS the datagram - the fragments are copied in ascending offset, so the one that arrived last would decide the octets both name, up to and including the transport header at offset zero. The row is abandoned instead. RFC 8200 sec 4.5 reaches the same disposition for the IPv6 twin. |  |
| An overlap reaching back over held octets abandons the datagram. | The other order, which is the one an attacker has: the row is gathering, and the fragment that arrives reaches back over octets already held. Same answer. |  |
| An abandoned row times out without an icmp answer. | The abandoned row is retired by its own deadline, and RFC 1122 sec 3.3.2's Time Exceeded is not owed for it: the message is owed to reassembly that failed, in RFC 792's words, "due to missing fragments", and this datagram was not missing any - it was told two different things about the same octets. |  |
| An exactly repeated fragment is not an overlap. | A fragment that repeats octets already held exactly, filling no hole, is neither an overlap nor an error: RFC 815 sec 3 steps 2 and 3 pass over every hole and nothing is pinned for it. |  |
| Each field of the buffer identifier selects the row. | "For each datagram the buffer identifier is computed as the concatenation of the source, destination, protocol, and identification fields", so a fragment differing in any one of the four belongs to a different datagram and opens its own row. |  |
| A whole datagram flushes its buffer identifier. | The whole datagram itself is the caller's to submit, so nothing of it is held and the pinned fragments of the flushed row go to reclaim. |  |
| A whole datagram with no row names none. | The same whole datagram against a table holding no such identifier flushes nothing and names no row. |  |
| A completed row holds no buffer identifier. | A row that is complete has given its datagram, so it holds the buffer identifier no more. A further fragment of the same datagram, which the network delivered late, opens a row of its own. A whole datagram flushes that one and not the row whose descriptors are on their way back. |  |
| A flush passes over a row differing in any one field of the identifier. | The identifier is "the concatenation of the source, destination, protocol, and identification fields", so a row differing in any one of the four is a different datagram and the flush passes over it. Four rows sit in the table differing in exactly one field each, and the fifth matches. |  |
| A fragment filling the later of two holes steps over the earlier. | A fragment landing in the middle leaves a hole on each side, and the next fragment has to step over the earlier of the two to reach the one it fills. |  |
| A last fragment arriving twice is a duplicate and not a contradiction. | A last fragment arriving twice names the same total data length both times, so it contradicts nothing: step (10)'s TDL is the value already held. The second copy fills no hole - steps 2 and 3 pass over every one - so it is the duplicate RFC 8200 sec 4.5 permits a receiver to "drop", and the row stands where it was rather than being abandoned. |  |
| Total len is the rfc 791 total data length. | Fragment Offset 2 units is 16 octets and the last fragment carries 24, so the total data length is 40. |  |
| The whole datagram is written in offset order. | Step (8) has the data "at octet FO*8", so the order of arrival does not change the datagram. |  |
| The whole datagram has the header of the first fragment. | RFC 815 sec 6 has the options that need not be copied "in the first fragment only", so the header of the whole is the one of that fragment. The header of another fragment can have another length, and its data goes to its own place. |  |
| A datagram longer than the room is abandoned. | RFC 1122 sec 3.3.2 has a limit on the datagram that a host can put together, EMTU_R. One at the limit completes. One octet more is abandoned in each order of arrival, and no octet goes past the room. | RFC1122-3.3.2-SHOULD-1 RFC1122-3.3.2-SHOULD-2 RFC1122-3.3.2-MUST-3 |
| A hold with no buffer is refused. | A caller with no buffer has room for no datagram. |  |
| A completed row hands every descriptor back. | "free all reassembly resources for this BUFID". The row ends with the datagram, and its descriptors come back one call at a time, after which the row is free again. |  |
| The first descriptor of a timed out row is marked. | RFC 1122 sec 3.3.2 has the Time Exceeded carry the header of the first fragment, so the first descriptor of a row that timed out says so, and the ones after it do not. |  |
| Reclaim with nothing waiting is busy. | Nothing waiting to be handed back is BUSY: a completed or timed-out row will produce one, so the caller comes back on a later tick. |  |
| A partial datagram times out at the lower bound. |  | RFC1122-3.3.2-MUST-4 |
| The deadline does not come from the time to live. | Two fragments whose Time to Live differs by 195 seconds expire at the same instant. | RFC1122-3.3.2-SHOULD-3 |
| A later fragment does not move the deadline. | The same rule from the other side: a later fragment does not move a fixed deadline, in either direction, whatever Time to Live it carries. |  |
| A timeout reports the source and whether fragment zero arrived. | A timeout reports both the source it is owed to and whether fragment zero was among the fragments held. | RFC1122-3.3.2-MUST-5 |
| A completed row does not time out. | A row that is complete has no timer. Its descriptors wait on reclaim, and none of them reports a timeout. |  |
| The sweep names every reached row one at a time. | One timed-out row per call, each named, so RFC 1122 sec 3.3.2's ICMP Time Exceeded can be built for every one of them. The sweep is done when a call reports BUSY. |  |
| The deadline survives the clock wrapping. | The deadline lives on a clock that wraps, so a comparison taken in the clock's own width still reaches a deadline the clock has passed. |  |
| A full datagram table is busy and the retry succeeds. | The row table full is BUSY, not ERR, because the timeout sweep frees a row and the same fragment then lands. |  |
| A full fragment table is busy and the retry succeeds. | The fragment table full is BUSY for the same reason: it is IDEMIP_MAX_PINNED_FRAMES' share of the receive ring, and reclaim gives one back. |  |
| A fragment with no data is refused. | RFC 791 sec 3.2: "the minimum fragment is 8 octets", so a fragment carrying no data at all fills no hole and never will. |  |
| A non final fragment off the eight octet boundary is refused. | RFC 791 sec 3.2: "If an internet datagram is fragmented, its data portion must be broken on 8 octet boundaries", which binds every fragment but the last. | RFC791-3.2-MUST-9 |
| A fragment past the total length field is refused. | RFC 791 sec 3.2 step (14), "TL &lt;- TDL+(IHL*4)": the reassembled Total Length is a 16-bit field, so a fragment whose last octet would carry it past 65,535 cannot belong to any datagram. |  |
| A fragment past the total data length is refused. | Once step (10) has fixed TDL, no octet of the datagram lies at or past it, so a fragment reaching beyond it is not part of this datagram. |  |
| A second last fragment of a different length is refused. | Two last fragments naming different total data lengths cannot both be right, and neither becomes right on a retry. |  |
| A last fragment below what is held is refused. | A last fragment cannot name a total data length below octets the row already holds. |  |
| A second last fragment below the first is refused. | The same where a last fragment is there, and the second one ends below it. |  |
| A malformed header is refused. | The header carries the fields the row is keyed and indexed on, so it goes through the RFC 1122 sec 3.2.1 checks first. A header the caller says is shorter than its own Total Length, and one whose checksum does not hold, are both refused. |  |
| A refused fragment consumes nothing. | A refused fragment takes no row, no fragment slot and no hole, so the whole table is still there afterwards. |  |
| Two borrows reassemble independently. | Two reassemblers over the same buffer identifier: the fragment that completes one leaves the other exactly where it was. |  |
| A hold is a function of its borrow alone. | An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change what this one reports. This is the determinism the design is named for. |  |
| Clear drops a reassembly in progress. | clear takes a borrow mid-reassembly back to empty, so nothing of the old datagram survives. |  |
| Rfc3168 the ecn field of two fragments. | With CE on one fragment the datagram has CE, but not "if any of the other fragments contributing to this reassembly carries the Not-ECT codepoint": that one is dropped. With one codepoint on each fragment, the datagram has it. The section "does not place requirements" on a mixture with no CE, so there the first fragment gives it, as it gives the header. | RFC3168-5.3-MUST-1 RFC3168-5.3-MUST-2 RFC3168-5.3-MUST-3 RFC3168-5.3-MUST-4 |
| Rfc3168 only a held fragment counts. | "Contributing to this reassembly": a duplicate is dropped, so its codepoint does not count. A row that is free again has none of the codepoints of the datagram before. | RFC3168-5.3-MUST-3 |
| The wait reaches the end of a datagram. | The wait names the millisecond that the timer of a datagram ends at. The descriptors of an ended row are due back at once, and after them the unit has no work. |  |

## `test_ip4_route`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the table, and the operand block is in it, so two routing tables share no byte. |  |
| Clear on one borrow leaves the other alone. | clear writes every byte of one borrow's context and table, and still reaches no byte of the other. |  |
| Clear reports ok. |  |  |
| Clear zeroes the table. |  |  |
| Clear leaves the operand block alone. |  |  |
| An uncleared borrow is refused. | A zeroed borrow is not an empty table, so an entry that has not seen clear refuses it. |  |
| A lookup that routed nothing reports no row. | A lookup that routed nothing says so with the published terminator, not with row zero, and reports BUSY because an added route makes the same lookup succeed. | RFC1812-4.3.3.1-MUST-1 |
| A lookup on an uncleared borrow is refused. | A borrow no clear has run on carries no table, so a lookup refuses it outright. |  |
| The published offsets are ordered and do not overlap. |  |  |
| Every published offset is aligned. | Every region of this borrow starts on IDEMIP_ALIGN, so an entry reaching one reaches a word and not a split load. idemip_config.h's IDEMIP_ASSERT_REGION says the same at compile time; this says it where a reader looking for the map's rules will find it. |  |
| The borrow covers the published map. |  |  |
| A row index fits the published terminator. |  |  |
| The table starts aligned. |  |  |
| The published flags fit one octet. | The flags are one octet on the row, so each published bit has to fit in one. |  |
| The table holds the rows the rfc 1812 vectors need. | The RFC 1812 vectors need four rows, so a table narrower than that would test something else. |  |
| Add writes a row and reports it. |  |  |
| Add refuses a mask with a gap. | RFC 1122 sec 3.3.1.1 (a): the mask "selects the network number and subnet number fields", and RFC 1812 sec 5.2.4.3 reads it as "the most significant route.length bits", so a mask with a gap names no prefix at all. Retrying the same operands can never write it, so it is ERR. | RFC1122-3.3.1.1-MUST-1 RFC1812-2.2.5.2-SHOULD-1 RFC1812-2.2.5.2-SHOULD-2 |
| Add accepts every prefix length. | Every prefix length from the default route to a host route is a legal mask. | RFC1812-4.2.3.4-MUST-2 |
| Add refuses a gateway route with no gateway. | RFC 1122 sec 3.3.1.3 field (4) is the next-hop gateway address, so a row that says it routes through a gateway has to name one. ERR, not BUSY: the same operands never become writable. |  |
| Add masks the destination down to the prefix. | Only the bits the mask selects are significant (RFC 1812 sec 5.2.4.3 rule 1), so the row keeps the prefix and any host bits handed in are dropped. |  |
| Add rewrites the row with the same key. | One row per destination, mask, type of service and gateway, so the same key rewrites rather than fills a second row. |  |
| Add keeps rows that differ only in the type of service. | RFC 1122 sec 3.3.1.3 field (3) is part of the key, so two rows to one prefix with different types of service are two rows. | RFC1812-5.3.2-MUST-1 |
| The host flag follows the mask. | The flag records what the mask already says: field (2) is the full destination address exactly when every bit of it is significant. |  |
| A proven size raises the estimate. | A message of a router makes no estimate larger. A packet that arrived does. |  |
| A full table is busy and a remove frees a row. | A full table is BUSY, not ERR: RFC 1122 sec 3.3.1.2's cache is finite, and a remove frees a row, so the same add succeeds later. Reported ERR the caller would abandon a healthy table. |  |
| Remove drops the row and the route with it. |  |  |
| Remove of a row no table holds is refused. | A destination and mask no row holds is ERR: nothing frees to make that row appear, so a retry is a spin. |  |
| Remove drops every type of service on the destination. | RemoveArgs names no type of service, so every row on that destination and mask goes. |  |
| Remove takes the cached pmtu with the row. | RFC 1191 sec 6.3: "PMTU estimates may disappear from the routing table if the per-host routes are removed", so a rewritten row starts with no estimate. |  |
| Basic match discards a route to another network. | Rule 1 as printed: "if a packet's IP Destination Address is 10.144.2.5, this step would discard a route to net 128.12.0.0/16 but would retain any routes to the network prefixes 10.0.0.0/8 and 10.144.0.0/16, and any default routes." |  |
| Basic match keeps only the prefix whose bits match. | Rule 1 as printed: "if a packet's IP Destination Address is 10.144.2.5 and there are network prefixes 10.144.1.0/24, 10.144.2.0/24, and 10.144.3.0/24, this rule would keep only 10.144.2.0/24". |  |
| Longest match keeps the longest prefix. | Rule 2 as printed: "if a packet's IP Destination Address is 10.144.2.5 and there are network prefixes 10.144.2.0/24, 10.144.0.0/16, and 10.0.0.0/8, then this rule would keep only the first (10.144.2.0/24) because its prefix length is longest." | RFC1812-4.2.3.4-MUST-1 RFC1812-4.2.3.4-SHOULD-1 RFC1812-4.2.3.4-SHOULD-2 RFC1812-5.2.4.3-MUST-3 |
| Longest match does not depend on the row order. | The order the rows were written in does not decide the answer: the same three prefixes, reversed, route the same way. | RFC1812-5.2.4.3-MUST-2 |
| The default route carries what no prefix matches. | RFC 1812 sec 5.2.4.3: the default route "is by definition the route whose prefix length is zero", and RFC 1122 sec 3.3.1.2 (a) sends to it when nothing else holds the destination. | RFC1122-3.3.1.2-MUST-2 RFC4632-5.1-MUST-1 |
| Multiple default gateways are separate rows. | Two defaults differ in field (4) alone, so field (4) is part of the row key or the second overwrites the first. sec 3.3.1.6 (3) makes the metric the "preference level", and sec 3.3.1.5 selects a different default when the preferred one fails. | RFC1122-3.3.1.2-MUST-3 |
| A connected route sends directly to the destination. | RFC 1122 sec 3.3.1.1 (b): the destination bits match the connected network, so "the datagram is to be transmitted directly to the destination host". |  |
| A gateway route sends to the gateway. | RFC 1122 sec 3.3.1.1 (c): "the destination is accessible only through a gateway", so the next hop is field (4) and not the destination. |  |
| Weak tos prefers the type of service the packet asked for. |  | RFC1122-3.3.1.3-SHOULD-1 RFC1812-5.3.2-SHOULD-1 |
| Weak tos falls back to the default type of service. | Rule 3 continued: "If not, all routes except those for which route.tos = 0000 are discarded." | RFC1812-5.3.2-MUST-3 |
| Weak tos never falls back to another type of service. | Rule 3's DISCUSSION: "Routes with a non-default TOS that is not the TOS requested in the packet are never used, even if such routes are the only available routes that go to the packet's destination." The rules are applied in the printed order, so rule 2 fixes the prefix length first and rule 3 then empties the set: the /16 with the default TOS is already gone, and the destination is unreachable. |  |
| A lookup blocked only by the type of service says so. | RFC 1812 sec 4.3.3.1 wants two different ICMP codes here: Code 0 when the router "has no routes at all (including no default route) to the destination specified in the packet", and Code 11 when "the router does have routes to the destination network specified in the packet but the TOS specified for the routes is neither the default TOS (0000) nor the TOS of the packet". Both are BUSY, so the lookup has to say which. | RFC1812-4.3.3.1-MUST-1 RFC1812-4.3.3.1-MUST-2 RFC1812-4.3.3.1-MUST-4 |
| Best metric discards the inferior metric. | RFC 1812 sec 5.2.4.3 rule 4, where "route.metric is strictly inferior for one when compared with the other, then the one with the inferior metric is discarded". |  |
| A table with no route to the destination is busy. | BUSY, not ERR: RFC 1122 sec 3.3.1.2 builds the cache as datagrams flow, so an add or a Redirect makes the same lookup succeed. Reported ERR a caller would stop asking for a destination a route is about to appear for. |  |
| Lookup reports the cached pmtu. | RFC 1122 sec 3.3.1.3: a row is "a natural place to cache data on the properties of the path. Examples of such properties might be the maximum unfragmented datagram size". |  |
| A lookup is a function of its borrow alone. | The same call on the same bytes reports the same thing, whatever ran on the other borrow between the two. This is the determinism the design is named for. |  |
| A redirect creates the host row. |  | RFC1122-3.3.1.2-MUST-1 RFC1122-3.3.1.2-SHOULD-1 RFC1812-5.2.7.2-MUST-9 |
| A second redirect updates the same host row. | The second Redirect updates the row the first created rather than filling another. |  |
| A redirect to a gateway off every connected net is refused. | A gateway no connected row reaches is ERR: the same Redirect can never be applied. | RFC1122-3.2.2.2-SHOULD-2 |
| A redirect naming no gateway is refused. | RFC 1122 sec 3.3.1.3 field (4) is a gateway address, and zero is not one. |  |
| A redirect leaves a static row it may not override. | Without the flag the row stands, and ERR says so. |  |
| A redirect overrides a static row flagged overridable. |  |  |
| Forwarding does not take the path of a redirect. | The datagrams of this node take the new gateway. | RFC1812-5.2.7.2-MUST-8 |
| A redirect keeps the host route that forwarding takes. | The same rule where the route to change is one of a host. A Redirect that writes over it leaves no route to forward by, so the path of the Redirect has a row of its own, and a second Redirect changes that row. | RFC1812-5.2.7.2-MUST-9 |
| An added host route ends the path of a redirect. | A route to a host that the caller adds is newer than what a Redirect said of that host. The table has a free row, so the path of the Redirect does not go for want of a place. |  |
| An added network keeps the path of a redirect. | The network of an added route can have the same number as the host of a Redirect. It is a different destination, so the path of the host stays. |  |
| A redirect for a destination nothing routes is busy. | A Redirect names a better gateway for a destination the table already routes, so with nothing routing it the Redirect has no row to build from. BUSY: an added route supplies one. |  |
| A redirect drops the cached pmtu. | The path changed, so the estimate on it goes. |  |
| A redirect with no free row is busy. | A full table cannot hold the row a Redirect creates. BUSY: a remove frees one. |  |
| Set pmtu creates the per host route from the current route. |  |  |
| Set pmtu lowers the estimate and never raises it. | A higher estimate is not an estimate a Datagram Too Big produced, and sec 6.3 gives the increase to the aging sweep alone. |  |
| Set pmtu refuses an estimate below the official minimum. | ERR: no retry makes 67 a legal path MTU. |  |
| Set pmtu leaves the per network row alone. | RFC 1191 sec 6.2: the estimates on per-network and default rows "must never be changed by the PMTU Discovery process. (PMTU Discovery only creates or changes entries for per-host routes)." |  |
| Set pmtu with no route to the destination is busy. | Nothing routes the destination, so there is no first hop to copy. BUSY: an added route supplies one. |  |
| A sweep that is not due is busy. | A tick before the period is BUSY, and the tick past it runs the sweep. |  |
| The sweep clears an estimate older than the timeout. | A row carrying no estimate reports the first-hop MTU to its caller, so clearing the estimate is that assignment. |  |
| The sweep keeps an estimate inside the timeout. | A millisecond short of the interval is not "older than the timeout interval". |  |
| The sweep passes a row that never carried an estimate. | RFC 1191 sec 6.3: the timestamp "is initialized to a 'reserved' value, indicating that the PMTU has never been changed", and the sweep passes such a row by. A zero estimate is that reserved value. |  |
| A decrease restarts the age of the estimate. | The stamp the sweep compares is the one set_pmtu wrote, so a decrease inside the interval restarts it: RFC 1191 sec 6.3 ages a value that "has not been decreased for a while". |  |
| Two tables route independently. | The borrow IS the table, so a route in one is invisible in the other. |  |
| A redirect with an empty table is refused. | RFC 1122 sec 3.2.2.2 has a Redirect discarded for a gateway that is not on the connected net, so a gateway with no route at all is not one. |  |
| The sweep takes every estimate that has aged out. | RFC 1191 sec 6.3 ages an estimate out of every row that carries one, so a sweep past the timeout takes them all rather than stopping at the first. |  |
| A strict reverse path is the route back. |  | RFC1812-5.3.8-SHOULD-1 |
| A strict reverse path obeys the type of service. | RFC 1812 sec 5.2.4.3 rule 3 picks the route of the Type of Service, so the way back can depend on it. |  |
| A feasible reverse path takes an alternative. |  |  |
| A redirect does not change the reverse path. | RFC 1812 sec 5.3.8 compares with "the interface on which a packet would be forwarded", and no packet of another host takes the path of a Redirect. So a Redirect does not change which source addresses pass. | RFC1812-5.3.8-MUST-1 |
| A loose reverse path is any route. | RFC 3704 sec 2.4 "checks only for the existence of a route (even a default route, if applicable), not where the route points to". Sec 2.5 is the same, and "default routes are excluded". |  |
| A reverse path that cannot run passes nothing. | A caller that reads only source_ok lets nothing through on an ERR. |  |
| A redirect from another node than the first hop is refused. | RFC 1122 sec 3.2.2.2 has a Redirect discarded "if the source of the Redirect is not the current first-hop gateway for the specified destination". | RFC1122-3.2.2.2-SHOULD-2 |
| Remove can take one gateway. | RFC 1122 sec 3.3.1.6 (3) has "A list of default gateways, with a preference level." One of them can go alone. |  |
| A row that the table made gives its place. | RFC 1191 sec 6.2: a host "should be able to cache a per-host route for every active destination". The table made those rows, so the first of them gives its place to a new one, and to a row from add. A row from add never goes. |  |
| The gateway of an interface is a default route. | RFC 1122 sec 3.3.1.6 (3): the gateway of each interface is one of the "list of default gateways, with a preference level". Its level is the last one, so each default route from add comes before it. |  |
| An interface has a part in the choice. | RFC 1122 sec 3.3.4.2: ROUTE takes the source address too, so of two equal rows the one on its interface is taken. A longer prefix and a better metric come first still. |  |
| The wait reaches the end of an estimate. | RFC 1191 sec 6.3 has an estimate end after a time, and the sweep that ends it runs once in IDEMIP_IP4_ROUTE_PMTU_SWEEP_MS. The wait names the later of the two. |  |

## `test_ip4_security`

| Behavior | More | Rule |
| --- | --- | --- |
| A label in range is read. | RFC 1108 sec 2.3 Table 1 and sec 2.4 Table 2, with "The minimum length of the option is 3 octets". |  |
| The field of the authorities can have more octets. | An octet with no flag says nothing more. |  |
| An option that is not well formed is an error. | The pointer names the option. |  |
| Each level that the table does not name is an error. |  |  |
| A label past the port is out of range. | RFC 1108 sec 2.7.2 steps 2 and 3 |  |
| A datagram with no label. | RFC 1108 sec 2.7.2: "if PORT-BSO-REQUIRED-RECEIVE = TRUE for this port, then any received datagram must contain a Basic Security Option". sec 2.7 has the implicit label of the port on each other datagram with none. | RFC1108-2.7.2-MUST-1 |
| An extended option is an error. |  |  |
| What a port can send. |  |  |
| The parameters of a port agree with the system. |  |  |
| The labels of a port are ones that it can use. |  | RFC1108-2.5-MUST-4 |
| The option goes first in the header. |  |  |
| A flag of the second octet makes the field longer. |  |  |
| A header with no room stays as it was. |  |  |
| The options of a caller can hold a label. |  |  |

## `test_ip4_source_route`

| Behavior | More | Rule |
| --- | --- | --- |
| A route that ended here is reversed. |  | RFC791-3.1-MUST-7 RFC791-3.1-MUST-8 |
| The source host is not a hop of the return route. | RFC 1122 sec 3.2.1.8 (c), for a source that sent form (B): the record starts with the source. The return route "MUST be correctly formed even if the recorded route included the source host". | RFC1122-3.2.1.8-MUST-8 RFC1812-4.2.2.1-MUST-8 |
| A route with no address ended here. | An option with no route data is a route that ended, with no gateway in it. |  |
| The longest route fits. | The option area of 40 octets holds nine addresses. |  |
| A route that goes on is not complete. | A pointer inside the option names the next address, so the datagram is not at its destination. |  |
| An error goes back by the part that was used. |  | RFC1812-4.3.2.6-SHOULD-1 |
| An error about the route does not go by it. | RFC 1812 sec 4.3.2.6 leaves the route out where the message is "an ICMP Parameter Problem complaining about a source route option in the original packet". Octet 16 is the Destination Address, which sec 5.2.2 has for a strict route. | RFC1812-4.3.2.6-SHOULD-1 |
| An option that is not well formed is bad. | RFC 6274 sec 3.13.2.3 has the length at 3 + n * 4, the pointer at 4 or more, and the pointer a multiple of 4. The Pointer of RFC 792 names the octet with the fault, which is the length where the length is bad. |  |
| Two source routes are bad. | RFC 6274 sec 3.13.2.3: "if a packet contains more than one LSRR option, it should be dropped", and the same for one of each type. |  |
| A route through an address that names no host is bad. | Each address of a return route gets the datagram in turn, so one that names no host is refused. A broadcast address would give one reply to each host of a network. |  |
| The walk over the other options. | The walk steps over the options that it does not know, and ends at End of Option List, at a length that is not possible, and at the end of the header. RFC 9293 sec 3.9.2 MUST-50 has TCP ignore the options that it does not know. | RFC9293-3.9.2-MUST-2 RFC9293-B-MUST-2 |
| A route goes out in the correct form. | RFC 1122 sec 3.2.1.8 (c), form (A): the datagram goes to G1, and the option has G2 and then the destination. |  |
| A write that cannot be right changes nothing. |  | RFC1122-3.2.1.8-MUST-9 RFC1812-4.2.2.1-MUST-7 |
| The answer takes the route back. | A datagram goes through one to nine gateways, and its answer comes back through the same ones. |  |
| The destination of a header without a good route. | The quote of an ICMP error can hold a header that some gateway damaged. The Destination Address is what is left then. |  |
| A passive connection answers along the return route. | SHLD-24: "the later definition SHOULD override the earlier one". | RFC1122-4.2.3.8-SHOULD-1 RFC9293-3.9.2.1-MUST-3 RFC9293-3.9.2.1-SHOULD-1 RFC9293-B-MUST-2 |
| The first route can come after the syn. | A route comes with a SYN that has none, on the ACK of the handshake. |  |
| A forged segment does not move the route. | A host that sees none of the connection must not turn it to itself. A sequence number that is in the window alone, or an ACK that is out of the range of RFC 5961 sec 5.2, moves no route. |  |
| The route of the application goes first. | RFC 9293 sec 3.9.2.1 MUST-51 and MUST-52: the route of the application "MUST take precedence over a source route received in a datagram". | RFC1122-4.2.3.8-MUST-3 RFC9293-3.9.2.1-MUST-1 RFC9293-3.9.2.1-MUST-2 RFC9293-B-MUST-2 |
| An active connection takes no route of the peer. | MUST-53 is for a connection that is "OPENed passively". An active one has the route of its application or none. | RFC9293-3.9.2.1-MUST-3 RFC9293-B-MUST-2 |
| A route that no connection can have is refused. |  |  |
| A reply with no connection has the return route. | A reset with no connection goes along the return route too, and the caller reads it from the result. |  |
| A connection opens past the options that tcp does not know. | The options are the Router Alert of RFC 2113, the Stream Identifier that RFC 1122 sec 3.2.1.8 (b) has a host ignore, and a type that no document has. | RFC9293-3.9.2-MUST-2 RFC9293-B-MUST-2 |
| A route that goes on gets source route failed. | RFC 1122 sec 3.3.5: a host that does not forward a datagram with an incomplete source route "SHOULD return an ICMP Destination Unreachable (code 5, Source Route Failed) message". | RFC1122-3.3.5-SHOULD-1 RFC1812-11-SHOULD-1 |
| A host with the switch drops the route. | RFC 1122 sec 3.3.5: the switch of an interface is for a router. A host has no forwarding unit, so it takes no step. |  |
| A bad route is dropped. | RFC 6274 sec 3.13.2.3 has the datagram dropped with a counter. With the feature off, each route is dropped the same. |  |
| An echo reply has the return route. | The reply and its option share the largest message, and the reply is cut to what is left. | RFC1122-3.2.2.6-MUST-6 RFC1812-4.3.3.6-MUST-8 |
| An echo reply has room for the recorded options. | RFC 1122 sec 3.2.2.6: the options that recorded the way go back in the Echo Reply. Where the interface has the switch, the reply leaves their room. The caller then writes the route, the options and the reply into one datagram. |  |
| An error about a routed segment finds its connection. | RFC 9293 sec 3.9.2.2 MUST-54: the error goes "to the connection that created the error". The quoted Destination Address is the first gateway, and the connection is with the last address of the route. | RFC1122-4.2.3.9-MUST-1 RFC9293-3.9.2.2-MUST-1 RFC9293-B-MUST-2 |

## `test_ip6_addr`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. |  |  |
| Two borrows share no byte. |  |  |
| A call is a function of its borrow alone. |  |  |
| Uncleared borrow refuses work. | Zeroed, never cleared: every entry must refuse rather than answer out of whatever was in the bytes. ERR and not BUSY, because no later tick clears the borrow for the caller. |  |
| A null address is refused. |  |  |
| Sec2 4 unspecified and loopback. | "Unspecified 00...0 (128 bits) ::/128" and "Loopback 00...1 (128 bits) ::1/128", which sec 2.2 prints as 0:0:0:0:0:0:0:0 and 0:0:0:0:0:0:0:1. |  |
| Sec2 4 multicast and link local. | "Multicast 11111111 FF00::/8" and "Link-Local unicast 1111111010 FE80::/10". |  |
| Sec2 4 global unicast is everything else. | "Global Unicast (everything else)", with sec 2.2's own example 2001:DB8:0:0:8:800:200C:417A. | RFC4291-2.4-MUST-1 RFC8504-6.1-MUST-1 |
| Sec2 5 7 site local is fec0 slash 10. | RFC 4291 sec 2.5.7: "Site-Local addresses have the following format: 1111111011", the prefix new implementations "must treat ... as Global Unicast" and RFC 6724 sec 3.1 still gives site-local scope. |  |
| Sec2 5 5 embedded ipv4 forms. | sec 2.2 prints ::13.1.68.3 and ::FFFF:129.144.52.38 as its mixed-notation examples, which are sec 2.5.5.1's IPv4-compatible and sec 2.5.5.2's IPv4-mapped forms. |  |
| Sec2 7 ntp group scopes. | sec 2.7's own worked set: "if the 'NTP servers group' is assigned a permanent multicast address with a group ID of 101 (hex)", then FF01::101 is interface-local, FF02::101 link-local, FF05::101 site-local and FF0E::101 global. |  |
| Sec2 7 transient flag. | sec 2.7: "T = 0 indicates a permanently-assigned ('well-known') multicast address ... T = 1 indicates a non-permanently-assigned ('transient' ...) multicast address." sec 2.7's own transient example is FF15:0:0:0:0:0:0:101. |  |
| Rfc7371 each flag is a separate bit. | Each flag reads the same whatever the others hold, X of ff1 and the four of ff2 also, and none of them moves the type or the scope. | RFC7371-3-MUST-1 RFC7371-4.1.1-MUST-4 RFC7371-4.1.1-MUST-5 RFC7371-4.2.1-MUST-1 RFC7371-4.2.1-MUST-2 RFC8504-6.1-MUST-2 |
| A unicast address reports no multicast flags. | A unicast address has no flgs nibble at all. |  |
| Sec2 7 1 worked example. | The section's own worked example: "the Solicited-Node multicast address corresponding to the IPv6 address 4037::01:800:200E:8C6C is FF02::1:FF0E:8C6C". |  |
| Sec2 7 1 range endpoints. | sec 2.7.1 bounds the result "in the range FF02:0:0:0:0:1:FF00:0000 to FF02:0:0:0:0:1:FFFF:FFFF". |  |
| Sec2 7 1 high order bits alias. | sec 2.7.1: "IPv6 addresses that differ only in the high-order bits ... will map to the same Solicited-Node address, thereby reducing the number of multicast addresses a node must join." | RFC4291-2.7.1-MUST-2 |
| Solicited refuses a multicast or unspecified address. | sec 2.7.1 forms the address from "a node's unicast and anycast addresses". A multicast address is neither, and sec 2.5.2 says the unspecified address "must never be assigned to any node". Both are ERR and not BUSY: no later tick gives either one a solicited-node form. | RFC4291-2.5.2-MUST-1 |
| Rfc4007 link local takes the interface index. | sec 5: "Each link and the interfaces attached to that link comprise a single zone of link-local scope", and sec 6's default assignment gives "A unique link index for each interface". sec 6 also reserves index zero, "the index value zero at each scope SHOULD be reserved to mean 'use the default zone'", so a derived index is one past the interface it came from. | RFC4007-6-SHOULD-1 |
| Rfc4007 interface zero does not derive the default zone. | Interface zero is a real interface here, and sec 6 reserves zone index zero for the default zone, so a derived index must never land on it. sec 5 is what breaks if it does: "addresses of a given (non-global) scope may be re-used in different zones of that scope." | RFC4007-6-SHOULD-2 |
| Rfc4007 interface local multicast takes the interface index. | sec 5: "Each interface on a node comprises a single zone of interface-local scope (for multicast only)." |  |
| Rfc4291 a scop f multicast address has global scope. | RFC 6724 sec 3.1 enumerates only "interface-local (0x1), link-local (0x2), admin-local (0x4), site-local (0x5), organization-local (0x8), and global (0xE) scopes", so nothing above global exists to compare. | RFC4291-2.7-MUST-7 |
| Rfc4007 global scope is the default zone. | sec 5: "There is a single zone of global scope", so the default index names it whatever interface the address is used on. |  |
| Rfc4007 a site zone is not derived. | sec 5: "The boundaries of zones of a scope other than interface-local, link-local, and global must be defined and configured by network administrators", so no index is derived for one. |  |
| A reserved scop of zero has no zone. | So it has no zone. ERR and not BUSY: a later tick does not give scop 0 a meaning. | RFC4291-2.7-MUST-5 RFC4291-2.7-MUST-6 |
| A reserved scop of f takes the global zone. | sec 2.7: a packet to scop F "must be treated the same as packets destined to a global (scop E) multicast address", so it takes the single global zone. | RFC4291-2.7-MUST-7 |
| The unspecified address has no scope. | RFC 4007 sec 4: the unspecified address "does not have any scope because it must never be assigned to any node". | RFC4291-2.5.2-MUST-1 |
| The loopback address has link local scope. |  |  |
| The same link local address in two zones is not one interface. | sec 5's own example: "two different physical links may each contain a node with the link-local address fe80::1", so the address alone does not name an interface. |  |
| The default zone matches whatever the other names. | sec 6: "the index value zero at each scope SHOULD be reserved to mean 'use the default zone'." | RFC4007-6-SHOULD-1 |
| A global address ignores zone indices. | sec 5: "There is a single zone of global scope", so two equal global addresses are the same one whatever indices accompany them. |  |
| Prefix equality over the leading bits. | RFC 4291 sec 2.3 writes a prefix as "how many of the leftmost contiguous bits of the address comprise the prefix", which the comparison reads over. |  |
| A prefix longer than the address is refused. | An address is 128 bits, so a longer prefix names nothing. ERR and not BUSY. |  |
| No entry ever reports busy. | Nothing here defers, so no entry ever reports BUSY on a well-formed call. |  |
| The type of an address is read to the width of its prefix. | RFC 4291 sec 2.5.6 and RFC 3879 sec 2 each name a prefix by its first ten bits, and RFC 4291 sec 2.5.5 puts an IPv4 address behind eighty zero bits with either FFFF or 0000 in the two octets between. An address differing from any of those in the bits that name it is a different kind. |  |
| The all nodes group is the assigned one and not a transient copy. | RFC 4291 sec 2.7 gives a multicast address four flag bits, and sec 2.7.1's all-nodes group is assigned with none of them set. An address with a flag set is a different group, and one that is not multicast at all is not that group either. |  |
| The entries refuse what no address can answer. | Each entry works over an address the caller holds, and RFC 4291 sec 2.3 gives a prefix at most 128 bits, so a call naming no address or a longer prefix than an address has is refused. |  |
| Two equal addresses in different zones are not the same address. | RFC 4007 sec 6: "the same non-global address may be in use in more than one zone of the same scope", so two equal non-global addresses in different zones are different addresses - and two equal global ones are the same address whatever zone either was named in. |  |

## `test_ip6_forward`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the forwarder, and the operand block is in it, so two forwarders share no byte. |  |
| A decision is a function of its borrow alone. | A decision is a function of its borrow alone, so a call interleaved on another borrow cannot change what this one reports. |  |
| An uncleared borrow is refused. | A borrow clear has not run on carries no mark, so decide refuses it. |  |
| Clear leaves the operand block alone. | The operand block is the caller's, so clear touches nothing in it but the status. |  |
| Clear reclaims a dirty borrow. | clear works on a borrow full of anything, so a second run leaves the same usable state. |  |
| The offset map is ordered and fits. | The published map is ordered, the context lies past the operand block, and the whole map fits. |  |
| A routed packet is forwarded. |  |  |
| The hop limit is decremented by one. |  |  |
| A hop limit of one expires with time exceeded. | RFC 4443 sec 3.3: the router "MUST discard the packet and originate an ICMPv6 Time Exceeded message with Code 0". | RFC4443-3.3-MUST-1 |
| A hop limit of zero expires too. |  | RFC4443-3.3-MUST-1 |
| No route answers destination unreachable code zero. | RFC 4443 sec 3.1 Code 0, "No route to destination". | RFC4443-3.1-SHOULD-1 |
| A packet larger than the link answers packet too big. |  | RFC4443-3.2-MUST-1 |
| A packet the size of the link mtu is forwarded. | A packet exactly the size of the link's MTU is not too big. |  |
| Packet too big is sent even to a multicast destination. |  |  |
| A multicast destination gets no time exceeded. | RFC 4443 sec 2.4 (e.3): the same multicast destination suppresses every other error. |  |
| A link layer multicast gets no time exceeded. |  |  |
| A link layer broadcast gets no time exceeded. |  | RFC1812-4.3.2.7-MUST-1 |
| An unspecified source is never forwarded. | sec 2.5.2: "An IPv6 packet with a source address of unspecified must never be forwarded by an IPv6 router." | RFC4291-2.5.2-MUST-3 |
| A multicast source is never forwarded. | sec 2.7: "Multicast addresses must not be used as source addresses in IPv6 packets." | RFC4291-2.7-MUST-3 |
| A loopback source is never forwarded. | sec 2.5.3: "The loopback address must not be used as the source address in IPv6 packets that are sent outside of a single node." | RFC4291-2.5.3-MUST-2 |
| An unspecified destination is never forwarded. | sec 2.5.2: "The unspecified address must not be used as the destination address of IPv6 packets." | RFC4291-2.5.2-MUST-2 |
| A loopback destination is never forwarded. | sec 2.5.3: "An IPv6 packet with a destination address of loopback ... must never be forwarded by an IPv6 router." | RFC4291-2.5.2-MUST-3 RFC4291-2.5.3-MUST-4 |
| An address that only resembles loopback is forwarded. | sec 2.5.3 names one address. An address agreeing with it on the leading eight octets and on the last is not it, and is forwarded like any other. Both cases above differ from LOOPBACK inside the first eight octets, so neither would notice a test that read only that far. |  |
| A link local destination is not forwarded to another link. | sec 2.5.6: "Routers must not forward any packets with Link-Local source or destination addresses to other links." | RFC4291-2.5.6-MUST-1 |
| A link local source is not forwarded to another link. | RFC 4007 sec 9 has a router send it. |  |
| A link local packet stays on its own link. | The same sentence bars only "other links", so a packet leaving the interface it arrived on is not crossing one. |  |
| A reserved scope multicast is silently dropped. | "Nodes must not originate a packet to a multicast address whose scop field contains the reserved value 0; if such a packet is received, it must be silently dropped." | RFC4291-2.7-MUST-5 RFC4291-2.7-MUST-6 |
| An interface local multicast is never forwarded. | sec 2.7.1's FF01::101 means "all NTP servers on the same interface (i.e., the same node) as the sender", and sec 2.7: "Interface-Local scope spans only a single interface on a node". |  |
| A link local multicast does not cross a link. | sec 2.7.1's FF02::101 means "all NTP servers on the same link as the sender", so it does not cross to another link. |  |
| A site local multicast crosses a link. | sec 2.7.1's FF05::101 means "all NTP servers in the same site as the sender", which spans more than one link. |  |
| A global multicast crosses a link. | sec 2.7.1's FF0E::101 means "all NTP servers in the Internet". |  |
| An icmpv6 error draws no icmpv6 error. | (e.1) "An ICMPv6 error message." sec 2.1 makes every type below 128 one. | RFC4443-2.4-MUST-5 |
| An icmpv6 redirect draws no icmpv6 error. | RFC 4443 sec 2.4 (e.2): "An ICMPv6 redirect message", which RFC 4861 sec 4.5 numbers 137, above the sec 2.1 error range and so needing its own bullet. |  |
| An icmpv6 echo still draws the error. | An informational message that is not a redirect is not on the list, so the error is still sent. |  |
| A wrong version is discarded. |  |  |
| A payload length past the span is discarded. | RFC 8200 sec 3: the Payload Length is "the rest of the packet following this IPv6 header, in octets", so one naming more octets than the link delivered is not a packet this router can act on. |  |
| A span longer than the payload length is forwarded. | A span longer than the Payload Length is fine: the link layer may have padded the frame. |  |
| A redirect is owed when the source is a neighbor on the same link. | All three conditions met: "the Source Address field of the packet identifies a neighbor", a better first hop "resides on the same link as the sending node", which is the packet leaving the interface it arrived on, and "the Destination Address of the packet is not a multicast address". | RFC4861-8.2-SHOULD-1 |
| No redirect to a next hop that is not link local. | A global-scope next hop is not a target this may name, so no redirect is asked for. | RFC4861-4.5-MUST-5 RFC4861-8.2-MUST-1 |
| A redirect to the destination itself is owed. | The other half of sec 4.5: "When the target is the actual endpoint of communication, i.e., the destination is a neighbor, the Target Address field MUST contain the same value as the ICMP Destination Address field." That target is on-link and therefore not required to be link-local. | RFC4861-4.5-MUST-4 RFC4861-8.2-MUST-2 |
| No redirect across interfaces. |  |  |
| No redirect to a multicast destination. |  |  |
| No redirect when the source is not a neighbor. |  |  |
| An mtu below the ipv6 minimum is refused. | A link under that cannot carry IPv6 at all, so it is ERR and not BUSY. |  |
| A null packet is refused. |  |  |
| A routed call with no next hop is refused. | A route was found but no address was handed over, so there is nowhere to send the frame and no later call can supply one for this datagram. |  |
| An interface index past the count is refused. |  |  |
| Nothing is ever busy. | A decision is a function of the operands it was handed, so no shape of it can succeed on a later tick. Reporting BUSY would spin the caller on a packet the RFC already decided. |  |
| The prefixes are read to their whole width. | RFC 4291 sec 2.5.6 makes the link-local prefix ten bits, so FEC0::/10 shares its first octet and is not link-local; sec 2.5.3's loopback is fifteen zero octets and a low octet of one, so ::2 is neither the loopback nor the unspecified address. Each of the three is read to its whole width. |  |
| The error rules read the source and the chain. | RFC 4443 sec 2.4 (e.6): no error is sent about "A packet whose source address does not uniquely identify a single node", which a multicast source does not. RFC 8200 sec 4 chains the extension headers, and a chain that runs off the end of the packet names no upper layer to read a type from. |  |
| A link scope group may be sent back out the interface it arrived on. | RFC 4291 sec 2.7: a link-local multicast group is one "Routers must not forward ... beyond of the scope indicated by the scop field", and the scope it names is the link the packet arrived on. A route that leaves by the interface it came in on has not left that link. | RFC4291-2.5.6-MUST-1 RFC4291-2.7-MUST-4 |

## `test_ip6_frag`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. |  |  |
| An uncleared borrow refuses work. |  |  |
| Clear reports ok. |  |  |
| Two borrows share no byte. |  |  |
| A call is a function of its borrow alone. |  |  |
| Clear drops an open split. |  |  |
| An mtu below the minimum link mtu is refused. | sec 5: "IPv6 requires that every link in the Internet have an MTU of 1280 octets or greater." |  |
| A malformed packet is refused. |  |  |
| A packet already fragmented is refused. | A chain that already carries a Fragment header is not an "original packet", so it is refused rather than divided again. |  |
| A hop by hop header out of place is refused. | sec 4.1: the Hop-by-Hop Options header "restricted to appear immediately after an IPv6 header only". | RFC8200-4.1-MUST-2 |
| An extension header past the packet is refused. | An extension header claiming more octets than the packet holds stops the walk. |  |
| Per fragment headers that leave no room are refused. | Per-Fragment headers so wide that no whole 8-octet fragment fits behind them and the Fragment header cannot be made to fit the MTU. |  |
| Extension headers wider than a fragment are refused. | "(3) Extension headers, if any, and the Upper-Layer header. These headers must be in the first fragment." Headers wider than one fragment can carry cannot be split to. | RFC8200-4.5-MUST-5 |
| Extension headers that fill the fragment exactly are refused. | The boundary between the two above: extension headers that fill the first fragment exactly, so it would carry every extension header and not one octet of the Upper-Layer header. Item (3) puts both in the first fragment, so this is refused too. |  |
| The first fragment must reach into the upper layer header. | One octet of room past the extension headers is enough for the split to be accepted, and a caller that names the Upper-Layer header's own length is held to that instead. | RFC7112-5-MUST-1 RFC8504-5.2-MUST-4 |
| A chain with no extension headers has a forty octet per fragment part. | "else no extension headers": a chain with none puts the whole payload in the fragmentable part. |  |
| The per fragment headers reach through a routing header. | "all headers up to and including the Routing header if present". | RFC8200-4.5-MUST-2 RFC8200-4.5-MUST-3 RFC8504-5.2-MUST-5 RFC8504-5.2-MUST-6 |
| A destination options header before the routing header is per fragment. | "all headers up to and including the Routing header", so a Destination Options header ahead of one is inside the Per-Fragment part too. |  |
| The per fragment headers reach through a hop by hop header. | "else the Hop-by-Hop Options header if present". |  |
| A routing header behind a hop by hop header wins. | A Routing header behind a Hop-by-Hop one moves the boundary out to the Routing header. |  |
| A destination options header alone is not per fragment. | A Destination Options header with neither a Routing nor a Hop-by-Hop header ahead of it stays in the fragmentable part, so the Per-Fragment part is the fixed header alone. |  |
| A packet at or under the mtu is written unchanged. | A packet that fits carries no Fragment header at all. | RFC8504-5.1-MUST-7 |
| The mtu boundary is where the division starts. |  |  |
| Every fragment but the last is a multiple of eight with m set. | "Each complete fragment, except possibly the last ('rightmost') one, is an integer multiple of 8 octets long", and the M flag is "1 = more fragments; 0 = last fragment". |  |
| Offsets are contiguous from zero. |  | RFC5722-4-MUST-1 RFC8200-10-MUST-1 RFC8200-B-MUST-1 RFC8504-5.1-MUST-5 |
| The next header chain is rewritten around the fragment header. | "the Next Header field of the last header of the Per-Fragment headers changed to 44", and the Fragment header carries "The Next Header value that identifies the first header after the Per-Fragment headers of the original packet". |  |
| The fixed header alone names the fragment header. | With no extension headers the IPv6 header itself is the last Per-Fragment header. |  |
| Each fragment carries its own payload length. | "with the Payload Length of the original IPv6 header changed to contain the length of this fragment packet only (excluding the length of the IPv6 header itself)". |  |
| Every fragment carries the identification. | "The Identification value generated for the original packet", on every fragment of it. |  |
| The per fragment headers are repeated on every fragment. | The Per-Fragment headers themselves are copied to every fragment, byte for byte apart from the Payload Length and the one Next Header field. |  |
| The fragments carry the whole fragmentable part. | The fragments carry the whole fragmentable part, in order and entire. | RFC8200-4.5-MUST-4 RFC8200-4.5-MUST-6 |
| The reassembly formula recovers the original payload length. | "PL.orig = PL.first - FL.first - 8 + (8 * FO.last) + FL.last", the section's own reassembly formula, run over what this fragmenter produced. |  |
| Next before begin is refused. |  |  |
| Next past the last fragment is refused. | The division is finished, and no repeat of the call can produce another fragment, so it is ERR and never BUSY: a caller told to come back on a later tick would come back forever. |  |
| A short buffer is refused and consumes nothing. |  |  |
| Begin restarts an open split. |  |  |
| The report agrees with the fragment. | What a call reports about the fragment packet it just wrote agrees with the packet's own headers. |  |

## `test_ip6_ident`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. |  |  |
| A take needs a cleared seeded borrow. |  |  |
| The value is the place of the count. | The counts 0 to 3, against the independent model. |  |
| No value comes twice. | RFC 8200 sec 4.5: the value must differ from that of each packet sent recently. A permutation gives each count its own value, so none of these is equal to another. | RFC8200-4.5-MUST-1 |
| The next value does not follow from the last. | A node that has one value must not have the next one from it, as it has with a counter. | RFC8504-5.1-SHOULD-1 |
| The key selects the order. | Another key is another order. A second seed does not take the count back. |  |
| Clear drops the key. | Clear drops the key, so the next call has none. |  |

## `test_ip6_options`

| Behavior | More | Rule |
| --- | --- | --- |
| A packet with no options header is in the limits. |  |  |
| The pad1 options in a row. | "A host MAY limit the number of consecutive PAD1 options in destination options or hop-by-hop options to 7." | RFC8504-5.3-SHOULD-1 |
| The octets of a padn option. | RFC 8200 sec 4.2 counts the type and the length in the octets of the padding. | RFC8504-5.3-SHOULD-2 |
| The options that are not padding. | "A host MAY impose a limit on the maximum number of non-padding options allowed in the destination options and hop-by-hop extension headers." The default is 8, for each header alone. | RFC8504-5.3-SHOULD-5 RFC8504-5.3-SHOULD-6 RFC8504-5.3-SHOULD-7 |
| The length of a header. | "A host MAY impose a limit on the maximum length of Destination Options or Hop-by-Hop Options extension headers." | RFC8504-5.3-SHOULD-8 RFC8504-5.3-SHOULD-9 |
| The options that this node does not know. | "A host MAY disallow unknown options in destination options or hop-by-hop options." | RFC8504-5.3-SHOULD-3 RFC8504-5.3-SHOULD-4 |
| An option that runs past its header ends the test. | The walk stops its own test of the options at the first one that the node refuses. A length behind that one can be wrong, and nothing past the header is read. |  |
| The octets of a later fragment are no options. | RFC 8200 sec 4.5: the octets behind a Fragment header with an offset are a part of the packet, and no header. |  |

## `test_ip6_packet`

| Behavior | More | Rule |
| --- | --- | --- |
| A packet with no extension header. | RFC 8200 sec 3, field by field. |  |
| A packet with extension headers. | RFC 8200 sec 4.1: the extension headers are between the header and the upper layer, and the last one names it. |  |
| Operands that make no packet. |  |  |
| Extension headers that make no packet. | A receiver walks the headers, so each one has to end within them, and the last one has to name the upper layer. |  |
| The flow label is the one of the flow. | RFC 6437 sec 3 has a label for each flow, and sec 2 the ports in what makes one. A label of the caller stays. | RFC6437-1-SHOULD-1 RFC6437-3-MUST-1 |
| The length of the upper layer header. | RFC 7112 sec 5 has the whole header chain in the first fragment, so the fragmenter hears how long the last one is. |  |

## `test_ip6_path`

| Behavior | More | Rule |
| --- | --- | --- |
| An address that is no destination has no path. | RFC 4291 sec 2.5.2 and sec 2.7, and RFC 6890 sec 2.2.3 for the IPv4-mapped block. |  |
| Operands that no path can have. |  |  |
| A packet to this host stays in it. | RFC 4291 sec 2.5.3 and sec 2.7: a packet to ::1, to an address of this host or to a group of interface-local scope never gets to a link. |  |
| A destination on a link is its own next hop. | RFC 4861 sec 5.2: a destination that the Prefix List has is a neighbor, and its interface is the one of the prefix. RFC 5942 sec 4 has no other destination on a link. |  |
| A far destination goes through a router. | sec 5.2 has the Default Router List behind it, and sec 6.3.6 the choice there. RFC 4191 sec 3.2 has a more specific route before a default one, so the interface with such a route takes the packet. |  |
| A redirect can make a destination a neighbor. | RFC 4861 sec 8.3: a Redirect whose target is the destination makes it a neighbor, which no prefix says. A link-local source gets there. |  |
| A redirected destination that does not answer goes through the router. | The packets of such a destination go to the router again when it does not answer. A Redirect gives no neighbor, so the entry gets it from the packet that follows. | RFC7048-3-SHOULD-2 |
| A packet of another host has a path. | The source of a packet to forward is an address of no interface here. A packet that this node sends has no such source. |  |
| Forwarding does not use the destination cache. | The Destination Cache has what a Redirect said, and RFC 8201 sec 5.2 the path MTU, both for the packets of this node. | RFC4861-8.2-MUST-4 |
| The source decides between two equal links. | Two links with a default router each are equal. The one of the source address takes the packet, and else the first. |  |
| A destination keeps its router. | sec 6.3.6 has the routers in turn while no one of them is known to be reachable. sec 5.2 looks in the Destination Cache first, so one destination keeps its router and its source address. |  |
| A dead router gives its destinations up. | sec 7.3.3: a neighbor that does not answer "signals the need for next-hop determination". The entry has the neighbor from the packet after the one that made it, so its end takes the entry with it. |  |
| A probe is there with no source given. | The same with no source address given: the path has the probe, whichever look at the routers found it. |  |
| A better router that is dead gets a probe. | RFC 4191 sec 3.5: a better router that does not answer gets one Neighbor Solicitation, and the packet goes on. |  |
| A link local destination is on one link. | RFC 4007 sec 6: a link-local address and a group without a zone are on the default one, and the source has the zone where it is link-local. |  |
| The mtu is the lowest one. | The MTU is the lowest one of the interface, of a Router Advertisement (RFC 4861 sec 6.3.4) and of the path (RFC 8201 sec 4). |  |
| A neighbor and a group have an estimate too. | RFC 8201 sec 3 has the MTU of a path to a group too, and a proxy can be on the way to a neighbor (RFC 4389 sec 4.1). |  |
| An interface without neighbor discovery has groups alone. | An interface with no Neighbor Discovery has no neighbor and no router. A group needs neither, and a unique local address of the interface is its own proof that the prefix is known-local. |  |
| The address of a snac router makes no prefix known local. | Two routers advertise a prefix with the address of this host in it: a SNAC router the one of 64 bits that the address is from, and a router of the site a shorter one. The one of the site is a known-local prefix of 48 bits. With 56 bits it is the one of the address, and with 40 bits it is another one, so the address has no known-local prefix then. | RFC10076-3.3-MUST-5 RFC10076-3.3-MUST-7 |
| A route of a snac router leaves the address of this host. | A SNAC router has a route to the prefix of an address of this host, and it advertises the prefix next to that one. The address is from no advertisement, so its own prefix is known-local. | RFC10076-3.3-MUST-6 |
| The source is an assigned address of the interface. | RFC 6724 sec 4 and sec 5, and RFC 4862 sec 5.4 for an address that is not assigned yet. RFC 4429 sec 2.1 has an Optimistic Address as a deprecated one. | RFC4862-5.5.4-SHOULD-1 RFC4862-5.5.4-SHOULD-2 RFC4862-5.5.4-MUST-4 RFC4862-5.5.4-MUST-5 RFC6724-1-MUST-1 RFC6724-4-SHOULD-1 RFC6724-4-MUST-6 RFC6724-4-MUST-7 |
| The unspecified source goes to a group alone. | RFC 4291 sec 2.5.2 has the unspecified address as the source of a host that learns its own. RFC 3590 sec 3 sends an MLD Report so, and RFC 4862 sec 5.4.2 a Neighbor Solicitation, both to a group. |  |
| A link local source stays before the router. | RFC 4007 sec 9 has no router forward a packet whose source is link-local to another link, so it does not go out. |  |
| The source and the router are a pair. | RFC 8028 sec 3.2 and sec 3.3, and RFC 6724 sec 5 rule 5.5: the source and the router are of one prefix, so a packet of one provider does not go through the router of another one. |  |
| A tunnel goes last of two that are equal. | The place of the tunnel in the table has no effect. A source that is an address of the tunnel keeps its interface. | RFC7084-4.4.1-MUST-8 |
| A choice keeps the policy table. | RFC 6724 sec 2.1 has the policy table as the administrator's. A choice writes the candidates and no policy. |  |

## `test_ip6_reass`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the instance, and the operand block is in it, so two reassemblers share no byte at all. This is the property the whole storage model rests on. |  |
| Clear on one borrow leaves the other untouched. | A call on one borrow reaches no byte of another, clear included, which is the widest-reaching entry this module has. |  |
| The published offsets are ordered and do not overlap. | The map is public so a reader can place every region without opening the .c. Each region starts where the one before it ends, so nothing overlaps and nothing is unreachable. |  |
| Every published offset is aligned. | Every table starts at the end of the region before it, so a misaligned offset would misalign the whole table behind it. |  |
| The io macro reaches the operand block. | The operand block is reached at its published offset and nowhere else. |  |
| Clear reports ok. |  |  |
| Clear zeroes the tables. | The three tables come out of clear zeroed whatever was in them, so no stale datagram, fragment or hole survives into the next use of the borrow. |  |
| Clear zeroes the context apart from the cleared mark. | The context comes out zeroed too, apart from the one octet ip6_reass.h says clear leaves as the mark that these bytes were cleared. |  |
| Clear leaves the operand block alone. | The operand block is the caller's, so clear does not touch what the caller put there. |  |
| Clear is idempotent. | An entry is a function of its borrow alone, so clearing twice leaves the same bytes as clearing once. |  |
| An uncleared borrow is refused. | A borrow no one cleared is not this module's, so every entry that reads the tables refuses it rather than reading whatever the caller's memory held. |  |
| Clearing one borrow does not ready the other. | Clearing one borrow does not make another one cleared: the mark is in the borrow, not in the module. |  |
| None is outside every table. | Every index a result member carries is one octet, so no table may be as wide as the value that means "none of them". |  |
| The reassembly bound is the rfc 8200 sixty seconds. | Held in milliseconds, so the tick needs no conversion. | RFC8200-4.5-MUST-7 |
| A whole datagram completes on arrival. |  |  |
| The next header is the offset zero fragments. | sec 4.5: "The Next Header field of the last header of the Per-Fragment headers is obtained from the Next Header field of the first fragment's Fragment header." |  |
| A later fragments next header is ignored. | sec 4.5: "The Next Header values in the Fragment headers of different fragments of the same original packet may differ. Only the value from the Offset zero fragment packet is used for reassembly." |  |
| Two fragments in order reassemble. |  |  |
| A hole is taken out of the middle of the list. | RFC 815 sec 3 steps two and three skip a hole the arriving fragment does not reach: "if fragment.first is greater than hole.last, go to step one" and "if fragment.last is less than hole.first, go to step one". Both are read here, and so is what step four does to a hole that is not at the head of the list: the fragments below leave three holes at one point, and the one that goes is the middle. |  |
| Two fragments out of order reassemble. | RFC 815 sec 3 reassembles "from any number of fragments arriving in any order", so the last fragment first leaves the head of the datagram as the one hole. |  |
| A fragment splits a hole in two. | RFC 815 sec 3 steps five and six together: the arriving fragment "can lie in the middle of an existing hole, breaking the hole in half and leaving a smaller hole at each end". The middle fragment then closes both. |  |
| A gap keeps the datagram open. | RFC 815 sec 3 step eight: the datagram is complete only when "the hole descriptor list is now empty", so a gap in the middle keeps it open however many fragments have landed. |  |
| A zero length last fragment closes the datagram. | RFC 815 sec 3 step six's reason for testing more fragments: the hole "which reaches from the last octet of the buffer to infinity can be discarded". A last fragment carrying no data still fixes that end. |  |
| The reassembled payload length is the sec 4 5 formula. | sec 4.5: "PL.orig = PL.first - FL.first - 8 + (8 * FO.last) + FL.last". The per-fragment headers of the offset-zero fragment are the whole of PL.first - FL.first - 8, and sec 4.5 allows the later fragments to carry different ones, so the formula is driven with eight octets of Destination Options in front of the first fragment's Fragment header and none in front of the last. |  |
| The payload length of a headerless reassembly is the fragmentable part. | The same formula with no per-fragment extension headers, where PL.first - FL.first - 8 is zero and the reassembled Payload Length is the Fragmentable Part alone. |  |
| A short fragment with more set is a payload length problem. | sec 4.5: "If the length of a fragment ... is not a multiple of 8 octets and the M flag of that fragment is 1, then that fragment must be discarded and an ICMP Parameter Problem, Code 0, message should be sent to the source of the fragment, pointing to the Payload Length field". | RFC8200-4.5-MUST-9 |
| A short last fragment is taken. | sec 4.5: "Each complete fragment, except possibly the last ('rightmost') one, is an integer multiple of 8 octets long", and the error condition above names only the M flag of 1. A last fragment of twelve octets is therefore taken. |  |
| An offset and length past the payload field is a fragment offset problem. | sec 4.5: "If the length and offset of a fragment are such that the Payload Length of the packet reassembled from that fragment would exceed 65,535 octets, then that fragment must be discarded and an ICMP Parameter Problem, Code 0, message should be sent ... pointing to the Fragment Offset field". The widest Fragment Offset the 13-bit field carries is 8191, which is 65528 octets, so eight octets of data behind it already pass 65535. | RFC8200-4.5-MUST-10 |
| The per fragment headers count toward the sixty five thousand bound. | The same bullet, where the offset-zero fragment's per-fragment headers are what pushes the reassembled Payload Length past 65,535: the formula adds PL.first - FL.first - 8 to the offset and length of every later fragment. 16 octets of Destination Options plus 65520 of offset and 8 of data is 65544, past the field, while the offset and length alone are 65528 and inside it. |  |
| The same offset without per fragment headers is taken. | The same offset and length behind an offset-zero fragment carrying no per-fragment headers reaches exactly 65528 and is taken, so the refusal above is the headers and not the offset. |  |
| A first fragment that takes the packet past the payload field is discarded. | The same bullet once more, on the offset-zero fragment. A fragment at a high offset that arrives before it is measured against nothing but the field. 24 octets of Destination Options and a Fragmentable Part that ends at 65512 are 65536, so it is the offset-zero fragment that is discarded. sec 4.5 discards "that fragment" and not the packet. |  |
| A packet longer than the room is abandoned. | RFC 8200 sec 5 lets a node limit the packet that it puts together, at 1500 octets or more. One at the limit completes. One octet more is abandoned in each order of arrival, with no message, and no octet of it is written. |  |
| The room is measured with the headers that are written. | A first fragment that has no data, and a second one with longer Per-Fragment headers. The headers of the whole are those of the second, so its length is the one that the room must have. |  |
| An input with no buffer is refused. | A caller with no buffer has room for no packet. |  |
| A completed packet at the payload field is taken. | The same three fragments with eight octets of Destination Options instead of twenty-four reach exactly 65520 and reassemble, so the refusal above is the total and not the shape. |  |
| A first fragment without its upper layer header is a header chain problem. | sec 4.5: "If the first fragment does not include all headers through an Upper-Layer header, then that fragment should be discarded and an ICMP Parameter Problem, Code 3, message should be sent to the source of the fragment, with the Pointer field set to zero." Here the Fragment header names TCP and carries not one octet of it. | RFC7112-5-SHOULD-1 RFC7112-5-SHOULD-2 RFC8504-5.2-SHOULD-2 RFC8504-5.2-SHOULD-3 |
| A first fragment whose chain runs off the end is a header chain problem. | The same bullet where the chain does not end inside the fragment: the Destination Options header behind the Fragment header claims 32 octets and only 8 are there. |  |
| A first fragment ending in no next header is taken. | sec 4.7 makes a chain that ends in No Next Header legal, so an offset-zero fragment with no upper-layer header at all is not the error above. |  |
| A later fragment needs no upper layer header. | The offset-zero fragment is the only one sec 4.5 requires the headers of, so a fragment at a nonzero offset whose data begins with nothing recognizable is taken. |  |
| A fragment header past the places of the unit is refused. | The places of this unit have 16 bits. A caller can have a longer buffer, and a header past them is no fragment. |  |
| Overlapping fragments abandon the packet. | sec 4.5: "If any of the fragments being reassembled overlap with any other fragments being reassembled for the same packet, reassembly of that packet must be abandoned and all the fragments that have been received for that packet must be discarded, and no ICMP error messages should be sent." | RFC8200-4.5-MUST-11 RFC8200-4.5-MUST-12 RFC8200-10-MUST-2 RFC8200-B-MUST-2 RFC8504-5.1-MUST-6 RFC8504-5.7.1-MUST-1 |
| A last fragment does not complete a packet with data beyond it. | RFC 815 sec 3 step six creates the hole behind a fragment only if "fragment.more fragments is true", which discards "that hole descriptor which reaches from the last octet of the buffer to infinity". A hole whose last is finite was cut by a fragment lying beyond it, so a last fragment landing inside one leaves octets still missing. RFC 8200 sec 4.5 computes the Payload Length from "the length and offset of the last fragment", so a fragment held past the end this one fixes cannot belong to the same packet: the reassembly is abandoned rather than declared complete. Without this the datagram completes with the octets between them never received, and the stack delivers a packet containing bytes it never got. |  |
| A fragment past the end a last fragment fixed abandons the packet. | The same rule the other way round: the end is fixed, so a fragment arriving past it is the same contradiction. |  |
| Two last fragments naming different ends abandon the packet. | Two last fragments naming different ends cannot both be the sec 4.5 "last fragment packet". |  |
| An atomic fragment is processed independently of a reassembly it matches. | RFC 6946 is why this matters: an attacker who guesses a reassembly's {Source, Destination, Identification} sends one atomic fragment, and if it were filed into that reassembly it would either overlap the offset-zero fragment already held and abandon the whole packet, or displace it. | RFC6946-4-MUST-1 RFC6946-4-MUST-2 RFC6946-4-MUST-3 |
| An abandoned packet takes no more fragments. | RFC 5722 sec 4: the overlap discards "the entire datagram (and any constituent fragments, including those not yet received)", so a later fragment bearing the poisoned key is discarded and must not open a fresh reassembly for the same datagram. | RFC5722-4-MUST-2 RFC8200-10-MUST-2 RFC8200-B-MUST-2 RFC8504-5.1-MUST-6 |
| A packet that is given up keeps no hole. | RFC 815 sec 3 has one hole for a packet and at most one more for each fragment that it holds, which is the count that the hole table has. A packet that is given up has no hole, so the fragments of the next ones find each hole they need. |  |
| An abandoned packet owes no icmp. | sec 4.5's overlap bullet says "no ICMP error messages should be sent", so the sweep that finds an abandoned packet owes nothing, unlike the one that finds a timed-out packet. |  |
| An exact duplicate is dropped and the packet kept. | sec 4.5: "Instead of treating these exact duplicate fragments as overlapping fragments, an implementation may choose to detect this case and drop exact duplicate fragments while keeping the other fragments belonging to the same packet." A network that duplicates a packet delivers the same fragment twice, so taking that exception is what keeps reassembly working under duplication. |  |
| The same offset with a different length overlaps. | A fragment at a held fragment's offset with a different length is not an exact duplicate, so sec 4.5's overlap rule takes it rather than the duplicate exception. |  |
| A different identification is a different packet. | sec 4.5: "An original packet is reassembled only from fragment packets that have the same Source Address, Destination Address, and Fragment Identification." |  |
| A different source address is a different packet. |  |  |
| A different destination address is a different packet. |  |  |
| A completed packet takes no more fragments. | sec 4.5, on a whole datagram: "Any other fragments that match this packet (i.e., the same IPv6 Source Address, IPv6 Destination Address, and Fragment Identification) should be processed independently." |  |
| The whole packet and its descriptors are in offset order. | Each fragment's "relative position in Fragmentable Part is computed from its Fragment Offset value" (sec 4.5), so the packet and the descriptors are in that order whatever the order of arrival was. |  |
| The whole packet has the headers of the first fragment. | "Only those headers in the Offset zero fragment packet are retained" (sec 4.5). Two headers of eight octets are ahead of the first Fragment header, and the last one of them gets its Next Header. The other fragment has none. |  |
| Completed packets give their entries back. | A packet that is done gives its fragment entries and its hole descriptors back, so the tables come round again however many packets have passed through them. |  |
| A timed out packet with its first fragment is answered with time exceeded. | sec 4.5: "If insufficient fragments are received to complete reassembly of a packet within 60 seconds of the reception of the first-arriving fragment of that packet, reassembly of that packet must be abandoned ... If the first fragment (i.e., the one with a Fragment Offset of zero) has been received, an ICMP Time Exceeded -- Fragment Reassembly Time Exceeded message should be sent". | RFC8200-4.5-MUST-7 |
| A sweep inside the bound expires nothing. | One millisecond inside the bound is not past it. |  |
| The bound runs from the first arriving fragment. | The bound runs from "the reception of the first-arriving fragment of that packet", so a later fragment does not push it out. |  |
| A timed out packet without its first fragment owes no icmp. | sec 4.5 owes the Time Exceeded only "If the first fragment (i.e., the one with a Fragment Offset of zero) has been received", so a packet that never got one is dropped silently. |  |
| A reassembled packet does not time out. | RFC 8200 sec 4.5 owes the Time Exceeded "If insufficient fragments are received to complete reassembly", and a packet that reassembled is not that. It has no timer, and its descriptors carry no mark. |  |
| A payload length short of the fragment header is refused. | sec 4.5's Fragment header sits behind the per-fragment headers, and the Payload Length counts both. A Payload Length that does not reach the end of the header the caller pointed at describes a packet that cannot hold the one it names, whatever the buffer behind it holds. |  |
| A timed out packet takes no more fragments. | A timed-out packet takes no more fragments: its reassembly is abandoned, so a matching fragment starts a new one. |  |
| A sweep names each expired packet in turn. | The sweep ends one packet for each call, so a caller that repeats it until BUSY reaches every one. |  |
| The bound holds across a clock wrap. | The millisecond clock wraps at 2^32, so a deadline stamped just before the wrap lands just after it. The sec 4.5 bound is still 60 seconds across the seam. |  |
| A sweep of an empty table is busy. | A sweep that has nothing to age reports so. |  |
| A full datagram table reports busy. | A table with no free entry is BUSY, not ERR: an entry frees when a packet is done, so the same fragment lands on a later tick. |  |
| A busy fragment lands after a reclaim. | The same fragment lands once a packet is done, which is what BUSY promised. |  |
| A full fragment table reports busy. | A fragment table with no free entry is BUSY too, and the fragments it already holds are untouched. |  |
| A busy input leaks no fragment entry. | A refused fragment takes no entry with it. Every one of the four refusals below is a full datagram table, so if one leaked a fragment entry the three free ones would be gone and the four fragments added after the reclaim could not all land. |  |
| A fragment header outside the packet is refused. | The Fragment header the caller names must lie behind the fixed header of sec 3 and wholly inside the packet, or there is nothing to read the sec 4.5 fields from. |  |
| A payload length past the buffer is refused. | sec 3's Payload Length is "the rest of the packet following this IPv6 header", so a field naming more octets than the buffer holds is refused rather than read past. |  |
| A packet shorter than the fixed header is refused. | A packet shorter than the forty octets of sec 3 carries no addresses to key on. |  |
| A null packet is refused. | A null packet has no header at all. |  |
| Two borrows reassemble independently. | The borrow IS the reassembler, so the same fragments filed into two of them reach two independent sets of tables. |  |
| Rfc3168 the ecn field of two fragments. | RFC 3168 sec 5.3, over each pair of codepoints in the two orders. "The IPv4 TOS octet corresponds to the Traffic Class octet in IPv6" (sec 5), so the rule is that of IPv4: CE on one fragment gives CE, and CE with Not-ECT is dropped. | RFC3168-5.3-MUST-1 RFC3168-5.3-MUST-2 RFC3168-5.3-MUST-3 RFC3168-5.3-MUST-4 |
| Rfc3168 only a held fragment counts. | A duplicate is dropped, so its codepoint does not count. An entry that is free again has none of the codepoints of the packet before. RFC 8200 sec 4.5 lets one fragment be a whole packet, and it keeps its own codepoint. |  |
| The wait reaches the end of a packet. | RFC 8200 sec 4.5 ends a packet "within 60 seconds of the reception of the first-arriving fragment", and the wait names that millisecond. The descriptors of an ended packet are due back at once. |  |

## `test_ip6_select`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. |  |  |
| Two borrows share no byte. | The borrow IS the instance, so two selections in flight share no byte at all. |  |
| A call is a function of its borrow alone. | An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change what this one reports. |  |
| Uncleared borrow refuses work. | Zeroed, never cleared: every entry must refuse. ERR and not BUSY, because no later tick clears the borrow for the caller. |  |
| Sec2 1 clear loads the nine default rows. | sec 2.1: "If an implementation is not configurable or has not been configured, then it SHOULD operate according to the algorithms specified here in conjunction with the following default policy table", which prints nine rows. | RFC6724-2.1-SHOULD-2 |
| Sec2 1 default precedences and labels. | Row by row, as RFC 10076 sec 3.1 prints them. Its rows for ::ffff:0:0/96, 2002::/16 and fc00::/7 change those of RFC 6724 sec 2.1. |  |
| Sec2 1 lookup takes the longest matching prefix. | sec 2.1: "The policy table is a longest-matching-prefix lookup table", so 2001::/32 wins over ::/0 and ::1/128 wins over ::/96 and ::/0. |  |
| Sec2 1 a zone qualified row answers only its own zone. | sec 2.1: "Policy table entries for address prefixes that are not of global scope MAY be qualified with an optional zone index." A qualified row answers a lookup made in its own zone, and a lookup in any other zone passes it over and falls back to whatever unqualified row still matches - here the default table's ::/0, which sec 2.1 gives precedence 40. |  |
| Sec2 1 a row can be reconfigured. | sec 2.1 makes the table configurable, "It is important that implementations provide a way to change the default policies". A row already in the table is overwritten rather than shadowed. | RFC6724-2-SHOULD-2 RFC6724-2.1-SHOULD-1 RFC6724-6-MUST-1 RFC10076-4-SHOULD-1 |
| A full policy table is err not busy. | A table with no free row is ERR and never BUSY: nothing frees a row on a later tick, so a retry fails exactly the same way. Only clear empties it. |  |
| Sec2 2 worked common prefix len. | The section's own worked example: "CommonPrefixLen(fe80::1, fe80::2) is 64". The two share 127 bits; the answer is 64 because the length is measured "up to the length of S's prefix (i.e., the portion of the address not including the interface ID)". |  |
| Common prefix len counts the leading bits. |  |  |
| Sec3 2 ipv4 scopes. |  |  |
| Sec3 1 and 3 4 ipv6 scopes. | sec 3.4: "The loopback address MUST be treated as having link-local scope", and sec 3.1 keeps a site-local unicast scope for the deprecated prefix. | RFC6724-3.4-MUST-1 |
| Sec3 an address with no lifetime is always preferred. | Rule 3 finds no deprecated address among these, whatever the caller says, so rule 8 decides each pair. | RFC6724-3.2-MUST-2 RFC6724-3.3-MUST-1 RFC6724-3.3-MUST-2 RFC6724-3.4-MUST-1 RFC6724-3.4-MUST-2 |
| Sec4 refuses multicast and the unspecified address. | sec 4: "In any case, multicast addresses and the unspecified address MUST NOT be included in a candidate set." ERR and not BUSY: no later tick makes either eligible. | RFC6724-4-MUST-4 |
| Sec4 link local destination keeps to the outgoing interface. | RFC 4007 sec 6's default assignment makes the same link the same interface. | RFC6724-4-MUST-2 |
| No candidate is ok with source undefined. | sec 6: "We say that Source(D) is undefined if there is no source address available for destination D." That is an answer, not a fault, so the call reports OK with found clear. |  |
| A full candidate set is err not busy. | A full candidate set is ERR and never BUSY, for the same reason the policy table is. |  |
| Rule1 prefer same address. | sec 10.1, third: "Destination: 2001:db8:1::1 / Candidate Source Addresses: 2001:db8:1::1 (deprecated) or 2001:db8:2::1 / Result: 2001:db8:1::1 (prefer same address)". Rule 1 beats Rule 3, which would otherwise drop the deprecated one. |  |
| Rule2 prefer appropriate scope for a global destination. | sec 10.1, first: "Destination: 2001:db8:1::1 / Candidate Source Addresses: 2001:db8:3::1 or fe80::1 / Result: 2001:db8::1 (prefer appropriate scope)". The printed result is a typo: it names an address that is not among the candidates, and the candidate it means is 2001:db8:3::1. |  |
| Rule2 prefer appropriate scope for a multicast destination. | sec 10.1, second: "Destination: ff05::1 / Candidate Source Addresses: 2001:db8:3::1 or fe80::1 / Result: 2001:db8:3::1 (prefer appropriate scope)". Scope(fe80::1) is link-local, below the destination's site-local scope, so Rule 2 discards it. |  |
| Rule2 beats rule3 for a link local destination. | sec 10.1, fourth: "Destination: fe80::1 / Candidate Source Addresses: fe80::2 (deprecated) or 2001:db8:1::1 / Result: fe80::2 (prefer appropriate scope)". Rule 2 settles it before Rule 3 can look at the deprecated flag. |  |
| Rule3 avoid deprecated addresses. |  |  |
| Rule4 prefer home addresses. | sec 10.1, sixth: "Candidate Source Addresses: 2001:db8:1::2 (care-of address) or 2001:db8:3::2 (home address) / Result: 2001:db8:3::2 (prefer home address)". Rule 4 decides before Rule 8's longest matching prefix, which would have chosen the other one. |  |
| Rule4 prefers an address that is both. | Rule 4's first clause: "If SA is simultaneously a home address and care-of address and SB is not, then prefer SA", which sec 2 calls the mobile node being "at home" for that address. |  |
| Rule5 prefer the outgoing interface. | Rule 5: "If SA is assigned to the interface that will be used to send to D and SB is assigned to a different interface, then prefer SA." |  |
| Rule5 5 prefer a prefix from the next hop. | Rule 5.5: "If SA or SA's prefix is assigned by the selected next-hop that will be used to send to D and SB or SB's prefix is assigned by a different next-hop, then prefer SA." | RFC8028-3.3-SHOULD-1 RFC8504-6.6-MUST-1 RFC8504-6.6-SHOULD-1 |
| Rule6 prefer matching label. | sec 10.1, seventh: "Destination: 2002:c633:6401::1 / Candidate Source Addresses: 2002:c633:6401::d5e3:7953:13eb:22e8 (temporary) or 2001:db8:1::2 / Result: 2002:c633:6401::d5e3:7953:13eb:22e8 (prefer matching label)". Label(D) is 2 from the 2002::/16 row, and Rule 6 runs before Rule 7's temporary preference. |  |
| Rule7 prefer temporary addresses. | sec 10.1, eighth: "Destination: 2001:db8:1::d5e3:0:0:1 / Candidate Source Addresses: 2001:db8:1::2 (public) or 2001:db8:1::d5e3:7953:13eb:22e8 (temporary) / Result: 2001:db8:1::d5e3:7953:13eb:22e8 (prefer temporary address)". |  |
| Rule7 an application or the administrator prefers public addresses. |  | RFC6724-5-MUST-3 RFC6724-5-MUST-4 RFC6724-5-MUST-5 RFC6724-5-SHOULD-1 |
| A sort has the preference of its application. | The source of each destination has the same preference, and rule 9 of sec 6 reads that source. |  |
| Rule8 use longest matching prefix. | sec 10.1, fifth: "Destination: 2001:db8:1::1 / Candidate Source Addresses: 2001:db8:1::2 or 2001:db8:3::2 / Result: 2001:db8:1:::2 (longest matching prefix)". The printed result carries a third colon; the candidate it names is 2001:db8:1::2. | RFC6724-5-MUST-1 |
| Rule1 decides the same pair either way round. |  |  |
| Rule2 decides the same pair either way round. |  |  |
| Rule3 decides the same pair either way round. |  |  |
| Rule4 decides the same pair either way round. |  |  |
| Rule4 both decides the same pair either way round. |  |  |
| Rule4 abstains on the pairs sec5 does not name. | Rule 4 names two pairs and no others: both-against-not-both, and just-home-against-just-care-of. A home address against a plain one is neither of those, so the rule abstains and rule 8 decides. The plain address is the near one here, so a rule 4 that reached further than sec 5 lets it would show up as the wrong winner and not merely a different rule number. |  |
| Rule5 decides the same pair either way round. |  |  |
| Rule5 5 decides the same pair either way round. |  |  |
| Rule6 decides the same pair either way round. |  |  |
| Rule7 decides the same pair either way round. |  |  |
| Rule8 decides the same pair either way round. |  |  |
| A tie keeps the candidate that was added first. | sec 5: "If the eight rules fail to choose a single address, the tiebreaker is implementation-specific." Here the incumbent keeps its place, so the answer repeats. |  |
| Sec10 2 first prefer matching scope. | sec 10.2, first: "Candidate Source Addresses: 2001:db8:1::2 or fe80::1 or 169.254.13.78 / Destination Address List: 2001:db8:1::1 or 198.51.100.121 / Result: 2001:db8:1::1 (src 2001:db8:1::2) then 198.51.100.121 (src 169.254.13.78) (prefer matching scope)". |  |
| Sec10 2 second matching scope reverses the list. | sec 10.2, second: "Candidate Source Addresses: fe80::1 or 198.51.100.117 / Destination Address List: 2001:db8:1::1 or 198.51.100.121 / Result: 198.51.100.121 (src 198.51.100.117) then 2001:db8:1::1 (src fe80::1) (prefer matching scope)". Here the sort reverses the given order. |  |
| Sec10 2 third prefer higher precedence. | sec 10.2, third: "Candidate Source Addresses: 2001:db8:1::2 or fe80::1 or 10.1.2.4 / Destination Address List: 2001:db8:1::1 or 10.1.2.3 / Result: 2001:db8:1::1 (src 2001:db8:1::2) then 10.1.2.3 (src 10.1.2.4) (prefer higher precedence)". Both pairs match on scope and on label, so Rule 6 decides on ::/0's 40 against ::ffff:0:0/96's 35. |  |
| Sec10 2 fourth prefer smaller scope. | sec 10.2, fourth: "Candidate Source Addresses: 2001:db8:1::2 or fe80::2 / Destination Address List: 2001:db8:1::1 or fe80::1 / Result: fe80::1 (src fe80::2) then 2001:db8:1::1 (src 2001:db8:1::2) (prefer smaller scope)". |  |
| Sec10 2 fifth prefer home address. | sec 10.2, fifth: "Candidate Source Addresses: 2001:db8:1::2 (care-of address) or 2001:db8:3::1 (home address) or fe80::2 (care-of address) / Destination Address List: 2001:db8:1::1 or fe80::1 / Result: 2001:db8:1::1 (src 2001:db8:3::1) then fe80::1 (src fe80::2) (prefer home address)". |  |
| Dest rule1 avoid unusable destinations. | Rule 1: "If DB is known to be unreachable or if Source(DB) is undefined, then prefer DA." |  |
| Dest rule1 ties and rule2 breaks it. | sec 6: "The pair-wise comparison of destination addresses consists of ten rules, which MUST be applied in order. If a rule determines a result, then the remaining rules are not relevant and MUST be ignored. Subsequent rules act as tiebreakers for earlier rules." Rule 1 ties when both destinations are unreachable, and sec 6 makes Rules 2 through 5 and Rule 9 inapplicable only when "there is no source address available for destination D", so a tie is broken by Rule 2 next. | RFC6724-6-MUST-2 RFC6724-6-MUST-3 |
| Dest rule3 avoids a deprecated source. | RFC 4862 is what deprecates one, and calls it "An address assigned to an interface whose use is discouraged, but not forbidden". |  |
| Dest rule5 prefers a matching label. | Rule 5: "Prefer matching label. If Label(Source(DA)) = Label(DA) and Label(Source(DB)) &lt;> Label(DB), then prefer DA." sec 2.1's table is what assigns a label to each. |  |
| Sec4 a site local destination only takes a source from its own site. | RFC 4007 sec 6 numbers the zones, so a source in a different site zone is not a candidate at all. | RFC6724-4-MUST-3 |
| Dest rule7 prefer native transport. | Rule 7: "If DA is reached via an encapsulating transition mechanism (e.g., IPv6 in IPv4) and DB is not, then prefer DB." |  |
| Dest rule9 use longest matching prefix. | Rule 9: "If CommonPrefixLen(Source(DA), DA) > CommonPrefixLen(Source(DB), DB), then prefer DA", applied only "When DA and DB belong to the same address family". |  |
| Dest rule1 sorts the same pair either way round. |  |  |
| Dest rule3 sorts the same pair either way round. | sec 4 confines a link-local destination's candidates to its own link, so each destination below has exactly one source and sec 5 cannot settle the pair before sec 6 sees it. That is what lets rule 3 and rule 4 be read on the destination side at all: both are about Source(D), not about D. |  |
| Dest rule4 prefers the destination whose source is home. | Rule 4: "Prefer home addresses. If Source(DA) is simultaneously a home address and care-of address and Source(DB) is not, then prefer DA. ... If Source(DA) is just a home address and Source(DB) is just a care-of address, then prefer DA." The same two pairs sec 5 rule 4 names, read off the sources the destinations resolved to. |  |
| Dest rule4 prefers the destination whose source is both. | The other pair rule 4 names, on the same side: an address that is both beats one that is only one of the two. |  |
| Dest rule7 sorts the same pair either way round. |  |  |
| Dest rule9 sorts the same pair either way round. |  |  |
| Dest rule2 sorts the same pair either way round. | Rule 10: "If DA preceded DB in the original list, prefer DA." Two identical destinations tie every earlier rule, so the given order survives. Rule 2: "If Scope(DA) = Scope(Source(DA)) and Scope(DB) &lt;> Scope(Source(DB)), then prefer DA." One destination matches the scope of the source it resolved to and the other does not, and which of them arrives first decides nothing. |  |
| Dest rule5 sorts the same pair either way round. | Rule 5: "Prefer matching label", either way round. Two policy rows on one precedence, so Rule 6 cannot decide the pair and Rule 5 is what is left. |  |
| Dest rule6 sorts the same pair either way round. | Rule 6: "If Precedence(DA) > Precedence(DB), then prefer DA", either way round. Two policy rows on one label, so Rule 5 cannot decide the pair. |  |
| Dest rule8 sorts the same pair either way round. | Rule 8: "If Scope(DA) &lt; Scope(DB), then prefer DA", either way round. Both destinations resolve to the same source, so the rules that read Source(D) tie and the smaller scope is what is left. |  |
| Rule4 decides nothing between two alike sources. | RFC 6724 sec 5 rule 4 and sec 6 rule 4 both compare a home address against a care-of address, and both say nothing about a pair that is alike: two addresses that are each simultaneously a home address and a care-of address are equal under the rule, and so are two that are neither. What decides them is a later rule, which is what "If a rule determines a result, then the remaining rules are not relevant" leaves for the cases the rule does not determine. | RFC6724-6-MUST-3 |
| Dest rule4 decides nothing between two alike sources. | The sec 6 twin of the sec 5 case above: two destinations whose sources are alike under rule 4 decide nothing there, and a later rule settles them. Both sources are simultaneously a home address and a care-of address, which is the mobile node "at home" for that address. |  |
| Dest rule4 prefers home over care of and not over neither. | The other arm of sec 6 rule 4's sentence: a home address is preferred over a care-of address, and over a source that is neither it is not. Both pairs are read, so the rule's two tests each have a case that fails if it is removed. |  |
| Dest rule1 avoids a destination with no source at all. | sec 6 rule 1: "If DB is known to be unreachable or if Source(DB) is undefined, then prefer DA." The second half is a destination with no candidate on its link at all, which sec 4 leaves without a source, and it is a different thing from one flagged unreachable. |  |
| Every entry that takes an address refuses a null one. | Every entry takes the address it works on as a pointer, and a caller can have none to give: an option read out of a message that stopped short, a socket call with no address behind it. RFC 6724 keys every table and every rule on an address, so an entry given none has nothing to work on and refuses rather than reading the sixteen octets that are not there. |  |
| A mapped ipv4 link local address has link local scope. | RFC 6724 sec 3.1: "IPv4 addresses MUST be represented as IPv4-mapped addresses", and sec 2.1's table gives ::ffff:0:0/96 a scope of its own reading: RFC 3927's 169.254/16 is link-local and 127/8 is the loopback, so the mapped form of each carries the scope its IPv4 form has. | RFC6724-3.2-MUST-1 |
| The common prefix of an address with itself is the whole prefix. | sec 2.2: "the length of the longest prefix (looking at the most significant, or leftmost, bits) that the two addresses have in common, up to the length of S's prefix (i.e., the portion of the address not including the interface ID)". Two addresses that are the same have every bit in common, and the length reported is still the cap, because the interface ID is not part of it. |  |
| The common prefix of two mapped addresses goes past the cap. | RFC 6724 erratum 6971: the common prefix of two addresses in ::ffff:0:0/96 can go to 128 bits. One mapped address of the two is not enough, on either side. |  |
| Rule1 reads the zone of a non global address. | RFC 4007 sec 6 makes a non-global address the same address only in the same zone, and reserves index zero to "use the default zone", which matches whatever zone the other names. A link-local candidate equal to the destination is the same address; the same octets in another zone are not. |  |
| A site local destination takes a candidate of its own site. | RFC 4007 sec 5 leaves a site zone to be "defined and configured by network administrators", so the index the caller supplies is what says which site, and index zero is the default the same section reserves - which admits either side. | RFC6724-4-MUST-3 |
| The default zone index matches whatever zone the other names. | RFC 4007 sec 6 reserves zone index zero to "use the default zone", so an address left at it names whatever zone the other side names. Both halves of the pair are read for it: a candidate at the default index is the destination's address whatever zone the destination is in, and a destination at the default index is matched by a candidate in any zone. |  |
| A site local destination admits a candidate at the default zone. | The same reserved index on sec 4's site test: a site-local destination admits a candidate whose zone is the default one, and a candidate admits a destination left at it. |  |
| Two destinations with no source fall through to the original order. | sec 6 rule 1 reads "Source(DB) is undefined" of each destination on its own, so a pair that both have none is a tie there, and rules 2 through 5 and rule 9 - which all read Source(D) - are the ones sec 6 makes inapplicable. Both destinations below are link-local on an interface no candidate is on, which sec 4 leaves without a source, and everything above rule 10 ties: the same precedence under sec 2.1's ::/0 row, neither encapsulated, the same scope. Rule 10 is what is left: "If DA preceded DB in the original list, prefer DA." |  |
| Rule9 does not compare a v4 destination against a v6 one. | sec 6 rule 9 applies "When DA and DB belong to the same address family (both are IPv6 or both are IPv4)", so a pair that is one of each is not compared on their common prefixes at all, and rule 10 leaves them where they were. |  |
| The entries refuse what no retry fixes. | The tables are the borrow's, and they are finite. sec 2.1 keys a row on a prefix of an IPv6 address, so a length past IDEMIP_IP6_ADDR_BITS names more bits than there are; a destination list with no room takes nothing more, and only clear empties it. |  |
| Rule10 is read from both sides of a pair. | sec 6 rule 10, "If DA preceded DB in the original list, prefer DA", read from both sides. A pair that ties everywhere above it is decided by the places they came in at, and the sort compares the entry it is looking at against the best it has found so far - which, once something has moved, is not always the later of the two. Three destinations: the third beats both of the others on rule 1, which moves it to the front, and the two that are left tie all the way down to rule 10. |  |
| Dest rule4 reads its pair from both sides. | sec 6 rule 4's second sentence is written twice over - "If Source(DA) is just a home address and Source(DB) is just a care-of address, then prefer DA. Similarly, if Source(DA) is just a care-of address and Source(DB) is just a home address, then prefer DB" - and the pair is read from whichever side the sort reaches first. A source that is neither is not a care-of address, so the rule says nothing about it either way round. |  |
| Dest rule10 leaves the order unchanged. |  |  |
| A destination with no source sorts last. | A destination with no source is still in the list, at the back, and reports no source. |  |
| Dest at refuses before a sort and past the end. | A list no sort has run over, and a place past its end, are both ERR and never BUSY: neither becomes readable on a later tick without a call the caller makes. |  |
| Adding after a sort invalidates it. | Adding to either list after a sort clears the sorted mark, so a stale order is never read back. |  |
| Rfc10076 a ula source makes its 48 known local. | Rule 5: "ULA interface addresses from within fd00::/8 ... MUST be added to the list with an assumed prefix length of /48." A candidate source is an address of this node, so its /48 is known-local with no call. A row that the caller set for a longer prefix still wins, since the table is a longest match. | RFC10076-3.3-MUST-5 RFC10076-3.3-MUST-6 |
| Rfc10076 a snac or fc00 source makes no known local. | Rule 5 has no entry for an address that only a SNAC router gave. "The identification and insertion of known-local prefixes under fc00::/8 is currently not defined", so an address there makes none. |  |
| Rfc10076 routes and prefixes of an advertisement. | Rule 3: "RIOs within fd00::/8 that are of length /40 or longer MUST be added to the known-local ULA list. RIOs for shorter prefixes MUST NOT be used". Rule 4 gives a PIO the length /48. Rule 1 ignores a SNAC router. | RFC10076-3.3-MUST-2 RFC10076-3.3-MUST-3 RFC10076-3.3-MUST-4 RFC10076-3.3-MUST-8 RFC10076-3.3-MUST-11 |
| A row of an advertisement overrides no row of the administrator. | The administrator has a row for the prefix that an advertisement then gives, with other values. | RFC6724-2.1-MUST-1 |
| Rfc10076 a learned prefix goes with the candidates. | A learned prefix is one of the set of candidates. The other prefixes and the rows of the administrator stay. | RFC10076-3.3-MUST-9 |
| Rfc10076 a prefix that the list covers takes no row. | Rule 4 adds a PIO only when it is "not already in the node's known-local ULA list", and a repeat takes no row. | RFC10076-3.3-MUST-5 |
| Rfc10076 a prefix after a longer route still makes a 48. | A route of /56 does not cover its /48, so a PIO that comes after it adds the /48. The order of the options in an advertisement must not change the answer. |  |
| Rfc10076 the administrator can turn the known locals off. |  | RFC6724-2.1-SHOULD-3 RFC10076-3.3-MUST-10 RFC10076-3.3-SHOULD-1 |
| Rfc10076 the entry refuses what no retry mends. | What no retry mends is ERR: no prefix, a length past an address, a table before clear, and a table with no row left. |  |
| Rfc10076 sec5 3 known local ula over gua. | RFC 10076 sec 5.3, its example: host A has ULA1::1 and GUA1:1::1, and routes make ULA1::/48 and ULA2::/48 known-local. Host B has ULA2::1 and GUA1:2::1, and "ULA1::1 - ULA2::1 wins because of matching labels (both 14) and higher precedence than GUA (45 vs. 40)". Host C has ULA3::1, which is not known-local, and GUA2:1::1, and "host A would use the GUA address pair". |  |
| Rfc10076 sec5 4 and 5 5 ula against ipv4. |  |  |
| No entry ever reports busy. | Nothing here defers, so no entry ever reports BUSY on a well-formed call. |  |
| A dest clear drops the destinations alone. | The next list of destinations starts empty, and the policy table and the candidates stay. |  |
| A source clear drops the candidates alone. | RFC 6724 sec 4 has one candidate set for each destination. The next set starts empty, and the policy table of sec 2.1 and the destinations stay. |  |

## `test_ipv4`

| Behavior | More | Rule |
| --- | --- | --- |
| Rfc791 figure4 offsets. | Figure 4's rows are four octets each: Version/IHL, Type of Service, Total Length in the first; Identification, Flags/Fragment Offset in the second; Time to Live, Protocol, Header Checksum in the third; then the two addresses; then the options. |  |
| Each accessor reads only its own field. | Each accessor reads its own octets and no others: one field is set in an otherwise zero header and every other accessor must still read zero. |  |
| Version and ihl share the first octet. | Version 4 in the high nibble and IHL in the low one, so 0x45 is the option-free header and 0x48 is Figure 9's eight-word one. |  |
| Ihl bounds are five through fifteen. |  |  |
| Ihl word count scales by a shift of two. | RFC 791 sec 3.1: the header is measured "in 32 bit words", so the byte count is the word count shifted up by two, and the shift is exactly the multiply. |  |
| Flag bit positions. | "Bit 0: reserved, must be zero. Bit 1: (DF)... Bit 2: (MF)..." Bit 0 is the most significant of the 16-bit field, so the three land on 0x8000, 0x4000 and 0x2000 and the offset keeps 13 bits. | RFC791-3.1-MUST-2 |
| Each flag predicate reads its own bit. | Each flag predicate reads its own bit: one bit set at a time, and the offset stays zero. |  |
| Fragment offset is units of eight octets. | RFC 791 sec 3.1: the offset "is measured in units of 8 octets (64 bits)". |  |
| Unfragmented has all zero fragmentation information. | RFC 791 sec 3.2: "an unfragmented datagram has all zero fragmentation information (MF = 0, fragment offset = 0)", so either one nonzero makes a fragment and DF alone does not. |  |
| Rfc791 figure5 minimal datagram. | "the internet header consists of five 32 bit words, and the total length of the datagram is 21 octets. This datagram is a complete datagram (not a fragment)." The checksum, by RFC 791 sec 3.1's algorithm over the ten words with the field zero: 4500 + 0015 + 006f + 0000 + 7b01 + 0000 + 0a00 + 0001 + 0a00 + 0002 = d488, ~d488 = 2b77 |  |
| Rfc791 figure6 moderate datagram. | Figure 6: 452 data octets in a datagram of total length 472. |  |
| Rfc791 figure7 first fragment. | Figure 7: "the first fragment that results from splitting the datagram after 256 data octets." Flg=1 is the 3-bit flags field carrying MF alone, TL 276, FO 0, Time 119. The checksum, by RFC 791 sec 3.1's algorithm with the field zero: 4500 + 0114 + 006f + 2000 + 7706 + 0000 + 0a00 + 0001 + 0a00 + 0002 = f18c, ~f18c = 0e73 |  |
| Rfc791 figure8 second fragment. | Figure 8: the second fragment. Flg=0, "Fragment Offset = 32", TL 216. The offset counts eight- octet units, so 32 units is byte 256, exactly where the first fragment's data ended. |  |
| Rfc791 appendix a fragments cover the original. | The two fragments account for Figure 6's data exactly: 256 + 196 = 452, and the second starts where the first ended. |  |
| Rfc791 example fragmentation procedure. | RFC 791 sec 3.2's example fragmentation procedure, for Figure 6 split at MTU 280: NFB &lt;- (MTU-IHL*4)/8; TL &lt;- (IHL*4)+(NFB*8); FO &lt;- OFO + NFB; TL &lt;- OTL - NFB*8 - 0 The divide by 8 and the multiply by 8 are exactly the shift by three. | RFC791-3.2-MUST-9 |
| Rfc791 figure9 options datagram. | "Ver= 4 \|IHL= 8 ... Total Length = 576", then twelve option octets: a 3-octet option, a 4-octet option, No Operation (Opt. Code = 1), a 3-octet option, End of Option list (Opt. Code = 0). The figure leaves the other two codes unspecified; the suite writes Record Route (class 0 number 7) and Internet Timestamp (class 2 number 4) from RFC 791 sec 3.1's option table. |  |
| Five word header has no options. | An option-free header has no option area at all. |  |
| The router alert is found wherever the option list holds it. | RFC 2113 sec 2.1 prints the Router Alert as type 10010100, 148, with "Length: 4" and "A two octet code". A host finds it among the other options. An option whose length runs past the area, or is under the two octets of its own type and length, ends the walk with no answer. |  |
| No router alert is read out of a list that does not hold one. |  |  |
| Recksum computes with the field zero. | "The checksum field is the 16 bit one's complement of the one's complement sum of all 16 bit words in the header. For purposes of computing the checksum, the value of the checksum field is zero." Zeroing the field and summing must reproduce what recksum stored. |  |
| A built header checks out over itself. | RFC 1071 sec 1: summing a span that carries its own checksum gives all ones, so the complement is zero. RFC 1122 sec 3.2.1.2 is what makes a receiver run it on every datagram. |  |
| Verify rejects every single bit flip. | Every single-bit flip in the twenty header octets must be caught. | RFC1122-3.2.1.2-MUST-1 RFC1812-5.2.2-MUST-1 RFC1812-5.2.2-MUST-3 |
| Recksum after a field edit. | A recomputed checksum tracks an edited field, which is what RFC 791 sec 3.2 lists among "the fields which may be affected by fragmentation". |  |
| Verify rejects a version other than four. |  | RFC1122-3.2.1.1-MUST-1 |
| Verify rejects an ihl below five. | A shorter one is refused even with a checksum that holds over the twenty octets present. |  |
| Verify rejects a buffer shorter than the fixed header. | Fewer than twenty readable octets is not a header at all. |  |
| Verify rejects a header longer than the buffer. | An IHL that claims more octets than the caller holds is refused. |  |
| Verify rejects total length below the header. | RFC 791 sec 3.1 counts Total Length "including internet header and data", so a value below the header is not interpretable. |  |
| Verify rejects total length past the buffer. | A Total Length past what the caller holds cannot be read. |  |
| Verify accepts a buffer longer than total length. | RFC 894: a short frame is padded and the padding "is not included in the total length field of the IP header", so more readable octets than Total Length is a good datagram. |  |
| Reserved flag is readable and does not fail verify. | RFC 791 sec 3.1 requires a sender to zero Flags bit 0. Neither RFC 791 nor RFC 1122 sec 3.2.1 makes a receiver discard a datagram carrying it set, and RFC 791 sec 3.2 says an implementation "must be conservative in its sending behavior, and liberal in its receiving behavior", so verify reads it and passes. | RFC791-3.2-MUST-3 RFC791-3.2-MUST-5 |
| Build is a function of its fields alone. | The same fields give the same octets, in any buffer and however often. |  |
| Build round trips every field. | Every field the build takes lands where Figure 4 puts it, read back through the accessors. |  |
| Length constants. | "This field allows the length of a datagram to be up to 65,535 octets." "The maximal internet header is 60 octets, and a typical internet header is 20 octets." |  |
| Minimum forwardable datagram is sixty eight octets. |  | RFC791-3.2-MUST-10 |
| Five hundred seventy six is the required reassembly size. | RFC 791 sec 3.1: "All hosts must be prepared to accept datagrams of up to 576 octets (whether they arrive whole or in fragments)", which is Figure 9's Total Length and common.h's EMTU_R. | RFC791-3.1-MUST-1 |
| Mask ones counts every prefix length. | RFC 1812 sec 5.2.4.3 reads a mask as "the most significant route.length bits", so counting its ones has to answer route.length at every length such a mask can have. |  |
| Mask ones counts a mask with holes. | The count is a population count, so it answers for a mask with holes too - it is idemip_ip4_addr_mask_contiguous that says whether the mask is one RFC 1812 can use. |  |
| Every leading run of ones is contiguous. | RFC 1122 sec 3.2.1.3: the "-1" notation "is not intended to imply that the 1-bits in an address mask need be contiguous", so a holed mask is a thing that exists and has to be recognised. Every mask whose ones are its leading bits passes, including the two ends. |  |
| A mask with a hole is not contiguous. |  |  |
| A contiguous mask is rebuilt from its own count. | The two answer about the same mask, so a mask the second rejects still has a count and a mask it accepts counts to a length that reconstructs it. That round trip is what ip4_route relies on when it stores route.length beside the mask rather than recomputing it. |  |
| A header length below the minimum is not a header. | RFC 791 sec 3.1: "the minimum value for a correct header is 5", so an Internet Header Length below that names a header shorter than the fixed fields it is made of, and one at the top of its four bits is the longest header the field can name. |  |

## `test_ipv6`

| Behavior | More | Rule |
| --- | --- | --- |
| Version traffic class and flow label split the first word. | The first word holds three fields at three widths, and each accessor takes only its own bits. |  |
| The fixed fields sit where the section 3 figure puts them. | The remaining sec 3 fields, at the offsets the figure fixes. |  |
| Payload length excludes the fixed header. | sec 3: "Length of the IPv6 payload, i.e., the rest of the packet following this IPv6 header". The twenty octets here are the TCP header alone, the forty of the fixed header uncounted. |  |
| Every field reads the same at an odd offset. | A header lands 14 bytes into an Ethernet frame and at odd offsets inside a tunnel, so no accessor may read through a wider type. The same octets read the same at 0, 1 and 14. |  |
| Build writes the section 3 figure. |  |  |
| Build forces version six. | Version is the standard's, not the caller's: sec 3 fixes it at 6. |  |
| Build masks each packed field to its width. | A Flow Label wider than twenty bits and a Traffic Class wider than eight cannot reach the version nibble: each is masked to the width sec 3 gives it. |  |
| Build round trips through the accessors. |  |  |
| The field writers touch only their own field. | sec 4.5 step (1): a fragment packet carries the original per-fragment headers with the Payload Length rewritten and the last Next Header changed to 44. Both are single-field writes. |  |
| Next header values match the defining sections. | Each value is the one the section that defines the header states. |  |
| Only the four headers this document specifies are extensions. | sec 4 names six extension headers and specifies four. The four are stepped; Authentication (51) and Encapsulating Security Payload (50) are sized by RFC 4302 and RFC 4303, not by sec 4's 8-octet rule, so they end the walk instead. |  |
| Hdr ext len of zero is eight octets. | "in 8-octet units, not including the first 8 octets", so a field of zero is a header of eight. |  |
| Hdr ext len counts units past the first eight. | Each further unit is eight more octets, the first eight still implied. |  |
| Pad1 is one octet with no length. | "the format of the Pad1 option is a special case -- it does not have length and value fields." | RFC8200-4.2-MUST-6 |
| Padn occupies its length plus two. | "For N octets of padding, the Opt Data Len field contains the value N-2", so the option occupies its two header octets plus that many. |  |
| The three high option type bits decode as section 4 2 states. | The highest-order 2 bits carry the four answers sec 4.2 tabulates, and the third-highest is the change-en-route bit. Together they are the three high bits of the Option Type. |  |
| Fragment offset is the field scaled by eight. | The offset is a 13-bit field "in 8-octet units" sitting three bits up, so masking off Res and M leaves the byte position already multiplied by eight. |  |
| Fragment more flag is the low bit. | "M flag 1 = more fragments; 0 = last fragment", the low bit of the field. |  |
| Fragment reserved bits reach neither the offset nor the flag. | "Res 2-bit reserved field ... ignored on reception", so neither reserved bit may leak into the offset or into the M flag. |  |
| Fragment identification is thirty two bits. | "Identification 32 bits", at offset 4, read a byte at a time. |  |
| Fragment build writes the first fragment. | sec 4.5 (2): the first fragment's offset is zero with M set. Reserved is "Initialized to zero for transmission", so build writes it as zero whatever was there before. |  |
| Fragment build writes the last fragment. | sec 4.5 (2) for the rightmost fragment: M clear, offset in 8-octet units, and the Res bits stay zero because the mask clears them. |  |
| Fragment offset field reaches 65528. | The field is thirteen bits of 8-octet units, so the largest byte offset it carries is 8191 * 8. |  |
| Routing type and segments left sit at two and three. | Routing Type at 2 and Segments Left at 3, the two octets that decide how an unrecognized variant is answered. |  |
| Walk with no extension header lands on the upper layer. | The first illustration: IPv6 header, Next Header = TCP. No extension header, so the upper-layer header begins at 40. |  |
| Walk steps over a routing header. | The second illustration: IPv6 header (Next Header = Routing), Routing header (Next Header = TCP), TCP. One 8-octet step. |  |
| Walk steps over routing then fragment. | The third illustration: IPv6 header (Routing), Routing header (Fragment), Fragment header (TCP), fragment of TCP header + data. Two steps, and the Fragment header is located for reassembly. | RFC8200-4-MUST-3 RFC8200-4-MUST-4 |
| Walk sizes a fragment header at eight not by the second octet. | sec 4.5 puts Reserved where every other extension header puts Hdr Ext Len, so the walk must size a Fragment header at eight from the standard. A Reserved of ff read as a length would claim 2048. |  |
| Walk stops at a fragment header carrying a non zero offset. | sec 4.5 lays a fragment packet out as "(1) The Per-Fragment headers ... (2) A Fragment header ... (3) The fragment itself", and puts "(3) Extension headers, if any, and the Upper-Layer header. These headers must be in the first fragment." Past a non-zero Fragment Offset the bytes are data, so the walk ends at the Fragment header rather than reading them as headers. | RFC8200-4.2-MUST-3 RFC8200-4.5-MUST-5 |
| Rfc8200 the walk reports the first of two fragment headers. | RFC 8200 sec 4: the headers are "processed strictly in the order they appear", so with two Fragment headers it is the first one that the node processes first. |  |
| Walk records a routing header with segments left. | sec 4.4: "If Segments Left is non-zero, the node must discard the packet and send an ICMP Parameter Problem, Code 0, message to the packet's Source Address, pointing to the unrecognized Routing Type." Segments Left zero is the case the same section ignores, so the walk records only the first Routing header above zero. | RFC8200-4.4-MUST-1 RFC8200-4.4-MUST-2 |
| Walk refuses an option whose action bits are not skip. | sec 4.2, the highest-order two bits of an Option Type: "00 - skip over this option", "01 - discard the packet", "10 - discard the packet and, regardless of whether or not the packet's Destination Address was a multicast address, send an ICMP Parameter Problem, Code 2, message to the packet's Source Address, pointing to the unrecognized Option Type", "11 - ... only if the packet's Destination Address was not a multicast address". | RFC8200-4.2-MUST-1 RFC8200-4.2-MUST-2 RFC8200-4.2-MUST-3 |
| Walk steps over hop by hop options when it is first. | sec 4.3: Hop-by-Hop Options is "identified by a Next Header value of 0 in the IPv6 header", and sec 4.1 restricts it to appear "immediately after an IPv6 header only". First is legal. | RFC8200-4-MUST-1 RFC8200-4.1-MUST-2 |
| Walk reports a router alert in hop by hop options. | RFC 2711 sec 2.1: the Router Alert has "the value 5 in the remaining five bits" and "length = 2", and it sits in a Hop-by-Hop Options header. "The first three bits of the first byte are zero", so a node that does not read it skips it. RFC 9777 sec 6.2 asks whether a Query carried one, so the walk reports it. An option of type 5 with another length is not this option, and one in a Destination Options header is not where sec 2.1 puts it. | RFC2711-2.2-MUST-2 RFC2711-2.2-MUST-3 |
| Walk refuses hop by hop options below the ipv6 header. | sec 4: "The same action should be taken if a node encounters a Next Header value of zero in any header other than an IPv6 header." The walk stops at the offending header rather than stepping it. |  |
| Walk stops at no next header. | sec 4.7: "The value 59 ... indicates that there is nothing following that header." It is not an extension header, so the walk completes and reports it. |  |
| Walk steps the recommended order. | A chain of the four in the sec 4.1 recommended order, each one unit long. | RFC8504-5.2-MUST-2 |
| Walk refuses a chain truncated inside a header. | A span too short to hold the two octets an extension header begins with cannot be stepped. |  |
| Walk refuses a header longer than the span. | A Hdr Ext Len claiming more octets than the span holds is refused rather than walked past the end. |  |
| Walk refuses a span shorter than the fixed header. | Fewer than the forty octets of sec 3 is not a header at all. |  |
| Walk does not write the packet. | The walk reads and never writes, so the packet is unchanged afterwards. |  |
| Upper layer length subtracts the extension headers. | "the length used in the pseudo-header is the Payload Length from the IPv6 header, minus the length of any extension headers present between the IPv6 header and the upper-layer header." |  |
| Upper layer length is the payload length with no extensions. | With no extension header the two are the same number. |  |
| Upper layer length floors at zero. | A Payload Length shorter than the headers already stepped is a sender's claim, not a fact, so the subtraction floors at zero instead of wrapping. |  |
| The pseudo header next header is the upper layer not the packets. | "The Next Header value in the pseudo-header identifies the upper-layer protocol ... It will differ from the Next Header value in the IPv6 header if there are extension headers between". |  |
| Pseudo header sum matches the section 8 1 figure. | The figure is 16 octets of source, 16 of destination, a 32-bit Upper-Layer Packet Length, 24 zero bits and the Next Header. Summed as those forty bytes, it must equal what the accumulator reaches. | RFC8200-8.1-MUST-1 |
| Pseudo header sums both halves of the length. | The 32-bit length spans two 16-bit words, so a length above 65535 has to contribute its high half. |  |
| An option area that ends inside an option is malformed. | RFC 8200 sec 4.2: every option but Pad1 is "Option Type, Opt Data Len, Option Data", so an option area that ends before the length octet has no length to read, and one whose length runs past the area is not inside it. Both are a header this walk could not step, which it reports without naming an Option Type - the caller tells the two apart by whether the pointer moved. |  |
| The first refused option is the one the walk keeps. | RFC 8200 sec 4.2: an option the node does not recognize with action bits above 00 stops the packet, and the Parameter Problem it answers with points at "the unrecognized Option Type". Only the first such option is pointed at: a packet carrying two headers of options is stopped by the first one, and the second is not walked for another. | RFC8200-4.2-MUST-3 |

## `test_sixrd`

| Behavior | More | Rule |
| --- | --- | --- |
| The example of the rfc. | The table of sec 7.1.1 has both prefixes. | RFC5969-7-MUST-1 |
| The bits of the address are behind each prefix. | Each length of a prefix and of a mask gives the bits in their place, one at a time, with noise past the prefix. |  |
| The end of the tunnel for a destination. | A packet inside the domain goes to the router of its site, and each other one to the relay. A router in the hub and spoke mode has the relay for both. | RFC7084-4.4.1-MUST-4 |
| The two source addresses of a packet agree. |  | RFC5969-9.2-MUST-2 RFC5969-9.2-MUST-3 |
| A packet for another site does not go on. |  | RFC5969-9.2-MUST-4 |
| A source address that is never valid. | The section has four kinds, and the unspecified address is in none of them. | RFC4213-3.6-MUST-7 RFC4213-3.6-SHOULD-5 |
| The bounds of a domain. |  | RFC5969-7.1.1-MUST-1 |
| The option of dhcpv4. |  | RFC5969-7.1.1-MUST-2 RFC5969-7.1.1-MUST-5 |
