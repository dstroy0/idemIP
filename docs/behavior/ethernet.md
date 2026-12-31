# What `ethernet` does

The cases of `test/` make this page, and `tools/dev_env/behavior.py --write` writes it.

## `test_ethernet`

| Behavior | More | Rule |
| --- | --- | --- |
| Rfc894 ipv4 type code is 0800. | RFC 894 "Frame Format": "The type field of the Ethernet frame must contain the value hexadecimal 0800." |  |
| Rfc1042 assigned type codes in decimal. | RFC 1042 "Frame Format and MAC Level Issues": "the remaining 16 bits are the EtherType from Assigned Numbers [7] (IP = 2048, ARP = 2054)". RFC 826 itself names the value only symbolically, as ether_type$ADDRESS_RESOLUTION, so this is where the number comes from. |  |
| Rfc2464 ipv6 type code bit figure. | RFC 2464 sec 3 prints the type code as a bit figure: 1 0 0 0 0 1 1 0 1 1 0 1 1 1 0 1. Assembled most significant bit first, that is the 86DD the same section states in hex. |  |
| Header is two addresses then a type code. | RFC 2464 sec 3: "The Ethernet header contains the Destination and Source Ethernet addresses and the Ethernet type code", two 48-bit addresses then one 16-bit code, 14 octets in all. |  |
| Addresses are read in place. | An accessor hands back a pointer into the frame, so a field is read where it lies and nothing is copied out of the DMA buffer. |  |
| Type code reads the same at any frame address. | The engine puts a frame wherever its descriptor points, so the type code is assembled from its two octets and reads the same at every address, aligned or not. |  |
| Build writes exactly the header. | The header of IP is right behind this one. | RFC1042-0-MUST-5 |
| Build then parse round trips. |  |  |
| Broadcast address is all ones. | RFC 894 "Address Mappings", Broadcast Address: "the broadcast Ethernet address (of all binary ones, FF-FF-FF-FF-FF-FF hex)". |  |
| A broadcast destination is recognized in a frame. |  |  |
| Min payload is 46 octets. |  |  |
| Max payload is 1500 octets. |  |  |
| Pad zeroes the shortfall. |  |  |
| A full length payload is not padded. | A data field already at or past 46 octets needs no pad, so nothing is written. |  |
| Payload follows the header. | RFC 894: "The data field contains the IP header followed immediately by the IP data", so the datagram starts at the fifteenth octet of the frame. |  |
| The snap header is read octet by octet. | RFC 1042 puts an EtherType behind eight octets: "the assigned global SAP value for SNAP" in both SAP fields, the "Unnumbered Information format, control code 3", and a zero Organization Code. A header differing in any one of those six octets is not that header, so each is read. |  |

## `test_ethip6`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the instance, and the operand block is in it, so two derivations share no byte. |  |
| A call is a function of its borrow alone. | An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change what this one reports. |  |
| Repeating a call repeats its answer. | Repeating a call on the same bytes repeats its answer. |  |
| An uncleared borrow refuses work. | Zeroed, never cleared: every entry must refuse rather than answer out of bytes no one gave it. |  |
| Clear reports ok and opens the borrow. |  |  |
| No entry ever reports busy. | Nothing here waits on hardware or a peer, so a call that cannot finish now cannot finish later. Every refusal is ERR and BUSY never appears. |  |
| The published map covers the private layout. | The published map must be the layout the module actually uses. |  |
| Rfc2464 sec4 printed example. | The one vector RFC 2464 prints: 34-56-78-9A-BC-DE becomes 36-56-78-FF-FE-9A-BC-DE. |  |
| Eui64 sets the fourth and fifth octets to fffe. | "The fourth and fifth octets of the EUI are set to the fixed value FFFE hexadecimal." |  |
| Eui64 carries the oui into the company id. | "The OUI of the Ethernet address (the first three octets) becomes the company_id of the EUI-64", the U/L bit of the first apart. |  |
| Eui64 carries the last three octets. | "The last three octets of the Ethernet address become the last three octets of the EUI-64." |  |
| Eui64 complements the ul bit in both directions. | "complementing the 'Universal/Local' (U/L) bit, which is the next-to-lowest order bit of the first octet". A one becomes a zero as surely as a zero becomes a one. |  |
| Eui64 touches only the ul bit of the first octet. | The complement touches that one bit and no other bit of the first octet. |  |
| Eui64 reports a universally administered address. | "A universally administered IEEE 802 address ... is signified by a 0 in the U/L bit position, while a globally unique IPv6 Interface Identifier is signified by a 1." |  |
| Eui64 refuses a null address. |  |  |
| Eui64 zeroes its answer when refused. | A refused call leaves no stale identifier behind. |  |
| Linklocal prefix is fe80 and fifty four zero bits. | "formed by appending the Interface Identifier ... to the prefix FE80::/64", drawn as 1111111010 then 54 zero bits. |  |
| Linklocal appends the sec4 identifier. | The low 64 bits are exactly what sec 4 derives. |  |
| Linklocal of the sec4 printed example. | Composed from sec 4's printed example and sec 5's rule: FE80::3656:78FF:FE9A:BCDE. |  |
| Linklocal also reports the identifier. | The identifier it appended is reported too, so a caller needs one call rather than two. |  |
| Linklocal refuses a null address. |  |  |
| Linklocal zeroes its answer when refused. |  |  |
| Two borrows derive two link local addresses. | Two interfaces get two link-local addresses, and neither call disturbs the other. |  |
| Multicast map writes 3333 then the last four octets. | "whose first two octets are the value 3333 hexadecimal and whose last four octets are the last four octets of DST", the figure naming those DST[13] through DST[16]. |  |
| Multicast map of the all nodes address. | Composed here, RFC 2464 sec 7 printing no number: FF02::1 maps to 33-33-00-00-00-01. |  |
| Multicast map of a solicited node address. | Composed here: FF02::1:FF9A:BCDE maps to 33-33-FF-9A-BC-DE. |  |
| Multicast map reads only the last four octets. | sec 7 reads the last four octets and nothing else, so two destinations differing only above them map to one Ethernet address. |  |
| Multicast map carries every one of the four octets. | Every one of the 2^32 tails reaches its own Ethernet address, so a change in any of the four octets changes the answer. |  |
| Multicast map refuses a unicast destination. | RFC 2464 sec 7 states the mapping for "an IPv6 packet with a multicast destination address DST". RFC 4291 sec 2.7 identifies one by its leading 11111111, and no retry turns a unicast address into one. |  |
| Multicast map refuses a first octet one short of ff. | One octet below the multicast prefix is still not multicast. |  |
| Multicast map refuses a null destination. |  |  |
| Multicast map accepts every scope. | Every scope and flag combination above the prefix octet is mapped, sec 7 naming none of them. |  |
| Sec2 default mtu is 1500. |  |  |
| Sec3 type code is 86dd. | RFC 2464 sec 3: the Ethernet type code "must contain the value 86DD hexadecimal". |  |
| The field widths are the stated ones. | The field widths sec 4, sec 5 and sec 7 state. |  |

## `test_mii`

| Behavior | More | Rule |
| --- | --- | --- |
| Register addresses match both sources. | L MII_BMCR 0x00, MII_BMSR 0x01, MII_PHYSID1 0x02, MII_PHYSID2 0x03, MII_ADVERTISE 0x04, MII_LPA 0x05, MII_EXPANSION 0x06, MII_MMD_CTRL 0x0d, MII_MMD_DATA 0x0e. B MII_BMCR 0x00, MII_BMSR 0x01, MII_PHYIDR1 0x02, MII_PHYIDR2 0x03, MII_ANAR 0x04, MII_ANLPAR 0x05, MII_ANER 0x06, MII_MMDACR 0x0d, MII_MMDAADR 0x0e. |  |
| Register addresses fit the five bit field. | Every address fits the 5-bit register field, and the whole standard set is below 16. |  |
| Bmcr bits match both sources. | L BMCR_RESET 0x8000, BMCR_LOOPBACK 0x4000, BMCR_SPEED100 0x2000, BMCR_ANENABLE 0x1000, BMCR_PDOWN 0x0800, BMCR_ISOLATE 0x0400, BMCR_ANRESTART 0x0200, BMCR_FULLDPLX 0x0100, BMCR_CTST 0x0080, BMCR_SPEED1000 0x0040. B BMCR_RESET, BMCR_LOOP, BMCR_SPEED0, BMCR_AUTOEN, BMCR_PDOWN, BMCR_ISO, BMCR_STARTNEG, BMCR_FDX, BMCR_CTEST, BMCR_SPEED1, same values. |  |
| Bmcr names no bit the sources call reserved. | The ten named bits are the whole of register 0: bits 5:0 other than bit 6 are named by neither source, L calling them BMCR_RESV 0x003f. |  |
| Bmcr speed select is one field split across two bits. | L BMCR_SPEED10 0x0000, BMCR_SPEED100 0x2000, BMCR_SPEED1000 0x0040; B BMCR_S10, BMCR_S100, BMCR_S1000 and BMCR_SPEED(x) masking bits 13 and 6 together. 1000 Mb/s is the MSB alone, so a word with both speed bits set is not 1000. |  |
| Bmsr bits match both sources. | L BMSR_100BASE4 0x8000, BMSR_100FULL 0x4000, BMSR_100HALF 0x2000, BMSR_10FULL 0x1000, BMSR_10HALF 0x0800, BMSR_100FULL2 0x0400, BMSR_100HALF2 0x0200, BMSR_ESTATEN 0x0100, BMSR_ANEGCOMPLETE 0x0020, BMSR_RFAULT 0x0010, BMSR_ANEGCAPABLE 0x0008, BMSR_LSTATUS 0x0004, BMSR_JCD 0x0002, BMSR_ERCAP 0x0001. B BMSR_100T4 .. BMSR_EXTCAP, same values. |  |
| Bmsr preamble suppression is bit six only. | B BMSR_MFPS 0x0040 is the only source that names bit 6; L folds bits 7 and 6 into BMSR_RESV 0x00c0. Bit 7 stays unnamed here, matching both. |  |
| Bmsr ability bits are the top seven. | B BMSR_MEDIAMASK is the seven ability bits, 15:9. |  |
| Bmsr ability bits are six above the register four bits. | B BMSR_MEDIA_TO_ANAR(x) is ((x) & BMSR_MEDIAMASK) >> 6, so the five base-page abilities sit six bits lower in register 4 than in register 1. Both tables have to agree for this to hold, so this checks one against the other rather than either against itself. |  |
| The two t2 ability bits have no base page bit. | The two 100BASE-T2 bits shifted down by six land in the selector field, so the register 1 to register 4 shift covers the five base-page abilities and nothing else. |  |
| Anar bits match both sources. | L ADVERTISE_NPAGE 0x8000, ADVERTISE_LPACK 0x4000, ADVERTISE_RFAULT 0x2000, ADVERTISE_PAUSE_ASYM 0x0800, ADVERTISE_PAUSE_CAP 0x0400, ADVERTISE_100BASE4 0x0200, ADVERTISE_100FULL 0x0100, ADVERTISE_100HALF 0x0080, ADVERTISE_10FULL 0x0040, ADVERTISE_10HALF 0x0020, ADVERTISE_CSMA 0x0001, ADVERTISE_SLCT 0x001f. B ANAR_NP, ANAR_ACK, ANAR_RF, ANAR_PAUSE_ASYM (2 &lt;&lt; 10), ANAR_FC, ANAR_T4, ANAR_TX_FD, ANAR_TX, ANAR_10_FD, ANAR_10, ANAR_CSMA, same values. |  |
| Anar pause is a two bit field. | B encodes pause as a two-bit field at 11:10: NONE 0, SYM 1 &lt;&lt; 10, ASYM 2 &lt;&lt; 10, TOWARDS 3 &lt;&lt; 10. The two named bits have to reproduce all four codes. |  |
| Tech ability field is bits nine through five. |  |  |
| Anlpar bits match both sources. | L LPA_NPAGE 0x8000, LPA_LPACK 0x4000, LPA_RFAULT 0x2000, LPA_PAUSE_ASYM 0x0800, LPA_PAUSE_CAP 0x0400, LPA_100BASE4 0x0200, LPA_100FULL 0x0100, LPA_100HALF 0x0080, LPA_10FULL 0x0040, LPA_10HALF 0x0020, LPA_SLCT 0x001f. B ANLPAR_NP, ANLPAR_ACK, ANLPAR_RF, ANLPAR_PAUSE_ASYM (2 &lt;&lt; 10), ANLPAR_FC, ANLPAR_T4, ANLPAR_TX_FD, ANLPAR_TX, ANLPAR_10_FD, ANLPAR_10, ANLPAR_CSMA, same values. |  |
| Register five holds register four bit positions. | L LPA_SLCT is documented as "Same as advertise selector", and the header's AND of registers 4 and 5 is only the common ability set while the technology bits line up too. |  |
| Anlpar decode of a fully able partner. | A partner advertising everything a base page can carry: selector 802.3, both pause codes, all five abilities, next page and ack set. 0xFFE1 with bit 12 clear, since neither source names it. |  |
| Anlpar decode of a ten half only partner. | A 10BASE-T half duplex only partner: register 5 is 0x0021. |  |
| Anlpar decode of a silent partner reports nothing. |  |  |
| Selector takes only the low five bits. | The selector is 5 bits, so a set bit 5 belongs to the technology field and never to the selector. |  |
| Common ability is the and of the two words. | R takes the AND of registers 4 and 5: ukphy_subr.c reads `PHY_READ(phy, MII_ANAR) & PHY_READ(phy, MII_ANLPAR)`, and mii_nway_result is documented as taking "value of MII ANAR and'd with ANLPAR". |  |
| Common ability ignores everything outside bits nine through five. | The selector, ack, pause and next page bits are outside bits 9:5, so none of them can be mistaken for a technology both ends offered. |  |
| Resolve picks hundred full first. | R walks 100BASE-TX full duplex first. Both ends offering everything therefore resolves to it. |  |
| Resolve picks t4 over hundred half. | R places 100BASE-T4 next, above 100BASE-TX half duplex, and gives it half duplex. |  |
| Resolve picks hundred half over ten. |  |  |
| Resolve picks ten full over ten half. |  |  |
| Resolve falls to ten half. |  |  |
| Resolve is bounded by the weaker end. | The whole point of the AND: a 100 Mb/s partner and a 10 Mb/s node run at 10. |  |
| Resolve reports no rate when the ends share nothing. | R returns IFM_NONE when the ANLPAR walk falls through every case. |  |
| Resolve reports no rate while negotiation is unfinished. | R checks BMSR_ACOMP before reading the ability words: ukphy_status returns IFM_NONE while `(bmsr & BMSR_ACOMP) == 0`. |  |
| Resolve reports no rate while the link is down. | A down link leaves stale ability words behind, and phy.h documents the rate as NONE while the link is down. |  |
| Resolve reports that the base page is not the whole story. | Register 1 bit 8 is set by every PHY able to run above 100 Mb/s, so it is reported rather than swallowed: the base page carries no bit for those rates and the resolved 100 is a floor. |  |
| Resolve is a function of its three arguments. | resolve reads its three arguments and nothing else, so the same words give the same answer. |  |
| The resolved rates are the phy speed values. | phy.h names the rates IdemIpPhySpeed, and mii.h cannot name that type without including phy.h, which includes mii.h. The rates are therefore plain megabit counts, and this is what pins them to the enum the netif will assign them into. |  |
| The unit has no storage to share. | The header holds no state, so there is no borrow and nothing that two callers could share. |  |

## `test_phy`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the interface, and the operand block is in it, so two links share no byte at all. This is the property the whole storage model rests on. |  |
| A call is a function of its borrow alone. | An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change what this one reports. This is the determinism the design is named for. |  |
| Unbound borrow refuses work. |  |  |
| Bind refuses null driver. |  |  |
| Bind refuses out of range address. | Clause 22 gives the management address 5 bits, so 32 and above is not addressable. |  |
| Bind refuses an incomplete driver. | Every member is called without a null test on the frame path, so an incomplete driver has to be refused at bind. Each member is nulled in turn. |  |
| Bind accepts a complete driver. |  |  |
| Empty ring is busy. | Nothing waiting is BUSY, not OK and not ERR. This is the case a bool return could not express: OK would claim a frame that is not there, ERR would call a healthy empty ring broken. |  |
| Claim invalidates before the frame is readable. | The engine wrote the buffer, so the stale cached copy is discarded before the frame is read. Ordering is the whole claim: invalidate must precede the frame becoming readable. |  |
| Claim and release round trip. |  |  |
| Double claim is refused. | A second claim before a release would hand out a descriptor the engine still owns. |  |
| Release without claim is refused. | A release with nothing claimed would return a descriptor twice. |  |
| Claims on two borrows are independent. | Two borrows claim independently: a's claim does not make b's ring look busy, and releasing a does not release b. |  |
| Commit cleans before handing over. | The engine reads the buffer, so what the build left in cache is written back first. Ordering again: clean must precede commit. |  |
| Tx claim refuses a length no frame can carry. | A length no Ethernet frame can ever carry (RFC 894) is ERR, because retrying it can never succeed. Reported as BUSY the caller would spin forever. |  |
| Tx claim admits a full length frame. | The other side of the same bound. The wire length of that datagram is IDEMIP_ETH_FRAME_MAX, which must be admitted. |  |
| Full ring is busy and the retry succeeds. | A ring with no room is BUSY, because retrying will succeed once a descriptor frees. The service knows which of the two it is; the caller only needs to know whether to come back. |  |
| Commit that could not queue is busy and the retry succeeds. | A driver that could not queue a committed frame is BUSY for the same reason. BUSY is a retry and not a fault, and a retry needs the buffer the claim holds. tx_commit cleared PhyIo::tx whichever way the MAC answered, so the retry the contract asks for arrived with nothing to commit and reported ERR - on a frame already built and already cleaned, and ERR is not a status a caller retries. The claim stands until the MAC takes it. |  |
| Commit without claim is refused. |  |  |
| Mdio refuses an out of range register. | Clause 22 gives the register address 5 bits. |  |
| Mdio write then read. |  |  |
| An unbound link is refused. | A link with no driver behind it has nothing to claim from, nothing to release to and no management interface, so every entry that reaches through the driver refuses the call. |  |
| A frame of no octets and a claim with no address. | A frame of no octets is not a frame: there is nothing to claim a buffer for and nothing to hand to the engine. And a claim that reports a length with no address behind it is no frame either - it is BUSY, the same as no frame at all, since the next claim may bring one. |  |

## `test_vlan`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the instance, and the operand block is in it, so two frames read at once share no byte. |  |
| A call is a function of its borrow alone. | An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change what this one reports. |  |
| An uncleared borrow refuses work. | Zeroed, never cleared: every entry must refuse rather than answer out of bytes no one gave it. |  |
| A refused build writes no octet. | A build on an uncleared borrow wrote nothing into the frame either. |  |
| Clear reports ok and opens the borrow. |  |  |
| No entry ever reports busy. | Nothing here waits on hardware or a peer, so a call that cannot finish now cannot finish later. Every refusal is ERR and BUSY never appears. |  |
| The published map covers the private layout. | The published map must be the layout the module actually uses. |  |
| The c tag ethertype is 8100. |  |  |
| The s tag ethertype is 88a8. |  |  |
| The tag sits in the type field and adds four octets. | RFC 6325 sec 4.1 Figure 7 puts the tag where the type code sits, and the payload's type behind it. |  |
| A tagged frame is four octets longer. | A tagged frame is four octets longer than an untagged one. |  |
| The vlan id range is the stated one. | RFC 6325 sec 4.1.1: the usable range is 0x001 through 0xFFE, zero is the null identifier, and 0xFFF is reserved. |  |
| The priority field is three bits. |  |  |
| Parse of an untagged frame reports its own type. | An untagged frame is not an error: OK, tagged false, and the frame's own type code. |  |
| Parse of an 802 3 frame takes the snap ethertype. |  |  |
| The length and ethertype boundary is 1500. | The boundary the discriminator names: 1500 is a Length, 1501 is an EtherType. |  |
| An 802 3 frame that is not snap is refused. | A Length whose eight octets are not the RFC 1042 LLC and SNAP headers is an encapsulation this decodes none of, and no retry over the same octets reaches further. |  |
| A tagged 802 3 frame takes the snap ethertype. | The same discriminator behind a C-Tag, where the field sits at IDEMIP_VLAN_OFF_TYPE. |  |
| Parse of an untagged frame reports no tag fields. | An untagged frame carries no tag fields, so none are reported. |  |
| Parse reads an s tag frame as untagged. | The S-Tag Ethertype is not the C-Tag Ethertype, so this module reads such a frame as untagged. |  |
| Parse of a tagged frame. | A tagged frame: the tag fields, the payload's own type, and the data field eighteen octets in. |  |
| Parse reports the c bit. | The C bit is the one between the Priority and the VLAN ID. |  |
| Parse reports the null vlan identifier. | "VLAN ID zero is the null VLAN identifier ... such frames are called 'priority tagged'." |  |
| Parse reports the reserved vlan identifier. | "VLAN ID 0xFFF is reserved." The octets already arrived, so the parse reports it rather than refusing what is already on the wire. |  |
| Parse refuses a frame shorter than the ethernet header. | A frame with no room for the type field cannot be read at all. |  |
| Parse accepts a frame of exactly the ethernet header. | Exactly the header is enough for an untagged frame, its data field being empty. |  |
| Parse refuses a tagged frame short of the tag. | A frame claiming the C-Tag Ethertype but too short to hold the tag and the type behind it. |  |
| Parse accepts a tagged frame of exactly the tagged header. |  |  |
| Parse refuses a null frame. |  |  |
| A refused parse reports nothing stale. | A refused parse leaves nothing an earlier call found. |  |
| Parse writes no octet of the frame. | A parse reads the frame and writes not one octet of it. |  |
| Build writes the tag and the encapsulated type. | The C-Tag Ethertype where the type code sits, the Tag Control Information behind it, then the type code the payload is. |  |
| Build reports what it wrote. | It reports the same fields a parse of what it wrote would. |  |
| Build and parse round trip. | What a build writes, a parse reads back, over every Priority and both C bit values. |  |
| Build and parse round trip every vlan id. | Every VLAN ID the field holds and the range allows round trips. |  |
| Build touches only the six octets it names. | The build touches the six octets it names and nothing else: the addresses ahead of them and the data field behind them are the caller's. |  |
| Build refuses a priority above seven. | "the priority field contains an unsigned value from 0 through 7", so eight and above is not a Priority and no retry makes it one. |  |
| Build refuses a vlan id outside the field. | The VLAN ID is twelve bits, so 0x1000 is not one. |  |
| Build refuses the reserved vlan id. |  | RFC6325-4.1.1-MUST-1 |
| Build accepts the null vlan identifier. | The null VLAN identifier is a priority tag, which is written rather than refused. |  |
| Build refuses a null frame. |  |  |
| Pack places each field where the figure draws it. | The three fields into one word: Priority high, the C bit below it, the VLAN ID in the low twelve. |  |
| Pack refuses what build refuses. | A pack refuses exactly what a build refuses, the field being the same field. |  |
| Split reports each field. | A split takes what a MAC that stripped the tag reports, so every 16-bit value splits. |  |
| Split reports the reserved vlan id rather than refusing it. | The octets already arrived, so the reserved identifier is reported rather than refused. |  |
| Split and pack round trip over every value. | The three fields cover the whole word: splitting any value and packing it back is that value. |  |
| Split agrees with parse. | Splitting reports the same three fields a parse of a frame carrying that word reports. |  |
| Pack writes no octet of the frame. | A pack writes no octet of any frame. |  |
| A length frame that carries no snap header is not decoded. | RFC 1122 sec 2.3.3 tells an 802.3 Length from an EtherType by the value, and RFC 1042 puts the EtherType behind eight octets of LLC and SNAP. A frame naming a Length with fewer octets than those eight, or with something else in them, is not an encapsulation this decodes - tagged or not. |  |
