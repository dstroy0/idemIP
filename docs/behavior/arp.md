# What `arp` does

The cases of `test/` make this page, and `tools/dev_env/behavior.py --write` writes it.

## `test_arp`

| Behavior | More | Rule |
| --- | --- | --- |
| Constants match rfc826 definitions. | RFC 826 "Definitions": "ares_op$REQUEST (= 1, high byte transmitted first) and ares_op$REPLY (= 2)", and "ares_hrd$Ethernet (= 1)". "Packet Generation" sets ar$hln to 6; DOD Internet addresses are 32.bits, so ar$pln is 4. |  |
| Protocol address space is the ethernet type. | RFC 826 "Packet format": "For Ethernet hardware, this is from the set of type fields ether_typ$&lt;protocol>", so ar$pro for Internet is the Ethernet type of Internet. |  |
| Field offsets match rfc826 packet format. | The field order of RFC 826 "Packet format": two 16-bit words, two bytes, one 16-bit word, then the four addresses at ar$hln 6 and ar$pln 4. |  |
| No padding between the addresses. | RFC 826 "Why is it done this way??": "There are no padding bytes between addresses." Each address field ends where the next begins, so the four of them fill offsets 8 through 27. |  |
| The three words are high byte first. | RFC 826 Notes: "Numbers here are in the Ethernet standard, which is high byte first ... Therefore, special care must be taken with the opcode field (ar$op)." A request is 00 01 on the wire, so a low-byte-first read would report 256. | RFC826-0-MUST-2 |
| Request vector parses. |  |  |
| Reply vector parses. |  |  |
| Target hardware address is unset in a request and the requester in a reply. | RFC 826 "Why is it done this way??" on ar$tha: "It has no meaning in the request form, since it is this number that the machine is requesting." "Its meaning in the reply form is the address of the machine making the request." |  |
| Is target answers the reception question. | RFC 826 "Packet Reception": "?Am I the target protocol address?" Y is, X is not. |  |
| Is ethernet ipv4 rejects any other pairing. | RFC 826 "Packet Reception" discards on a negative conditional: the hardware type, the protocol, and the two lengths each disqualify the packet on their own, because the offsets above hold only for &lt;ar$hrd, ar$pro, ar$hln, ar$pln> = &lt;1, 0x0800, 6, 4>. |  |
| Build request matches the vector. |  |  |
| Build reply matches the vector. |  | RFC826-0-MUST-2 |
| Reply in place turns the request into the reply. | RFC 826 "Packet Reception": "Swap hardware and protocol fields, putting the local hardware and protocol addresses in the sender fields. Set the ar$op field to ares_op$REPLY". "This format allows the packet buffer to be reused if a reply is generated", so the request's own bytes become the reply's, byte for byte. |  |
| Reply in place ignores whatever ar tha arrived as. | The request arrives with ar$tha set to the hardware broadcast address rather than zeros, which RFC 826 "Packet Generation" also permits: "It could set ar$tha to the broadcast address for the hardware (all ones in the case of the 10Mbit Ethernet)". The reply is the same either way, since the swap overwrites ar$tha with the requester's ar$sha. |  |
| A build is a function of its arguments. | The same call on the same arguments writes the same bytes, whatever the buffer held before, and two buffers do not differ. |  |
| Build request carries a zero sender protocol address. | A probe carries a zero sender protocol address, which is an argument value and not a special case: every field is written from what the caller passed. |  |
| A padded frame still parses. | RFC 894 pads the data field to 46 octets, and an ARP payload is 28. The pad is not part of the packet, so every field still reads at its offset and the parse never takes a length from the frame. |  |
| A build writes exactly the payload. | RFC 826 "Why is it done this way??": "a reply has the same length as a request". Both builders write IDEMIP_ARP_LEN bytes and neither touches the byte after; tearDown checks the canary on every case, and this one names the claim. |  |

## `test_arp_table`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the table, and the operand block is in it, so two tables share no byte at all. This is the property the whole storage model rests on. |  |
| Clear on one borrow leaves the other alone. | clear writes every byte of one borrow's context and tables, so it is the widest write this module makes. It still reaches no byte of the other borrow. |  |
| Clear reports ok. |  |  |
| Clear zeroes the tables. | Every row and every hold is the zero state, so a cleared table holds nothing. |  |
| Clear leaves the operand block alone. | The operand block is the caller's. clear takes the context and the tables and leaves the operands where the caller put them. |  |
| An uncleared borrow is refused. | A zeroed borrow is not an empty table: every list link in it reads as row zero rather than as IDEMIP_ARP_INDEX_NONE, so an entry that has not seen clear must refuse rather than walk it. |  |
| A refused call reports no row. | An entry that found nothing says so with the published terminator, not with row zero. |  |
| The published offsets are ordered and do not overlap. | The map is public so a reader can see where every region sits. These are the claims it makes. |  |
| The borrow covers the published map. |  |  |
| A row index fits the published terminator. | An index is one octet, and the terminator is one of its values. |  |
| Every region starts aligned. | Each table starts on IDEMIP_ALIGN, so row i is reachable at (i &lt;&lt; SHIFT) from the borrow the caller took at that alignment. |  |
| A request for a broadcast address has no reply. | RFC 919 sec 7.1 of a server that gives the hardware broadcast address for an IP broadcast address: "This temptation must be resisted." The same request for the address of this end has its reply. | RFC919-7.1-MUST-1 |
| Add then find gives the hardware address back. | RFC 826 "Packet Reception": "add the triplet &lt;protocol type, sender protocol address, sender hardware address> to the translation table", and find gives "the corresponding 48.bit Ethernet address back to the caller". |  |
| Add reports merge flag only when the pair was already there. |  |  |
| A new hardware address supersedes the old one. | RFC 826 "Packet Reception": "if an entry already exists for the &lt;protocol type, sender protocol address> pair, then the new hardware address supersedes the old one." |  |
| Add refuses a protocol this end does not speak. | RFC 826 asks "?Do I speak the protocol in ar$pro?" and ends processing when the answer is no. This end speaks IPv4, so another protocol address space is refused rather than keyed as one. |  |
| Add refuses an all zero sender protocol address. | A row keyed on it names no host, and RFC 5227 sec 2.1.1 sends exactly that address to keep it out of caches. | RFC1122-3.2.1.3-MUST-1 |
| Add refuses a null hardware address. | There is no triplet without ar$sha, and a retry with the same operands has none either. |  |
| Find on a pair that is not in the table is refused. | RFC 826 "Packet Generation": the module "tries to find this pair in a table ... If it does not, it probably informs the caller that it is throwing the packet away". Calling find again cannot put the pair there, so this is ERR and not BUSY: a caller spinning on it would never make progress. The caller queues the frame instead, which opens the row. |  |
| Find is busy while the row is still waiting for the hardware address. | RFC 826 on ar$tha in a REQUEST: "It does not set ar$tha to anything in particular, because it is this value that it is trying to determine." A row in that state has no address to give back, and the REPLY that completes it can land on a later tick, so this is BUSY. |  |
| Find does not restart the cache timeout. | Looking a row up is not that observation, so find must not restart the timeout. |  |
| A request for this end is added and owes a reply. | RFC 826 "An Example", machine Y: "Machine Y gets this packet, and determines that it understands the hardware type (Ethernet), that it speaks the indicated protocol (Internet) and that the packet is for it ((ar$tpa)=IPA(Y)). It enters ... the information that &lt;ET(IP), IPA(X)> maps to EA(X). It then notices that it is a request". |  |
| A group sender hardware address is not believed. | Neither the broadcast address nor a multicast group address may be keyed into the table or handed back as a next hop. | RFC1812-3.3.2-MUST-3 |
| A sender claiming this ends address is a conflict. | RFC 5227 sec 2.4: an ARP packet whose sender IP address is this end's own is a conflicting ARP packet. It is reported to the caller, keyed into no row, and owed no REPLY: sec 2.5 says the REPLY obligation is for "an ARP Request, that's not a conflicting ARP packet as described above in Section 2.4". | RFC5227-2.5-MUST-2 |
| A request for someone else creates no entry. | A REQUEST between two other stations is therefore merged if the pair is already known and added never. |  |
| A request for someone else still updates a row that exists. | The merge half of the same paragraph has no target test over it: "If the pair &lt;protocol type, sender protocol address> is already in my translation table, update the sender hardware address field of the entry with the new information in the packet and set Merge_flag to true." So a packet for a third party still supersedes a row this end already has. |  |
| A reply is merged before the opcode is looked at. | A REPLY for this end lands in the table the same way a REQUEST does, and owes nothing back. |  |
| An unknown opcode still merges and owes no reply. | The opcode is looked at last and only to ask "?Is the opcode ares_op$REQUEST?", so an opcode that is neither of RFC 826's two still merges and still owes nothing. |  |
| A packet that is not the ethernet ipv4 pairing is discarded. | RFC 826: "?Do I have the hardware type in ar$hrd?" and "?Do I speak the protocol in ar$pro?", with both length checks. "Negative conditionals indicate an end of processing and a discarding of the packet", and the same octets read the same way on a retry, so this is ERR. |  |
| An arp probe owes a reply and pollutes no cache. | RFC 5227 sec 2.1.1: the 'sender IP address' of an ARP Probe "MUST be set to all zeroes; this is to avoid polluting ARP caches in other hosts on the same link". RFC 5227 sec 2.5 still owes it an answer: the duty to reply "applies equally for both standard ARP Requests with non-zero sender IP addresses and Probe Requests with all-zero sender IP addresses." | RFC5227-2.1.1-MUST-2 |
| An end with no protocol address is the target of nothing. | RFC 1122 sec 3.2.1.3 (a) leaves { 0, 0 } naming no host, so an end without a protocol address is the target of nothing: the merge still runs, the add and the REPLY do not. |  |
| The rfc826 example end to end on two tables. | RFC 826 "An Example", played out on two borrows: X's table and Y's table. "At this point Y knows how to send to X, but X still doesn't know how to send to Y", and after the reply "Machine X gets the reply packet from Y, forms the map from &lt;ET(IP), IPA(Y)> to EA(Y)". |  |
| A row is flushed on the first sweep at or past maxage. | "An implementation of the Address Resolution Protocol (ARP) MUST provide a mechanism to flush out-of-date cache entries", by mechanism (1) timeout here. The row survives every sweep before the bound and goes on the first sweep at or past it; the sweep runs once per IDEMIP_ARP_TMR_INTERVAL_MS, which is that flush's granularity. | RFC1122-2.3.2.1-MUST-1 RFC1122-2.3.2.1-SHOULD-1 |
| Observing the source fields restarts the cache timeout. | The observation is an ARP packet from that system, whoever it was for. |  |
| Remove flushes the row a pair names. |  |  |
| Remove of a pair with no row is refused. | Nothing to flush, and no retry puts the row there. |  |
| The request rate is one per second per destination. | "A mechanism to prevent ARP flooding (repeatedly sending an ARP Request for the same IP address, at a high rate) MUST be included. The recommended maximum rate is 1 per second per destination." | RFC1122-2.3.2.1-MUST-2 |
| A resolve asks once and then gives the address. | RFC 826 "Packet Generation": the resolver gives the hardware address, or it sends a REQUEST and says that there is none yet. RFC 1122 sec 2.3.2.1 has one REQUEST each second for one address, so each more call sends none of its own. The REQUEST goes out on the interface that the next hop is on. |  |
| The request of a held frame has its interface. | A frame that queue holds has the same need: its REQUEST goes out on the interface that the frame does. |  |
| A resolve of no address is refused. | RFC 1122 sec 3.2.1.3 (a) has 0.0.0.0 as no destination. A borrow that no clear marked has no table. |  |
| A stable table asks for nothing. | A row that has its triplet needs no REQUEST, so the sweep reports nothing. |  |
| A row waiting for a reply stops asking after maxpending. | RFC 826 "Related issue": "If a REPLY is not seen in a short amount of time, the entry is deleted." IDEMIP_ARP_MAXPENDING_S is that time, and the REQUESTs stop with the row. |  |
| A held frame comes back when the reply resolves its address. | "The link layer SHOULD save (rather than discard) at least one (the latest) packet of each set of packets destined to the same unresolved IP address, and transmit the saved packet when the address has been resolved." | RFC1122-2.3.2.2-SHOULD-1 |
| Holds on one row come back in the order they went on. | The holds on one row come off in the order they went on, so a stream of frames to one address keeps its order. |  |
| A queue with every hold taken is busy and the retry succeeds. | Every hold taken is BUSY, because a hold frees when its row resolves or its deadline passes. The count is IDEMIP_ARP_PENDING, which is what IDEMIP_MAX_PINNED_FRAMES counts for this unit. |  |
| A queue on a resolved address is refused. | A frame whose address is resolved goes out now, so holding it would pin a descriptor for nothing and no retry changes that. |  |
| A queue of an impossible length is refused. | A frame no Ethernet frame can carry (RFC 894) and a frame of no octets are both ERR, because no retry changes the operands. |  |
| A hold past its deadline hands its descriptor back. | A hold on a row that resolved but was never dequeued still has a deadline, so a pinned descriptor cannot be held forever. |  |
| A flush hands back the descriptors the row held. | A flush takes the row, and the descriptors it held come back through the sweep rather than staying pinned on a row that is gone. |  |
| Every pinned descriptor comes back exactly once. | The pin protocol: every descriptor queue took comes back exactly once, whether its address resolved or its hold expired, so no pin outlives this unit's own bound (PLAN sec 3.5). |  |
| Holds on two borrows are independent. | Two tables hold independently: a's holds are not b's, and neither sweep reaches the other. |  |
| A full table gives up the row longest unseen. | RFC 826 "Related issue": "if no packets are received from a host for a suitable length of time, the address resolution entry is forgotten." A table with no free row gives up the row whose triplet has gone longest without being seen, and keeps the rest. |  |
| A row carrying holds is never given up. | A row carrying pinned holds is never given up, because its descriptors come back through the sweep and a row that vanished has none to report. |  |
| A repeated find reports the same thing. | An entry is a function of its borrow alone, so the same call on the same bytes reports the same thing however many times it runs. |  |
| The same packet twice leaves one row. | The same packet, put in twice, leaves one row and merges the second time. |  |
| A lookup outside the pair this table holds is refused. | RFC 826's algorithm is over a &lt;protocol type, sender protocol address> pair, and this table carries "the protocol in ar$pro" for IPv4 alone. A lookup naming another protocol names nothing this table holds, and RFC 1122 sec 3.2.1.3 makes 0.0.0.0 "this host on this network", which no neighbour answers for. Neither can become a row later, so both are ERR rather than a lookup that missed. |  |
| A hold is taken off the list from behind its head as well as from the front. | The saved packets of one address are a list, and a hold that leaves it is taken out of the list wherever it stands - the front of it or behind another. Which one a hold stands at is not the order it was allocated in: a hold freed by delivery is the next one allocated, and by then the list it joins already has a head. | RFC1122-2.3.2.2-SHOULD-1 |
| One address on two links is two rows. | RFC 3927 sec 3.2: one address can be a host on each of two links. The rows are apart, and a packet from one link writes nothing for the other one. |  |
| The wait reaches the next request. | The wait names the millisecond of the next work, so a caller that sleeps for it is not late. RFC 1122 sec 2.3.2.1 has one REQUEST each second for one address, and a row that waits ends after IDEMIP_ARP_MAXPENDING_S. |  |
| The wait reaches a released frame and the end of a row. | A REPLY releases a frame that waits, so its work is due at once. An answered row has its age alone, and the sweep of the rows runs once in IDEMIP_ARP_TMR_INTERVAL_MS. |  |
| The wait reaches a descriptor that comes back. | The descriptor of a frame whose row went away is due back at once. |  |
