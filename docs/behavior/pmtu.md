# What `pmtu` does

The cases of `test/` make this page, and `tools/dev_env/behavior.py --write` writes it.

## `test_pmtu4`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| An uncleared borrow is refused. | Every entry but clear refuses a borrow that was never cleared. |  |
| Two borrows share no byte. | The borrow IS the instance, and the operand block is in it, so two of them share no byte at all. |  |
| A call is a function of its borrow alone. | An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change what this one reports. This is the determinism the design is named for. |  |
| Every row of table 7 1 is searched. | RFC 1191 sec 5's search is "the greatest plateau value that is less than the returned Total Length field", so asking one above each row hands that row back. RFC 791 sec 3.1 gives Total Length sixteen bits and Table 7-1's first row is 65535, so no length reaches over it: the search can never choose that row, and sec 7.1's raise is the only way to it. Every other row is walked here. |  |
| A length on a row steps to the row below. | The search is strict, so a length equal to a row lands on the row under it. This is the step the discovery process takes each round. |  |
| No plateau lies below the last row. | sec 3: "A host MUST never reduce its estimate of the Path MTU below 68 octets", and Table 7-1 ends there, so nothing lies below it. | RFC1191-3-MUST-8 |
| Fddi reaches ethernet in two searches. | sec 5: "it takes only two round-trip times to go from an FDDI MTU to an Ethernet MTU". Table 7-1 puts FDDI at 4352 and Ethernet at 1500, and two searches land at or under 1500. |  |
| The raise steps up the table. | sec 7.1: "periodically increase the PMTU estimate to the next-highest value in the plateau table". |  |
| The raise stops at the first hop mtu. | sec 7.1: "(or the first-hop MTU, if that is smaller)". |  |
| No plateau lies above the first row. | The first row of RFC 1191 Table 7-1 is "Official maximum MTU", from RFC 791, so nothing lies above it. |  |
| The next hop mtu is the estimate. | sec 4: the router "MUST include the MTU of that next-hop network in the low-order 16 bits of the ICMP header field that is labelled unused". | RFC1191-3-MUST-1 RFC1191-3-MUST-2 RFC1191-3-MUST-4 RFC1191-4-MUST-1 |
| Only the low half of the unused word is read. | sec 4: "The high-order 16 bits remain unused, and MUST be set to zero." A sender that ignored that must not move the estimate, so only the low half is read. | RFC1191-4-MUST-2 |
| The path comes from the quoted header. | sec 6.2: "A path is identified by a source address, a destination address and an IP type-of-service", and sec 5: the message "contain[s] the IP header of the original datagram". |  |
| A next hop mtu below 68 is refused. | sec 4: "This field will never contain a value less than 68, since every router must be able to forward a datagram of 68 octets without fragmentation", and sec 3 forbids reducing below it. A message claiming less can never be applied, so it is ERR and not BUSY. | RFC1191-3-MUST-8 |
| Another type or code is refused. | RFC 1191 sec 2 names one message: Destination Unreachable with "a code meaning fragmentation needed and DF set", RFC 792's Type 3 Code 4. Nothing else moves a path MTU. |  |
| A message without a whole quoted header is refused. | The quoted internet header is where the path and the Total Length are, so a message short of it, or one whose quote is not an internet header, is refused. |  |
| An old style message searches the plateau table. | sec 3: "A Datagram Too Big message from an unmodified router can be recognized by the presence of a zero in the (newly-defined) Next-Hop MTU field", and sec 5 then searches Table 7-1 from the returned Total Length. | RFC1191-3-MUST-3 RFC1191-3-MUST-7 |
| The returned total length is corrected. | sec 5's Note on 4.2BSD-derived routers: "If the Total Length field returned is not less than the current PMTU estimate, it must be reduced by 4 times the value of the returned Header Length field." A quoted length of 1500 against an estimate of 1500 is corrected to 1480, whose greatest plateau is 1006 rather than the 1492 an uncorrected length would have chosen. |  |
| A message never raises the estimate. | sec 3: "A host MUST not increase its estimate of the Path MTU in response to the contents of a Datagram Too Big message. A message purporting to announce an increase in the Path MTU might be a stale datagram... a false packet injected as part of a denial-of-service attack". | RFC1191-3-MUST-9 |
| A path with no estimate takes the first message. | sec 6.2: "The PMTU fields in these route entries should be initialized to be the MTU of the associated first-hop data link", so a row carrying no estimate already has one, and the first message that names the path decreases it from there. |  |
| A path with no estimate is still bounded by the first hop. | sec 3: "A host MUST not increase its estimate of the Path MTU in response to the contents of a Datagram Too Big message." A path with no cached estimate is bounded by its first hop, so a forged message naming a larger MTU cannot raise it. sec 8: "A host, however, should never raise its estimate of the PMTU based on a Datagram Too Big message, so should not be vulnerable to this attack." | RFC1191-3-MUST-9 |
| A row that was never decreased is busy. | sec 6.3 initializes the timestamp "to a reserved value, indicating that the PMTU has never been changed", which is a row carrying no estimate. Nothing to raise now, and a Datagram Too Big makes something to raise, so it is BUSY and not ERR. |  |
| The raise waits out the interval. | sec 3: an increase attempt "MUST NOT be done less than 5 minutes after a Datagram Too Big message has been received for the given destination", and IDEMIP_PMTU4_INCREASE_MS is the recommended twice that. One millisecond short is BUSY; the interval itself is due. | RFC1191-3-MUST-5 RFC1191-3-MUST-6 |
| The raise climbs to the first hop mtu. | sec 6.3: "the PMTU estimate is set to the MTU of the associated first hop", reached by sec 7.1's step. Two ages take 1006 to 1492 and then to the link's own 1500. |  |
| A second raise inside the interval is refused. | sec 3: "An attempt to detect an increase (by sending a datagram larger than the current estimate) MUST NOT be done ... less than 1 minute after a previous, successful attempted increase." | RFC1191-3-MUST-6 |
| A first hop below 68 is refused. | A first hop that cannot carry the 68 octets RFC 791 requires of every router is not a link an estimate can be raised to, and no later call changes that: ERR, not BUSY. |  |
| The interval survives a clock wrap. | The clock is a wrapping millisecond count, so an interval that straddles the wrap is still one interval. |  |
| The same message repeats. | The same call on the same bytes reports the same thing, however often it runs. |  |
| A message is read against the estimate already held. | RFC 1191 sec 5 has a host that already holds an estimate lower the message against it: sec 3 says "a host MUST not increase its estimate of the Path MTU in response to the contents of a Datagram Too Big message", so a message naming more than the estimate leaves it where it is, and only one naming less is a decrease. A message with nothing in it at all is no message. | RFC1191-3-MUST-9 |
| A caller naming no estimate and no first hop takes what the message names. | sec 6.2 initializes a row's estimate to "the MTU of the associated first-hop data link", so a caller that names neither an estimate nor a first hop has no ceiling to hold the message under - and what the message names is the estimate, with nothing to compare it against. |  |
| An old style message is read against the estimate too. | RFC 1191 sec 5: an unmodified router sends the message with the MTU field zero, and the message still "contain[s] the IP header of the original datagram, which contains the Total Length of the datagram that was too big to be forwarded" - so the plateau below that length is what is taken. Where the estimate already held is at or under that length, the header is taken off first, since the length that failed is the one the estimate has to fall under. |  |
| A size above the last plateau is held to the first hop. | sec 6.4 raises the estimate "to the next-highest value in the plateau table (or the first-hop MTU, if that is smaller)". A size above the last plateau has none higher, so the first hop is what is left - on the search itself and on the age that uses it. |  |

## `test_pmtu6`

| Behavior | More | Rule |
| --- | --- | --- |
| The path of a message. | RFC 4443 sec 3.2 has the Code "ignored by the receiver". |  |
| A message that says nothing of a path. |  |  |
| An mtu below the minimum is no message. |  | RFC8201-4-MUST-1 RFC8201-4-MUST-2 |
| A message never raises the estimate. |  | RFC8201-4-MUST-9 RFC8201-6-MUST-1 |
| A routing header can name the path. | The note of |  |
| A routing header behind another header. |  |  |
| A quote that stops in a header. | RFC 4443 sec 3.2 quotes no more than has room, so the quote can stop in a header. |  |
