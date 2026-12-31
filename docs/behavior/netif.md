# What `netif` does

The cases of `test/` make this page, and `tools/dev_env/behavior.py --write` writes it.

## `test_dma`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the ring pair, and the operand block is in it, so two interfaces share no byte at all. This is the property the whole storage model rests on. |  |
| The two operand blocks are different bytes. | The two operand blocks are at the same offset in different borrows, so they are different bytes. |  |
| No entry writes past the borrow. | An entry writing its own borrow never reaches the next one. The canary is checked in tearDown, so this case only has to do the writing. |  |
| The published offsets are ordered and do not overlap. | The published offsets are in order, each region ends where the next begins, and the last one ends inside IDEMIP_DMA_BORROW. |  |
| Both rings start aligned. |  |  |
| The ring counts hold the pin bound. | A ring index is masked rather than divided, so each count has to be a power of two, and the receive ring has to outlast every retaining unit being full at once. |  |
| The buffer stride spans whole cache lines. | A buffer spans whole cache lines, because invalidating a partial line discards whatever shares it. |  |
| Clear reports ok. |  |  |
| Clear zeroes both rings. | Both rings are zero after clear, whatever was in them before. A zeroed descriptor holds a null buffer, no flags and no pins, which is the state every other entry reads as the engine not owning it. |  |
| Clear leaves the operands alone. | clear is the caller's, so it does not touch the operands the caller put in the borrow. |  |
| Clear reaches one borrow only. | Clearing one borrow does not clear the other. |  |
| An uncleared borrow is refused. | Bytes clear has not run on are not a ring, so every entry refuses them rather than handing the engine a descriptor built out of whatever was there. |  |
| An unbound ring is refused. | A ring with no driver behind it has no cache maintenance and no buffers, so nothing may be taken from it or handed to it. |  |
| Bind refuses a driver without the cache hooks. | Both cache hooks are called without a null test on the frame path, so a driver missing either one is refused at bind rather than faulting at the first frame. |  |
| Bind refuses a missing driver or buffer array. | The buffers are the driver's storage, so a ring with none named has nothing to point its descriptors at. |  |
| A descriptor index past its ring is refused. | An index past a ring would reach outside the region the map published for it. The two rings have different counts, so each entry is bounded by its own. |  |
| Tx post refuses a length no frame can carry. | A length no Ethernet frame can carry (RFC 894) cannot be posted, and no retry makes it fit, so it is ERR and not BUSY. |  |
| A take that found nothing reports no buffer. | A take that found nothing reports no buffer, whichever way it reports the state. |  |
| Every entry is present. | The namespace holds only const function pointers, so it costs no RAM and nothing can swap an entry at runtime. |  |
| The flag mask covers the enum. | The flag mask names every bit the enum defines, so a caller can test a whole word. |  |
| Bind refuses a driver without the frame path. | The frame path calls four more driver members, so a driver missing any of them is refused at bind rather than faulting on the first frame. |  |
| Bind refuses a buffer array off the cache line. | PLAN sec 3.5: a buffer starts on a cache line, because invalidating a partial line discards whatever shares it. No retry moves the array, so a misplaced one is ERR. |  |
| Rx take invalidates before the frame is readable. | The engine wrote the buffer, so the stale cached copy is discarded before the frame is readable. Ordering is the whole claim: the driver's claim, then invalidate, then the frame is reported. |  |
| Rx take reports the descriptor the engine filled. | bind gave descriptor i the address base + i strides, so the address the engine filled names the descriptor the frame is reported on. |  |
| An empty engine is busy. | Nothing filled is BUSY, not OK and not ERR: a later tick finds a frame. |  |
| Rx take and post round trip. | A take and a post are one round trip: the descriptor goes back to the engine and the same buffer carries the next frame. |  |
| A second rx post is refused. | A second post would hand the engine the same descriptor twice. |  |
| Rx post without a take is refused. | A post of a descriptor never taken would return one the engine already owns. |  |
| Rx take refuses a frame outside the bound buffers. | A frame at an address this ring never handed the engine belongs to no descriptor, so it is not reported and nothing is released. |  |
| Rx take refuses a frame longer than one buffer. | RFC 894 bounds an Ethernet frame, so a longer one is the engine's error: the descriptor goes back and the call is ERR, because no retry shortens that frame. |  |
| Rx take refuses a refill of a descriptor this side holds. | A refill of a buffer whose descriptor this side still holds would write over a frame in use. |  |
| Each buffer of the ring has its own lock. | Each buffer has a lock of its own, in each word of the locks, and the locks end in another order than they began. |  |
| A pin holds the descriptor past the post. | A pinned descriptor is not returned to the engine when the hold ends. The last unpin returns it. |  |
| Each release names its buffer out of order. | Each release names the buffer that it gives back. A pinned frame goes back after a later frame. The order of the releases is thus not the order of the claims. A software ring refills only the buffer that a release names. |  |
| The last unpin returns the descriptor once. | Two units retaining one frame are two pins, and the descriptor returns once, on the last one. |  |
| A pin on a descriptor the engine owns is refused. | A descriptor the engine owns was never taken, so there is nothing to retain and no retry changes that. |  |
| An unpin without a pin is refused. | An unpin with no pin to drop would return a descriptor twice. |  |
| Pin exhaustion is busy and an unpin frees it. | IDEMIP_MAX_PINNED_FRAMES bounds the pins over the ring. The pin past it is BUSY, not ERR: every retaining unit drops its pins on its own timer, so the retry succeeds. ERR would abandon a healthy frame, and the ring is asserted wider than the bound so it never starves. |  |
| A pinned frame survives the ring wrapping past it. | The retained frame stays where the engine wrote it. The ring runs twice around while it is pinned, and neither the octets nor the descriptor move. |  |
| A pin reports the frame of the descriptor. | A pin reports the buffer of the descriptor that it reaches, and the octets in it. A unit that keeps a descriptor names it by index alone. A second pin is thus how a caller reads the retained frame after the post of the descriptor. |  |
| A held descriptor reports its frame at the pin limit. | The frame of a descriptor that this side has needs no pin, so a full budget of pins does not hide it. A descriptor of the engine has a frame that can change at any time, so it reports none. |  |
| Pins on two borrows are independent. | The pin count is the ring's, and the ring is the borrow, so pinning on one interface leaves the other's count where it was. |  |
| Tx take reports the claimed buffer and its descriptor. | The buffer the driver handed out names its descriptor, and the descriptor is this side's to build into until it is posted. |  |
| Tx post cleans before it commits. | The engine reads the buffer, so what the build left in cache is written back first. Ordering again: clean must precede commit. |  |
| Tx post without a take is refused. | A post of a descriptor never taken would hand the engine whatever was in that buffer. |  |
| A second tx post is refused. | A second post would transmit the same buffer twice. |  |
| A commit that could not queue is busy and the retry succeeds. | A driver that could not queue the frame leaves the descriptor held, so the same one is posted again on a later tick. That is BUSY, and the retry succeeds. |  |
| A full transmit ring is busy. | Every descriptor out is BUSY, because a reaped descriptor frees one. ERR would abandon a healthy ring. |  |
| Tx reap frees a committed descriptor. | A committed descriptor is the engine's until reap takes it back. Nothing to take back is BUSY. |  |
| Tx take refuses a buffer outside the bound array. | A buffer at an address this ring never handed out belongs to no descriptor. |  |
| Tx take refuses a buffer already handed out. | A driver handing the same storage to two builds is refused rather than transmitted twice. |  |
| A call is a function of its borrow alone. | An entry is a function of its borrow alone, so the same call on the same bytes reports the same thing however the other borrow is driven between them. This is the determinism the design is named for. |  |
| The entries refuse an index past their own ring. | Every entry that names a descriptor reads the index out of the operand block and uses it to reach one, so each holds it against its own ring's count first. The two rings are counted separately. |  |
| Tx post refuses a length that is not a frame or a descriptor it does not hold. | A frame of no octets is not a frame, and RFC 894 fixes the largest one Ethernet carries, so a length past that is not one either. A descriptor the caller never took is not one to post. |  |
| A descriptor that is neither held nor pinned is not given back. | A descriptor the caller neither holds nor has pinned is not one to give back, whichever way it is given: the pin count and the hold are what say it is out of the ring at all. |  |
| A claim with a length and no address is no frame. | The driver reports the length and the address of a claimed frame together, so a length with no address behind it is not a frame this unit can hand on: it is BUSY, the same as no frame at all, since the next claim may bring one. |  |
| A descriptor no longer held can still be one a pin refers to. | A frame handed back to the engine while a pin is still out on it is still pinned: the hold and the pin count are separate, and either one keeps the descriptor out of the caller's reach. So a descriptor that is no longer held can still be one a pin refers to. |  |

## `test_dslite_if`

| Behavior | More | Rule |
| --- | --- | --- |
| The row has the well known addresses. | A second B4 element has another address of the range. |  |
| An address that is no aftr ends the tunnel. |  |  |
| A bind refuses what makes no tunnel. |  |  |
| A packet is one of the aftr. | The AFTR alone sends into the tunnel, and a tunnel that is down takes nothing. |  |
| A name that no question can have is refused. | A name with an octet that its text cannot have, or that does not end with its root, is no name to ask for. |  |
| The same name changes nothing. | The name that is there already does not end the tunnel, and another one does. |  |
| The tick of a tunnel with no resolver. | With no resolver nothing is due, but the end of a tunnel beside an address of IPv4 (RFC 7084 sec 4.4.2, DLW-3). |  |
| An entry refuses a borrow that is not ready. |  |  |

## `test_loopif`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the interface, and the operand block is in it, so two loopback interfaces share no byte at all. This is the property the whole storage model rests on. |  |
| The two operand blocks are different bytes. | The two operand blocks are at the same offset in different borrows, so they are different bytes. |  |
| No entry writes past the borrow. | An entry writing its own borrow never reaches the next one. The canary is checked in tearDown, so this case only has to do the writing. |  |
| The published offsets are ordered and do not overlap. | The published offsets are in order, each region ends where the next begins, and the last one ends inside IDEMIP_LOOPIF_BORROW. |  |
| The frame regions start aligned. | Region i sits at i &lt;&lt; IDEMIP_LOOPIF_FRAME_SHIFT from the first, so the run has to start aligned. |  |
| A frame region holds a whole frame. | A looped frame is held in the borrow, so a region carries a whole one (RFC 894's maximum). |  |
| Clear reports ok. |  |  |
| Clear zeroes the frame regions. | Every frame region is zero after clear, whatever was in it before. |  |
| Clear leaves the operands alone. | clear is the caller's, so it does not touch the operands the caller put in the borrow. |  |
| Clear reaches one borrow only. | Clearing one borrow does not clear the other. |  |
| An uncleared borrow is refused. | Bytes clear has not run on are not a queue, so every entry refuses them rather than reading a frame length out of whatever was there. |  |
| Output refuses a frame no region can hold. | A frame no Ethernet II frame can carry (RFC 894) will not fit a region either, and no retry makes it fit, so it is ERR and not BUSY. Bound at the full IDEMIP_ETH_MAX_PAYLOAD, so what refuses this frame is its length and not a narrower MTU. |  |
| Output refuses a null frame and a zero length. |  |  |
| Bind refuses an unusable mtu. | An MTU no Ethernet II link can carry, and one that carries nothing at all, are both refused at bind. What the accepted figure then bounds is test_output_refuses_a_frame_the_bound_mtu_cannot_carry, below. |  |
| Bind refuses an index past the netif table. | The loopback interface occupies one record in the netif table, so an index past that table is refused. |  |
| A claim that found nothing reports no frame. | A claim on a queue nothing has been put in reports no frame, whichever way it reports the state. |  |
| Owns6 refuses a null address. |  |  |
| Bind refuses a missing ipv6 address. |  |  |
| Match operands on two borrows are independent. | The two operand blocks are the two borrows' own, so the addresses named in them do not mix. |  |
| Bind accepts the loopback addresses. |  |  |
| Bind accepts any host part on network 127. | RFC 1122 sec 3.2.1.3 case (g) is "{ 127, &lt;any> }", so the host part is unconstrained: the network number alone decides. RFC 1122 prints no address vectors, so these walk the form the text states, including the two host parts the same section excludes everywhere else ("IP addresses are not permitted to have the value 0 or -1 ... except in the special cases listed above", and (g) is one of those cases). |  |
| Bind refuses an address off network 127. | An address off network 127 is not the internal host loopback address, and the same operands retried are the same address, so it is ERR and not BUSY. 126.255.255.255 and 128.0.0.1 sit either side of the network number. A build with no IPv4 has no such address, and reads none. |  |
| Bind refuses an ipv6 address that is not the loopback. | RFC 4291 sec 2.5.3 names exactly one address, 0:0:0:0:0:0:0:1. The unspecified address of sec 2.5.2 and an address carrying the 1 one octet early are both refused. |  |
| Owns4 answers for every host part on network 127. | RFC 1122 sec 3.2.1.3 case (g), "{ 127, &lt;any> } Internal host loopback address". The network number is the whole test, so 127.0.0.1 and 127.255.255.255 answer alike. |  |
| Owns4 disowns addresses off network 127. | The two addresses either side of network 127 are not loopback, and neither is any other network. The call still finishes, so the status is OK and the answer is in owned. |  |
| Owns4 is not narrowed by the bound address. | The bound address does not narrow the test: case (g) makes the whole network the host's own, so a borrow bound to 127.0.0.1 still owns 127.9.9.9. |  |
| Owns6 answers for the one loopback address. | RFC 4291 sec 2.5.3, "The unicast address 0:0:0:0:0:0:0:1 is called the loopback address." |  |
| Owns6 disowns every other address. | Sec 2.5.3 names one address, so every other one is disowned: the unspecified address of sec 2.5.2, the 1 one octet early, ::2, and a link-local address. |  |
| Owns6 disowns an address one bit off. | Every one of the 128 bits is walked: setting any single bit other than the last makes the address something other than ::1. |  |
| A frame written comes back on the next claim. | RFC 1122 sec 3.2.1.3 case (g): the frame the host sent to itself comes back to this host's own input path, octet for octet. |  |
| The frame comes back inside the borrow. | The frame is handed back where it lies, which is a frame region of this borrow and nowhere else. |  |
| The looped frame does not follow the callers buffer. | The caller's buffer is the caller's: output takes a copy, so overwriting the source after the call does not change what comes back. |  |
| Frames come back in the order they were written. | The oldest waiting frame is the one claim reports, so the order out is the order in. |  |
| Every region full is busy and a release frees one. | Every region full is BUSY, not ERR: a claim and a release free one, so the retry succeeds. ERR here would abandon a healthy queue. |  |
| Nothing waiting is busy and the retry succeeds. | Nothing waiting is BUSY, not OK and not ERR: OK would claim a frame that is not there, ERR would call an empty queue broken. The caller comes back after the next output. |  |
| A second claim before release is refused. | A second claim would hand out a region release has not stepped past, and no retry changes that while the first claim is out, so it is ERR. |  |
| Release without a claim is refused. | A release with nothing out would free a region twice, so it is ERR both before any claim and after the claim it belongs to. |  |
| The queue wraps. | head and tail wrap on IDEMIP_LOOPIF_FRAMES, so a run several times longer than the queue still hands every frame back intact. |  |
| Output writes no octet past the frame. | output copies the octets it was given and no more, so the region past the frame is as clear left it. |  |
| The longest frame round trips. | A region carries a whole Ethernet II frame (RFC 894's maximum), so the longest one round trips. |  |
| Output refuses a frame the bound mtu cannot carry. | The MTU bind takes is the octets of payload one looped frame may carry, so the frame it bounds is that many plus the RFC 894 header. bind validated the figure, stored it, and then no entry read it: a loopback bound at the RFC 8200 sec 5 minimum of 1280 looped a full 1514-octet frame without a word. The bound is checked here at the octet either side of it. |  |
| Output before a bind loops nothing. | An interface no bind has run on has no address and no MTU, so there is nothing for a frame to be within. clear alone leaves the borrow usable, not the interface configured. |  |
| Two borrows queue independently. | The queue is in the borrow, so a frame written to one loopback interface is not waiting on the other. This is the storage model applied to held state. |  |
| Clear empties the queue. | clear takes the queue back to empty, claim included, so a frame written before it is gone. |  |
| Held counts the frames waiting. | held is what is waiting, counted up by output and down by release, and it is reported on the busy paths too. |  |
| A call is a function of its borrow alone. | An entry is a function of its borrow alone, so the same claim on the same bytes reports the same frame every time. This is the determinism the design is named for. |  |
| The published loopback network is 127. | RFC 1122 sec 3.2.1.3 case (g) writes the loopback form as "{ 127, &lt;any> }", so the mask selects the network number alone. |  |
| Every entry is present. | The namespace holds only const function pointers, so it costs no RAM and nothing can swap an entry at runtime. |  |
| A match that names no address is refused. | The match works over an address the caller holds, so a call naming none has nothing to compare against RFC 4291 sec 2.5.3's loopback address. |  |
| A copy has the interface that sent it. | RFC 1112 sec 6.2: the copy of a group datagram is on the interface of the membership, and a frame of the loopback interface behind it is not. |  |

## `test_netif`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Two borrows share no byte. | The borrow IS the table, and the operand block is in it, so two tables share no byte at all. This is the property the whole storage model rests on. |  |
| The two operand blocks are different bytes. | The two operand blocks are at the same offset in different borrows, so they are different bytes. |  |
| No entry writes past the borrow. | An entry writing its own borrow never reaches the next one. The canary is checked in tearDown, so this case only has to do the writing. |  |
| The published offsets are ordered and do not overlap. | The published offsets are in order, each region ends where the next begins, and the last one ends inside IDEMIP_NETIF_BORROW. |  |
| Both tables start aligned. | A table starts at the end of the context, and entry i sits at i &lt;&lt; SHIFT from it, so both tables have to start on IDEMIP_ALIGN. |  |
| Clear reports ok. |  |  |
| Clear zeroes the table regions. | Both table regions are zero after clear, whatever was in them before. A zeroed interface entry holds a null link and a zeroed address entry holds IDEMIP_NETIF_ADDR6_INVALID, which is the state every other entry reads as empty. |  |
| Clear leaves the operands alone. | clear is the caller's, so it does not touch the operands the caller put in the borrow. |  |
| Clear reaches one borrow only. | Clearing one borrow does not clear the other. |  |
| An uncleared borrow is refused. | Bytes clear has not run on are not a table, so every entry refuses them rather than reading an interface record out of whatever was there. |  |
| An index past the table is refused. | An index past the table would reach outside the region the map published for it. |  |
| Bind refuses a missing link or address. | A driver-less interface has no link to send through, so bind takes both the borrow and the hardware address or nothing. |  |
| Set flags refuses a reserved bit. | A bit outside IDEMIP_NETIF_FLAG_MASK names no flag, so storing it would report a state the header does not define. |  |
| Set offload refuses a reserved bit. | The same for the offload mask: a bit outside it names no header. |  |
| An unbound interface is refused. | An interface with no link bound is not an interface a route decision can read. |  |
| An addr6 slot past the table is refused. | A slot past IDEMIP_IP6_ADDRESSES would reach outside the interface's own run of the address table. |  |
| Add addr6 refuses a valid lifetime under the preferred one. |  |  |
| Add addr6 refuses the invalid state. | RFC 4862 sec 2 names an invalid address one "that is not assigned to any interface", so it is the free slot rather than a state a caller assigns. |  |
| Addr6 entries refuse a null address. |  |  |
| Addr6 operands on two borrows are independent. | The two IPv6 operand blocks are the two borrows' own, so the addresses named in them do not mix. |  |
| The infinite lifetime is all one bits. |  |  |
| Every entry is present. | The namespace holds only const function pointers, so it costs no RAM and nothing can swap an entry at runtime. Every member being present is what a caller compiles against. |  |
| The masks cover their enums. | The flag and offload masks name every bit their enums define, so a caller can test a whole word. |  |
| Lowering the loopback flag is refused while a loopback address is held. | RFC 1122 sec 3.2.1.3 case (g): a 127 address "MUST NOT appear outside a host", and RFC 4291 sec 2.5.3: the loopback address "must not be assigned to any physical interface". The loopback flag is what admitted them, so lowering it while they are held is refused rather than leaving an interface with a link holding an address it may not have. | RFC1122-3.2.1.3-MUST-7 RFC4291-2.5.3-MUST-1 |
| Find addr6 reports neither a duplicate nor a tentative address. | RFC 4862 sec 5.4.5: a duplicate address "MUST NOT be assigned to an interface", and sec 5.4 says a tentative one "is not considered 'assigned to an interface' in the traditional sense" with packets addressed to it "silently discarded". Neither answers an ordinary lookup; the sec 5.4.3 Target Address match asks for the tentative one and gets it. | RFC4862-5.4.5-MUST-1 |
| Find addr6 reports an optimistic address. | RFC 4429 sec 1.3: an Optimistic address "is assigned to an interface and available for use", so an ordinary lookup finds it. A build without RFC 4429 refuses to assign one. |  |
| A lifetime past the millisecond clocks range still expires. | RFC 4861 sec 4.6.2 makes only 0xffffffff infinite, so a lifetime past what a 32-bit millisecond count spans is still finite and must still expire. This one is 194 days, which is about four wraps of the caller's clock. |  |
| Bind then get reports the link the address and the mtu. | The record a route decision reads is what bind put there, hwaddr pointing at the copy in this borrow rather than at the caller's octets. | RFC1122-3.3.3-MUST-3 RFC1812-3.3.4-MUST-1 |
| Bind refuses an mtu no ethernet frame carries. | One octet past that is ERR, not BUSY: no descriptor freeing later makes a frame carry it. | RFC1812-3.3.4-MUST-2 |
| A rebind lands where its operands name. | An entry is a function of its operands, so a second bind leaves the interface holding exactly what the second call named and nothing the first one left. |  |
| Unbind drops the link and the record. |  |  |
| Unbind is ok on an interface that held no link. | The postcondition is "this interface holds no link", so an interface that already held none is already there and the call reports OK. |  |
| Unbind reaches one interface only. | Unbinding one interface leaves the other one where it was. |  |
| Set addr4 round trips through get. | RFC 1122 sec 3.3.1.6 makes all three configurable, and sec 3.3.1.1 reads the first two back. | RFC1122-3.2.2.9-MUST-1 RFC1122-3.3.1.6-MUST-1 |
| Set addr4 refuses an unbound interface. | An interface with no link is not an interface an address belongs to. |  |
| Set addr4 refuses the limited broadcast. | ERR, because "When a host sends any datagram, the IP source address MUST be one of its own IP addresses (but not a broadcast or multicast address)" is not a condition a retry changes. | RFC1122-3.2.1.3-MUST-3 RFC1122-3.2.1.3-MUST-4 RFC1122-3.2.1.3-MUST-5 RFC1122-3.2.1.3-MUST-6 RFC1122-3.2.1.3-MUST-9 RFC1812-4.2.2.11-MUST-7 RFC1812-4.2.2.11-MUST-8 |
| Set addr4 refuses the directed broadcast its mask names. |  | RFC1122-3.2.1.3-MUST-3 RFC1122-3.2.1.3-MUST-4 RFC1122-3.2.1.3-MUST-5 RFC1122-3.2.1.3-MUST-6 RFC1812-4.2.2.11-MUST-7 RFC1812-4.2.2.11-MUST-8 |
| Set addr4 refuses a zero host number. | RFC 1122 sec 3.2.1.3: "IP addresses are not permitted to have the value 0 or -1 for any of the &lt;Host-number>, &lt;Network-number>, or &lt;Subnet-number> fields (except in the special cases listed above)". 10.0.0.0 under a 255.255.255.0 mask has &lt;Host-number> zero and is not one of those cases. |  |
| Set addr4 refuses a class d multicast. | RFC 1112 sec 4: host groups are the class D addresses, "those with '1110' as their high-order four bits", 224.0.0.0 through 239.255.255.255. None is an interface's own address. |  |
| Set addr4 refuses the loopback net off a loopback interface. | An interface flagged IDEMIP_NETIF_FLAG_LOOPBACK puts nothing outside the host, so it is the one that may hold the form. | RFC1122-3.2.1.3-MUST-7 RFC1812-4.2.2.11-MUST-11 |
| Set addr4 accepts the initialization address. | RFC 1122 sec 3.2.1.3 case (a) { 0, 0 } may be sent "as a source address as part of an initialization procedure by which the host learns its own IP address", so it is the one all-zero form an interface may hold. | RFC1122-3.2.1.3-MUST-1 |
| Set mtu takes a value between the ipv6 minimum and the link mtu. | The floor is RFC 8200 sec 5's 1280 octets. | RFC4861-6.3.4-SHOULD-8 |
| Set mtu refuses a value outside the rfc 4861 condition. | One octet under the RFC 8200 sec 5 minimum, and one octet over the link MTU bind took, are both outside the RFC 4861 sec 6.3.4 condition. |  |
| Set flags raises then lowers. | The raised bits go up, then the cleared bits come down, so a bit named in both ends down. | RFC1122-3.3.7-SHOULD-3 |
| The security parameters of an interface. |  |  |
| Set offload round trips. |  |  |
| Find4 reports the interface holding the address. | The interface holding it is the one reported. | RFC1122-3.2.1.3-MUST-9 RFC1812-4.2.2.11-MUST-12 |
| Find4 reports err on an address no interface holds. | No interface holds it, and no later tick puts it on one, so the miss is ERR rather than BUSY. A caller told BUSY would retry a lookup that can never answer differently. |  |
| Find4 never answers for the unspecified address. | A zeroed entry holds address 0, so an interface would answer a search for 0.0.0.0 that is not its own. That is the address a host does not have yet, so neither an unbound interface, nor a bound one still waiting on a DHCP lease, nor a configured one holds it. | RFC1122-3.2.1.3-MUST-1 |
| Local4 puts only broadcast and multicast on an unaddressed link. | The same zeroed entry carries mask 0, and RFC 1122 sec 3.3.1.1 (b) extracts with the mask, so every destination would match one that has none. Only sec 3.3.1.1's two special cases, "For a limited broadcast or a multicast address, simply pass the datagram to the link layer for the appropriate interface", stay on the link - which is what lets a host that has not learned its address reach a DHCP server. |  |
| Local4 extracts both addresses with the mask. | RFC 1122 sec 3.3.1.1 (b): "If the IP destination address bits extracted by the address mask match the IP source address bits extracted by the same mask, then the destination is on the corresponding connected network". 10.0.0.99 and 10.0.0.5 match under 255.255.255.0; 10.0.1.99 does not. RFC 1122 prints no numeric example, so these are its notation filled in. |  |
| Local4 follows the mask it was given. | A wider mask puts the same pair on one network: 10.0.1.99 and 10.0.0.5 match under 255.255.0.0. |  |
| Local4 passes a limited broadcast and a multicast to the link. | RFC 1122 sec 3.3.1.1: "For a limited broadcast or a multicast address, simply pass the datagram to the link layer for the appropriate interface", so neither is routed through a gateway whatever the mask extracts. |  |
| Local4 answers per interface on a multihomed host. | RFC 1122 sec 3.3.4 is the multihomed case: two interfaces, each with its own mask, each answering for its own connected network. |  |
| An interface has more than one address. |  | RFC791-2.3-MUST-2 RFC791-3.2-MUST-6 RFC791-3.2-MUST-7 |
| A peer has the address of its own network. | The longest mask decides where two of them have the peer. |  |
| The addresses of an interface have a bound. |  |  |
| An address is in one place. | An address goes on one interface, and in one slot of it. |  |
| An address that no host has is refused. |  |  |
| The addresses go with the link and not with the flag. |  |  |
| A link with a mask of 31 bits has two hosts. |  | RFC3021-2.1-MUST-1 |
| The interface records of two borrows are independent. | Two stacks are two borrows. The same index in each holds its own interface, and a call on one reports its own record however the other one was driven in between. |  |
| Add addr6 then get addr6 round trips. | RFC 4291 sec 2.2's own example address, assigned and read back with the RFC 4862 sec 2 state and the RFC 4861 sec 4.6.2 lifetimes it was given. |  |
| Add addr6 fills the slots then reports busy. | The interface takes IDEMIP_IP6_ADDRESSES of them, and the one past that is BUSY, not ERR: RFC 4862 sec 5.5.4 invalidates a slot when its valid lifetime expires, so a later tick frees one. |  |
| Add addr6 rewrites an address the interface already holds. | RFC 4862 sec 5.5.3 e) resets the lifetimes of an address the interface already holds rather than taking a second slot for it. |  |
| Add addr6 refuses the unspecified address. | RFC 4291 sec 2.5.2, of 0:0:0:0:0:0:0:0: "It must never be assigned to any node." | RFC4291-2.5.2-MUST-1 |
| Add addr6 refuses a multicast address. | The slots carry the RFC 4862 sec 2 states, which sec 5.4 reaches through Duplicate Address Detection, "performed on all unicast addresses", so a group address has no state here to hold. | RFC4291-2.7-MUST-1 |
| Add addr6 refuses the loopback address off a loopback interface. | RFC 4291 sec 2.5.3, of 0:0:0:0:0:0:0:1: "It must not be assigned to any physical interface. ... may be thought of as the Link-Local unicast address of a virtual interface (typically called the 'loopback interface')". | RFC4291-2.5.3-MUST-1 |
| Add addr6 refuses an unbound interface. | An interface with no link is not an interface RFC 4291 sec 2.1 assigns an address to. |  |
| Remove addr6 frees the slot. | RFC 4862 sec 2, an invalid address "is not assigned to any interface", which is what the slot holds after the remove. |  |
| Find addr6 reports the interface and the slot. | RFC 4862 sec 5.4.3 matches a Target Address against the interface's own addresses. The search runs over every interface, so it reports which one as well as which slot. |  |
| Get addr6 refuses a free slot. | A free slot holds RFC 4862 sec 2's invalid address, which carries neither a state nor a lifetime. |  |
| An address added before the first tick keeps its whole lifetime. | The lifetime is seconds (RFC 4861 sec 4.6.2) and the sweep runs on milliseconds, so 30 seconds is reached at 30000 ms after the address was taken. RFC 4862 sec 5.5.3 e) measures a lifetime from the advertisement that carried it, so an address carries its whole lifetime from the moment it is assigned and not from whenever a sweep last ran. add_addr6 stamped its deadlines from the clock the last tick left in the context, and before the first tick that clock is zero: an address added during bring-up on a host that had been up sixty seconds was already past its valid lifetime when the first tick read the real count, and the sweep retired it. Every other case here ticks before it adds, which is the one order that hides it. |  |
| Tick deprecates a preferred address when its preferred lifetime expires. |  |  |
| Tick invalidates an address when its valid lifetime expires. | The slot returns to the free state, so the address is gone from the interface. |  |
| Tick invalidates a tentative address whose valid lifetime expired. | RFC 4862 sec 5.4: a tentative address "is not considered assigned to an interface in the usual sense", and its valid lifetime still runs, so the sweep retires it as well. |  |
| Tick leaves an infinite lifetime where it is. | RFC 4862 sec 5.4 adds that "A link-local address has an infinite preferred and valid lifetime". |  |
| Tick counts every address it moved. | The sweep is the whole table, so it counts every address it moved, across interfaces. |  |
| Unbind drops every address on the interface. | Unbinding an interface drops every address on it, RFC 4862 sec 2's invalid address being "not assigned to any interface". |  |
| The addr6 tables of two borrows are independent. | Two borrows hold two address tables. The same address in each is two different slots' octets, and a sweep on one moves nothing in the other. |  |
| The mask says which fields the rule reads. | sec 3.2.1.3: "IP addresses are not permitted to have the value 0 or -1 for any of the &lt;Host-number>, &lt;Network-number>, or &lt;Subnet-number> fields (except in the special cases listed above)." The mask says where those fields are, so it decides what the rule reads: a mask with no host field has no host field to be all zeros or all ones, and { 0, 0 } is one of the special cases - "a source address as part of an initialization procedure by which the host learns its own IP address" - which is left through. | RFC1122-3.2.1.3-MUST-1 |
| A mask that is no prefix is refused. | The check there: "the mask is not all 1 bits, and it is ... either zero or else the 8 highest-order bits are on." RFC 3021 and the routes to one host have masks of 31 and 32 bits, so a long mask stays. A mask with a gap is no prefix. | RFC1122-3.2.2.9-SHOULD-2 RFC1812-2.2.5.1-SHOULD-1 RFC1812-2.2.5.2-SHOULD-1 RFC1812-2.2.5.2-SHOULD-2 |
| An address is taken on its own terms and its lifetimes in order. | RFC 4291 sec 2.5.3: the loopback address is "0:0:0:0:0:0:0:1" and no other, so ::2 is an address like any other. RFC 4862 sec 5.4 gives an address one of the states this build names, and sec 2's valid lifetime "must be greater than or equal to the preferred lifetime": neither a state past the last one nor lifetimes the wrong way round is an address this interface can hold. |  |
| The wait reaches each lifetime. | RFC 4862 sec 5.5.4: the preferred lifetime ends and then the valid one, and the wait names each. An infinite lifetime has no end. One past the span of the clock has a wait that ends before the clock wraps, so no wrap is lost. |  |

## `test_sixrd_if`

| Behavior | More | Rule |
| --- | --- | --- |
| The row and the route go with the domain. | The row is down until there is a domain, and each of the two parts goes with it. | RFC4213-3.2.1-MUST-1 RFC4213-3.2.1-SHOULD-1 RFC4213-3.2.1-MUST-2 RFC5969-7.1.1-MUST-4 RFC5969-9.1-SHOULD-1 |
| A domain that is not valid ends the tunnel. | A domain that cannot be one, and a site with no address, end the tunnel that is there. |  |
| A tunnel that is down has no peer. | The end of the tunnel for a packet, and the test of one that came. A tunnel that is down has neither. |  |
| A bind refuses what makes no tunnel. |  |  |
| An entry refuses a borrow that is not ready. |  |  |
