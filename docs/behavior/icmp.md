# What `icmp` does

The cases of `test/` make this page, and `tools/dev_env/behavior.py --write` writes it.

## `test_icmp`

| Behavior | More | Rule |
| --- | --- | --- |
| Rfc792 common fields are the first word. | RFC 792 Message Formats: "The first octet of the data portion of the datagram is a ICMP type field", then Code, then a 16-bit Checksum. Every figure draws the same first word. |  |
| Rfc792 summary of message types. | RFC 792 "Summary of Message Types", read as printed: 0, 3, 4, 5, 8, 11, 12, 13, 14, 15, 16. |  |
| Rfc1122 error and query classes. | RFC 1122 sec 3.2.2 sorts the type space into errors and queries, and the errors are the five listed there. The split gates "An ICMP error message MUST NOT be sent as the result of receiving an ICMP error message", so a type on the wrong side of it turns into a message storm. | RFC1122-3.2.2-MUST-4 |
| Rfc792 echo figure offsets. | RFC 792 Echo or Echo Reply: Identifier at octet 4, Sequence Number at 6, Data from 8. |  |
| Echo vector carries a valid checksum. | The vector's own checksum verifies: RFC 1071 sec 1, a span carrying its checksum sums to all ones. |  |
| Rfc792 echo reply is the request retyped. | The expected bytes are the request's with those two changes and nothing else. | RFC792-0-MUST-8 |
| Rfc1122 echo reply returns every data octet. | The identifier and sequence number ride along: "The echoer returns these same values in the echo reply." | RFC792-0-MUST-8 RFC1122-3.2.2.6-MUST-3 |
| Rfc792 odd length echo pads with one zero octet. | RFC 792, Echo checksum: "If the total length is odd, the received data is padded with one octet of zeros for computing the checksum." The pad is not sent, so a nine-octet payload and the same nine followed by a zero reach the same checksum. |  |
| Build echo reproduces the vector. | A fresh echo request, built rather than transformed. Same octets as the vector, so the checksum is the same number. |  |
| Rfc792 destination unreachable codes. | RFC 792, type 3: "0 = net unreachable; 1 = host unreachable; 2 = protocol unreachable; 3 = port unreachable; 4 = fragmentation needed and DF set; 5 = source route failed." |  |
| Rfc1122 destination unreachable added codes. |  | RFC1122-3.2.2.1-SHOULD-1 |
| Rfc1122 port unreachable message. | RFC 1122 sec 3.2.2.1: a host generates code 3 when the transport "is unable to demultiplex the datagram". The message is type 3, the unused word is zero, and the quoted datagram follows at octet 8 unchanged: "this header and data MUST be unchanged from the received datagram". | RFC1122-3.2.2-MUST-2 RFC1122-3.2.2.1-SHOULD-1 |
| Rfc792 unused word is zero when sent. | Types 3 and 11 label the word at octet 4 unused. Type 4 does too, and RFC 6633 sec 3 has a host send none. | RFC792-0-MUST-3 |
| Rfc792 time exceeded codes. | RFC 792, type 11: "0 = time to live exceeded in transit; 1 = fragment reassembly time exceeded." "Code 0 may be received from a gateway. Code 1 may be received from a host." |  |
| Rfc792 reassembly time exceeded message. | RFC 792: a host "reassembling a fragmented datagram" that times out "may send a time exceeded message", which is code 1. |  |
| Rfc792 and rfc1122 parameter problem codes. | RFC 792, type 12: "0 = pointer indicates the error." RFC 1122 sec 3.2.2.5 adds "Code 1 = required option is missing." |  |
| Rfc792 parameter problem pointer at octet four. | RFC 792: the Pointer is the first octet of the third word, and "(if there are options present) 20 indicates something is wrong with the type code of the first option". The remaining 24 bits of that word are unused, so they are zero when sent. |  |
| Rfc792 pointer one is the type of service octet. | RFC 792: "For example, 1 indicates something is wrong with the Type of Service", which is octet 1 of the RFC 791 header. |  |
| Rfc792 redirect codes. | RFC 792, type 5: "0 = Redirect datagrams for the Network. 1 = Redirect datagrams for the Host. 2 = ... for the Type of Service and Network. 3 = ... for the Type of Service and Host." |  |
| Rfc792 redirect gateway address. | RFC 792 Redirect puts the "Gateway Internet Address" in the third word, where the other error types have an unused one. RFC 1122 sec 3.2.2.2: "A host receiving a Redirect message MUST update its routing information accordingly", so this end reads that address. | RFC1122-3.2.2.2-MUST-1 |
| Rfc792 error quotes header plus sixty four bits. | The quoted header is IHL 32-bit words, so the message grows with the options the original carried. | RFC1122-3.2.2-MUST-2 |
| Rfc792 timestamp figure offsets. | RFC 792 Timestamp or Timestamp Reply: the echo fields, then Originate, Receive and Transmit Timestamps, each "32 bits of milliseconds since midnight UT". |  |
| Rfc792 nonstandard timestamp high order bit. |  |  |
| Rfc792 information request is eight octets. | RFC 792 Information Request or Information Reply: the figure ends at the Sequence Number, so the message is eight octets and carries no data. |  |
| Accessors read the same at an odd offset. | A message lands 14 octets into an Ethernet frame plus 20 of internet header, so octet 2 of the checksum sits at an odd address. Every accessor assembles its field from bytes, so the same message read at an odd offset gives the same answers. |  |
| Building twice gives the same bytes. | A build helper writes the message and nothing else: the same call on the same bytes gives the same bytes, and the octets past the length it was handed never move. The canary tearDown checks covers the far side; this covers repeating the call. |  |

## `test_icmp6_in`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. |  |  |
| Uncleared borrow refuses work. |  |  |
| Clear fills the token bucket. | RFC 4443 sec 2.4 (f) allows "up to B error messages to be transmitted in a burst", so a cleared borrow starts with a full bucket. |  |
| Two borrows share no byte. |  |  |
| The token bucket is per borrow. | The sec 2.4 (f) bucket lives in the borrow, so draining one leaves the other's full. |  |
| A call is a function of its borrow alone. |  |  |
| An echo request is answered with an echo reply. | sec 4.1: "Every node MUST implement an ICMPv6 Echo responder function that receives Echo Requests and originates corresponding Echo Replies." sec 4.2 gives the reply Type 129. | RFC4443-2-MUST-1 RFC4443-4.1-MUST-1 RFC4443-4.2-MUST-1 RFC8504-5.8-MUST-1 |
| The echo reply returns the data entirely and unmodified. | sec 4.2: "The data received in the ICMPv6 Echo Request message MUST be returned entirely and unmodified in the ICMPv6 Echo Reply message." | RFC4443-4.2-MUST-4 |
| An echo request from the unspecified address is discarded. | RFC 4291 sec 2.5.2: "The unspecified address must not be used as the destination address of IPv6 packets", so an Echo Request from there gets no reply. | RFC4291-2.5.2-MUST-2 |
| An echo request with no data is answered. | sec 4.1: "Data: Zero or more octets of arbitrary data." |  |
| The echo reply checksum covers the pseudo header. | sec 2.3 prepends the RFC 8200 sec 8.1 pseudo-header, so the reply's checksum only verifies against the addresses the reply will carry. |  |
| The reply to a unicast request takes its destination as the source. | sec 4.2: "The source address of an Echo Reply sent in response to a unicast Echo Request message MUST be the same as the destination address of that Echo Request message." | RFC4443-2.2-MUST-1 RFC4443-2.2-MUST-2 RFC4443-4.2-MUST-2 |
| A multicast echo request is answered from the interface address. | sec 4.2: "An Echo Reply SHOULD be sent in response to an Echo Request message sent to an IPv6 multicast or anycast address. In this case, the source address of the reply MUST be a unicast address belonging to the interface on which the Echo Request message was received." | RFC4443-4.2-SHOULD-2 RFC4443-4.2-MUST-3 |
| An anycast echo request is answered from the interface address. |  |  |
| An arriving echo reply goes to the user. | sec 4.2: "Echo Reply messages MUST be passed to the process that originated an Echo Request message." | RFC4443-4.2-MUST-5 |
| Recv refuses an out buffer short of the whole reply. | sec 4.2 states no truncation, so a buffer that cannot return the data entirely builds nothing, and no later call on the same operands succeeds. |  |
| A bad checksum is discarded. | sec 2.3 covers the message and the pseudo-header, so a message that does not sum is not the one that was sent. |  |
| An informational message of unknown type is discarded. | sec 2.4 (b): "If an ICMPv6 informational message of unknown type is received, it MUST be silently discarded." | RFC4443-2.4-MUST-1 RFC4443-2.4-MUST-3 |
| An error message of unknown type reaches the upper layer. | sec 2.4 (a): "If an ICMPv6 error message of unknown type is received at its destination, it MUST be passed to the upper-layer process that originated the packet that caused the error". | RFC4443-2.4-MUST-1 RFC4443-2.4-MUST-2 |
| Destination unreachable reaches the upper layer protocol. | sec 2.4 (d): "the upper-layer protocol type is extracted from the original packet (contained in the body of the ICMPv6 error message) and used to select the appropriate upper-layer process". | RFC4443-3.1-MUST-3 |
| An error whose body is shorter than an ipv6 header is a length error. | A body too short to hold an IPv6 header at all is a length error of the message itself, which RFC 4293 counts: icmpStatsInErrors is "The number of ICMP messages that the entity received but determined as having ICMP-specific errors (bad ICMP checksums, bad length, etc.)". |  |
| A truncated quote is dropped without being counted an error. | The two outcomes sec 2.4 (d) names as ordinary: a quote whose chain does not close, "One example of such a case is an ICMPv6 message with an unusually large amount of extension headers that does not have the upper-layer protocol type due to truncation of the original packet to meet the minimum IPv6 MTU limit", and one whose Next Header is 59. sec 2.4 (c) makes the quote "as much of invoking packet as possible", so neither is an ICMP-specific error of the received message. |  |
| Time exceeded reaches the upper layer process. | sec 3.3, Upper Layer Notification: "An incoming Time Exceeded message MUST be passed to the upper-layer process if the relevant process can be identified (see Section 2.4, (d))." | RFC4443-3.3-MUST-2 |
| Packet too big reports the mtu. | sec 3.2: "MTU: The Maximum Transmission Unit of the next-hop link." | RFC4443-3.2-MUST-2 |
| Parameter problem reports the pointer. | sec 3.4: "Pointer: Identifies the octet offset within the invoking packet where the error was detected." | RFC4443-3.4-MUST-2 |
| The message is found behind an extension header. | RFC 8200 sec 4: "the first one that is not an extension header indicates that the next item in the packet is the corresponding upper-layer header", so the message is found behind the chain. |  |
| Recv refuses a packet that is not version six. |  |  |
| Recv refuses a packet whose next header is not icmpv6. |  |  |
| Recv refuses a null packet and a null out. |  |  |
| Recv refuses a payload length past the readable octets. | A Payload Length naming more than the caller can read is a truncated packet, not a message. |  |
| A port unreachable is built. | sec 3.1: "A destination node SHOULD originate a Destination Unreachable message with Code 4 in response to a packet for which the transport protocol (e.g., UDP) has no listener". | RFC4443-3.1-SHOULD-2 |
| An error goes back to the invoking source. | sec 3.1: "Destination Address: Copied from the Source Address field of the invoking packet", and sec 2.2 (a) takes the invoking packet's own destination as the Source Address. | RFC4443-2.2-MUST-1 RFC4443-2.2-MUST-2 |
| An error for a destination that is not the nodes uses the interface address. | sec 2.2 (b): "If the message is a response to a message sent to any other address, such as - a multicast group address, - an anycast address implemented by the node, or - a unicast address that does not belong to the node ... the Source Address of the ICMPv6 packet MUST be a unicast address belonging to the node." The last of those three is the one that matters most: a packet this node only forwards toward carries a Destination Address that is somebody else's, and copying it into the Source Address of an error the node originates puts that party's address on a packet they did not send. | RFC4443-2.2-MUST-3 |
| An error for an anycast destination uses the interface address. | The same rule over the anycast case sec 2.2 (b) names in its own words. An anycast address the node implements is reachable at this node, so the destination is not "somebody else's" - and sec 2.2 (b) still bars it, because the Source Address must be a unicast address. |  |
| An error checksum covers the pseudo header. | sec 2.3, over the message the caller will send between those two addresses. |  |
| The quote is clamped to the minimum ipv6 mtu. | sec 2.4 (c): "Every ICMPv6 error message (type &lt; 128) MUST include as much of the IPv6 offending (invoking) packet ... as possible without making the error message packet exceed the minimum IPv6 MTU". | RFC4443-2.4-MUST-4 |
| Error refuses a type outside section three. | A type outside sec 3 is a bad argument rather than a suppression. |  |
| Error refuses a buffer short of the message. |  |  |
| Error refuses a null invoking packet and a null out. |  |  |
| No error about an icmpv6 error message. | (e.1) "An ICMPv6 error message." | RFC4443-2.4-MUST-5 |
| An error about an icmpv6 echo request is allowed. | sec 2.1 sorts the two classes by the high-order bit, so an informational message is not an error and (e.1) does not reach it. |  |
| No error about a redirect. | RFC 4443 sec 2.4 (e.2): "An ICMPv6 redirect message [IPv6-DISC].", which RFC 4861 sec 4.5 gives Type 137. |  |
| No error about a multicast destination. | (e.3) "A packet destined to an IPv6 multicast address." |  |
| Packet too big is allowed to a multicast destination. | (e.3) exception (1): "the Packet Too Big Message (Section 3.2) to allow Path MTU discovery to work for IPv6 multicast". |  |
| The multicast exception sources the error from the interface. | sec 2.2 (b): a reply to a packet sent to a multicast address takes "a unicast address belonging to the node" as its Source Address. | RFC4443-2.2-MUST-3 |
| Parameter problem code two is allowed for an option typed ten. | (e.3) exception (2): "the Parameter Problem Message, Code 2 (Section 3.4) reporting an unrecognized IPv6 option (see Section 4.2 of [IPv6]) that has the Option Type highest-order two bits set to 10". |  |
| Parameter problem code two is refused for an option typed eleven. | RFC 8200 sec 4.2's "11" action sends the same message "only if the packet's Destination Address was not a multicast address", so the exception is not this one and (e.3) stands. | RFC8200-4.2-MUST-3 |
| Parameter problem code two is allowed to a unicast destination. | The same option to a unicast destination is answered whatever the action bits are. |  |
| No error about a link layer multicast. | (e.4) "A packet sent as a link-layer multicast" |  |
| No error about a link layer broadcast. | (e.5) "A packet sent as a link-layer broadcast" |  |
| The link layer exceptions carry from e3. | "(the exceptions from e.3 apply to this case, too)", stated for both (e.4) and (e.5). |  |
| No error about an unspecified source. | (e.6) "the IPv6 Unspecified Address" |  |
| No error about a multicast source. | (e.6) "an IPv6 multicast address" |  |
| No error about a known anycast source. | (e.6) "an address known by the ICMP message originator to be an IPv6 anycast address" |  |
| A suppressed error never becomes ok or busy on a retry. | The (e) rules refuse forever, so a retry with the same operands never becomes OK, and never BUSY. |  |
| A suppressed error spends no token. | A rule refusal never spends a token: sec 2.4 (f) limits what is originated, and nothing was. |  |
| The bucket allows a burst of b and then reports busy. | "allowing up to B error messages to be transmitted in a burst, as long as the long-term average is not exceeded", so the B+1st in the same millisecond makes no progress now. |  |
| A token refills and the retry succeeds. | BUSY means a retry can succeed later, and the clock is what makes it so: one token lands every IDEMIP_ICMP6_ERR_TOKEN_MS. This is the line between BUSY and ERR. |  |
| A long gap refills the bucket to b and no further. | A gap of a whole bucket or longer refills it, and the count stops at B rather than running past it. |  |
| The long term average is n per second. | The average sec 2.4 (f) holds to is N per second: ten tokens over ten intervals is one burst again. | RFC4443-2.4-MUST-6 RFC4443-2.4-SHOULD-1 |
| A built error repeats. | An error the rules allow is built the same way however many times it is asked for, once a token is there for it. |  |
| The entries refuse a call that names no packet or nowhere to put one. | Each entry works over a packet the caller holds, into a buffer the caller holds, on an interface address the caller holds. A call missing one of those has nothing to work from and no later call supplies it, so it is ERR rather than a message that came to nothing. |  |
| An invoking packet that is not ipv6 and a type that is not an error. | RFC 8200 sec 3 gives the header a Version of 6, and an invoking packet that is not one is not a packet this node sent or received. RFC 4443 sec 3 defines four error types, so a type outside them is not an error message to originate. |  |
| The invoking type is read only where the packet carries one. | RFC 4443 sec 2.4 (e.1) and (e.2) read the type at the head of the invoking packet's own ICMPv6 message. A packet that carries something else, one whose chain does not close, and a later fragment - which RFC 8200 sec 4.5 leaves without that head - each carry no type to read, so the rule that would have refused an error about an error has nothing to refuse. |  |
| The unrecognized option exception reads the octet the pointer names. | RFC 4443 sec 3.4's Pointer "identifies the octet offset within the invoking packet where the error was detected", and sec 2.4 (e.3)'s second exception is a Parameter Problem Code 2 about an option "that has the Option Type highest-order two bits set to 10". A pointer past the packet points at no option, and an option whose two bits are anything else is not that exception. |  |
| An error message shorter than its own header is discarded. | RFC 4443 sec 3 gives an error message four octets behind its type and code before the invoking packet starts, so a message shorter than that is not one of the four. |  |
| A header chain that runs off the end names no upper layer. | RFC 8200 sec 4 lays the extension headers out "between the IPv6 header and the upper-layer header", each naming the next, and a chain that runs off the end of the packet names no upper layer at all. Neither the reception path nor the origination path can read a type out of one. |  |
| The exception is the code it names and the types are the four sec 3 defines. | RFC 4443 sec 2.4 (e.3)'s second exception is a Parameter Problem "Code 2 ... reporting an unrecognized IPv6 option", so a Parameter Problem of another code about a multicast packet is not it and the rule holds. sec 3 numbers the four error types 1 through 4, so a type below the first is not one of them, the same way a type above the last is not. |  |
| A call with fewer octets than a header is refused. | RFC 8200 sec 3 fixes the header at forty octets, so fewer than that is not a packet either entry can read a source, a destination or a next header out of. |  |
| The token bucket refill stops at the top. | RFC 4443 sec 2.4 (f)'s rate limit is a token bucket, and a bucket that is already full takes no more: the refill stops at the top whatever time has passed. |  |
| An extended destination unreachable reports the field and the structure. | sec 4.4: a Destination Unreachable with a length attribute of 16 64-bit words carries a 128-octet field and the structure behind it. A build without IDEMIP_ENABLE_ICMP_MULTIPART reads the whole body as the quoted packet. |  |
| A length attribute past the message is discarded. | sec 9: "Improperly specified length attributes and other syntax problems may result in buffer overruns." A Time Exceeded whose length attribute runs past it is discarded. |  |
| An error refuses a nonzero unused field. | sec 3.1 and The RFC 4884 length attribute lies in it, so a message with no extension structure carries zero there. |  |
| The redirect of a router. | RFC 4861 sec 4.5 and sec 8.2: the target, the destination of the packet, the hardware address of the target "if known", and as much of the packet as the minimum MTU has room for. | RFC4861-4.1-MUST-1 RFC4861-4.1-MUST-2 RFC4861-4.2-MUST-2 RFC4861-4.2-MUST-3 RFC4861-4.3-MUST-1 RFC4861-4.3-MUST-2 RFC4861-4.4-MUST-2 RFC4861-4.4-MUST-3 RFC4861-4.5-MUST-2 RFC4861-4.5-MUST-3 RFC4861-4.5-SHOULD-1 RFC4861-4.6.2-MUST-3 RFC4861-4.6.2-MUST-4 RFC4861-4.6.2-MUST-6 RFC4861-4.6.2-MUST-7 RFC4861-4.6.3-MUST-1 RFC4861-4.6.3-MUST-2 RFC4861-4.6.4-MUST-1 RFC4861-4.6.4-MUST-2 RFC4861-9-MUST-7 |
| A redirect that a router does not send. | RFC 4861 sec 8.2: the target of a Redirect is the destination, or the link-local address of a router. A packet to a group gets none, and neither does one whose source is no single node. |  |
| The redirects of a router have a rate. |  | RFC4861-8.2-MUST-3 |

## `test_icmp_ext`

| Behavior | More | Rule |
| --- | --- | --- |
| A zero length attribute means no extensions. | A zero length attribute means no extensions, even when a valid structure lies at octet 128: sec 5.5 "If the length attribute is zero, the compliant application MUST determine that the message contains no extensions." | RFC4884-5.4-MUST-1 RFC4884-5.5-MUST-1 |
| A length attribute past the body is refused. | "Improperly specified length attributes and other syntax problems may result in buffer overruns." |  |
| A field that fills the body carries no structure. | A field that fills the body leaves no octet for a structure, and needs no 128 octets. |  |
| A structure behind a short field is refused. | sec 4: a structure follows a field of at least 128 octets. | RFC4884-3-MUST-1 RFC4884-4-MUST-4 |
| A structure with no checksum is split. | sec 7: "An all-zero value means that no checksum was transmitted." |  |
| A checked structure of two objects is split. | A longer field, and a structure of two objects whose checksum holds. |  |
| A structure whose checksum fails is refused. | sec 9: "The extension checksum must be verified." |  |
| A structure with no object is refused. | sec 7: "exactly one Extension Header followed by one or more objects". |  |
| A structure of another version is refused. | sec 7: "This is version 2." |  |
| An object shorter than its header is refused. | sec 8: the Length counts "the object header and object payload", so it is at least four. |  |
| An object of part words is refused. | sec 8: "Each extension object contains one or more 32-bit words". |  |
| An object past the structure is refused. | An object that runs past the structure. |  |
| A tail shorter than an object header is refused. | Octets behind the last object that cannot hold an object header. |  |

## `test_icmp_in`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. | Nothing to report into, so nothing is written and nothing faults. |  |
| Uncleared borrow refuses work. | A borrow clear has not run on carries no mark, so every entry refuses it rather than reading a context of whatever the caller's .bss held. |  |
| Clear reports ok and zeroes the block. |  |  |
| Two borrows share no byte. | The borrow IS the instance, and the operand block is in it, so two message paths share no byte. This is the property the whole storage model rests on. |  |
| A call is a function of its borrow alone. | An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change what this one reports. This is the determinism the design is named for. |  |
| Echo request is answered with an echo reply. |  | RFC1122-3.2.2.6-MUST-1 |
| A message from no address is discarded. | An Echo Request from there has no one to answer, and an error message from there has no sender. | RFC1812-4.2.2.11-MUST-3 RFC1812-4.2.2.11-MUST-5 |
| Echo reply carries the data entirely. |  | RFC1122-3.2.2.6-MUST-3 RFC1812-4.3.3.6-MUST-7 |
| Echo reply checksum verifies. | RFC 792: "the checksum recomputed", over the reply as it will be sent. |  |
| Echo reply source is the specific destination. |  | RFC1122-3.2.2.6-MUST-2 RFC1122-3.3.4.2-SHOULD-1 RFC1812-4.3.3.6-MUST-6 |
| Echo to a broadcast destination is discarded. | IDEMIP_ICMP_ECHO_BROADCAST is zero, so this build discards it. |  |
| The option to ignore each echo request. | An Echo Reply still goes to its user. | RFC1812-4.3.3.6-SHOULD-1 |
| Echo to a multicast destination is discarded. |  |  |
| Echo reply is truncated to the maximum transmission size. |  | RFC1122-3.2.2.6-MUST-4 |
| An arriving echo reply goes to the user. |  | RFC1122-3.2.2.6-MUST-5 RFC1812-4.3.3.6-MUST-4 RFC1812-4.3.3.6-MUST-5 |
| A bad checksum is discarded. | RFC 792 fixes the checksum over "the ICMP message starting with the ICMP Type", so a message that does not sum is not the one that was sent. |  |
| An unknown type is discarded. |  | RFC1122-3.2.2-MUST-1 RFC1122-3.2.2.9-MUST-7 RFC1122-3.2.2.9-MUST-8 |
| An information request is discarded. |  | RFC1122-3.2.2.7-SHOULD-1 RFC1812-4.3.3.7-SHOULD-1 |
| A timestamp request is discarded. | This build does not, so the message is discarded rather than answered. |  |
| A message shorter than the common header is discarded. | RFC 792 puts Type, Code and Checksum at the head of every message, so anything shorter carries no message at all. |  |
| An echo shorter than its header is discarded. | An Echo shorter than its own Identifier and Sequence Number carries neither. |  |
| Recv refuses a datagram the internet layer would discard. | A datagram idemip_ip4_verify refuses never reaches ICMP, so handing one here is a caller fault and no later call on the same bytes succeeds. |  |
| Recv refuses a null datagram and a null out. |  |  |
| Recv refuses an out buffer below the echo header. | A buffer that cannot hold even an echo head can never hold a reply, so the refusal is ERR and not BUSY: retrying it forever makes no progress. |  |
| Destination unreachable demuxes on the quoted protocol. |  | RFC1122-3.2.2-MUST-3 RFC1122-3.2.2.1-MUST-1 RFC1122-3.4-MUST-6 RFC1122-3.4-MUST-7 RFC1122-4.1.3.3-MUST-1 |
| Time exceeded and parameter problem reach the transport. | The other two error types RFC 1122 sec 3.2.2.4 and sec 3.2.2.5 pass to the transport layer take the same path. | RFC1122-3.2.2.4-MUST-1 RFC1122-3.2.2.5-MUST-1 RFC1812-4.3.3.4-MUST-1 |
| A source quench is discarded and reaches no transport. | RFC 9293 sec 3.9.2.2 has the same rule as MUST-55. No transport acts on one, so the IP layer discards it and passes it to none. | RFC6633-3-MUST-2 RFC6633-4-MUST-1 RFC6633-5-MUST-1 RFC6633-5-MUST-2 RFC6633-6-MUST-1 RFC6633-8-MUST-1 RFC9293-3.9.2.2-MUST-2 RFC9293-B-MUST-2 |
| A redirect reports the gateway. | RFC 792 puts the new first hop in the Gateway Internet Address. | RFC1122-3.2.2.2-MUST-1 RFC1122-3.2.2.2-MUST-2 |
| A redirect naming an off link gateway is discarded. |  | RFC1122-3.2.2.2-SHOULD-2 |
| A redirect naming a broadcast or multicast gateway is discarded. | A gateway address that is on the subnet but names no single host is not a first hop either: RFC 1122 sec 3.2.1.3 (e) makes the all-ones host part the subnet's directed broadcast. |  |
| An accepted redirect reports the destination it names. | The second half of sec 3.2.2.2 is "or if the source of the Redirect is not the current first-hop gateway for the specified destination", which needs the route the caller holds. sec 3.3.1.2 (c) keys the route cache entry on the quoted datagram's Destination Address, so an accepted Redirect reports it. | RFC1122-3.2.2.2-SHOULD-2 |
| An error without a whole quoted header is discarded. | RFC 1122 sec 3.2.2 demuxes on the quoted internet header, so an error carrying less than a whole one names no transport entity. |  |
| A port unreachable is built. | RFC 1122 sec 3.2.2.1: a host "SHOULD generate Destination Unreachable messages with code ... 3 (Port Unreachable)". | RFC1122-3.2.2.1-SHOULD-1 |
| An error quotes a short datagram whole. |  | RFC1122-3.2.2-MUST-2 |
| An error checksum verifies. | RFC 792 recomputes the checksum over the whole message, quote included. |  |
| An error goes back to the datagrams source. | RFC 792 sends every error to "The source network and address from the original datagram's data". |  |
| A parameter problem carries the pointer. | RFC 792: "The pointer identifies the octet of the original datagram's header where the error was detected", carried as the top octet of the word at offset 4. |  |
| No error about an icmp error message. | "An ICMP error message MUST NOT be sent as the result of receiving: an ICMP error message". | RFC1122-3.2.2-MUST-4 |
| An error about an icmp query is allowed. | RFC 1122 sec 3.2.2 names the five error types and groups the rest as queries, so an error about an Echo Request is allowed. RFC 792's introduction is wider: "no ICMP messages are sent about ICMP messages". RFC 1122 updates RFC 792 and states the narrower rule, so the narrower one is what runs. |  |
| No error about a limited broadcast destination. | "a datagram destined to an IP broadcast ... address", RFC 1122 sec 3.2.1.3 (c) "{ -1, -1 } Limited broadcast." | RFC1122-3.2.2-MUST-4 |
| No error about a subnet directed broadcast destination. | RFC 1122 sec 3.2.1.3 (e) "{ &lt;Network-number>, &lt;Subnet-number>, -1 } Directed broadcast to the specified subnet", which is the interface's own mask. |  |
| No error about a multicast destination. | RFC 1122: "or IP multicast address", which RFC 1112 sec 4 gives the high-order four bits 1110. | RFC1122-3.2.2-MUST-4 RFC1122-3.3.6-MUST-2 |
| No error about a link layer broadcast. | "a datagram sent as a link-layer broadcast", which | RFC1122-3.2.2-MUST-4 |
| No error about a non initial fragment. |  |  |
| An error about the first fragment is allowed. | Fragment zero is the one an error may be sent about, MF or not. |  |
| No error about a zero source. | "a datagram whose source address does not define a single host -- e.g., a zero address". | RFC1122-3.2.2-MUST-4 |
| No error about a loopback source. | "a loopback address", RFC 1122 sec 3.2.1.3 (g) "{ 127, &lt;any> }". |  |
| No error about a broadcast source. | "a broadcast address". |  |
| No error about a multicast source. | "a multicast address". |  |
| No error about a class e source. | RFC 1122: "or a Class E address", which RFC 1112 sec 4 gives the high-order four bits 1111. |  |
| A host does not originate a redirect. |  | RFC1122-3.2.2.2-SHOULD-1 |
| Error refuses a query type. | A query type is not one of the five RFC 1122 sec 3.2.2 groups as errors, so it is a bad argument rather than a suppression. |  |
| Error refuses a buffer short of the quote. | A buffer that cannot hold the head and the quote RFC 1122 sec 3.2.2 requires can never hold them, so this is ERR and never BUSY. |  |
| An error about a truncated datagram quotes what came. |  |  |
| A truncated icmp message that can be an error gets none. | The type of a message that was cut off before it is not known, so that one gets no error also. | RFC1122-3.2.2-MUST-4 |
| Error refuses a datagram the internet layer would discard. |  |  |
| Error refuses a null datagram and a null out. |  |  |
| A suppressed error never becomes ok on a retry. | Nothing here holds a resource a later call frees, so no entry ever reports BUSY: a refused error stays refused however many times it is asked for. |  |
| Originated errors are rate limited. | An error the rules allow is built the same way however many times it is asked for. | RFC1812-4.3.2.8-MUST-1 RFC1812-4.3.2.8-SHOULD-1 RFC1812-4.3.2.8-SHOULD-2 |
| A source quench is never sent. | The call is refused before the rate limit, so it spends no token and builds nothing. | RFC1812-4.3.3.3-SHOULD-1 RFC1812-5.3.6-SHOULD-1 RFC6633-3-MUST-1 |
| The rate limit is per borrow. | The bucket is one borrow's, so a burst through one does not spend another's tokens. |  |
| An error quotes a header with options whole. | RFC 1122 sec 3.2.2: an error carries "the Internet header and at least the first 8 data octets of the datagram that triggered the error; ... this header and data MUST be unchanged from the received datagram", so a header carrying RFC 791 sec 3.1 options is quoted whole, options included. | RFC1122-3.2.2-MUST-2 RFC1812-4.3.3.5-MUST-2 |
| A built error repeats. |  |  |
| A redirect naming a classful broadcast is discarded. | RFC 1122 sec 3.2.1.3 (d) and (f) are broadcasts under the network's own mask rather than the interface's, and RFC 791 sec 3.2 gives that mask by the leading bits: eight under a leading 0, sixteen under 10, twenty-four under 110. An interface that has not been given a mask yet leaves those the only forms there are, and a Redirect naming one of them names no single host. |  |
| A single host interface has no subnet broadcast. | An interface whose mask is all ones has no host part of its own, so RFC 1122 sec 3.2.1.3 (e) names nothing there and the classful forms are the only ones left to test. |  |
| A host whose address ends in ones gets its echo reply. | RFC 4632 sec 3.1 has prefixes and no classes, so the last address of a class C network is one more host where the mask is shorter. Each of the three gets its reply, and the last address of the subnet gets none. | RFC3021-2.1-MUST-1 |
| A redirect with no gateway field or no readable quote. | RFC 792's Redirect carries a gateway address and the datagram that provoked it. A message too short for the gateway field is not one, and one whose quote is not an IPv4 header names no destination for RFC 1122 sec 3.2.2.2's "first-hop gateway for the specified destination" to be tested on. | RFC1122-3.2.2.2-SHOULD-2 |
| The icmp error suppression reads the message the datagram carries. | RFC 1122 sec 3.2.2 keeps an ICMP error from being sent about "an ICMP error message" and about "a non-initial fragment" of any datagram, which are its clauses (1) and (4). The message it would be about is read out of the datagram, so a datagram that is not carrying one - because it is a later fragment, or because it is too short to hold the header - is not one of those, and the error goes. |  |
| An error about a datagram shorter than the quote carries what there is. | RFC 792: an error message carries "the internet header plus the first 64 bits of the original datagram's data", and a datagram with fewer than 64 bits behind its header carries what there is. |  |
| The token bucket refill stops at the top. | RFC 1812 sec 4.3.2.8's rate limit is a token bucket, and a bucket that is already full takes no more: the refill stops at the top whatever time has passed, so a gap long enough for two tokens with one to give back leaves the bucket full and not over. |  |
| A quote whose header length is below the minimum names no protocol. | RFC 791 sec 3.1 fixes the Internet Header Length at "the minimum value for a correct header is 5", so a quote claiming fewer than five words is not a header this stack can read a Protocol out of - the version alone is not enough to say it is one. |  |
| An extended time exceeded reports the field and the structure. | sec 4.2: a Time Exceeded with a length attribute of 32 words carries a 128-octet field and the structure behind it. A build without IDEMIP_ENABLE_ICMP_MULTIPART reads the whole body as the field. |  |
| A length attribute that fills the message reports no structure. | A length attribute that names the whole body leaves no structure behind the field. |  |
| A length attribute past the message is discarded. | sec 9: "Improperly specified length attributes and other syntax problems may result in buffer overruns." A Parameter Problem whose length attribute runs past it is discarded. |  |
| A malformed extension structure discards the message. | sec 9: "The extension checksum must be verified." A structure of the wrong version fails the same checks, and the message goes with it. |  |
| An error shorter than its head is discarded. | An error message that stops inside its own 8-octet head carries no field at all. |  |
| An error refuses a bit in a field its type leaves unused. | RFC 792: an unused field "is reserved for later extensions and must be zero when sent". RFC 1191 sec 4 puts the Next-Hop MTU in the low 16 bits of a Code 4 Destination Unreachable, and "The high-order 16 bits remain unused, and MUST be set to zero." The RFC 4884 length attribute lies in those bits, so a message with no extension structure carries zero there. | RFC792-0-MUST-3 RFC1191-4-MUST-2 |
| A reply has the precedence of its request. |  | RFC1812-4.3.2.5-SHOULD-2 RFC1812-4.3.2.5-MUST-3 |
| An error has the precedence of network control. | RFC 1812 sec 4.3.2.5: Destination Unreachable, Time Exceeded and Parameter Problem "SHOULD have their precedence value set to 6 (INTERNETWORK CONTROL) or 7 (NETWORK CONTROL)". The octet of the datagram in error gives nothing to it. | RFC1122-3.2.2-SHOULD-1 RFC1812-4.3.2.5-SHOULD-3 |
| An error quotes as much as 576 octets hold. | RFC 1122 sec 3.2.2 has the header and 8 octets as the least of it. | RFC1812-4.3.2.3-SHOULD-1 |
| A gateway originates a redirect for a host. |  | RFC1812-5.2.7.2-MUST-1 RFC1812-5.2.7.2-MUST-2 |
| An error of a gateway has no address of another host. | RFC 1812 sec 4.3.2.4: the source address "MUST be one of the IP addresses associated with the physical interface over which the ICMP message is transmitted". The destination of a datagram for another host is no such address. | RFC1812-4.3.2.4-MUST-1 |

## `test_icmp_probe`

| Behavior | More | Rule |
| --- | --- | --- |
| A node answers nothing by default. | "By default, ICMP Extend Echo functionality is disabled." "by default, all query types are disabled." "By default, the option to set the L-bit is enabled and the option to clear the L-bit is disabled." | RFC8335-4-MUST-1 RFC8335-8-MUST-1 |
| A source has only the queries of its prefix. | Sec 4 has the source authorized "for the L-bit setting" and "for the incoming ICMP Extended Echo Request type". A request that one of them does not cover gets no reply, so a Code tells a stranger nothing. | RFC8335-8-MUST-2 |
| A permit covers the bits of its prefix. |  |  |
| A full permit table refuses a new prefix. |  |  |
| An address or an interface that gets no reply. | Sec 4: a source that is not a unicast address and a destination that is a multicast one get no reply. "For each interface, determine whether ICMP Echo Request messages are accepted." |  |
| The answers have a rate limit. | "In order to protect local resources, implementations SHOULD rate-limit incoming ICMP Extended Echo Request messages." A source with no permit does not use the tokens of the others. | RFC8335-8-SHOULD-1 |
| The reply to a query by name. | Sec 3: the reply has the Identifier and the Sequence Number of the request, a State of 0, and the three bits. | RFC8335-2.1-MUST-1 RFC8335-3-MUST-2 RFC8335-3-MUST-3 RFC8335-4-MUST-1 RFC8335-4.1-MUST-1 RFC8335-4.1-MUST-2 RFC8335-4.1-MUST-4 RFC8335-4.1-MUST-5 RFC8335-8-MUST-1 |
| A query by index. |  |  |
| A query by address. | "that address can be a member of any address family." More than one interface with it is Code 4. | RFC8335-2.1-MUST-4 |
| A query about a second address. | A second address answers a query as the first one does, and it runs IPv4 on the interface on its own. |  |
| The three bits of an interface. | Sec 3: the A-bit needs an active interface, and the 4-bit and the 6-bit need the A-bit. |  |
| The state of an arp row. | RFC 826 has no states, so a row that waits for its REPLY is Incomplete and a whole one is Reachable. |  |
| The state of a neighbor cache entry. | RFC 7048 sec 3 has UNREACHABLE for a neighbor whose solicitations got no answer, which is Failed here. |  |
| A neighbor by its link address. | An 802 address can be in both tables: "maps to multiple IPv4 ARP or IPv6 Neighbor Cache entries". | RFC8335-4.1-MUST-3 |
| A malformed query. |  | RFC8335-2.1-MUST-4 RFC8335-3-MUST-1 RFC8335-4.1-MUST-1 |
| The extension structure of a query. | RFC 4884 sec 7: the structure has version 2, and its checksum is good or zero. |  |
| A malformed query of a stranger gets no reply. | A query with no readable kind gets its Code only from a source that has some kind. |  |
| A name is of one interface. |  |  |
| A call that cannot be judged is refused. |  |  |
| A node with no tables. | With no tables, the node has no interface and no neighbor to tell of. |  |
| A row by its place. | The two tables can report a row by its place, which does not make it younger. |  |
| A request that this node sends. | Each request that this unit builds is one that it answers, with the ICMP checksum of its version. | RFC8335-2-MUST-3 RFC8335-2-MUST-4 RFC8335-2-MUST-5 RFC8335-2-MUST-6 RFC8335-2-MUST-7 RFC8335-2.1-MUST-2 RFC8335-2.1-MUST-3 RFC8335-4-MUST-4 |
| A request that no node may send. | Sec 2: "If the L-bit is clear, the Interface Identification Object MUST identify the probed interface by address." | RFC8335-2-MUST-7 |
| A frame with a request gets a reply. | Sec 4 has the reply go with a TTL of 255, CS0 and DF, so the path says which reply it is. |  |
| A frame with a request that gets none. | "The node does not recognize ICMP Extended Echo Request messages", and a request that the policy refuses. | RFC8335-4-MUST-1 |

## `test_icmpv6`

| Behavior | More | Rule |
| --- | --- | --- |
| Rfc4443 sec21 head fields read out of the message. | The figure is Type, Code, Checksum, then Message Body. These bytes are read out at those offsets. |  |
| Rfc4443 sec21 type class split. | sec 2.1: "error messages have message types from 0 to 127; informational messages have message types from 128 to 255." |  |
| Rfc4443 sec21 assigned types. | The type numbers sec 2.1 lists for the messages sections 3 and 4 describe. |  |
| Rfc4443 sec3 body word is one field. | The 32-bit field sec 3 puts at offset 4 is one field under three names, so all three offsets are the head of the Message Body. |  |
| Rfc2710 sec31 mld types. | All three are informational by RFC 4443 sec 2.1, so a node that does not implement MLD silently discards them under sec 2.4 (b). |  |
| Rfc4443 sec31 destination unreachable codes. | sec 3.1: "0 - No route to destination / 1 - Communication with destination administratively prohibited / 2 - Beyond scope of source address / 3 - Address unreachable / 4 - Port unreachable / 5 - Source address failed ingress/egress policy / 6 - Reject route to destination". |  |
| Rfc4443 sec33 time exceeded codes. | sec 3.3: "0 - Hop limit exceeded in transit / 1 - Fragment reassembly time exceeded". |  |
| Rfc4443 sec34 parameter problem codes. | sec 3.4: "0 - Erroneous header field encountered / 1 - Unrecognized Next Header type encountered / 2 - Unrecognized IPv6 option encountered". |  |
| Rfc4443 sec32 and sec4 codes are zero. | sec 3.2: Code is "Set to 0 (zero) by the originator and ignored by the receiver". sec 4.1 and sec 4.2: "Code 0". |  |
| Rfc4443 sec31 dest unreach build. | sec 3.1: Type 1, the code, and an Unused field that "must be initialized to zero by the originator", then the quote. |  |
| Rfc4443 sec32 packet too big build. | RFC 4443 sec 3.2: Type 2, Code 0, and "The Maximum Transmission Unit of the next-hop link". The minimum IPv6 MTU of RFC 8200 sec 5 is the smallest a next hop can report. |  |
| Rfc4443 sec33 time exceeded build. | sec 3.3: Type 3, Code 1 for "Fragment reassembly time exceeded", Unused zero. |  |
| Rfc4443 sec34 pointer example. | sec 3.4's own example: "an ICMPv6 message with a Type field of 4, Code field of 1, and Pointer field of 40 would indicate that the IPv6 extension header following the IPv6 header of the original packet holds an unrecognized Next Header field value." 40 is IDEMIP_IPV6_HDR_LEN. |  |
| Rfc4443 sec3 the body word is written at offset four. | The four error types write their 32-bit field at the same offset, so a Pointer read back as an MTU is the same number. This is the aliasing the figures show, checked on built bytes. |  |
| Rfc4443 sec24c quote max derivation. | "as much of the IPv6 offending (invoking) packet ... as possible without making the error message packet exceed the minimum IPv6 MTU". The packet is the IPv6 header, the eight octets, and the quote, so the quote is 1280 - 40 - 8. | RFC4443-2.4-MUST-4 |
| Rfc4443 sec24c long invoking packet is truncated. | An invoking packet longer than the bound is truncated, and the message plus its IPv6 header lands exactly on the minimum MTU. |  |
| Rfc4443 sec24c short invoking packet is carried whole. | A packet at or below the bound is carried whole, and never padded up to it. |  |
| Rfc4443 sec41 echo field offsets. | The sec 4.1 figure puts Identifier at offset 4 and Sequence Number at offset 6, then Data. |  |
| Rfc4861 sec43 neighbor solicit build. | RFC 4861 sec 4.3 and sec 4.6.1: the Target Address, then the option with the hardware address of the sender. |  |
| Rfc4443 sec42 echo reply build. | sec 4.2: Type 129, Code 0, the Identifier and Sequence Number "from the invoking Echo Request message", and "The data received in the ICMPv6 Echo Request message MUST be returned entirely and unmodified". | RFC4443-4.2-MUST-4 |
| Rfc4443 sec42 echo reply with no data. | sec 4.1: "Data Zero or more octets of arbitrary data", so a request with none is answered with none and nothing past the eight octets is written. |  |
| Rfc4443 sec42 echo reply data of odd length. | sec 4.2 returns the data "entirely and unmodified", so an odd-length payload is not padded and the last octet survives. | RFC4443-4.2-MUST-4 |
| Rfc4443 sec23 checksum field starts zero. | "For computing the checksum, the checksum field is first set to zero." Every build helper leaves it zero, so the sum a caller computes next covers a zeroed field. |  |
| Rfc4443 sec23 checksum verifies over itself. | Summing a message that carries its own checksum therefore folds to zero (RFC 1071 sec 1). |  |
| Rfc4443 sec23 checksum verifies over an odd length message. | An error message with an odd-length quote checks out the same way: RFC 1071 sec 1 takes the final byte as [Z,0], and the pad is not sent. |  |
| Rfc4443 sec23 checksum covers the addresses. | The pseudo-header carries the addresses, so the same message between different addresses has a different checksum. This is what RFC 4443 sec 2.3 calls "a change from IPv4": RFC 792 covered the message alone. |  |
| Rfc4443 sec23 pseudo header next header is 58. | "The Next Header value used in the pseudo-header is 58." A sum built with any other value differs, which is what makes 58 load-bearing rather than decorative. |  |
| Rfc4443 sec23 checksum covers the quote. | The sum covers "the entire ICMPv6 message", quote included, so a flipped octet in the quote is caught. |  |
| Rfc9777 sec51 query fields and their codes. | RFC 9777 sec 5.1: the Version 2 Query keeps the RFC 2710 fields and adds "Resv", "S", "QRV" at octet 24, "QQIC" at 25, "Number of Sources (N)" at 26, and the Source Addresses from 28. sec 5.1.3: "If Maximum Response Code >= 32768, Maximum Response Code represents a floating-point value as follows", with "Maximum Response Delay = (mant \| 0x1000) &lt;&lt; (exp+3)". sec 5.1.9 is the same for QQIC from 128, with "QQI = (mant \| 0x10) &lt;&lt; (exp + 3)". |  |
| Rfc2710 sec3 mld field offsets. | sec 3: "Maximum Response Delay" at octet 4, "Reserved" at 6, "Multicast Address" at 8, and the message ends there. sec 3.5: the Reserved field is "ignored by receivers". | RFC9777-8.3.1-MUST-5 RFC9777-9.14.2-MUST-1 |
| Rfc4861 sec42 router advertisement field offsets. | sec 4.2's figure: Cur Hop Limit at octet 4, then M and O as the top two bits of octet 5, Router Lifetime at 6, Reachable Time at 8, Retrans Timer at 12, and the options after octet 16. |  |
| Rfc4861 sec44 neighbor advertisement field offsets. | sec 4.4's figure: R, S and O are the top three bits of octet 4, and the Target Address runs from octet 8 to the end of the message at 24. |  |
| Rfc4861 sec45 redirect field offsets. | sec 4.5's figure: Target at octet 8 and Destination at 24, the message ending at 40. The two are distinct addresses, so an accessor reading one must not answer with the other. |  |
| Rfc4861 sec4 each type has its own length. | sec 4.1 through sec 4.5 fix one length per type, which is what dispatch checks a message against before naming its module. |  |
| Rfc4861 sec46 option length counts eight octet units. | sec 4.6: "The length of the option (including the type and length fields) in units of 8 octets." |  |
| Rfc4861 sec46 the option walk refuses zero and overrun. | sec 4.6: "Nodes MUST silently discard an ND packet that contains an option with length zero." A zero also never advances a walk, so the same rule is what keeps the walk finite. | RFC4861-4.6-MUST-1 |
| A type outside the five has no neighbor discovery header. | RFC 4861 sec 4 defines five message types, and each one's fixed fields are a length of their own. A type outside those five is not one of them, so it has no such length. |  |
| An error about a packet of no octets carries no quote. | RFC 4443 sec 3.1: an error message carries "as much of invoking packet as possible without the ICMPv6 packet exceeding the minimum IPv6 MTU", and a packet of no octets leaves nothing to carry. |  |
| Rfc5175 the first eight flags come from the header. | RFC 5175 sec 4: "Flag bits 0 to 7 are found in the Router Advertisement message header", M at 0, O at 1, H at 2 and P at 5, with bit 0 on the left. A build with no RFC 5175 reads these too. |  |
| Rfc5175 a flag of no router advertisement reads clear. | The flags read clear in a message cut short, in another type, in one whose options do not close, and past bit 55. RFC 5175 sec 4: a receiver "MUST ignore the option if the Length is less than 1." | RFC5175-4-MUST-10 RFC5175-4-MUST-12 |
| Rfc5175 the option carries flags 8 to 55. | The table carries the same entry. With the feature off, the option is ignored. | RFC5175-4-MUST-13 |
| Rfc5175 a longer flags option has the same flags. | An option of two units has the 48 flags in its first one. The octets behind them are no flags of the next option. | RFC5175-4-MUST-1 RFC5175-4-MUST-3 RFC5175-4-MUST-4 |
| Rfc5175 a second flags option is ignored. | RFC 5175 sec 4: a receiver "MUST ignore all instances of the option except the first one encountered in the Router Advertisement message." The first option has the bit after that, and a build with the feature on reads it. | RFC5175-4-MUST-11 |

## `test_irdp_host`

| Behavior | More | Rule |
| --- | --- | --- |
| An entry needs a borrow with a bind. |  | RFC1256-5.1-MUST-1 |
| Three solicitations go out. | sec 5.3: up to MAX_SOLICITATIONS, the first after "a random amount of time between 0 and MAX_SOLICITATION_DELAY", and the others "at intervals of SOLICITATION_INTERVAL seconds, without randomization." | RFC1256-2-MUST-3 |
| An advertisement ends the solicitations. | sec 5.3: after a valid advertisement with a neighbor "whose preference level is other than hex 80000000", the host "must desist from sending any solicitations on that interface (even if none have been sent yet)". | RFC1256-5.3-MUST-1 |
| An advertisement that is not valid is discarded. | sec 5.2, each test of a Router Advertisement. | RFC1256-5.2-MUST-1 |
| An advertisement needs the discovery and an address. | sec 5.3: a host "silently discards any Router Advertisement message that arrives on an interface for which the host's configured PerformRouterDiscovery flag is FALSE", and it cannot process one before it has an address. |  |
| An address that is no router is ignored. | sec 5.3 has the host ignore "any non-neighboring addresses". No host sends to these others either. |  |
| A router stays for its lifetime. | sec 5.3: "its preference level is updated and its timer is reset", and "Whenever the timer expires in any entry that was created as a result of a received advertisement, that entry is discarded." |  |
| A router can leave the list. | sec 4.3: a router that stops sends a Lifetime of 0. sec 4.1: the level 80000000 is "not to be used by neighboring hosts as a default router address". |  |
| A full list keeps the better routers. | sec 5.3: "the host should discard those addresses with lower preference levels in favor of those with higher levels." |  |
| A configured router keeps its values. | sec 5.3: for a configured address, "no change is made to its preference level; there is no timer". | RFC1256-5.1-MUST-2 |
| A configured router comes in front of the others. | A configured router takes the place of the worst one that came by an advertisement, and of no configured one. |  |
| The wait ends at each step. | The changes as a caller writes them to the routing table, with the dead gateway detection of the table on top. |  |
| A router goes with the address that it is a neighbor of. | RFC 1256 sec 5.3 has an address in the list where it is a neighbor. The router of an address that stays is one. |  |
| The list goes to the routing table. |  | RFC1256-2-MUST-4 |
| A host gets its first address after the bind. | A host starts with no address (sec 5.3). On a link of RFC 3927 it then gets one of 169.254/16, and so does its router. |  |

## `test_irdp_router`

| Behavior | More | Rule |
| --- | --- | --- |
| An entry needs a borrow with a bind. |  |  |
| The ranges of the variables. | sec 4.1 has the range of each variable, and | RFC1256-4.1-MUST-1 RFC1812-4.3.3.10-MUST-2 |
| An address must be one of a host. | An address of the list is one that a host can send to, and its mask selects a subnet. |  |
| An interface with no address to advertise does not start. | sec 4.3 has an advertising interface with "at least one IP address whose configured Advertise flag is TRUE". |  |
| An advertisement has each address. | sec 3 and the defaults of sec 4.1: a lifetime of 3 * 600 seconds, a preference of 0, and the group 224.0.0.1. |  |
| The addresses go out in as many messages as they need. | sec 4.3: where "not all addresses fit in a single advertisement", "multiple advertisements are sent, with each except the last containing as many addresses as can fit." |  |
| The interval is short at first and random after. | sec 4.3: a random value "between the interface's configured MinAdvertisementInterval and MaxAdvertisementInterval", and for the first MAX_INITIAL_ADVERTISEMENTS, 16 seconds at most. |  |
| A short interval across the end of the clock. | An interval under 16 seconds stays as it is from the start. The clock can wrap between two messages. |  |
| A solicitation that is not valid is discarded. | sec 4.2, each test of a Router Solicitation. | RFC1256-4.2-MUST-1 |
| One delayed message answers each solicitation. | sec 4.3: "a multicast response must be delayed, for a small random interval not greater than MAX_RESPONSE_DELAY", one message answers "multiple, closely-spaced solicitations", and it resets the timer. | RFC1256-4.3-MUST-1 |
| A solicitation by broadcast gets its answer by broadcast. | sec 4.3: for a solicitation to a broadcast address, on an interface that advertises by multicast, "the router may send its response to the IP broadcast address instead", and the event "should be logged". |  |
| A stop sends one message with no lifetime. | sec 4.3: "a final multicast advertisement on the interface, identical to its previous transmission but with a Lifetime field of zero." |  |
| The wait ends when a tick has work. | The wait is the time to the next work of tick, so a caller that sleeps for it is late for no message. |  |
| The first address that comes back starts the timer. | sec 4.3 has an interface "become an advertising interface" again with its first address. The router "must commence transmission of periodic advertisements on the new advertising interface, limiting the first few advertisements to intervals no greater than MAX_INITIAL_ADVERT_INTERVAL." The time with no address can be past half of the clock. | RFC1256-4.3-MUST-2 |
| A stop ends a message that waits. | A stop in the middle of a message, and a stop with no address that a host knows. |  |
| A withdrawn address goes out alone with no lifetime. | sec 4.3, for the addresses whose Advertise flags go to FALSE: "a single multicast advertisement containing only those address whose Advertise flags were set to FALSE, with a Lifetime field of zero." |  |
| A message with no address left does not go out. | The caller can hide the last address between a tick and its build. No message goes out, and none waits. |  |
| A stop keeps a withdrawal that waits. | A withdrawal that waits goes out in front of the final message, also where no other address is left. |  |
| A change of the list to a bad address. | The caller can put an address in the list that no host can send to. It goes in no message, and no start takes it. |  |
| A link of two addresses has no broadcast of its subnet. | RFC 3021 sec 2.1: a subnet with a mask of 31 bits has two host addresses, and none of them is a broadcast. |  |
