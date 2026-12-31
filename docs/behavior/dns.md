# What `dns` does

The cases of `test/` make this page, and `tools/dev_env/behavior.py --write` writes it.

## `test_dns`

| Behavior | More | Rule |
| --- | --- | --- |
| Every entry survives a null borrow. |  |  |
| The published offsets abut and fill the borrow. | Six regions, so each has to start where the one before it ends, and the last has to end at the borrow. A gap wastes bytes and an overlap corrupts a neighbor. |  |
| Every published offset is aligned. | Every region starts on IDEMIP_ALIGN, since a table entry is read through a struct pointer. |  |
| The name table holds one name per question and answer. | One name per question and one per cached answer, at fixed indices, so a name region is reached by a shift and never searched for. |  |
| The io macro lands on the published offset. |  |  |
| Clear zeroes the regions. | clear zeroes the whole borrow apart from its mark, so every question and every cached answer is free again. |  |
| Clear touches one borrow only. |  |  |
| Two borrows share no byte. | The borrow IS the resolver. Every entry that writes is run against one borrow while the other is watched byte for byte, which is the property the whole storage model rests on. |  |
| A call is a function of its borrow alone. |  |  |
| Unbound borrow refuses work. |  |  |
| Clear does not bind. |  |  |
| Bind refuses an unusable cfg. |  | RFC9520-3.1-MUST-1 |
| Bind accepts a complete cfg. |  |  |
| Set server refuses a slot outside the table. |  |  |
| Set server refuses a null address. |  |  |
| Set server takes both families. | Both families go in the same table, an IPv4 address occupying the first four octets of an entry. |  |
| Set server writes inside its own slot. | A server entry is written inside its own slot, so the slot beside it keeps whatever it held. |  |
| Cancel refuses a slot outside the table. |  |  |
| Cancel of a free slot is refused. | A slot holding no question has nothing to drop, and asking again cannot change that, so it is ERR and not BUSY. |  |
| Flush empties the cache alone. | flush empties the answers and the names those answers own, and leaves the questions and the servers exactly as they were. |  |
| The header map is as the rfc prints it. | RFC 1035 sec 4.1.1: six 16-bit header fields, and a flags word every bit of which belongs to one field. |  |
| The type and class values are as the rfc prints them. | RFC 1035 sec 3.2.2 and sec 3.2.4 the TYPE and CLASS values, RFC 3596 sec 2.1 the AAAA type, and sec 2.3.4 with sec 4.2.1 the limits. |  |
| The rcodes are as the rfc prints them. | RFC 1035 sec 4.1.1 prints the six response codes this resolver acts on. |  |
| Query refuses a source port the rfc forbids. | RFC 5452 sec 9.2: a source port comes "from the range of available ports (53, or 1024 and above)". A port below that is predictable ground the section rules out, and it cannot become legal later, so it is ERR. | RFC5452-9.2-MUST-1 |
| Query takes any id in the full range. | RFC 5452 sec 9.2: "Use an unpredictable query ID for outgoing queries, utilizing the full range available (0-65535)", so no ID value may be refused, zero included. |  |
| Two questions that are out have two ids. | The caller draws each ID, and a draw can give the one of a question that is out. | RFC1035-7.1-MUST-1 RFC7766-6.2.1-MUST-1 |
| Query refuses a label past sixty three octets. | A 64 octet label cannot be encoded, since sec 4.1.4 spends the two high bits of a length octet on the pointer form. | RFC1034-3.5-MUST-3 RFC1035-2.3.1-MUST-3 RFC1035-3.1-MUST-1 |
| Query refuses a name past the wire limit. |  |  |
| Query refuses an empty label. | RFC 2181 sec 11: "The length of any one label is limited to between 1 and 63 octets", so an empty interior or leading label is not a name. |  |
| Query refuses a name of a link local address. |  | RFC3927-1.4-MUST-2 |
| Query refuses a type it cannot ask. | This resolver asks for a host address, so RFC 1035 sec 3.2.2's A and RFC 3596 sec 2.1's AAAA are two QTYPEs that it registers, and PTR is the third with its feature. |  |
| Query coalesces a question already outstanding. | RFC 5452 sec 5: an attacker gains "if it can force the target resolver to have multiple equivalent (identical QNAME, QTYPE, and QCLASS) outstanding queries at any one time to the same authoritative server". A second ask therefore lands on the slot already holding it, and the ID stays the one on the wire. |  |
| Query matches a held name case insensitively. |  | RFC4343-3-MUST-1 RFC4343-3-MUST-2 |
| Query is busy when every slot is taken. | Every slot holds a question, and one frees when a caller cancels it or an exchange completes, so this is BUSY: retrying later can succeed. ERR would tell a caller to stop asking for a name. |  |
| Build writes the header and question the rfc prints. | RFC 1035 sec 4.1.1 the header and sec 4.1.2 the question, field by field. QDCOUNT is one. ANCOUNT and NSCOUNT are zero, since a query carries no records, and ARCOUNT counts the RFC 6891 OPT record. | RFC1035-2.3-MUST-1 RFC1123-6.1.2.2-MUST-1 RFC1123-6.1.2.3-MUST-1 |
| Build asks for recursion and is not a response. | A stub resolver gets no answer without it, and QR must be zero because this is a query. |  |
| Build encodes a trailing separator as the root octet. | The trailing separator is the root sec 4.1.2's zero octet already stands for, so both spellings encode to the same octets. |  |
| Build refuses a buffer that cannot hold the question. | A buffer that cannot hold the message is a caller fault the same call will hit again, so it is ERR. |  |
| Build is busy while no server is known. | An empty server table is BUSY, not ERR: DHCP option 6 or an RFC 8106 RDNSS option can still fill it, and reported as ERR the caller would abandon a name it will be able to resolve. |  |
| Build addresses the server on the rfc port. | RFC 1035 sec 4.2.1 puts the service on "UDP port 53 (decimal)", which is where a question goes when a server was given no port of its own. |  |
| Build refuses a slot that is not awaiting the wire. | build is what puts a question on the wire, so a slot already there, one already answered, and a free one are all refused: the sweep is what returns a question to the sendable state. |  |
| A response with another id is invalid. | "A resolver implementation MUST match responses to all of the following attributes of the query ... Query ID". A mismatch "MUST be considered invalid", and the question stays outstanding. | RFC5452-9.1-MUST-1 RFC5452-9.1-MUST-2 |
| A response to another local address is invalid. | "Destination address against query source address". A host with two addresses on the interface asks from one of them; a response addressed to the other answers no question this host asked. | RFC5452-9.1-MUST-1 |
| A question with no recorded source matches on the rest. | A caller that names no source address at build time leaves the question with none recorded, and the other five attributes still decide. The comparison is skipped rather than failed. |  |
| A response to another port is invalid. | "Destination port against query source port". The port the question left from is the second half of the RFC 5452 sec 9.2 ID space, so a response to any other port is invalid. | RFC5452-9.1-MUST-1 |
| A response from another address or port is invalid. | RFC 5452: "Source address against query destination address", and the source port has to be the port the question was sent to (RFC 1035 sec 4.2.1). | RFC5452-9.1-MUST-1 |
| A response echoing another name is invalid. | "Query name". The echoed sec 4.1.2 QNAME has to be the one asked about. |  |
| A response echoing another class or type is invalid. | "Query class and type". |  |
| A message that is not a response is refused. | A query arriving on a resolver's port is not an answer to anything. |  |
| A response with another question count is refused. | One question was asked, so QDCOUNT has to be one: a response echoing none or several is not the answer to it. |  |
| A message outside the rfc length bounds is refused. | RFC 1035 sec 4.2.1: "Messages carried by UDP are restricted to 512 bytes", and the shortest response is a header, a root QNAME and its sec 4.1.2 fixed fields. The question here carries no OPT record. |  |
| A response to a question not yet sent is refused. | A question that has not been sent has no ID on the wire to match, so a response arriving before the build cannot be its answer. |  |
| A pointer at the question name is followed. | The figure prints "1 1\| 20" as a pointer to the name at 20, so a record's owner written as a pointer at the echoed QNAME is that name. | RFC1035-4.1.4-MUST-1 |
| A label sequence ending in a pointer concatenates. | The figure's FOO.F.ISI.ARPA at offset 40 "uses a pointer to concatenate a label for FOO to the previously defined F.ISI.ARPA", so a label sequence ending in a pointer is the whole name. Here the question is www.example.com and the owner is the label "www" followed by a pointer at the "example.com" inside the echoed QNAME. |  |
| A pointer at an interior label yields that suffix. | The figure defines ARPA at 64 "using a pointer to the ARPA component of the name F.ISI.ARPA at 20", so a pointer at an interior label yields that suffix. Here a CNAME whose owner is the echoed QNAME names the "com" label inside it, and the A record whose owner is that same interior label answers. |  |
| A pointer at itself is refused. | sec 4.1.4 puts a pointer at "a prior occurance of the same name", so a pointer at itself is not one. The walk has to end rather than chase it, and the record it named cannot become an answer. |  |
| A forward pointer and a pointer ring are refused. | A pointer at a higher offset is not "a prior occurance" either, and a pair of them pointing at each other is the loop a malicious response is built from. |  |
| A reserved length octet is refused. | sec 4.1.4: "The 10 and 01 combinations are reserved for future use", so a length octet with one high bit set is neither a label nor a pointer. |  |
| A name running past the message is refused. | A name whose labels run past the message is not a name, and the walk must not read past the length the caller gave. |  |
| A reserved label length form is refused. | sec 4.1.4 gives the length octet two forms. Of a pointer: "The first two bits are ones. This allows a pointer to be distinguished from a label, since the label must begin with two zero bits because labels are restricted to 63 octets or less. (The 10 and 01 combinations are reserved for future use.)" A length octet carrying one of those two is not something this walk can step over, so the record it owns is not an answer. | RFC1035-4.1.4-MUST-1 |
| A pointer that does not go backwards is refused. | sec 4.1.4's pointer exists so "an entire domain name or a list of labels at the end of a domain name is replaced with a pointer to a prior occurance of the same name". Prior is the whole of it: a pointer at its own offset or at anything after it is a loop, and the offset falling on every hop is what makes that decidable in one pass. |  |
| An owner longer than the wire bound is refused. | sec 3.1 bounds a name at 255 octets counting "label octets and label length octets", and the root's own length octet is one of them. A chain of 63-octet labels passes that bound before it ends, and an owner that long is not one this walk will read to the end of. |  |
| An owner running past the message is refused. | An owner whose labels run past the message is not a name either, and the walk must not read past the length the caller gave. |  |
| An owner that is half a pointer is refused. | A pointer is two octets, and one whose second octet is not in the message is not a pointer. The question still reads, so the response is taken; the record whose owner is half a pointer is not. |  |
| A record owned by another name is not an answer. | "One very simple way to achieve this is to only accept data if it is part of the domain for which the query was intended", so a record whose owner is a name nobody asked about is not the answer. |  |
| A record of another class is not an answer. | RFC 1035 sec 3.2.4 gives the class its own field, so a record of the right type in another class is not the answer either. |  |
| A record of the wrong rdlength is not an answer. | RFC 1035 sec 3.4.1 gives an A record four octets of RDATA and RFC 3596 sec 2.2 gives an AAAA sixteen, so a record of the right type carrying another RDLENGTH is not an address. |  |
| An ancount past the message reads nothing past it. | A count larger than the section holds must not carry the walk past the message. A question with an OPT record cannot find the RFC 6891 sec 6.1.3 EXTENDED-RCODE behind it. A question without one has a message that cannot be read to its end, too. So the response changes no question. |  |
| An a answer is four octets with its ttl. | RFC 1035 sec 3.4.1: an A record's RDATA "is a 4 octet ARPA Internet address", and sec 4.1.3's TTL is the seconds it may be cached for. |  |
| An aaaa answer is sixteen octets. |  | RFC8504-7-SHOULD-1 |
| A zero ttl answer is reported and not cached. |  | RFC1123-6.1.2.1-MUST-1 |
| A ttl with the sign bit set is taken as zero. | A clamp to the upper bound would break this. |  |
| A ttl past the ceiling becomes the ceiling. |  |  |
| A lookup gives each address of the name. | RFC 1123 sec 6.1.4.2 has a request for "all information of a specific type and class associated with a specific name". The cache has each address of the name, and so has an answer of one transaction. | RFC1123-6.1.4.2-MUST-2 |
| The lowest ttl of an rrset is the one held. | RFC 2181 sec 5.2: on an RRSet with differing TTLs "the client should treat the RRs for all purposes as if all TTLs in the RRSet had been set to the value of the lowest TTL in the RRSet." |  |
| An answer expires at its ttl. | RFC 1035 sec 4.1.3 measures the TTL in seconds, and the deadline it becomes is in milliseconds, so the answer stands one second before its TTL and is gone one second after it. | RFC1123-6.1.3.1-MUST-4 |
| A second answer replaces the cached one rather than joining it. | A second answer for the same name and type replaces the held one. |  |
| Lookup matches the name case insensitively and the type exactly. | A cached answer is matched case insensitively (sec 2.3.3), and only for the type it was given. | RFC1035-3.1-MUST-2 RFC4213-2.2-MUST-1 RFC4213-2.2-SHOULD-1 |
| A name keeps its case and no other code has one. | Sec 3.1: "Non-alphabetic codes must match exactly." The code before A and the one after Z have no other case. Sec 2.3.3 has the question go out in the case that the caller gave. | RFC1035-2.3.3-MUST-1 RFC1035-3.1-MUST-3 RFC4343-4-MUST-1 |
| Lookup names the question working on the name. | A name nobody has asked about is BUSY with no question named, and one being worked on is BUSY with its slot named, which is how a caller tells the two apart. | RFC1035-7.1-MUST-4 |
| A fresh lookup looks past an address in the cache. | A caller that needs a new answer looks past an address in the cache. It has the result of its own question, and each other caller has the address of the cache until then. |  |
| A fresh lookup has the result of its question alone. | An answer with no time to live, and one with no record, are the results of the question. The address in the cache is not. |  |
| A fresh lookup keeps to the time of a name error. | A name that does not exist stays so for its time, and a failure does too (RFC 9520 sec 3.2). A fresh lookup does not end the one or the other. |  |
| Flush drops a cached answer. | flush empties the answers, so a name that was cached goes back to BUSY. |  |
| A name error retires the question. | RFC 1035 sec 4.1.1 RCODE 3 is a "Name Error ... this code signifies that the domain name referenced in the query does not exist", and is "Meaningful only for responses from an authoritative name server", so a stub resolver has nowhere better to ask and the question is retired. | RFC1123-6.1.3.3-SHOULD-2 |
| A server failure moves the question to the other server. | RFC 1035 sec 4.1.1 RCODE 2 is a "Server failure - The name server was unable to process this query due to a problem with the name server", so sec 4.2.1's "The client should try other servers" applies and the question goes back on the wire addressed to the other one. |  |
| A truncated response moves the question to tcp. | RFC 7766 sec 5 makes TCP a MUST for a stub resolver. | RFC1123-6.1.3.2-SHOULD-2 RFC1123-6.1.3.2-MUST-4 RFC7766-7-MUST-3 |
| Tcp input waits for the whole message and reports what it took. | RFC 1035 sec 4.2.2: the length field "allows the low-level processing to assemble a complete message before beginning to parse it". Octets short of it are BUSY. Once whole, len reports the octets the message took, so the caller steps to the next one RFC 7766 sec 6.2.1.1 lets the server pipeline. |  |
| A tcp response may be larger than 512 octets. | RFC 1035 sec 4.2.1 restricts a UDP message to 512 octets. RFC 2181 sec 9 says that TCP "will permit larger replies". A response past 512 is taken over TCP. |  |
| A truncated response over tcp moves to the next server. | A TCP message has room for any RRSet, so TC on one is a fault of the server, and RFC 1035 sec 4.2.1 asks a resolver to "try other servers and server addresses before repeating a query to a specific address of a server". The question stays on TCP. A buffer short of the length field is ERR. |  |
| A response with no record of the type retires the question. | A response with no record of the type asked for is a definitive negative, so the exchange is over and nothing is cached. |  |
| A lookup gives the slot of an answer back. | A question that has its end holds no slot after its lookup, so the table does not fill with answers that were read. |  |
| A late lookup of an old answer asks again. | An answer that left the cache before its lookup is no answer. The question gives its slot back, and the caller asks again. |  |
| The wait ends when a question moves. | The wait is the time to the next question that build or tick moves. |  |
| A question over tcp waits for room. | A caller has one connection, and it can have no room now. A question over UDP goes out, and one over TCP waits with no change. |  |
| A try that fails goes to the next server. | A try that had no use moves the question at once. |  |
| The first server has each question. | So the first server of the table has each question, until another one is the one that answers. |  |
| A table with no server keeps the questions. | A question that is out when its server goes has no answer from there, and it goes to a server that comes. |  |
| A question without an opt record takes 512 octets at most. | A question without an OPT record, with IDEMIP_ENABLE_DNS_EDNS off or after a FORMERR, counts no additional record and takes a UDP response of no more than that. |  |
| A question carries an opt record. |  | RFC6891-6.1.2-MUST-1 RFC6891-6.2.3-SHOULD-1 RFC6891-6.2.3-SHOULD-2 RFC6891-6.2.3-SHOULD-4 RFC8504-7-SHOULD-1 |
| A response with an opt record is read and may pass 512 octets. | The walk steps over the answer and authority sections and over other additional records. sec 6.2.3 lets the response run to the advertised size, past the 512 octets of | RFC6891-6.1.2-MUST-4 |
| The extended rcode stands above the four header bits. | RFC 6891 sec 6.1.3: the EXTENDED-RCODE "Forms the upper 8 bits of extended 12-bit RCODE". BADVERS, 16, is a fault of the server, so RFC 1035 sec 4.2.1's "try other servers" applies. A Name Error with an OPT record is still final. |  |
| A formerr without an opt record sends the question again without one. | sec 7: "Responders that choose not to implement the protocol extensions defined in this document MUST respond with a return code (RCODE) of FORMERR to messages containing an OPT record in the additional section and MUST NOT include an OPT record in the response." sec 6.2.2: the requestor "MAY issue queries without an OPT record". The question goes again, without one, to the same server, and then takes no more than 512 octets. A FORMERR that carries an OPT record is a format error within EDNS, and the question keeps its OPT record. | RFC6891-7-MUST-3 RFC6891-7-MUST-4 RFC6891-7-MUST-5 |
| A malformed opt record is refused. | The response to a question with an OPT record is ERR, and changes no question, when it holds two OPT records (sec 6.1.1: "it MUST be the only OPT RR in that message"), an OPT record whose NAME is not the root (sec 6.1.2), or a record that runs past the message. | RFC6891-6.1.1-MUST-3 |
| A question sent before the first tick is not already overdue. |  |  |
| An answer cached before the first tick keeps its ttl. |  |  |
| A timed out question goes to the other server first. |  |  |
| The retries run out. | The tries the configuration allows are counted, and the question is retired once they are spent rather than asked forever. | RFC1035-7.1-MUST-3 RFC1123-6.1.3.3-MUST-2 |
| The retry interval backs off. | The interval doubles per try rather than staying at one constant. | RFC1123-6.1.3.3-MUST-1 RFC1123-6.1.3.3-SHOULD-3 RFC1123-6.1.3.3-SHOULD-4 |
| A question name at the wire bound is built and one past it is not. | RFC 1035 sec 2.3.4: "names 255 octets or less" is the bound on the wire form, and sec 3.1 counts the root's zero octet in it. A name that fits is written; one octet more of it and there is no message to build, because the question would not be a legal one. |  |
| A build with no room for the question writes nothing. | The caller's buffer is the caller's, and a build that will not fit in it writes nothing rather than writing what does fit: sec 4.1.2's QNAME and the QTYPE and QCLASS behind it are one question. |  |
| A name written with its root separator builds the same question. | Written out, that root is the separator a fully qualified name ends in, and the octet after it is the terminator: a trailing dot names the same domain as the name without one, and both are written to the wire as the same octets. |  |
| A response from the right server on another port answers nothing. | RFC 5452 sec 9.1 lists what a response is matched on, and the source port of the datagram is one of them: "Source address ... Source port". A datagram from the right server address on some other port is not the answer to this question, whatever it says inside. |  |
| A question whose name does not encode the name asked about answers nothing. | RFC 1035 sec 4.1.2 has the response echo the question, and sec 4.1.4's encoding is a run of labels each behind its own length octet. A question whose last label runs past the message, and one carrying a label the name asked about does not have, are both names this question was not asked under - so the record behind them is not this question's answer and nothing is cached. |  |
| A full cache gives up the answer closest to expiry. | A cache with every slot holding an answer still inside its own interval has to give one up early for a name it has no slot for, and the one it gives up is the one closest to the discard the TTL already promises. | RFC9520-3.2-SHOULD-3 RFC9520-5-SHOULD-1 |
| A response ending before its qtype answers nothing. | RFC 1035 sec 4.1.2 puts a QTYPE and a QCLASS behind the QNAME, so a datagram that ends with the name is not carrying a question at all. RFC 5452 sec 9.1 matches a response on "Question section" as a whole, and there is no section here to match. |  |
| A record whose rdlength runs past the message ends the walk. | RFC 1035 sec 4.1.3's RDLENGTH "specifies the length in octets of the RDATA field", and a length naming more octets than the datagram carries names data that is not there. The walk stops at that record and does not read past the message. Such a message changes no question. |  |
| A record whose owner differs in one character is not an answer. | RFC 5452 sec 4.2: "Incoming responses should be verified to have a question section that is equivalent to that of the outgoing query", and a record is an answer only if its owner is that question's name. The owner written out in full rather than as a sec 4.1.4 pointer is compared label by label against it, and one character of one label is enough to make it another name. |  |
| A second ask for a question already on the wire is the same question. | RFC 5452 sec 5: an attacker gains if it can force "multiple equivalent (identical QNAME, QTYPE, and QCLASS) outstanding queries at any one time to the same authoritative server", so a second ask for a question already on the wire is handed the slot that question occupies, with the ID and port that went out on it - not a second question and not a second ID. |  |
| A response is matched on the family it arrived by. | RFC 5452 sec 9.1 lists what a response is matched on. A datagram carrying no message at all is none of it, one that arrived over the other address family did not come from the server the question went to, and a datagram with no destination address named leaves sec 9.1's "Destination address against query source address" with nothing to compare - which is not a mismatch. | RFC5452-9.1-MUST-1 |
| An alias with no name and an alias behind the address move nothing. | RFC 1035 sec 3.3.1's CNAME RDATA is "A &lt;domain-name>", so a record carrying none names nothing and the name of interest does not move. Once the address the restarted query of RFC 1034 sec 4.3.2 was looking for has been read, a further alias has nothing left to redirect: the answer is the one already found. |  |
| A record behind an alias that names nothing readable is refused. | RFC 1035 sec 4.1.4 allows a name to end in "a pointer to a prior occurance of the same name", so a pointer that does not point backwards is not a name. A CNAME whose RDATA is one leaves the name of interest unreadable, and RFC 5452 sec 6's "only accept data if it is part of the domain for which the query was intended" then holds every record behind it out: the exchange ends with no address. |  |
| A reply that is cut in its question matches nothing. | A reply that is cut at each octet of the name in its question answers nothing, and the question goes on. |  |
| An echoed name that stops short of the question matches nothing. | RFC 1035 sec 4.1.2's echoed QNAME is matched against the name the question was asked about, and the two run out together or they do not match at all. sec 3.1's "domain name terminates with the zero length octet for the null label of the root" is the wire's end; in the dotted form that is the terminator, or the separator standing for the root where a caller wrote one. |  |
| A spent entry answers nothing and is the slot the next answer takes. | RFC 1035 sec 4.1.3: the TTL is "the time interval that the resource record may be cached before the source of the information should again be consulted". A lookup past that interval is not answered from the entry, and the slot the spent entry holds is the one the next answer takes: sec 4.3.4's cache "should be discarded" once the interval is over, and nothing else is turned out for it. |  |
| A question asked again after its answer came back is a new question. | RFC 5452 sec 5 keeps one question on the wire at a time so an attacker cannot force "multiple equivalent (identical QNAME, QTYPE, and QCLASS) outstanding queries", but a question whose exchange is over is not outstanding: sec 9.2's unpredictable ID and port are the ones the new ask names. |  |
| The source port is matched and a query with no local address takes any destination. | RFC 5452 sec 9.1 matches a response on "Source address" together with the port it came from, so a datagram from the right server on a port the question was not sent to answers nothing. A question built with no source address of this host's recorded has nothing to hold sec 9.1's "Destination address against query source address" against, and is matched on the other tests alone. | RFC5452-9.1-MUST-1 |
| A message ending inside its own fixed fields answers nothing. | RFC 1035 sec 4.1.2 puts QTYPE and QCLASS behind the QNAME, and sec 4.1.3 puts a record's fixed fields behind its NAME. A message that ends before either of them is not the question it echoes and not the record it claims. The first is RFC 5452 sec 9.1's "A mismatch and the response MUST be considered invalid", which leaves the question outstanding. The second has a record that no reader gets to the end of, and it changes no question either. | RFC5452-9.1-MUST-2 |
| An alias moves the name the address is read from. | RFC 1035 sec 3.3.1 makes a CNAME's RDATA "A &lt;domain-name> which specifies the canonical or primary name for the owner", and RFC 1034 sec 4.3.2 has the server that meets one include "the CNAME record in the response" and restart "the query at the domain name specified in the data field of the CNAME record". The address is read from the record the alias names, and RFC 5452 sec 6's "only accept data if it is part of the domain for which the query was intended" still holds: the second record is taken because its owner is the name the first one gave. |  |
| A query reaches an ipv6 server on the port it was given. | RFC 1035 sec 4.2.1 puts a query on "port 53 (decimal)" by default, and a resolver may be pointed at a server listening elsewhere. RFC 3596 sec 1 adds that a resolver reaches a server over IPv6 as readily as over IPv4, and RFC 5452 sec 9.1 matches a response on the address family it arrived by as well as on the address itself. |  |
| The entries refuse what no later call supplies. | A call with nothing to work on has nothing to work on later either, so it is ERR: a lookup for the empty name, a query for it, and an input with no source address to match a response against - which RFC 5452 sec 9.1 makes one of the things a response is checked on. |  |
| A failure is in the cache for a longer time each time. | Each failure after it has twice the time, and "resolution failures MUST NOT be cached for longer than 5 minutes." | RFC1123-6.1.3.3-SHOULD-1 RFC9520-3.2-MUST-1 RFC9520-3.2-MUST-2 RFC9520-3.2-MUST-3 RFC9520-3.2-MUST-4 RFC9520-3.2-SHOULD-1 RFC9520-3.2-SHOULD-2 |
| A change of the servers ends each failure. | A failure says something of the servers that this unit had, so a new table of servers starts with none. |  |
| A failure leaves an answer in the cache. | A caller can ask again while the answer is in the cache. A failure of that question takes no answer away. |  |
| A failure takes the place of an old answer. | The time of the answer ends before the last try does, so the failure is what the cache has then. The other type of the name has its own place. |  |
| A question that gave up returns a soft error. | A question that gave up is not the same result as one still in flight, and its slot goes back. | RFC1123-6.1.3.3-MUST-3 |
| The retransmission interval is inside the rfc window. | RFC 1035 sec 4.2.1 asks for a "minimum retransmission interval" of "2-5 seconds", so the deadline a build arms is inside that window. | RFC1035-7.2-MUST-1 |
| A deadline holds across the millisecond wrap. | The deadlines are millisecond counts that wrap, so a sweep across the wrap has to fire the deadline it passed and not the one still ahead of it. |  |
| The exchange runs end to end on two borrows at once. | query, build, input, lookup, on two borrows at once, since the borrow is the resolver. |  |
| Input on the same bytes repeats. | An entry is a function of its borrow alone, so the same input on the same bytes reports the same thing however many times it is repeated. |  |
| Cancel leaves no question for a late response. | cancel drops the question and its name, so the response that was on its way matches nothing. |  |
| A ptr answer gives a name. | RFC 1035 sec 3.3.12: the RDATA is "A &lt;domain-name> which points to some location in the domain name space." The question holds it for one lookup, and then a new question can go. | RFC8504-7-SHOULD-1 |
| The longest name of a ptr answer. | The longest name has 253 octets in its dotted form (RFC 1035 sec 2.3.4). |  |
| A ptr answer with no host name is none. | A record with no host name in it is no answer, and nothing of it comes to the caller. |  |
| The first good ptr record is the answer. | The first record with a host name is the answer. A record of another type, and one with no such name, are none. |  |
| The ptr questions share their places. | Each question of this type has a place for its answer, and there are IDEMIP_DNS_PTRS of them. |  |
| A result that nobody reads gives its slot back. | An answer or an error that nobody reads holds its slot for IDEMIP_DNS_UNREAD_MS, and then a new question gets the slot. The question that is on the wire keeps its own. |  |
| A ptr question that nobody reads gives its place back. | The same holds for the place of a name, and for a question that no server answers. |  |

## `test_resolver`

| Behavior | More | Rule |
| --- | --- | --- |
| The servers of dhcp are in front of those of a router. |  | RFC3646-6-SHOULD-3 RFC8106-1.2-MUST-2 RFC8106-5.3.1-SHOULD-4 |
| A new set takes the place of the old one. | A set takes the place of the one before, and of no other one. |  |
| The two families of a source are two sets. | The two families of one source are two sets, and an IPv4 address has 4 octets. |  |
| A set with another order is another set. | A set that is the same has no news: the server that answered last keeps its place, and each question goes on. A set with another order, or with one server more, is another set. |  |
| A server of two sources has one place. | DHCP and a router can name one server. It has one place, and it is still there when one of the two takes it back. |  |
| A source has a bound and the table has one. | One source has IDEMIP_RESOLVER_SERVERS_EACH places at most, so a long list does not take the places of another one. | RFC8106-5.3.1-SHOULD-2 |
| A link local server has the zone of its interface. | RFC 4007 sec 6 has a link-local address belong to a zone. A server of that scope has the zone of its interface. | RFC8106-5.1-SHOULD-2 RFC8106-5.1-MUST-2 |
| A question does not have the port of a binding. | A question has a port of its own. One that an application is bound to would take the datagrams of that application. | RFC5452-9.2-SHOULD-2 |
| The ports go round at the end of their range. | The port behind the last one is the first one of the range. The search goes over the seeds up to a draw at the end. |  |
| Each question has its own port and id. |  | RFC5452-9.2-MUST-1 |
| An entry with no borrow does nothing. |  |  |
| An entry before its bind is refused. |  |  |
| A learn with a bad operand is refused. |  |  |
| A name that is no name is refused. | A name that is no name has no question, and each question of the table can be out. |  |
| A question with no server has no work. | A question with no server waits for one. It takes no time of the tick. |  |
| A tcb of another unit is not owned. | A unit with no connection has no TCB, and the octets of another one are not for it. |  |
| A datagram with a missing part is refused. |  |  |
