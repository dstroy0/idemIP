# What `integration` does

The cases of `test/` make this page, and `tools/dev_env/behavior.py --write` writes it.

## `test_dslite_link`

| Behavior | More | Rule |
| --- | --- | --- |
| A datagram of the site goes to the aftr. | RFC 6333 sec 5.2 has the tunnel, and RFC 2473 sec 5 each field of the header. The datagram has the address of the host still, because the AFTR has the address translation. | RFC6333-4.2-SHOULD-1 RFC6333-7.1-MUST-1 RFC6333-7.1-MUST-2 RFC7084-4.4.2-SHOULD-1 RFC7084-4.4.2-MUST-1 RFC7084-4.4.2-MUST-3 |
| A full datagram goes in fragments of ipv6. | A datagram of 1500 octets has no room in one packet of the link. The packet goes in fragments, and the datagram in it has none. | RFC6333-5.3-MUST-1 RFC6333-5.3-MUST-2 RFC6333-5.3-MUST-3 |
| A datagram that nobody can cut gets the mtu of the tunnel. | RFC 2473 sec 7.2 (a) has a message with the MTU of the tunnel for a datagram that nobody can cut. |  |
| A provider that does not answer is an unreachable host. | RFC 4861 sec 7.2.2 has the message for a next hop that does not answer. The host hears of it in IPv4, about the datagram that it sent. |  |
| The tunnel of another host is a packet like each other one. | A packet with a datagram of IPv4 that another host made for an AFTR of its own is no datagram of this tunnel. Where the provider does not answer, the host hears of the whole packet in IPv6 (RFC 4443 sec 3.1). |  |
| A datagram from the aftr goes to the host. |  |  |
| The fragments of a packet are one datagram. | The datagram has 1500 octets. | RFC6333-5.3-MUST-1 RFC6333-5.3-MUST-4 |
| The aftr can ask the router. | The AFTR asks the router, and the answer goes back by the tunnel. |  |
| A datagram of the router has the mtu of the tunnel. | RFC 2473 sec 7.2 (a) has a datagram with Don't Fragment that is too long go no further, and a probe is one too. The packet of each other one goes in fragments, up to the MTU of the tunnel. |  |
| A send path with no room is busy. | With no room for one more datagram, or with no Identification for its fragments, the datagram stays with the caller. |  |
| An aftr at an address of the router is no way out. | An AFTR with an address of this router is no other end, so nothing goes to it, and the host has no way out. |  |
| The mtu is the one of a tunnel that is up. |  |  |
| A packet of the aftr by another way. | The packet of an AFTR can come by another link. A router with no tunnel has no use for it, and a packet that is longer than the place for a copy cannot get the class of its header. |  |
| Each interface has a tunnel of its own. | RFC 6333 sec 5.7 has another address of the range for the second one. | RFC6334-5-MUST-6 |
| Two tunnels to one aftr differ by their link. | Two tunnels to one AFTR differ by their link alone, and a packet is of the tunnel of the link that it came by. |  |
| The forwarder asks at the time of the datagram. | The forwarder asks for the MTU of the tunnel at the time of the datagram. |  |
| Each packet in fragments has its own identification. | RFC 8200 sec 4.5 has an Identification of its own for each packet that goes in fragments, and RFC 4293 counts such a packet. One that fits has neither. |  |
| Nothing goes back into the tunnel. | A datagram that came out of the tunnel for an address that is not of the site has no way back into it. |  |
| A mark of congestion comes through. | Figure 4 of RFC 6040, for a datagram of IPv4 in a packet of IPv6. The six bits beside that field are those of the packet. | RFC6040-4.2-MUST-1 RFC6333-7.1-MUST-2 |
| Native ipv4 has no tunnel beside it. |  | RFC6333-5.6-SHOULD-1 RFC6333-5.6-SHOULD-2 RFC7084-4.4.2-SHOULD-2 |

## `test_full_tables`

| Behavior | More | Rule |
| --- | --- | --- |
| One tick has the work of each table. | RFC 1122 sec 3.3.2 has the timer of a datagram in parts, RFC 9293 sec 3.8.1 the one of a segment, and RFC 9293 sec 3.4 the order of a stream. None of them stops because another table has no place. |  |

## `test_full_tables6`

| Behavior | More | Rule |
| --- | --- | --- |
| One tick has the work of each table. | RFC 8200 sec 4.5 has the timer of a datagram in parts, RFC 4861 sec 6.3.5 the one of a router and of a prefix, RFC 4862 sec 5.5.4 the one of an address, and RFC 8106 sec 6.2 the one of a server. None of them stops because another table has no place. |  |

## `test_ip4_config_link`

| Behavior | More | Rule |
| --- | --- | --- |
| A static address is tested before its use. |  | RFC1122-3.3.1.6-MUST-2 RFC3927-1.2-MUST-1 RFC3927-1.2-SHOULD-1 RFC3927-1.2-MUST-2 RFC3927-2.2-MUST-3 RFC3927-2.2.1-MUST-1 RFC3927-2.2.1-MUST-2 RFC3927-2.2.1-SHOULD-1 RFC3927-2.2.1-MUST-3 RFC3927-4-SHOULD-1 RFC5227-1.1-MUST-1 RFC5227-1.1-MUST-2 RFC5227-1.1-SHOULD-1 RFC5227-1.1-MUST-3 RFC5227-2.1-MUST-1 RFC5227-2.1-MUST-2 RFC5227-2.1.1-MUST-1 RFC5227-2.1.1-SHOULD-1 RFC5227-2.1.1-MUST-3 |
| A static address of another host is not in use. |  | RFC3927-2.2.1-MUST-4 RFC5227-2.1.1-MUST-4 |
| An interface has the addresses that it has places for. | RFC 791 sec 3.2 has several addresses for an interface, and each one has its test. |  |
| An assign of an address in use changes its mask. | An address that is there gets its new mask and gateway, and no new test. |  |
| An address that the interface refuses is reported. | The interface table refuses an address that no host can have (RFC 1122 sec 3.2.1.3). |  |
| An address in use is defended one time. |  | RFC5227-2.4-MUST-2 |
| A conflict resets the connections of the address. |  | RFC3927-2.5-SHOULD-1 RFC5227-2.4-SHOULD-1 |
| Each address is tested again when the link comes back. |  |  |
| A person who tries too often waits. |  | RFC5227-2.1.1-MUST-6 |
| A probe waits for room in the ring. | A probe that finds no room in the ring goes when the ring has room. |  |
| A lease comes and its address is tested. |  | RFC2131-2.2-SHOULD-2 RFC2131-3.1-SHOULD-7 RFC2131-4.4.1-SHOULD-5 RFC2131-4.4.1-SHOULD-6 RFC4039-3.1-SHOULD-7 RFC5227-1-SHOULD-1 RFC5227-1-SHOULD-2 |
| A lease of an address of another host is declined. |  | RFC1122-3.3.6-SHOULD-4 RFC1812-4.2.3.1-SHOULD-3 RFC2131-3.1-MUST-4 RFC2131-3.1-SHOULD-8 RFC2131-3.2-MUST-5 RFC2131-4.4.1-MUST-19 RFC4039-3.1-MUST-4 RFC4039-3.1-SHOULD-8 RFC5227-1-MUST-1 |
| A lease is renewed and its new values are in use. |  |  |
| The end of a lease takes its address. |  | RFC2131-4.4.5-MUST-5 RFC2131-4.4.5-SHOULD-5 |
| A refused renewal takes the address. | The address of the lease goes at once. | RFC2131-4.4.5-MUST-6 RFC2131-4.4.5-SHOULD-6 |
| A link that comes back asks for the same address. |  | RFC2131-3.7-SHOULD-1 |
| A link for ipv6 alone gives no lease. |  | RFC8925-3.2-SHOULD-8 |
| An anonymous client does not ask for the same address. | RFC 7844 sec 3.3: an anonymous client starts with a DHCPDISCOVER, because an old address shows the last place. | RFC7844-3.2-SHOULD-1 RFC7844-3.2-MUST-1 RFC7844-3.3-SHOULD-2 |
| The routes of a lease are in the table. | They go with the lease that has them. | RFC3442-0-MUST-3 |
| A lease with no routing table. | A caller with no routing table has the gateway of the interface alone. |  |
| A lease with no mask has the mask of its class. | RFC 791 sec 3.2 has the network number of each class, for a server that gives no mask. |  |
| A release gives the lease back. |  |  |
| An offer by unicast comes to a host with no address. | The server sends each answer to the address in 'yiaddr', which the host does not have yet. The host takes nothing else that is for that address: RFC 1122 sec 3.2.1.3 has it discard what is for another host. | RFC2131-2-SHOULD-1 |
| A static address gets the other values of its network. | It asks for each start of the link, because the values can be others then (sec 3.7). | RFC2131-3.7-SHOULD-1 RFC2131-4.1-MUST-13 |
| A lease with a 6rd domain brings the tunnel up. | The tunnel has its address when the interface has it, and it ends with the lease. | RFC5969-4-MUST-1 RFC5969-7.1-SHOULD-1 RFC7084-4.4.1-MUST-2 |
| A lease that is over brings no tunnel up. | A node that sleeps past the end of its lease wakes with the last step of the test of the address due. The lease has no second left, so the tunnel does not come up for it. |  |
| An inform brings the tunnel up too. | No lease is known then, so the tunnel gets none. | RFC7084-4.4.1-SHOULD-2 |
| An inform with no answer is reported. |  | RFC2131-4.4.3-SHOULD-2 RFC2131-4.4.3-SHOULD-3 |
| A request with no answer is reported. |  | RFC2131-3.1-SHOULD-9 |
| A reboot with no answer is reported. | RFC 2131 sec 3.2 has the client ask for its last address first. A link that comes back to no server gives an event too. |  |
| A static first address stops the client. | A static first address has the place of the lease, so the client stops while the address is there. |  |
| A conflict in a renewal starts the client again. | RFC 5227 sec 2.4 has the end of the use. A client that renews its lease cannot decline it, so it starts again. |  |
| A dhcp message waits for room. | A DHCP message that finds no room in the send path goes when there is room, and no newer one takes its place. |  |
| A message of another transaction is dropped. | RFC 2131 sec 4.1 has the 'xid' of the client in each message to it, and one with another is not for this client. |  |
| A link with no other configuration has a link local address. | RFC 3927 sec 2.1 has the range, and | RFC3927-2.2-MUST-2 RFC3927-2.4-MUST-1 RFC3927-6.1-SHOULD-2 |
| The claim of an address is a step. | The claim of an address is a step of its own, so the caller calls again. A borrow with a clear still has the report of its last use, and that report starts nothing. |  |
| A link local unit with no clear is refused. | A borrow with no clear has no state, so the bind of it is refused. |  |
| A link local address of another host is not in use. | RFC 3927 sec 2.2.1: the host "MUST select a new pseudo-random address and repeat the process", and past MAX_CONFLICTS it "MUST limit the rate at which it probes for new addresses to no more than one new address per RATE_LIMIT_INTERVAL." | RFC3927-1.5-MUST-1 RFC3927-1.5-MUST-2 RFC3927-2.2.1-MUST-4 RFC3927-2.2.1-MUST-5 RFC3927-2.2.1-MUST-7 |
| A link local address goes when a lease comes. |  | RFC3927-1.9-SHOULD-1 RFC3927-1.9-SHOULD-2 RFC3927-1.9-MUST-1 RFC3927-1.9-MUST-2 RFC3927-1.9-MUST-3 RFC3927-1.9-SHOULD-3 RFC3927-2.6.2-SHOULD-1 |
| A link local address that stays is in use again. | A lease that goes while the link-local address stays leaves that address in its use. |  |
| A link local address in its test goes when a lease comes. | RFC 3927 sec 2.11: a link-local address in its test is of no use after a routable one is there. |  |
| A static address that fails leaves the link local one. | A static first address that is of another host leaves the interface with a link-local one, after the time of a wait. |  |
| A link local address waits for a place. | An interface whose places all have an address has none for a link-local one. |  |
| A host asks for the routers of its link. |  |  |
| A router of an advertisement is a default route. | RFC 1256 sec 5.3 has a neighbor of an advertisement in the default router list for its Lifetime. | RFC1256-2-MUST-1 |
| A message changes each router of the list. | RFC 1256 sec 5.3 keeps the routers with the highest preference levels. One message can change each place of the list, and each route goes with it. |  |
| One more address keeps the router. | One more address of the interface makes no new start of the router discovery, and the router stays the way out. |  |
| A link local address has no router. | RFC 3927 sec 2.6.2 has no router for a link-local address, so the host does not ask for one from it. |  |
| A solicitation waits for room. | A solicitation that finds no room in the send path goes when there is room. |  |
| A router advertises its addresses. |  | RFC1812-4.3.3.10-MUST-1 |
| A router answers a solicitation. | RFC 1256 sec 4.2 has the tests of a solicitation, and sec 4.3 has one answer after "a small random interval not greater than MAX_RESPONSE_DELAY". One "sent to an IP broadcast address" to a router that has a multicast "indicates a configuration inconsistency". | RFC1256-4.3-MUST-1 RFC1812-4.3.3.10-MUST-1 RFC1812-F.2.2-SHOULD-4 |
| An address that goes is withdrawn. | RFC 1256 sec 4.3 has a message with a Lifetime of zero for the addresses that go, and it has those alone. The last address of the interface has one too, because it goes out before that address leaves. |  |
| A router that ceases sends a final message. |  |  |
| A router starts again with its link. | RFC 1256 sec 4.3 has an interface that comes back commence its messages as a new one. | RFC1256-4.3-MUST-3 |
| An advertisement waits for room. | A message that finds no room in the send path goes when there is room. Each address that goes in that time is in one message. |  |
| A router that becomes a host leaves the group. | The caller binds the interface again, with no unit for the advertisements and then with it. The address stays. | RFC1256-4.3-MUST-4 |
| A link with no multicast has a broadcast. | RFC 1256 sec 4.1 has the limited broadcast address for a link that has no IP multicast, and such a link has no group. |  |
| A router with a wrong variable is refused. | sec 4.1 has a range for each variable, and an interface with no router has no message. |  |
| A join waits for the group table. | The group table can have no place for the join. The router asks again, and its wait is over until the table takes it. |  |
| A message with no reader is refused. | Each message of RFC 1256 has one reader. A host reads an advertisement, and a router reads a solicitation. | RFC1256-5.2-MUST-2 |
| A router does not advertise a link local address. | RFC 3927 sec 2.6.2 has no router for a link-local address, so a router advertises none and withdraws none. |  |
| A new mask changes the neighbors. | The mask has the neighbors of an address, so a new mask changes which routers a host knows. A mask that the interface refuses changes nothing. |  |
| An entry refuses a borrow that is not ready. |  |  |
| An entry refuses what it cannot use. |  |  |

## `test_ip6_config_link`

| Behavior | More | Rule |
| --- | --- | --- |
| A router with the m flag gives an address. | RFC 4861 sec 4.2: the M flag "indicates that addresses are available via Dynamic Host Configuration Protocol". | RFC7084-4.2-MUST-1 RFC7084-4.2-MUST-15 RFC8504-6.5-SHOULD-1 RFC9915-7.2-MUST-1 RFC9915-7.2-MUST-3 RFC9915-7.2-SHOULD-1 RFC9915-17.1-SHOULD-1 RFC9915-18.2.10.1-MUST-1 |
| A router with the o flag gives the other configuration. | RFC 4861 sec 4.2: the O flag "indicates that other configuration information is available via DHCPv6". "If the M flag is set, the O flag is redundant". | RFC8504-8.1-SHOULD-1 RFC9915-18.2.10-SHOULD-1 RFC9915-18.2.12-MUST-3 RFC9915-21.23-SHOULD-2 |
| An exchange for the configuration goes on. | A link that goes, and a prefix that comes, do not start the exchange again while it runs. A prefix that comes after it starts one. | RFC9915-18.2.12-MUST-3 |
| A lease with the name of an aftr brings the tunnel up. | The tunnel then has that address, and it goes with the link and with the name. | RFC6333-4.3-SHOULD-1 RFC6333-5.4-SHOULD-1 RFC6334-5-MUST-5 RFC7084-4.4.2-MUST-2 |
| A name with no address is asked for again. | A name with no address is asked for again after a time, and an address of IPv4 on the link holds the tunnel down (RFC 7084 sec 4.4.2, DLW-3). The wait of the node has both, because its tick has work at the end of each wait alone. |  |
| A client with no resolver tells nobody. | A caller that gives the servers itself binds the units with no resolver. |  |
| An address of another node goes back to the server. |  | RFC9915-18.2.8-MUST-6 RFC9915-18.2.10.1-MUST-1 |
| A renewal with no server of names takes the old one away. | RFC 9915 sec 18.2.4 has the Renew at T1, and the address gets the lifetimes of the Reply. With no server, the address ends with its valid lifetime (sec 18.2.5), and the client asks for a new one. | RFC9915-18.2.10.5-SHOULD-1 RFC9915-21.6-MUST-3 |
| The address has the lifetimes of its lease. |  |  |
| A lease puts no prefix on the link. | RFC 9915 sec 18.2.10.1 has no prefix on the link from the address of a lease. A router alone can say that one is. | RFC9915-18.2.10.1-MUST-2 RFC9915-18.2.10.1-MUST-3 RFC9915-21.6-MUST-1 |
| A reply with another address takes its place. | RFC 9915 sec 18.2.9 has a server give another address in a Reply, and the interface then has that one alone. |  |
| An address with no place is a failure. | An interface with no place for the address tells the application, and the next Reply gives it another try. |  |
| A link that comes back has a confirm. | RFC 9915 sec 18.2.12: a client that "may have moved to a new link" and "has obtained addresses" "SHOULD initiate a Confirm/Reply message exchange". No address is in use before the answer. sec 18.2.3 has the client go on with its leases where no server answers. | RFC9915-16.1-SHOULD-1 RFC9915-18.2.12-SHOULD-1 RFC9915-18.2.12-MUST-1 |
| A lease that ended with the link down is no lease. | The lease can end while the interface is down. | RFC9915-18-MUST-2 |
| A client with no lease goes on after the link. | An offer of a server on the last link has no use on this one. A Solicit goes on. |  |
| An anonymous client starts again on a new link. | RFC 7844 sec 4.2: such clients "SHOULD NOT send Confirm messages and instead SHOULD directly try to acquire addresses on the new link". | RFC7844-4.2-SHOULD-1 RFC7844-4.2-SHOULD-2 RFC7844-4.4-MUST-1 |
| A change of the prefixes of the link has a confirm. | RFC 9915 sec 18.2.12: a client that "has detected a significant change regarding the prefixes available on the link" "MUST rate-limit such initiation attempts". The address stays in use, since the link is the same. | RFC9915-18.2.12-SHOULD-2 RFC9915-18.2.12-MUST-4 |
| A change of the prefixes waits for the exchange. | A change that comes before the lease is no change of the link that the lease is for. One that comes during a Renew has its Confirm after the Renew. |  |
| A node can ask for a prefix by its configuration. | A router that asks for a prefix by its configuration does that with no word of another router ( | RFC9096-3-SHOULD-1 RFC9096-3.1-SHOULD-1 RFC9762-7.3-MUST-1 RFC9762-7.3-MUST-2 RFC9915-18.2.12-MUST-2 |
| The prefix and the address have their own ends. | The prefix can end before the address, and the application hears of it. A Reply can also have the address alone. RFC 9915 sec 18.2.10.1 has the exchange go on for the other association, so the address waits for its end. | RFC9915-18-MUST-1 RFC9915-18.2.13-SHOULD-1 |
| A link that comes back with no p flag has a rebind. | The list of the last link has no word on this one, so the Rebind comes before the hold. |  |
| A router with the o flag starts the delegation. | The O flag alone, and a node that has the delegation in its configuration. It asks for a prefix and for no address. With neither flag it asks for nothing. | RFC7084-4.2-MUST-22 |
| A router with the p flag gives a prefix. | RFC 9762 sec 7.1: with a prefix in its list, the client "SHOULD start requesting prefixes via DHCPv6 prefix delegation". "If the client has already received delegated prefix(es)", each change of the list has a Rebind, "unless the list is now empty". | RFC8415-17.2-SHOULD-1 RFC8504-6.2-SHOULD-3 RFC9762-7.1-SHOULD-1 RFC9762-7.1-MUST-5 RFC9762-7.1-MUST-6 RFC9762-7.1-MUST-7 RFC9762-7.1-SHOULD-5 RFC9915-17.2-SHOULD-1 |
| A prefix belongs to each sender of a reply. | An address that is not link-local is none of a router. | RFC9762-8-SHOULD-2 |
| The router of a lease has its preferred lifetime. | RFC 6724 sec 5 rule 5.5 has the prefixes of a router. The one of a lease is preferred as long as the lease says. |  |
| A client with an address takes a prefix later. | A client with an address asks for a prefix in its next message (RFC 9915 sec 18.2.4). |  |
| A client with no lease asks for what the prefixes say. | The P flag comes while the client has no lease yet. The Solicit then asks for both where another prefix has no P flag, and for a prefix alone where each one has it. | RFC9762-7.1-SHOULD-6 |
| A client on hold asks for an address. | RFC 9762 sec 7.1 has a client on hold ask for nothing. A router with the M flag is another reason to ask. |  |
| A node for prefixes alone has no address. | A node that asks for prefixes alone does that at the M flag, and its configuration is a reason to go on. |  |
| An anonymous client renews its prefix. | RFC 7844 sec 4.2 has no Confirm for an anonymous client, and a Rebind in its place shows the last link too. So a change of the list has a Renew. | RFC7844-4.4-SHOULD-1 |
| A release takes the address first. |  | RFC3315-18.1.6-MUST-4 RFC8415-18.2.7-MUST-5 RFC8415-18.2.7-MUST-6 RFC9915-18.2.7-MUST-6 RFC9915-18.2.7-MUST-7 RFC9915-18.2.7-MUST-9 |
| A release with nothing to give back. | A release has a message for a lease that the client can give back, and the first call has it alone. |  |
| A message waits for room. | A message that finds no room in the send path goes when there is room, or it ends with the link. |  |
| A message that is not for the client. | Dispatch counts a message that the client discards, and one with no right checksum never comes to the client. |  |
| An entry with no borrow or no bind does nothing. |  |  |
| A server tells the host to ask again. | The server has a new lifetime and a new server of names, and tells the host to ask. The host has its address the whole time. |  |
| A new link local address has a renew. | A duplicate takes the link-local address of the host while its interface starts again. The server knows the old one, and it sends a Reconfigure there. | RFC8415-18.2.4-MUST-2 RFC9915-18.2.4-MUST-2 |

## `test_ip6_subnets_link`

| Behavior | More | Rule |
| --- | --- | --- |
| A delegated prefix gives the link its subnet. | L-6: "the Prefix Information option's A and L flags MUST be set to 1 by default." The host has an address then, and its packets have a way in both directions. | RFC7084-4.2-MUST-21 RFC7084-4.3-MUST-5 RFC7084-4.3-MUST-6 RFC7084-4.3-MUST-8 RFC7084-4.3-MUST-9 RFC9762-7.2-SHOULD-1 |
| The router uses the address of its delegated prefix. | The link of the provider gives the router no global address. The router sends from the one that it has on the link of the host, and it takes the answer that comes to that address by the link of the provider. The server gives a prefix alone. | RFC7084-4.2-MUST-16 RFC7084-4.2-MUST-18 RFC7084-4.2-MUST-23 |
| A delegated prefix belongs to the router that gave it. | RFC 9762 sec 7.5 and sec 8: an address of a delegated prefix counts for the link that the prefix came by, and the prefix is one of the router that sent the Reply. So a packet through that router has it as its source (RFC 6724 sec 5 rule 5.5), and the address of the server for the link has no such prefix. A packet to the host keeps the address of its own link. | RFC9762-7.5-SHOULD-1 RFC9762-8-SHOULD-1 |
| The rest of a delegated prefix has no route. | The provider and the host each get an error, and no packet goes back to where it came from. | RFC7084-4.2-SHOULD-8 RFC9762-7.2-MUST-4 |
| An excluded prefix is on no link of the router. | The excluded prefix is on the link of the provider, so a packet for it goes there. | RFC6603-4.1-MUST-1 |
| A prefix that is too small is news. |  | RFC7084-4.2-SHOULD-7 RFC9762-7.2-MUST-1 |
| A person can clear each flag of the prefix. | Each of the two flags by itself. A host makes an address from a prefix with the A flag alone. | RFC7084-4.3-SHOULD-3 |
| A prefix of 64 bits is the subnet. | A prefix of 64 bits has one subnet, which is itself. |  |
| The lifetimes run down with the prefix. | The prefix leaves the router when its time is over. | RFC9096-3.3-MUST-5 RFC9915-6.3-MUST-1 RFC9915-6.3-MUST-2 RFC9915-18.2.10.1-MUST-4 RFC9915-18.2.10.1-MUST-5 |
| A new prefix takes the place of the old one. | RFC 9096 sec 3.5: prefixes that "have now become stale, MUST be advertised with PIOs that have the "Valid Lifetime" and the "Preferred Lifetime" set to 0 and the "A" and "L" bits unchanged." RFC 7084 sec 4.3 L-14 has the error for a host that still uses an old address. | RFC7084-4.3-MUST-13 RFC7084-4.3-MUST-14 RFC9096-3.5-MUST-1 |
| A prefix that ended before a restart goes to the hosts. | The same section: "CE routers receiving DHCPv6 IA Prefix options with a 0 "valid-lifetime" MUST advertise the corresponding sub-prefixes". A router that started again does not know the prefix, and its hosts can still have it. | RFC9096-3.5-MUST-4 |
| A release takes the subnet back. | A Release gives the prefix back, and the subnet leaves the link before it. | RFC9915-6.3-MUST-3 RFC9915-18.2.7-MUST-8 |
| The router lifetime follows the router of the provider. | G-5 has the messages when the router goes. | RFC7084-4.1-MUST-4 RFC7084-4.1-MUST-5 RFC7084-4.3-MUST-7 |
| A router with no prefix is no default router. | RFC 7084 sec 4.3 L-4 has no default router with no prefix. | RFC7084-4.3-MUST-7 |
| A router makes its private prefix. | The prefixes are the SHA-1 digests of another program, by the six steps of RFC 4193 sec 3.2.2. A change of the time alone or of the hardware address alone gives another prefix. The subnet of the host comes out of it. | RFC4193-3.2-MUST-1 RFC4193-3.2.1-MUST-1 RFC7084-4.3-SHOULD-1 |
| No packet goes between the links before the prefix. | The host has a private address of a person before the server answers, and its packets have a way in both directions. | RFC7084-4.1-MUST-3 |
| A prefix of a person opens the way. | A person can give the router its prefix in place of a server. The two sides of the router are the links that an uplink and no uplink have, and a packet between two links of one side has no such rule. |  |
| A private prefix makes no default router. |  | RFC7084-4.3-SHOULD-2 RFC7084-4.3-MUST-3 |
| A subnet can be deprecated. | The Preferred Lifetime ends first. The interface still has the address then, and a deprecated one is not preferred. |  |
| The subnet comes back with the interface. | An interface that comes up again gets its subnet again. |  |
| A prefix waits for the interface. | A prefix that comes while the interface is down waits for it, and one that goes leaves the messages anyway. |  |
| The address of the router has a test. | Another node has the address of the router in the subnet. | RFC9762-7.2-MUST-3 |
| A table with no room has another try. | The interface has no place for one more address. The router says so, and it tries again. |  |
| The table of the prefixes has a bound. | An old prefix gives its place to a new one, and a live one does not. |  |
| The hint has room for each interface. | RFC 7084 sec 4.2 WPD-2: the hint has "one /64 for each of its interfaces, rounded up to the nearest nibble". | RFC7084-4.2-MUST-20 RFC9762-7.2-MUST-2 |
| The server gets the hint of two interfaces. | The hint goes to the server where no person gave another one. |  |
| An excluded prefix is longer than its prefix. | RFC 6603 sec 4.2: the excluded prefix is one inside the delegated prefix, so its length is the larger one. Another one takes no subnet away. |  |
| A person can ask for a larger prefix. |  | RFC7084-4.2-SHOULD-6 |
| A call with a missing part is refused. |  |  |

## `test_loopback`

| Behavior | More | Rule |
| --- | --- | --- |
| Two instances occupy disjoint storage. | Every borrow of one instance lies inside its own object, and the two objects do not overlap. The storage model rests on this, so it is asserted directly rather than assumed. |  |
| Driving a changes no byte of b. | Driving A with nothing on the wire leaves B byte for byte as it was. This is the whole claim: two instances are two sets of borrows and share NOT ONE BYTE. |  |
| A frame is the only thing that reaches b. | And a frame IS the one thing that changes it: the same drive, with the wire connected, does. |  |
| No unit writes past its borrow. | Every unit's writes stay inside its own IDEMIP_&lt;UNIT>_BORROW, which the canary past each one proves. tearDown checks it after every case; a whole exchange is checked here too. |  |
| The engine advances only in poll. | A fed frame reaches a receive buffer on a poll and never before it, which is what lets a case decide when a transfer completes. |  |
| Receive invalidates before the frame is readable. | The engine wrote the buffer, so its stale cached copy is discarded before the frame is read. Ordering is the whole claim: the invalidate follows the claim and precedes the frame being readable. |  |
| Transmit cleans before the descriptor is handed over. | The engine reads the buffer, so what the build left in cache is written back before the descriptor is handed over: the clean precedes the commit. |  |
| A committed frame is readable only after a poll. | A committed frame is readable back only after a poll, so egress completes on the case's clock too. |  |
| A whole exchange leaks no transmit descriptor. | A claim that no post commits keeps its transmit buffer out of the ring for good, because IdemIpPhyDriver has no entry that gives an unposted one back, so a whole exchange has to leave the ring where it found it. |  |
| A missing pair puts a broadcast request on the wire. | "generates an Ethernet packet with a type field of ether_type$ADDRESS_RESOLUTION ... It then causes this packet to be broadcast to all stations on the Ethernet cable." |  |
| The reply resolves the pair on the asking side. | "Swap hardware and protocol fields, putting the local hardware and protocol addresses in the sender fields. Set the ar$op field to ares_op$REPLY." |  |
| The answering side learns the asker. | "Notice that the &lt;protocol type, sender protocol address, sender hardware address> triplet is merged into the table before the opcode is looked at", so the answering end learns the asker too. |  |
| A request for a third party creates no entry. | "If Merge_flag is false, add the triplet ... to the translation table" sits INSIDE the "?Am I the target protocol address?" yes branch, so a request for a third party from a sender that is not already in the table adds nothing. |  |
| A request for a third party still updates a known pair. | The merge itself is NOT inside that branch: "If the pair ... is already in my translation table, update the sender hardware address field of the entry", whoever the target is. |  |
| The two translation tables are two borrows. | A's table and B's table are two borrows: what A learned is not in B's. |  |
| An unhandled ethertype is an interface unknown proto. | RFC 2863 sec 6 ifInUnknownProtos: "packets received via the interface which were discarded because of an unknown or unsupported protocol", which is the EtherType case. |  |
| An unhandled ip protocol is an ip unknown proto. | RFC 4293 sec 5 ipSystemStatsInUnknownProtos: "locally-addressed datagrams received successfully but discarded because of an unknown or unsupported protocol", which is the IP Protocol field case and is a different object from the interface one above. |  |
| A datagram for another address is an ip address error. | RFC 4293 sec 5 ipSystemStatsInAddrErrors counts a datagram for another address on a host. The interface delivered the frame, so it has no discard and no error there. |  |
| A bad header is an ip header error. | RFC 4293 sec 5 ipSystemStatsInHdrErrors counts a header that idemip_ip4_verify refuses. The interface delivered it. |  |
| An echo request draws an echo reply. |  |  |
| The echo reply carries the identifier and sequence. | RFC 792 Echo Reply: "The identifier and sequence number may be used by the echo sender to aid in matching the replies with the echo requests." |  |
| A udp datagram reaches b. |  |  |
| A udp datagram reaches a. |  |  |
| A datagram to an unbound port finds no binding. | RFC 1122 sec 4.1.3.1: no binding is where "UDP SHOULD send an ICMP Port Unreachable message". | RFC1122-4.1.3.1-SHOULD-1 |
| The two binding tables are two borrows. | The two binding tables are two borrows: A's binding is not in B's table. |  |
| The syn moves a to syn sent and b to syn received. | Line 2: "SYN-SENT --> &lt;SEQ=100>&lt;CTL=SYN> --> SYN-RECEIVED". |  |
| The three way handshake establishes both tcbs. | Lines 3 and 4: "ESTABLISHED &lt;-- &lt;SEQ=300>&lt;ACK=101>&lt;CTL=SYN,ACK>" then "ESTABLISHED --> &lt;SEQ=101>&lt;ACK=301>&lt;CTL=ACK> --> ESTABLISHED". Both TCBs are asserted. | RFC9293-3.5-MUST-1 |
| Each end took the others initial sequence number. | sec 3.10.7.2 sets "RCV.NXT to SEG.SEQ+1, IRS is set to SEG.SEQ", and sec 3.10.7.3 the mirror, so each end's IRS is the other's ISS and each RCV.NXT is one past it. |  |
| The two ends draw different initial sequence numbers. | The two ISN generators are two borrows keyed with two secrets, so the same four-tuple does not draw the same initial send sequence number on both ends (RFC 6528 sec 3). |  |
| Data reaches b. | Line 5: "ESTABLISHED --> &lt;SEQ=101>&lt;ACK=301>&lt;CTL=ACK>&lt;DATA> --> ESTABLISHED". |  |
| Data reaches a. |  |  |
| Delivered data advances the receive window. | Delivered data advances RCV.NXT by exactly the octets taken (sec 3.10.7.4 seventh). |  |
| The first fin moves a to fin wait and b to close wait. | sec 3.6 Figure 12 line 2: "FIN-WAIT-1 --> &lt;SEQ=100>&lt;ACK=300>&lt;CTL=FIN,ACK> --> CLOSE-WAIT". |  |
| The ack of the first fin moves a to fin wait 2. | sec 3.6 Figure 12 line 3: "FIN-WAIT-2 &lt;-- &lt;SEQ=300>&lt;ACK=101>&lt;CTL=ACK> &lt;-- CLOSE-WAIT". |  |
| The four way close ends in time wait and closed. | sec 3.6 Figure 12 lines 4 and 5: "TIME-WAIT &lt;-- &lt;SEQ=300>&lt;ACK=101>&lt;CTL=FIN,ACK> &lt;-- LAST-ACK" then "TIME-WAIT --> &lt;SEQ=101>&lt;ACK=301>&lt;CTL=ACK> --> CLOSED". Both TCBs at each step. |  |
| A segment past rcv nxt is held on a pinned descriptor. | sec 3.10.7.4 seventh: "A segment that begins past RCV.NXT is held". Each held one pins the receive descriptor its octets lie in, which is what IDEMIP_MAX_PINNED_FRAMES counts IDEMIP_TCP_OOSEQ_SEGS of per connection. |  |
| The gap closing re delivers the held segments in order. | The gap closes, RCV.NXT advances over the in-order segment, and every held segment that is now in order goes with it, in sequence. |  |
| Re delivery hands every held descriptor back. | Every descriptor a held segment pinned comes back once that segment is delivered. |  |
| A series of queued segments draws one acknowledgment. | Three segments in one drain draw one acknowledgment, and it names the RCV.NXT past all three. | RFC9293-3.10.7.4-MUST-1 RFC9293-3.10.7.4-MUST-2 RFC9293-B-MUST-2 |
| The held segments are bs borrow alone. | The out-of-order queue is B's borrow: holding two segments on B leaves A's queue empty. |  |
| The two tcb tables are two borrows. | The two TCB tables are two borrows: B's connection is not in A's table. |  |
| An oversized datagram is cut into fragments. | RFC 791 sec 3.2: "If the total length is less than or equal the maximum transmission unit then submit this datagram to the next step in datagram processing", and a datagram over the MTU is cut instead, so it comes out as more than one fragment and the last one clears MF. |  |
| The fragments reassemble into the original datagram. |  |  |
| The reassembled datagram reaches the binding. | The reassembled datagram is handed on to the transport, RFC 791 sec 3.2 step (15). |  |
| Reassembly hands every pinned descriptor back. | Every held fragment pins its receive descriptor, and every pin is dropped once the datagram is released: IDEMIP_MAX_PINNED_FRAMES is a bound, not a leak. |  |
| The receive ring never laps a pinned buffer. | The refill cursor never laps the release cursor, so no receive buffer is written over while a unit still pins it. |  |
| The pcap global header declares dlt en10mb. | The file header a libpcap reader opens: magic, version 2.4, snaplen, and DLT_EN10MB, all little-endian. |  |
| The pcap record header layout. | The per-frame header: seconds, microseconds, stored octets, wire octets. |  |
| The whole exchange is written as a pcap. | The whole exchange, written out. Every frame that crossed the wire is one record, so a failing run is openable in Wireshark. |  |

## `test_nat64_link`

| Behavior | More | Rule |
| --- | --- | --- |
| The host asks for the prefixes by itself. |  | RFC7050-3-MUST-1 RFC7050-3-MUST-2 RFC7050-6-SHOULD-1 |
| The prefixes have the order of the server. | RFC 6724 has another order for these addresses, because the host has an address in 2001:db8::/32. | RFC7050-3-MUST-3 RFC7050-3-MUST-9 RFC7050-3-MUST-10 |
| One prefix makes an address and finds one. |  | RFC7050-3-MUST-8 |
| The question goes again ten seconds before the end. |  | RFC7050-3-MUST-12 RFC7050-3-SHOULD-4 |
| The next answer takes the place of the last. | The next answer takes the place of the one before it. A prefix that it does not have leaves the list at once. |  |
| A network with no nat64 has one question. |  | RFC7050-3-MUST-11 |
| An answer with another address gives no prefix. | An address with no well-known IPv4 address in it is no prefix. |  |
| A silent server has the question again. |  | RFC7050-3-SHOULD-2 |
| The prefix of a router needs no question. | A router that gives a prefix needs no question. The question goes when that prefix ends. | RFC8781-5.1-SHOULD-4 |
| A new link has a new question. |  |  |
| A host that is told so asks nothing. |  | RFC7050-6-SHOULD-1 |
| A host with no server does not ask. | A host with no server has nobody to ask, and one whose units do not know the resolver does not ask. |  |
| The question of the application stays. | The application gives its question one time, and calls resolve until the answer is there. The question of the host runs between two of those calls, and it does not take the place of the other one. |  |

## `test_ndp_link`

| Behavior | More | Rule |
| --- | --- | --- |
| An interface that comes up tests its link local address. | The Report of the join goes first. | RFC3971-5.3.2-MUST-2 RFC4861-4.3-MUST-4 RFC4862-5.4.2-MUST-1 RFC8504-6.3-MUST-3 |
| A host asks for a router. | RFC 4861 sec 6.3.7 has the Router Solicitation go to all routers from an address of the interface or from the unspecified one, and sec 4.1 has no Source Link-Layer Address with the second. | RFC4429-3.2-MUST-1 RFC4429-3.2-SHOULD-1 RFC4861-4.1-MUST-3 RFC4861-4.1-SHOULD-1 RFC4861-6.3.7-SHOULD-2 RFC7084-4.2-MUST-2 RFC7084-4.2-MUST-3 RFC8504-5.4-MUST-6 |
| A solicitation that comes back is no duplicate. | A link that gives a host its own solicitations back has the nonce of RFC 7527 to tell them from those of another one. | RFC8504-6.3-SHOULD-2 |
| A duplicate address gets a new identifier. | RFC 7217 sec 6: a duplicate gets a new identifier, and the number of tries has a limit. | RFC4861-7.2.1-MUST-1 RFC4862-5.4.5-SHOULD-1 RFC7217-5-MUST-1 RFC7217-5-MUST-2 RFC7217-5-MUST-6 RFC7217-6-SHOULD-1 RFC7217-6-SHOULD-3 RFC7217-6-MUST-2 RFC8504-6.3-SHOULD-1 |
| A test of the same address by another node is a duplicate. | RFC 4862 sec 5.4.3: a solicitation of another node that tests the same address makes it a duplicate for both. | RFC4890-4.1-MUST-1 |
| A duplicate hardware address turns the interface off. | RFC 4862 sec 5.4.5: a duplicate that comes from the hardware address turns IPv6 off on the interface. | RFC7217-5-SHOULD-1 |
| A full ring does not lose the test. | The probe is the only test of an address, so a ring with no room delays it and does not lose it. |  |
| Two hosts find each other. | RFC 4861 sec 7.2: the sender asks, the target answers, and the packet that waited goes. | RFC4861-4.4-MUST-5 RFC4861-4.4-MUST-6 RFC4861-7.2.3-SHOULD-1 RFC4861-7.2.4-MUST-1 RFC4861-7.2.4-SHOULD-2 RFC4861-7.2.4-MUST-5 RFC8504-5.1-MUST-3 RFC8504-5.4-MUST-1 RFC8504-5.4-MUST-8 |
| The owner defends its address. |  | RFC4861-4.4-MUST-1 RFC4861-7.2.3-MUST-4 RFC4861-7.2.4-MUST-4 RFC8504-5.4-MUST-5 |
| A message that is not valid changes nothing. | RFC 4861 sec 7.1.1 and sec 7.1.2 have a node discard each of these. The good one of each pair is the control. | RFC4861-4.3-MUST-3 RFC4861-4.4-MUST-4 RFC4861-7.1.2-MUST-1 RFC4861-7.2.3-MUST-1 RFC4861-7.2.3-SHOULD-2 RFC4861-7.2.5-SHOULD-1 RFC4862-5.4.1-MUST-1 |
| A router advertisement configures a host. | RFC 4861 sec 6.3.4 and RFC 4862 sec 5.5.3: the advertisement gives the router, the parameters and the address. | RFC4861-7.2.1-MUST-1 RFC4861-7.2.6-MUST-2 RFC4861-7.2.6-MUST-3 RFC4861-7.2.6-MUST-4 RFC7084-4.2-MUST-4 RFC8504-5.4-MUST-2 RFC8504-5.4-MUST-3 RFC8504-5.4-MUST-6 RFC8504-6.3-MUST-1 |
| An advertisement that is not valid configures nothing. | RFC 4861 sec 6.1.2 has a host discard an advertisement from an address that is not link-local, and one that a router forwarded. |  |
| The lifetimes of an address end. | RFC 4862 sec 5.5.4: an address goes from preferred to deprecated and then away. | RFC4861-7.2.1-MUST-2 |
| A link that comes back has new temporary addresses. | The host cannot tell another link from the same one, so each link that comes back is a new one. The stable address stays. | RFC8981-3.6-MUST-2 RFC8981-3.6-MUST-3 |
| A temporary address has a successor. | RFC 8981 sec 3.4: a temporary address with a random identifier stands beside the stable one, and a new one comes before the old one is deprecated. | RFC8504-6.4-SHOULD-1 RFC8504-6.4-MUST-1 RFC8981-3.4-SHOULD-1 RFC8981-3.6-SHOULD-1 RFC8981-3.6-MUST-1 |
| A host can make no address of a prefix. |  | RFC4862-5.5-SHOULD-1 RFC4862-5.5-MUST-1 |
| Two addresses of one identifier have a test each. | The link-local address and the one of the prefix have the same identifier here, and each has its own test. | RFC4862-5.4-SHOULD-1 RFC4862-5.4-SHOULD-2 RFC4862-5.4-MUST-3 |
| A tentative address hears its groups before its first solicitation. | The delay of the first solicitation runs, and the host hears both groups of the address. | RFC4862-5.4.2-MUST-2 |
| A datagram can prefer the public address. |  | RFC6724-5-MUST-4 |
| An optimistic address is in use at once. | RFC 4429 has an address in use while its test runs, and its answers have the Override flag at zero. | RFC4429-3.1-SHOULD-1 RFC4429-3.3-MUST-2 RFC4429-3.3-MUST-5 RFC4429-3.3-MUST-6 |
| A question goes to the name server of a router. | RFC 8106 sec 5.1 has an RDNSS address in a Router Advertisement, and a link-local one has the zone of the interface. | RFC8200-8.1-MUST-4 RFC8504-8.3-MUST-1 |
| An interface with no resolver keeps its list. | A caller that gives the servers itself binds the unit with no resolver. |  |
| The application hears of the servers and the flags. | RFC 4861 sec 4.2 has the M flag and the O flag for DHCPv6, and RFC 8106 and RFC 8781 have an option each. | RFC8106-1.2-MUST-1 RFC8106-6.1-SHOULD-1 |
| A prefix for delegation gives no address. | RFC 9762 sec 7.1: a node that uses prefix delegation makes no address of a prefix with the P flag. One that does not ignores the flag. | RFC9762-7.1-MUST-1 RFC9762-7.1-SHOULD-3 RFC9762-7.1-SHOULD-4 |
| A redirect changes the next hop. | RFC 4861 sec 8.3: a Redirect of the first hop changes the next hop of its destination. | RFC8504-5.4-SHOULD-2 RFC9762-7.4-SHOULD-1 |
| A host can take no redirect. | RFC 4890 sec 4.4.4 has a control for what a node does with a Redirect. With it, the next hop stays, and the Neighbor Cache learns nothing of the target. | RFC4890-4.4.4-MUST-1 |
| A request to a group from a host with no path has no reply. | RFC 4443 sec 4.2 has a reply to a request that goes to a group. A host with no path to the sender has no address for it. |  |
| An error about a zero checksum needs the binding that sent it. | RFC 6936 sec 4 item 10: an ICMPv6 message about a datagram with a zero Checksum counts where this node can have sent that datagram. Its address, its port and the permission of the binding say so. | RFC6936-4-MUST-9 |
| An address of the caller gets its test. | RFC 4862 sec 5.4 has the test for an address of a person and of DHCPv6 too, and none for an anycast address. | RFC4861-4.4-SHOULD-1 RFC4861-7.2.4-SHOULD-1 RFC4861-7.2.7-SHOULD-2 RFC4862-5.4-MUST-1 RFC8504-6.2-SHOULD-2 RFC8504-6.3-MUST-4 |
| An interface that goes down begins again. | An interface that goes down has no address of this unit, and it begins again when it comes up. |  |
| A router configures nothing from another router. | RFC 4861 sec 6.2.7 and sec 7.2.4: a router takes no address from another one, and its answers have the Router flag. |  |
| A router configures the hosts of its link. | RFC 4861 sec 6.2: a router and a host with this library alone. The router sends its first messages, the host makes an address from the prefix, and the packets of the host for other networks go to the router. | RFC7084-4.3-MUST-4 RFC8504-6.3-MUST-2 |
| A router answers a host that asks. | The solicitations go there, and sec 6.2.6 has the answer after "a random delay within the range 0 through MAX_RA_DELAY_TIME". | RFC4861-6.2.1-MUST-2 RFC4861-6.2.2-MUST-1 RFC4861-6.2.2-MUST-2 RFC8504-14.2-MUST-1 |
| A router that stops is no router for its hosts. | RFC 4861 sec 6.2.5: the final messages have a Router Lifetime of zero, and the interface then leaves the group of the routers. | RFC4861-6.2.5-SHOULD-1 RFC4861-6.2.5-SHOULD-2 |
| A router hears a router that does not agree. | The application hears of a message that does not agree. | RFC4861-6.2.7-SHOULD-1 RFC4861-6.2.7-SHOULD-2 |

## `test_resolver_link`

| Behavior | More | Rule |
| --- | --- | --- |
| A name has the answer of the server of the lease. | The lease brings the server, and the case calls resolve alone. | RFC1123-6.1.1-MUST-1 RFC1123-6.1.1-MUST-2 RFC1123-6.1.3.2-MUST-1 RFC1123-6.1.3.2-SHOULD-1 RFC1123-6.1.4.2-MUST-1 RFC7766-1-MUST-1 RFC7766-1-SHOULD-1 RFC7766-5-MUST-1 RFC8504-7-SHOULD-1 |
| A name has each of its addresses. | RFC 1123 sec 6.1.4.2: the application gets each address of a name. | RFC1123-6.1.4.2-MUST-3 |
| The address on the link of the host goes first. |  | RFC1123-6.1.3.4-SHOULD-1 |
| A question waits for the lease. | An application can ask before the interface has an address. |  |
| An address has the name of its host. | RFC 3596 sec 2.5 has the name of 4321:0:1:2:3:4:567:89ab. | RFC1123-6.1.1-MUST-2 RFC1123-6.1.4.2-MUST-4 RFC8504-7-SHOULD-1 |
| A link local address has no question. |  | RFC3927-1.4-MUST-2 |
| A static address gets the servers of its network. | The host has its address from its user, and the servers from the answer to a DHCPINFORM (RFC 2131 sec 3.4). |  |
| The servers go with the lease. | The servers of a lease leave with it. A question then has no server, and it waits. |  |
| A reply that does not match is no answer. | RFC 5452 sec 9.1: "A resolver implementation MUST match responses to all of the following attributes of the query:" the addresses, the ports, the ID, and the name with its class and type. | RFC5452-9.1-MUST-1 |
| The end of a question leaves the other one. | Two questions are out. The end of one of them leaves the port of the other one as it is. A reply that is about no question goes to nobody. |  |
| A reply after the end is to no port. | The port of a question belongs to it until its end. A reply after that is to a port that nothing has. |  |
| A name with no address is an error. | RFC 2308 sec 2.1 has the RCODE of a name that is not there, and sec 2.2 the reply with no record of the type. |  |
| The second server answers for a silent one. | RFC 1035 sec 4.2.1 has the client try other servers. The one that answers gets the next question. | RFC1123-6.1.3.1-MUST-3 |
| A question with no answer ends. |  | RFC1123-6.1.3.3-MUST-3 RFC1123-6.1.3.7-MUST-1 RFC9520-3.2-MUST-2 |
| A server with no path is a silent one. | A server with no path to it is one that does not answer. |  |
| A question waits for room in the send path. | The send path has a bound. A question that finds no room there goes when there is some. |  |
| A truncated answer comes over tcp. |  | RFC1123-6.1.3.2-MUST-1 RFC1123-6.1.3.2-SHOULD-1 RFC1123-6.1.3.2-MUST-2 RFC7766-1-MUST-1 RFC7766-1-SHOULD-1 RFC7766-1-MUST-2 RFC7766-5-MUST-1 RFC7766-5-MUST-4 RFC7766-5-MUST-5 RFC7766-8-SHOULD-1 |
| Two questions go over one connection. | RFC 7766 sec 6.2.1.1 has the client send each question with no wait for the reply of the one before, and sec 7 has the replies in each order. | RFC1123-6.1.3.1-SHOULD-1 RFC7766-5-SHOULD-1 RFC7766-6.2.1-SHOULD-1 RFC7766-6.2.1.1-SHOULD-1 RFC7766-6.2.1.1-SHOULD-2 RFC7766-6.2.1.1-SHOULD-3 RFC7766-6.2.2-MUST-1 RFC7766-6.2.2-SHOULD-1 RFC7766-6.2.2-SHOULD-2 RFC7766-6.2.3-MUST-1 RFC7766-6.2.3-SHOULD-1 RFC7766-7-MUST-1 RFC7766-B-SHOULD-2 |
| A stream with segments in another order. | A segment that comes before its turn has no place in the stream yet, and the server sends it again. |  |
| A server that refuses a connection. | A server with no TCP is one that does not answer, and the next one has the question. |  |
| An error about a connection is for the resolver. |  |  |
| A connection that closes early has a successor. |  | RFC7766-6.2.4-SHOULD-1 |
| A server that says nothing over tcp. | RFC 1123 sec 6.1.3.3 has the soft error for a question over TCP too. | RFC7766-6.2.3-MUST-1 RFC7766-6.2.3-SHOULD-1 |
| A message that is too long ends the connection. | A message that the buffer has no room for cannot be read, and the length in front of it tells that. |  |
| Data after the close has a reset. |  | RFC9293-3.6.1-SHOULD-1 RFC9293-B-MUST-2 |
| A server that does not close loses the connection. | A server that never closes its side would hold a TCB without an end. |  |
| A question with no tcb fails. | A node with each TCB in use has none for a question. The application then has the soft error. |  |
| A connection with no path is a failed try. | The path to the server can go between the datagram and the connection. A server that a person gave stays then. |  |
| An open that is refused gives the tcb back. | RFC 9293 sec 3.4.1 MUST-8 has a clock-driven choice of the first number. A generator with no seed has none, so the open is refused, and the TCB goes back. | RFC9293-3.4.1-MUST-1 RFC9293-B-MUST-2 |
| A question with no place in the queue. | The queue of the connections has a bound. A question that finds no place there goes to its next try. |  |
| A resolver with no connections fails the try. | A resolver with no TCP has the next server alone. |  |
| A message about no question is passed over. | A message that is about none has no effect, and the reply behind it counts. | RFC7766-7-MUST-2 |
| A question for another server has another connection. | Each question has its server. One for the second server takes the place of the connection to the first one. |  |
| Octets past the window end the connection. | Octets that the window has no room for, and a call with none, are faults of the caller. The connection ends. |  |
| A connection of the application is news. | The connections of the application are its own, and it hears of them as before. |  |
| A configuration with no resolver tells nobody. | A caller that gives the servers itself binds the configuration with no resolver. |  |

## `test_router_link`

| Behavior | More | Rule |
| --- | --- | --- |
| A router answers a truncated datagram. | A header that is not whole or not correct names no sender, and a host is no router. | RFC1812-5.2.2-SHOULD-3 RFC1812-5.2.2-MUST-5 RFC1812-5.2.2-SHOULD-4 RFC1812-5.2.2-SHOULD-5 |
| An error goes back by the source route. | The host of this link is the router that the datagram came by. sec 4.3.2.3 has the whole message in 576 octets. | RFC1812-4.2.2.1-MUST-6 RFC1812-4.3.2.6-SHOULD-1 |
| An ipv4 router sends the datagram or the message. | RFC 1812 sec 4.3.3.1 has the messages, and sec 4.3.2.4 the source address of each: one of the interface that it leaves by. | RFC1812-4.2.1-MUST-1 RFC1812-4.3.2.2-MUST-1 |
| A router takes a directed broadcast with the option alone. | RFC 3021 sec 3.3 has the same words. A host has no such rule, and | RFC1812-4.2.3.1-SHOULD-1 RFC1812-4.2.3.1-SHOULD-2 RFC2644-3-MUST-2 RFC2644-3-MUST-3 RFC3021-3.1-SHOULD-2 RFC3021-3.3-MUST-2 RFC3021-3.3-MUST-3 RFC3021-3.3-SHOULD-2 RFC3021-3.3-SHOULD-3 RFC3021-3.3-SHOULD-4 |
| An ipv4 router redirects a host. | RFC 1812 sec 5.2.7.2: the Redirect goes to the source, and the datagram goes on. |  |
| An ipv4 host that does not answer is unreachable. | RFC 1812 sec 4.3.3.1 has code 1 for a host of a connected network that does not answer. One that answers gets the datagram, and its source gets no message. | RFC1122-2.4-MUST-3 RFC1812-3.3.2-MUST-2 RFC1812-3.3.2-SHOULD-2 RFC1812-4.3.2.3-MUST-1 RFC1812-5.2.7.1-MUST-2 |
| A tick with no receive path drops the datagram. | A tick with no receive path has nobody to build the message, and it does not stop at the datagram. |  |
| A router does not look at the reserved bits. | RFC 1812 sec 5.2.5 has the reserved bits of the header, in the Type of Service and in the flags, go through as they are. | RFC1812-4.2.2.3-MUST-2 RFC1812-4.2.2.3-MUST-3 RFC1812-5.2.5-MUST-1 RFC1812-5.2.5-MUST-2 RFC1812-5.2.5-MUST-3 |
| A router takes each precedence. | RFC 1812 sec 5.3.3.3 has each precedence go through as it is. A Time to Live of 2 is no reason for a drop either, because one more router can still have the destination on its link. | RFC1812-5.3.1-MUST-5 RFC1812-5.3.3.3-MUST-1 RFC1812-5.3.3.3-MUST-4 RFC1812-5.3.3.3-MUST-5 |
| A frame longer than the mtu is received. | RFC 1812 sec 3.3.4 has the MTU of an interface as a limit on what goes out alone. | RFC1812-3.3.4-SHOULD-1 |
| A host does not forward. | RFC 1122 sec 3.2.1.3 has a host discard a datagram that is not for it. The control is the same datagram at a router. | RFC1122-3.1-MUST-4 RFC1122-3.1-MUST-5 RFC1122-3.1-MUST-6 RFC1812-5.3.12.1-SHOULD-1 |
| A source route takes each step of this router. | RFC 1812 sec 5.2.4.1: the next host of the route is the next destination. A route can name two addresses of this router, one behind the other, and it takes both steps itself. | RFC1122-3.3.5-MUST-1 RFC1812-5.2.4.1-MUST-1 RFC1812-11-MUST-1 |
| A source route that ends at this router. | The route can end at this router too. Its last address is then the destination that the protocol gets. | RFC1122-3.2.1.8-MUST-5 RFC1122-3.2.1.8-MUST-6 RFC1122-3.2.1.8-MUST-7 RFC1122-3.2.2.6-MUST-6 RFC1812-4.2.2.1-MUST-3 RFC1812-4.2.2.1-MUST-4 RFC1812-4.2.2.1-MUST-5 RFC1812-4.3.3.6-MUST-8 |
| A router puts its time in a datagram for itself. | The router puts its time in the option before the protocol gets the datagram. With no room, the overflow count goes up. The clock counts from the start of this node, so the high order bit is on ( | RFC1812-4.2.2.1-MUST-10 RFC1812-4.2.2.1-MUST-11 |
| A time of this router has the address of its interface. | With flag 1 an address goes ahead of each time. It is the one of the interface that the datagram came by. |  |
| A time that nobody asked this node for stays out. | A host has no such rule, and the rule that the application gives forward.h is for each datagram that this router reads. |  |
| A timestamp in error for this router gets a message. | An option in error gets the message, and its pointer names the octet. The datagram goes no further. | RFC1812-4.3.3.5-MUST-1 |
| A timed datagram longer than the buffer is dropped. | The router writes the time in a borrow of IDEMIP_REASS_BYTES octets. A longer datagram goes no further, and it counts. |  |
| A timed datagram in fragments. | A datagram that came in fragments gets the time when it is whole, and an option in error stops it there. |  |
| An echo reply of a router has its time once. | The reply to an Echo Request has the time of this router one time. | RFC1812-4.3.3.6-SHOULD-2 |
| A source route in fragments that ends at this router. | RFC 1122 sec 3.2.1.8 (c) has the options before reassembly. The whole datagram then takes the steps. | RFC1812-4.2.2.8-MUST-1 |
| A fragment of another host goes on alone. | RFC 1812 sec 5.2.6 has no reassembly in front of the forwarding. One fragment goes on alone, with its place in the datagram, and no other part has to come. | RFC1812-5.2.6-MUST-2 |
| An echo request as long as the mtu comes in fragments. | RFC 1812 sec 4.3.3.6 has the MTU of the networks, and 576 octets at least, as the size of an Echo Request that a router receives in fragments and answers. | RFC1812-4.3.3.6-MUST-2 |
| A source route longer than the buffer is dropped. | The steps write the datagram in the buffer of dispatch, so a longer one has no place. One octet less goes in. |  |
| A node answers on each of its addresses. |  | RFC791-2.3-MUST-1 RFC791-2.3-MUST-2 RFC791-2.3-MUST-3 RFC791-3.2-MUST-6 RFC791-3.2-MUST-8 RFC1812-4.3.3.6-MUST-1 RFC1812-5.2.3-MUST-1 |
| A request to a group has a reply from the network of its sender. | RFC 1122 sec 3.2.2.6 has the specific destination as the source of an Echo Reply. For a request to more than one host, sec 3.2.1.3 has an address of the interface there, and that one is on the network of the sender. |  |
| A node sends from the address of the network. | RFC 1122 sec 3.3.4.3 has the source address of the network that the peer is on, and an ARP REQUEST has the same one. |  |
| Each network of an interface has its broadcast address. | RFC 1122 sec 3.2.1.3 (e): the broadcast address of the second network is one, as a destination and as a source. |  |
| A router redirects inside each network of an interface. | RFC 1812 sec 5.2.7.2 has the Redirect where the source and the next hop are on one network. Two networks on one link have none for each other. | RFC1812-5.2.7.2-MUST-7 |
| A host takes a redirect on its second network. | That is each network of the interface. | RFC1122-3.2.2.2-SHOULD-2 |
| An ipv6 router sends the packet or the message. | RFC 4443 sec 2.2 (b): "If the message is a response to a message sent to any other address", the source is one that this node has, and the choice is the one of any other packet to that destination. | RFC4443-2.2-MUST-3 |
| An ipv6 router redirects a host. | RFC 4861 sec 4.5 has the Redirect from the link-local address of the interface, with a Hop Limit of 255. | RFC8504-5.4-MUST-9 |
| An interface can send no redirect. | The switch is one of the interface that the packet came by, and the packet goes on. | RFC8504-5.4-SHOULD-3 |
| An ipv6 neighbor that does not answer is unreachable. | Its sender then gets a Destination Unreachable of code 3. |  |
| An ipv6 host does not forward. | RFC 4293 sec 5 has ipSystemStatsInAddrErrors for a packet that a host does not take. | RFC4861-8.3-MUST-5 |
| A packet for a tentative address of the router does not go on. | The address is not one of another host, so a router does not forward the packet to its own link. A duplicate address is one that another node has, so the packet is for that node. |  |
| A malformed extension header does not stop a packet. | So a router sends a packet on with a header that only the destination reads, whatever is in it. | RFC8504-5.2-SHOULD-1 RFC9673-5.1-MUST-2 RFC9673-5.2-SHOULD-5 |
| A hop by hop option does not stop a packet. | RFC 9673 sec 5.2: a router that cannot process an option treats it as one whose action bits are 00, whatever they are. Sec 5.2.1 has the same for a Router Alert of a protocol that the router has no interest in. | RFC9673-5.1-MUST-1 RFC9673-5.2-SHOULD-4 RFC9673-5.2-SHOULD-6 RFC9673-5.2.1-SHOULD-4 RFC9673-8-SHOULD-2 |
| A router sends on what it does not read. | A router sends each of these on, one time, to the same neighbor, with the Hop Limit alone changed. It does not read the options, the header of UDP or of TCP, the chain of a fragment, or the Flow Label. | RFC9868-16-MUST-1 |
| A router reads the same packets when they are for itself. | The same packets to an address of the router. It is a host for these, reads them, and takes none that a host refuses. |  |
| A multicast router asks each link. | The router asks each link in both protocols, from its own address, with the lifetime and the option of the protocol. | RFC3590-4-MUST-1 RFC9777-5.1.14-MUST-1 RFC9777-7.6.2-MUST-1 |
| A group goes to the links that asked. | A datagram of a group goes to a link when a host there asks for the group, and to no other link. It stops when the host leaves and nobody answers. | RFC1812-5.2.8-SHOULD-1 RFC1812-5.3.10-SHOULD-1 |
| A group ends at its time and not at the next tick. | The time of a group ends between two ticks. The datagram that comes next stays, and no tick has cleaned the table yet. |  |
| A query goes out at the time of its tick. | The router part gives its own time to the send path, for a caller that has no other unit do it. |  |
| The wait of a tick has the next query. | The wait of a tick is the one of the router part where nothing else has work. |  |
| A group goes from the sources that a host named. | A host that names its sources gets those alone. | RFC4607-5.1-MUST-1 |
| No source route leads to a group. | A source route whose next step is a group that a host asked for, on an interface that takes source routes and on one that does not. No copy goes to the group. The same route to a host goes on by the first interface alone, so the case sees a datagram that goes. | RFC4607-7.4-SHOULD-2 |
| A multicast router is a member of its own group. |  | RFC9776-6-MUST-1 RFC9776-6-MUST-2 RFC9777-7-MUST-1 RFC9777-7-MUST-2 |
| A query of another router. |  | RFC9776-6.6.2-MUST-1 RFC9776-7.3.1-SHOULD-3 RFC9776-7.3.1-MUST-9 RFC9776-9.1-SHOULD-1 RFC9777-8.3.1-MUST-6 |
| A report from no host of the link. |  | RFC4607-7.3-SHOULD-1 RFC9776-4.2.14-MUST-1 RFC9776-9.2-SHOULD-1 RFC9776-9.3-SHOULD-1 |
| A group that does not go on. | The cases in which no copy of a group goes, and no message goes back. A host asked for the group on each link. | RFC1812-5.3.11-MUST-2 RFC4291-2.5.6-MUST-1 |
| A group with no place in the send path. | A ring that is full holds as many datagrams as the send path has rows. The next copy is lost, as each other datagram is. |  |
| A router that is a member has the group too. | This node is a member too. It has the datagram, and the other link has its copy. |  |
| Each form of a query. | Each form of a Query, over both protocols. The timer of the other querier tells what the router read. |  |
| A query of one source lowers its timer. | A Query of another router about a group and one source lowers the timer of that source, and of no other. |  |
| A query that finds no place waits. | A Query that finds no place in the ring waits, and it goes one time. On a link with no address of this router none goes. |  |
| A group of ipv6 goes to the links that asked. | The same for IPv6, with a Report of MLDv1, which goes to the group itself. |  |
| The entry with no borrow does nothing. | The entry for a datagram that no next hop took has the guard of each entry. |  |

## `test_security_host`

| Behavior | More | Rule |
| --- | --- | --- |
| A label goes out where the link does not read it. |  | RFC1108-2.5-MUST-3 RFC1108-2.7-MUST-1 RFC1108-2.7-MUST-2 RFC1108-2.7.3-MUST-1 |
| A label out of range does not go out. |  |  |
| A destination that asks gets the option. |  |  |
| A destination is forgotten after a time with no datagram. |  |  |
| The oldest destination gives its row. |  |  |
| A listener takes its label alone. |  |  |
| Two connections differ in their label alone. | Two connections with the same addresses and ports are open at one time. |  |
| A segment with another label gets a reset. | The connection stays. |  |
| An active connection has the label of its application. | An active connection with a label: each of its segments has it, and the data leaves room for it. |  |
| A segment has room for the label. | RFC 9293 sec 3.7.1 has "IPoptionsize" come off the segment, and the label is an option of IP. |  |
| A label that no connection can have is refused. |  |  |
| An error goes to the connection of its label. | An ICMP error about a segment of this host goes to the connection with the label of that segment. |  |
| A udp datagram has the label of its sender. | The label of a UDP datagram, and the room that it leaves for the data. |  |

## `test_security_router`

| Behavior | More | Rule |
| --- | --- | --- |
| A datagram brings its label. | RFC 1108 sec 2.7: a datagram with no option "is presumed to be implicitly labelled based on the port via which the datagram is received." | RFC1108-2.7.1-MUST-1 |
| A missing option gets an error. |  | RFC1108-2.5-MUST-1 RFC1108-2.5-MUST-2 RFC1108-2.7-MUST-1 RFC1108-2.7-MUST-2 RFC1108-2.7.2-MUST-1 |
| A malformed option gets an error. |  |  |
| A label out of range gets an error. |  | RFC1812-4.2.2.1-SHOULD-1 RFC1812-5.3.13.2-SHOULD-1 |
| A bad label of icmp gets no answer. |  |  |
| An error with a label has 576 octets at most. | The label is a part of that length. | RFC1812-4.3.2.3-SHOULD-1 |
| An echo reply has the label of its request. | An answer goes out with the label of what it answers. |  |
| Fragments with two labels do not combine. | One datagram has one label. The fragments of two do not make a datagram. |  |
| A label goes on with its datagram. |  |  |
| A datagram with no option gets its label. | The other link reads another label from a header with none, or it requires the option. |  |
| The label counts in the length of the datagram. | The source hears of an MTU that has room for the label. |  |
| A label that the next link does not take. | RFC 1108 sec 2.7.3: "PORT-LEVEL-MAX >= DG-LEVEL >= PORT-LEVEL-MIN and DG-AUTHORITY =&lt; PORT-AUTHORITY-OUT" for each datagram that a system transmits. sec 2.9 has the answer. |  |
| A group goes only where its label can. | A datagram of a group has the same rules for its label on each link. No message goes back. |  |
| A header that is full takes no label. | A header with no room for the label takes the datagram no further. |  |
| No datagram leaves the interfaces with parameters. | An interface with no parameters says nothing of the labels that its link can have. |  |

## `test_sixrd_link`

| Behavior | More | Rule |
| --- | --- | --- |
| A packet of the site goes to the relay. | RFC 5969 sec 7.1.1 has the default route to the relay. RFC 4213 sec 3.5 has each field of the header, and sec 3.3 has the router take one from the Hop Limit, as on each other link. | RFC4213-3.2.1-MUST-4 RFC4213-3.5-SHOULD-1 RFC5969-9-MUST-1 RFC5969-9-MUST-2 RFC7084-4.4.1-SHOULD-1 RFC7084-4.4.1-MUST-1 RFC7084-4.4.1-MUST-5 RFC8504-10.1.1-MUST-1 |
| Another site is direct or behind the relay. | RFC 5969 sec 7.1.1 has "direct connect to 6rd" for the prefix of the domain. A router that is a spoke has the relay for it too. | RFC7084-4.4.1-MUST-4 |
| The router sends by the tunnel too. | The packets of the router itself go by the same way, from the address that it has on the link of the host. |  |
| A packet that is too long gets the mtu of the tunnel. | A packet of a host that is longer gets the message of | RFC4213-3.2-MUST-1 RFC4213-3.2.1-MUST-1 RFC4213-3.2.1-SHOULD-1 RFC5969-9.1-SHOULD-1 |
| A long packet of the router goes in fragments. | A long packet of the router itself goes in fragments of IPv6, each of them in a datagram of its own. The second packet waits for the rows of the first one. | RFC4213-3.2-MUST-2 |
| An end that asks for a label gets no datagram. | The datagram of a tunnel has no option, so nothing goes to an end of the tunnel that asks for a label. The other ends have no part in it. |  |
| A short link divides the datagram. | RFC 4213 sec 3.2.2 has a packet of 1280 octets go through each IPv4 path, in fragments of IPv4 where it must. |  |
| A gateway that does not answer is an unreachable address. | RFC 4213 sec 3.4: the code of a tunnel that does not deliver is "address unreachable", and the message has the packet of the host with no IPv4 header. |  |
| An address that names no router gets nothing. | An IPv6 address of the domain has any 24 bits in it. One with the form of a broadcast names no router. |  |
| No group and no link local address is in the tunnel. | A tunnel has no neighbor, so it is no link for a group or for an address of a link. |  |
| A packet out of the tunnel goes to the host. | The octets that the IPv4 datagram has past the packet are none of it. | RFC4213-3.6-MUST-6 RFC5969-9.2-MUST-3 |
| A packet that is not for this site or lies goes no further. | Each packet that must go no further, with no message for it. The spoofed ones alone count as that. | RFC4213-3.6-MUST-1 RFC4213-3.6-MUST-2 RFC4213-3.6-SHOULD-1 RFC4213-3.6-MUST-7 RFC4213-5-MUST-1 RFC4213-5-MUST-2 RFC4213-5-MUST-4 RFC4213-5-SHOULD-1 RFC5969-9.2-MUST-1 RFC5969-9.2-MUST-2 RFC5969-9.2-MUST-4 |
| The provider can ask the router of the site. | The echo of the provider goes to that address, and its answer goes back by the tunnel. | RFC5969-5-SHOULD-1 |
| The answer to a probe comes from the address of the probe. | The answer comes from the address that the probe names, and not from the one that the router has for a new packet. It has the clock of the packet that it answers. |  |
| The probe of a neighbor has an answer. | The answer has no option, because a tunnel has no hardware address. | RFC4213-3.8-MUST-1 RFC4213-3.8-SHOULD-2 RFC4213-3.8-MUST-2 RFC4213-5-MUST-3 |
| A tunnel in the tunnel is an unknown header. | A datagram of IPv4 in a packet that is in the tunnel already goes no further. The answer is the one for a Next Header that the node does not know. |  |
| The rest of the site has no route. | RFC 7084 sec 4.2 WPD-5 has the rest of the delegated prefix as the null destination, and RFC 5969 sec 7.1.1 has the same "black hole route". The packet does not go back into the tunnel. |  |
| A mark of congestion comes through the tunnel. | Each cell of figure 4 of RFC 6040, and the mark that a router of IPv4 made is in the packet that goes on. The mode of the way in changes nothing here. | RFC3168-9.1.1-MUST-1 RFC3168-9.1.1-MUST-2 RFC3168-9.1.1-SHOULD-1 RFC6040-4.1-MUST-1 RFC6040-4.1-MUST-2 RFC6040-4.2-MUST-1 RFC6040-4.2-MUST-2 RFC6040-4.2-MUST-3 RFC6040-4.2-MUST-4 RFC6040-4.2-MUST-5 RFC6040-4.2-SHOULD-1 RFC6040-4.3-MUST-1 RFC6040-4.3-MUST-2 RFC6040-4.3-MUST-6 RFC6040-4.3-SHOULD-1 |
| The fragments of a datagram are one packet. | The packet has 1480 octets, which a datagram of 1500 octets has room for. | RFC4213-3.2.1-MUST-3 RFC4213-3.6-MUST-3 RFC4213-3.6-MUST-4 RFC4213-3.6-MUST-5 |
| A fragment out of the tunnel waits in the ring of the link. | A packet of IPv6 in fragments, for the router itself. Each frame waits in the ring of the link, and not in one of the tunnel, which has none. |  |
| A datagram of the tunnel can come by another link. | RFC 4213 sec 3.6 has a check of the interface that a datagram came by as one that an implementation MAY have. This one has none, so a datagram to the address of the site by the link of the host is as good as the other one. |  |
| A datagram that is of no tunnel is one of an unknown protocol. | RFC 4213 sec 3.6: a datagram "needs to be verified to belong to one of the configured tunnel interfaces". One that is for another address, or that comes while the tunnel is down, is of a protocol that nothing here has. |  |
| The prefix has no more time than the lease. |  | RFC5969-4-MUST-1 RFC5969-4-SHOULD-2 |
| A quiet tunnel sends nothing. | A tunnel with no packets of the site sends nothing at all, for two hours. | RFC5969-8-SHOULD-1 |
| The end of the tunnel ends its prefix. | The end of the tunnel takes the prefix from the host, and the router is no default router any more (RFC 7084 sec 4.1 G-5). A tunnel that comes back has it all again. |  |
| A new domain takes the place of the old one. | A lease with another address gives the site another prefix, and another relay takes the default route. |  |
| The source address has the way out. |  | RFC7084-4.4.1-MUST-5 RFC7084-4.4.1-MUST-6 RFC7084-4.4.1-MUST-7 |
| The router sends each source by its interface. | The router chooses a source for itself after the interface. It then goes out by the interface of that source. |  |
| A native link with no prefix takes no packet of the site. | The native link has a router and gives no prefix and no address. The router then has the addresses of the site alone, and they go by the tunnel. |  |
| Native ipv6 goes before the tunnel. | The two interfaces have the same prefix, so each one is a way for its addresses. | RFC7084-4.4.1-MUST-8 |

## `test_tcp_link`

| Behavior | More | Rule |
| --- | --- | --- |
| A link with no fault. |  |  |
| A link that loses. |  |  |
| A link that reorders and repeats. |  |  |
| A bad link. |  |  |
| A bad link with no option. | RFC 5681 and RFC 6582 alone: no SACK, no timestamps, no window scale. |  |
| A slow reader. | The window shuts again and again, and probes and window updates get lost too. |  |
| Marks of congestion. |  |  |
| A black hole. | RFC 4821 sec 7.7: the path takes 400 octets, and no ICMP message says so. The search finds a size below that. |  |
| A router that names its mtu. | RFC 1191 sec 6.4: a router names the size of its next hop, and the segments go again with that size at once. No retransmission timer ends on the way, whose first one is a second long. |  |
| Fast open. | RFC 7413 sec 3: with a cookie, the server has the first data one round trip sooner. RFC 7413 sec 4.2.2 has the rest "like a regular TCP connection", so the stream is whole with a cookie that the server refuses and on a bad link too. |  |
| No nagle and one way. |  |  |
