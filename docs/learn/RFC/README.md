# The law

The RFC text every rule in `src/` is written against, as published by the RFC Editor. A comment
that cites a section is quoting one of these files, and an audit that reports a finding read it
here.

Read the section, do not recall it:

```
grep -n "MUST-66" docs/learn/RFC/rfc9293.txt
sed -n '3500,3530p' docs/learn/RFC/rfc9293.txt
```

## Where two documents contradict each other

A SYN reaches a connection in TIME-WAIT and is not new enough to open another one:

| Document | Rule |
| --- | --- |
| RFC 6191 sec 2 (BCP 159, April 2011) | "silently drop the incoming SYN segment", under a SHOULD |
| RFC 5961 sec 4.2 (August 2010) | "TCP MUST send an ACK (also referred to as challenge ACK) to the remote peer" |
| RFC 9293 sec 3.10.7.4 fourth (STD 7, August 2022) | cites RFC 6191 for the new connection, and has the MUST of RFC 5961 for all other cases |

idemIP obeys RFC 9293 and sends the challenge ACK, within the limit of RFC 5961 sec 7. It is the later document, it is
the Internet Standard, and its rule is a MUST. No erratum of RFC 6191 settles the contradiction.

A datagram comes to a host along a completed IPv4 source route:

| Document | Rule |
| --- | --- |
| RFC 1122 sec 3.2.1.8 (c) (STD 3, October 1989) | "A host MUST support originating a source route and MUST be able to act as the final destination of a source route" |
| RFC 9293 sec 3.9.2.1 (STD 7, August 2022) | "TCP implementations MUST save the return route and use it for all segments sent on this connection (MUST-53)" |
| RFC 6274 sec 3.13.2.3 (Informational, July 2011) | "All systems should, by default, drop IP packets that contain an LSRR option" |
| RFC 7126 sec 4.3.5 (BCP 186, February 2014) | the same default for routers, security gateways and firewalls, and not for hosts |

idemIP obeys the two standards, whose rules are MUSTs, and has the tests of RFC 6274 for the option. A build with
`IDEMIP_ENABLE_IP4_SOURCE_ROUTE` off has the default of RFC 6274.

A datagram comes to a router along an IPv4 source route that goes on:

| Document | Rule |
| --- | --- |
| RFC 1122 sec 3.3.5 (STD 3, October 1989) | a host has a switch to forward it, and "this switch MUST default to disabled" |
| RFC 1812 sec 5.3.13.4 (June 1995) | a router can have an option to discard it, and "such an option MUST NOT be enabled by default" |
| RFC 7126 sec 4.3.5 (BCP 186, February 2014) | a router has a knob for it, with "drop" as its default, under a SHOULD |

idemIP is a host until its caller makes it a router, so the switch is off, which obeys RFC 1122 and RFC 7126. A router
raises it to obey RFC 1812, and then `ip4_forward_options` has the three settings of RFC 7126 for each option.

## The documents

237 documents.

| RFC | Title |
| --- | --- |
| [768](rfc768.txt) | User Datagram Protocol |
| [791](rfc791.txt) | Internet Protocol |
| [792](rfc792.txt) | Internet Control Message Protocol |
| [793](rfc793.txt) | Transmission Control Protocol |
| [815](rfc815.txt) | IP Datagram Reassembly Algorithms |
| [826](rfc826.txt) | An Ethernet Address Resolution Protocol -- or -- Converting Network Protocol Addresses to 48.bit Ethernet Address for Transmission on Ethernet Hardware |
| [894](rfc894.txt) | A Standard for the Transmission of IP Datagrams over Ethernet Networks |
| [907](rfc907.txt) | Host Access Protocol Specification |
| [919](rfc919.txt) | BROADCASTING INTERNET DATAGRAMS |
| [950](rfc950.txt) | Internet Standard Subnetting Procedure |
| [1034](rfc1034.txt) | Domain Names - Concepts and Facilities |
| [1035](rfc1035.txt) | Domain Names - Implementation and Specification |
| [1042](rfc1042.txt) | A Standard for the Transmission of IP Datagrams over IEEE 802 Networks |
| [1044](rfc1044.txt) | Internet Protocol on Network Systems HYPERchannel Protocol Specification |
| [1055](rfc1055.txt) | A Nonstandard for Transmission of IP Datagrams over Serial Lines: SLIP |
| [1071](rfc1071.txt) | Computing the Internet Checksum |
| [1108](rfc1108.txt) | U.S. Department of Defense Security Options for the Internet Protocol |
| [1112](rfc1112.txt) | Host Extensions for IP Multicasting |
| [1122](rfc1122.txt) | Requirements for Internet Hosts -- Communication Layers |
| [1123](rfc1123.txt) | Requirements for Internet Hosts -- Application and Support |
| [1144](rfc1144.txt) | Compressing TCP/IP Headers for Low-Speed Serial Links |
| [1155](rfc1155.txt) | Structure and Identification of Management Information for TCP/IP-based Internets |
| [1188](rfc1188.txt) | A Proposed Standard for the Transmission of IP Datagrams over FDDI Networks |
| [1191](rfc1191.txt) | Path MTU Discovery |
| [1213](rfc1213.txt) | Management Information Base for Network Management of TCP/IP-based internets: MIB-II |
| [1256](rfc1256.txt) | ICMP Router Discovery Messages |
| [1320](rfc1320.txt) | The MD4 Message-Digest Algorithm |
| [1321](rfc1321.txt) | The MD5 Message-Digest Algorithm |
| [1337](rfc1337.txt) | TIME-WAIT Assassination Hazards in TCP |
| [1533](rfc1533.txt) | DHCP Options and BOOTP Vendor Extensions |
| [1542](rfc1542.txt) | Clarifications and Extensions for the Bootstrap Protocol |
| [1812](rfc1812.txt) | Requirements for IP Version 4 Routers |
| [1858](rfc1858.txt) | Security Considerations for IP Fragment Filtering |
| [1918](rfc1918.txt) | Address Allocation for Private Internets |
| [2011](rfc2011.txt) | SNMPv2 Management Information Base for the Internet Protocol using SMIv2 |
| [2018](rfc2018.txt) | TCP Selective Acknowledgment Options |
| [2104](rfc2104.txt) | HMAC: Keyed-Hashing for Message Authentication |
| [2113](rfc2113.txt) | IP Router Alert Option |
| [2119](rfc2119.txt) | Key words for use in RFCs to Indicate Requirement Levels |
| [2131](rfc2131.txt) | Dynamic Host Configuration Protocol |
| [2132](rfc2132.txt) | DHCP Options and BOOTP Vendor Extensions |
| [2181](rfc2181.txt) | Clarifications to the DNS Specification |
| [2202](rfc2202.txt) | Test Cases for HMAC-MD5 and HMAC-SHA-1 |
| [2236](rfc2236.txt) | Internet Group Management Protocol, Version 2 |
| [2464](rfc2464.txt) | Transmission of IPv6 Packets over Ethernet Networks |
| [2465](rfc2465.txt) | Management Information Base for IP Version 6: Textual Conventions and General Group |
| [2466](rfc2466.txt) | Management Information Base for IP Version 6: ICMPv6 Group |
| [2473](rfc2473.txt) | Generic Packet Tunneling in IPv6 Specification |
| [2474](rfc2474.txt) | Definition of the Differentiated Services Field (DS Field) in the IPv4 and IPv6 Headers |
| [2526](rfc2526.txt) | Reserved IPv6 Subnet Anycast Addresses |
| [2578](rfc2578.txt) | Structure of Management Information Version 2 (SMIv2) |
| [2579](rfc2579.txt) | Textual Conventions for SMIv2 |
| [2644](rfc2644.txt) | Changing the Default for Directed Broadcasts in Routers |
| [2710](rfc2710.txt) | Multicast Listener Discovery (MLD) for IPv6 |
| [2711](rfc2711.txt) | IPv6 Router Alert Option |
| [2760](rfc2760.txt) | Ongoing TCP Research Related to Satellites |
| [2827](rfc2827.txt) | Network Ingress Filtering: Defeating Denial of Service Attacks which employ IP Source Address Spoofing |
| [2863](rfc2863.txt) | The Interfaces Group MIB |
| [2883](rfc2883.txt) | An Extension to the Selective Acknowledgement (SACK) Option for TCP |
| [3021](rfc3021.txt) | Using 31-Bit Prefixes on IPv4 Point-to-Point Links |
| [3042](rfc3042.txt) | Enhancing TCP's Loss Recovery Using Limited Transmit |
| [3118](rfc3118.txt) | Authentication for DHCP Messages |
| [3128](rfc3128.txt) | Protection Against a Variant of the Tiny Fragment Attack |
| [3168](rfc3168.txt) | The Addition of Explicit Congestion Notification (ECN) to IP |
| [3203](rfc3203.txt) | DHCP reconfigure extension |
| [3306](rfc3306.txt) | Unicast-Prefix-based IPv6 Multicast Addresses |
| [3315](rfc3315.txt) | Dynamic Host Configuration Protocol for IPv6 (DHCPv6) |
| [3376](rfc3376.txt) | Internet Group Management Protocol, Version 3 |
| [3390](rfc3390.txt) | Increasing TCP's Initial Window |
| [3396](rfc3396.txt) | Encoding Long Options in the Dynamic Host Configuration Protocol (DHCPv4) |
| [3442](rfc3442.txt) | The Classless Static Route Option for Dynamic Host Configuration Protocol (DHCP) version 4 |
| [3465](rfc3465.txt) | TCP Congestion Control with Appropriate Byte Counting (ABC) |
| [3493](rfc3493.txt) | Basic Socket Interface Extensions for IPv6 |
| [3526](rfc3526.txt) | More Modular Exponential (MODP) Diffie-Hellman groups for Internet Key Exchange (IKE) |
| [3542](rfc3542.txt) | Advanced Sockets Application Program Interface (API) for IPv6 |
| [3590](rfc3590.txt) | Source Address Selection for the Multicast Listener Discovery (MLD) Protocol |
| [3596](rfc3596.txt) | DNS Extensions to Support IP Version 6 |
| [3635](rfc3635.txt) | Definitions of Managed Objects for the Ethernet-like Interface Types |
| [3646](rfc3646.txt) | DNS Configuration options for Dynamic Host Configuration Protocol for IPv6 (DHCPv6) |
| [3692](rfc3692.txt) | Assigning Experimental and Testing Numbers Considered Useful |
| [3704](rfc3704.txt) | Ingress Filtering for Multihomed Networks |
| [3810](rfc3810.txt) | Multicast Listener Discovery Version 2 (MLDv2) for IPv6 |
| [3828](rfc3828.txt) | The Lightweight User Datagram Protocol (UDP-Lite) |
| [3849](rfc3849.txt) | IPv6 Address Prefix Reserved for Documentation |
| [3879](rfc3879.txt) | Deprecating Site Local Addresses |
| [3927](rfc3927.txt) | Dynamic Configuration of IPv4 Link-Local Addresses |
| [3956](rfc3956.txt) | Embedding the Rendezvous Point (RP) Address in an IPv6 Multicast Address |
| [3971](rfc3971.txt) | SEcure Neighbor Discovery (SEND) |
| [4007](rfc4007.txt) | IPv6 Scoped Address Architecture |
| [4022](rfc4022.txt) | Management Information Base for the Transmission Control Protocol (TCP) |
| [4039](rfc4039.txt) | Rapid Commit Option for the Dynamic Host Configuration Protocol version 4 (DHCPv4) |
| [4086](rfc4086.txt) | Randomness Requirements for Security |
| [4113](rfc4113.txt) | Management Information Base for the User Datagram Protocol (UDP) |
| [4191](rfc4191.txt) | Default Router Preferences and More-Specific Routes |
| [4193](rfc4193.txt) | Unique Local IPv6 Unicast Addresses |
| [4213](rfc4213.txt) | Basic Transition Mechanisms for IPv6 Hosts and Routers |
| [4231](rfc4231.txt) | Identifiers and Test Vectors for HMAC-SHA-224, HMAC-SHA-256, HMAC-SHA-384, and HMAC-SHA-512 |
| [4291](rfc4291.txt) | IP Version 6 Addressing Architecture |
| [4293](rfc4293.txt) | Management Information Base for the Internet Protocol (IP) |
| [4302](rfc4302.txt) | IP Authentication Header |
| [4303](rfc4303.txt) | IP Encapsulating Security Payload (ESP) |
| [4311](rfc4311.txt) | IPv6 Host-to-Router Load Sharing |
| [4343](rfc4343.txt) | Domain Name System (DNS) Case Insensitivity Clarification |
| [4361](rfc4361.txt) | Node-specific Client Identifiers for Dynamic Host Configuration Protocol Version Four (DHCPv4) |
| [4429](rfc4429.txt) | Optimistic Duplicate Address Detection (DAD) for IPv6 |
| [4443](rfc4443.txt) | Internet Control Message Protocol (ICMPv6) for the Internet Protocol Version 6 (IPv6) Specification |
| [4493](rfc4493.txt) | The AES-CMAC Algorithm |
| [4604](rfc4604.txt) | Using Internet Group Management Protocol Version 3 (IGMPv3) and Multicast Listener Discovery Protocol Version 2 (MLDv2) for Source-Specific Multicast |
| [4607](rfc4607.txt) | Source-Specific Multicast for IP |
| [4632](rfc4632.txt) | Classless Inter-domain Routing (CIDR): The Internet Address Assignment and Aggregation Plan |
| [4702](rfc4702.txt) | The Dynamic Host Configuration Protocol (DHCP) Client Fully Qualified Domain Name (FQDN) Option |
| [4727](rfc4727.txt) | Experimental Values in IPv4, IPv6, ICMPv4, ICMPv6, UDP, and TCP Headers |
| [4821](rfc4821.txt) | Packetization Layer Path MTU Discovery |
| [4861](rfc4861.txt) | Neighbor Discovery for IP version 6 (IPv6) |
| [4862](rfc4862.txt) | IPv6 Stateless Address Autoconfiguration |
| [4884](rfc4884.txt) | Extended ICMP to Support Multi-Part Messages |
| [4890](rfc4890.txt) | Recommendations for Filtering ICMPv6 Messages in Firewalls |
| [4941](rfc4941.txt) | Privacy Extensions for Stateless Address Autoconfiguration in IPv6 |
| [4987](rfc4987.txt) | TCP SYN Flooding Attacks and Common Mitigations |
| [5095](rfc5095.txt) | Deprecation of Type 0 Routing Headers in IPv6 |
| [5116](rfc5116.txt) | An Interface and Algorithms for Authenticated Encryption |
| [5175](rfc5175.txt) | IPv6 Router Advertisement Flags Option |
| [5227](rfc5227.txt) | IPv4 Address Conflict Detection |
| [5342](rfc5342.txt) | IANA Considerations and IETF Protocol Usage for IEEE 802 Parameters |
| [5452](rfc5452.txt) | Measures for Making DNS More Resilient against Forged Answers |
| [5453](rfc5453.txt) | Reserved IPv6 Interface Identifiers |
| [5570](rfc5570.txt) | Common Architecture Label IPv6 Security Option (CALIPSO) |
| [5681](rfc5681.txt) | TCP Congestion Control |
| [5722](rfc5722.txt) | Handling of Overlapping IPv6 Fragments |
| [5735](rfc5735.txt) | Special Use IPv4 Addresses |
| [5737](rfc5737.txt) | IPv4 Address Blocks Reserved for Documentation |
| [5790](rfc5790.txt) | Lightweight Internet Group Management Protocol Version 3 (IGMPv3) and Multicast Listener Discovery Version 2 (MLDv2) Protocols |
| [5869](rfc5869.txt) | HMAC-based Extract-and-Expand Key Derivation Function (HKDF) |
| [5903](rfc5903.txt) | Elliptic Curve Groups modulo a Prime (ECP Groups) for IKE and IKEv2 |
| [5908](rfc5908.txt) | Network Time Protocol (NTP) Server Option for DHCPv6 |
| [5925](rfc5925.txt) | The TCP Authentication Option |
| [5926](rfc5926.txt) | Cryptographic Algorithms for the TCP Authentication Option (TCP-AO) |
| [5927](rfc5927.txt) | ICMP Attacks against TCP |
| [5942](rfc5942.txt) | IPv6 Subnet Model: The Relationship between Links and Subnet Prefixes |
| [5952](rfc5952.txt) | A Recommendation for IPv6 Address Text Representation |
| [5961](rfc5961.txt) | Improving TCP's Robustness to Blind In-Window Attacks |
| [5969](rfc5969.txt) | IPv6 Rapid Deployment on IPv4 Infrastructures (6rd) -- Protocol Specification |
| [6040](rfc6040.txt) | Tunnelling of Explicit Congestion Notification |
| [6052](rfc6052.txt) | IPv6 Addressing of IPv4/IPv6 Translators |
| [6056](rfc6056.txt) | Recommendations for Transport-Protocol Port Randomization |
| [6085](rfc6085.txt) | Address Mapping of IPv6 Multicast Packets on Ethernet |
| [6106](rfc6106.txt) | IPv6 Router Advertisement Options for DNS Configuration |
| [6191](rfc6191.txt) | Reducing the TIME-WAIT State Using TCP Timestamps |
| [6234](rfc6234.txt) | US Secure Hash Algorithms (SHA and SHA-based HMAC and HKDF) |
| [6274](rfc6274.txt) | Security Assessment of the Internet Protocol Version 4 |
| [6275](rfc6275.txt) | Mobility Support in IPv6 |
| [6298](rfc6298.txt) | Computing TCP's Retransmission Timer |
| [6325](rfc6325.txt) | Routing Bridges (RBridges): Base Protocol Specification |
| [6333](rfc6333.txt) | Dual-Stack Lite Broadband Deployments Following IPv4 Exhaustion |
| [6334](rfc6334.txt) | Dynamic Host Configuration Protocol for IPv6 (DHCPv6) Option for Dual-Stack Lite |
| [6335](rfc6335.txt) | Internet Assigned Numbers Authority (IANA) Procedures for the Management of the Service Name and Transport Protocol Port Number Registry |
| [6437](rfc6437.txt) | IPv6 Flow Label Specification |
| [6528](rfc6528.txt) | Defending against Sequence Number Attacks |
| [6582](rfc6582.txt) | The NewReno Modification to TCP's Fast Recovery Algorithm |
| [6603](rfc6603.txt) | Prefix Exclude Option for DHCPv6-based Prefix Delegation |
| [6633](rfc6633.txt) | Deprecation of ICMP Source Quench Messages |
| [6675](rfc6675.txt) | A Conservative Loss Recovery Algorithm Based on Selective Acknowledgment (SACK) for TCP |
| [6691](rfc6691.txt) | TCP Options and Maximum Segment Size (MSS) |
| [6704](rfc6704.txt) | Forcerenew Nonce Authentication |
| [6724](rfc6724.txt) | Default Address Selection for Internet Protocol Version 6 (IPv6) |
| [6842](rfc6842.txt) | Client Identifier Option in DHCP Server Replies |
| [6864](rfc6864.txt) | Updated Specification of the IPv4 ID Field |
| [6890](rfc6890.txt) | Special-Purpose IP Address Registries |
| [6891](rfc6891.txt) | Extension Mechanisms for DNS (EDNS(0)) |
| [6918](rfc6918.txt) | Formally Deprecating Some ICMPv4 Message Types |
| [6935](rfc6935.txt) | IPv6 and UDP Checksums for Tunneled Packets |
| [6936](rfc6936.txt) | Applicability Statement for the Use of IPv6 UDP Datagrams with Zero Checksums |
| [6946](rfc6946.txt) | Processing of IPv6 "Atomic" Fragments |
| [6979](rfc6979.txt) | Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA) |
| [6980](rfc6980.txt) | Security Implications of IPv6 Fragmentation with IPv6 Neighbor Discovery |
| [7042](rfc7042.txt) | IANA Considerations and IETF Protocol and Documentation Usage for IEEE 802 Parameters |
| [7048](rfc7048.txt) | Neighbor Unreachability Detection Is Too Impatient |
| [7050](rfc7050.txt) | Discovery of the IPv6 Prefix Used for IPv6 Address Synthesis |
| [7084](rfc7084.txt) | Basic Requirements for IPv6 Customer Edge Routers |
| [7112](rfc7112.txt) | Implications of Oversized IPv6 Header Chains |
| [7126](rfc7126.txt) | Recommendations on Filtering of IPv4 Packets Containing IPv4 Options |
| [7143](rfc7143.txt) | Internet Small Computer System Interface (iSCSI) Protocol (Consolidated) |
| [7217](rfc7217.txt) | A Method for Generating Semantically Opaque Interface Identifiers with IPv6 Stateless Address Autoconfiguration (SLAAC) |
| [7323](rfc7323.txt) | TCP Extensions for High Performance |
| [7371](rfc7371.txt) | Updates to the IPv6 Multicast Addressing Architecture |
| [7413](rfc7413.txt) | TCP Fast Open |
| [7527](rfc7527.txt) | Enhanced Duplicate Address Detection |
| [7550](rfc7550.txt) | Issues and Recommendations with Multiple Stateful DHCPv6 Options |
| [7559](rfc7559.txt) | Packet-Loss Resiliency for Router Solicitations |
| [7608](rfc7608.txt) | IPv6 Prefix Length Recommendation for Forwarding |
| [7739](rfc7739.txt) | Security Implications of Predictable Fragment Identification Values |
| [7748](rfc7748.txt) | Elliptic Curves for Security |
| [7766](rfc7766.txt) | DNS Transport over TCP - Implementation Requirements |
| [7772](rfc7772.txt) | Reducing Energy Consumption of Router Advertisements |
| [7844](rfc7844.txt) | Anonymity Profiles for DHCP Clients |
| [7934](rfc7934.txt) | Host Address Availability Recommendations |
| [8017](rfc8017.txt) | PKCS #1: RSA Cryptography Specifications Version 2.2 |
| [8021](rfc8021.txt) | Generation of IPv6 Atomic Fragments Considered Harmful |
| [8028](rfc8028.txt) | First-Hop Router Selection by Hosts in a Multi-Prefix Network |
| [8032](rfc8032.txt) | Edwards-Curve Digital Signature Algorithm (EdDSA) |
| [8064](rfc8064.txt) | Recommendation on Stable IPv6 Interface Identifiers |
| [8106](rfc8106.txt) | IPv6 Router Advertisement Options for DNS Configuration |
| [8174](rfc8174.txt) | Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words |
| [8200](rfc8200.txt) | Internet Protocol, Version 6 (IPv6) Specification |
| [8201](rfc8201.txt) | Path MTU Discovery for IP version 6 |
| [8268](rfc8268.txt) | More Modular Exponentiation (MODP) Diffie-Hellman (DH) Key Exchange (KEX) Groups for Secure Shell (SSH) |
| [8273](rfc8273.txt) | Unique IPv6 Prefix per Host |
| [8319](rfc8319.txt) | Support for Adjustable Maximum Router Lifetimes per Link |
| [8335](rfc8335.txt) | PROBE: A Utility for Probing Interfaces |
| [8415](rfc8415.txt) | Dynamic Host Configuration Protocol for IPv6 (DHCPv6) |
| [8439](rfc8439.txt) | ChaCha20 and Poly1305 for IETF Protocols |
| [8504](rfc8504.txt) | IPv6 Node Requirements |
| [8554](rfc8554.txt) | Leighton-Micali Hash-Based Signatures |
| [8781](rfc8781.txt) | Discovering PREF64 in Router Advertisements |
| [8899](rfc8899.txt) | Packetization Layer Path MTU Discovery for Datagram Transports |
| [8900](rfc8900.txt) | IP Fragmentation Considered Fragile |
| [8925](rfc8925.txt) | IPv6-Only Preferred Option for DHCPv4 |
| [8981](rfc8981.txt) | Temporary Address Extensions for Stateless Address Autoconfiguration in IPv6 |
| [8985](rfc8985.txt) | The RACK-TLP Loss Detection Algorithm for TCP |
| [9096](rfc9096.txt) | Improving the Reaction of Customer Edge Routers to IPv6 Renumbering Events |
| [9131](rfc9131.txt) | Gratuitous Neighbor Discovery: Creating Neighbor Cache Entries on First-Hop Routers |
| [9187](rfc9187.txt) | Sequence Number Extension for Windowed Protocols |
| [9235](rfc9235.txt) | TCP Authentication Option (TCP-AO) Test Vectors |
| [9260](rfc9260.txt) | Stream Control Transmission Protocol |
| [9293](rfc9293.txt) | Transmission Control Protocol (TCP) |
| [9406](rfc9406.txt) | HyStart++: Modified Slow Start for TCP |
| [9416](rfc9416.txt) | Security Considerations for Transient Numeric Identifiers Employed in Network Protocols |
| [9438](rfc9438.txt) | CUBIC for Fast and Long-Distance Networks |
| [9520](rfc9520.txt) | Negative Caching of DNS Resolution Failures |
| [9673](rfc9673.txt) | IPv6 Hop-by-Hop Options Processing Procedures |
| [9762](rfc9762.txt) | Using Router Advertisements to Signal the Availability of DHCPv6 Prefix Delegation to Clients |
| [9768](rfc9768.txt) | More Accurate Explicit Congestion Notification (AccECN) Feedback in TCP |
| [9776](rfc9776.txt) | Internet Group Management Protocol, Version 3 |
| [9777](rfc9777.txt) | Multicast Listener Discovery Version 2 (MLDv2) for IPv6 |
| [9858](rfc9858.txt) | Additional Parameter Sets for HSS/LMS Hash-Based Signatures |
| [9868](rfc9868.txt) | Transport Options for UDP |
| [9915](rfc9915.txt) | Dynamic Host Configuration Protocol for IPv6 (DHCPv6) |
| [9937](rfc9937.txt) | Proportional Rate Reduction (PRR) |
| [10075](rfc10075.txt) | The SNAC Router Flag in ICMPv6 Router Advertisement Messages |
| [10076](rfc10076.txt) | Prioritizing Known-Local IPv6 ULAs Through Address Selection Policy |
