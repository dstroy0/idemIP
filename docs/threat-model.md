# Threat model

NIST IR 8397 sec 2.1 asks for a threat model. This one has what idemIP protects, who attacks it, and for each attack what stops
it and the case that shows it. `tools/dev_env/guards.py` fails where a case of this document is not in the tree. A fuzzer
drives the receive path too, and [SECURITY.md](../SECURITY.md) tells how to use the library so that these defenses hold.

## What there is to protect

- The memory of the program. idemIP writes in the borrows that the caller gives it, and in no other place.
- The keys: the secret of the sequence numbers and of the cookies, the keys of TCP-AO, and the private keys of `src/crypto`.
- The octets of a connection, and that it stays open.
- The configuration that comes from the network: addresses, routes, name servers and neighbors.
- The time and the tables of the host, which are small.

## Who attacks

| Attacker     | What it can do                                                           |
| ------------ | ------------------------------------------------------------------------ |
| Off the path | It sends any datagram, with any source address, and sees no answer       |
| On the path  | It sees the datagrams of the host, and can change and drop them          |
| On the link  | The same, and it can send ARP, Neighbor Discovery and DHCP messages      |
| The peer     | It has a connection, or a key, and does not obey the protocol            |
| A bystander  | It measures the time of a call, or reads memory after a call releases it |

The program and its operator are trusted, and so are MMgr, the compiler and the link driver. An attacker that runs code in the
process is not in this model.

## The attacks

### Memory and tables

| Attack                                                                | From         | What stops it                                                    | Case                                                                                                           |
| --------------------------------------------------------------------- | ------------ | ---------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| A field gives a length past the frame                                 | Off the path | Each length is compared with the octets that came, before a read | `test_an_option_that_runs_past_its_header_ends_the_test`, `test_no_unit_writes_past_its_borrow`                |
| Fragments overlap, to hide octets from a filter                       | Off the path | The datagram is abandoned (RFC 5722, RFC 1858)                   | `test_a_partially_overlapping_fragment_abandons_the_datagram`, `test_overlapping_fragments_abandon_the_packet` |
| Fragments that never end fill the table                               | Off the path | The table has a fixed size, and a timer ends each row            | `test_a_partial_datagram_times_out_at_the_lower_bound`, `test_a_full_datagram_table_reports_busy`              |
| A chain of headers or options takes the time of the host              | Off the path | A packet with too many options is dropped (RFC 8504 sec 5.3)     | `test_a_packet_with_too_many_options_is_silently_discarded`                                                    |
| A name of DNS points at itself                                        | Off the path | A pointer goes back only                                         | `test_a_pointer_at_itself_is_refused`                                                                          |
| A flood of SYN segments takes each TCB                                | Off the path | A SYN cookie holds no state (RFC 4987)                           | `test_a_syn_with_no_control_block_left_gets_a_cookie`, `test_a_cookie_of_one_key_does_not_check_under_another` |
| A peer offers an MSS of few octets, so its window takes many segments | The peer     | One call sends `IDEMIP_TCP_BURST_SEGS` segments at most          | `test_a_small_mss_makes_no_long_call`                                                                          |
| A flood of addresses fills the Neighbor Cache                         | On the link  | The cache has a fixed size, and gives up the oldest stale entry  | `test_a_full_neighbor_cache_gives_up_the_stale_one_that_is_oldest`                                             |

### Forged datagrams

| Attack                                                                     | From         | What stops it                                                                                                           | Case                                                                                                                                     |
| -------------------------------------------------------------------------- | ------------ | ----------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| A forged reset ends a connection                                           | Off the path | A reset needs the exact sequence number (RFC 5961 sec 3.2)                                                              | `test_an_in_window_reset_that_is_not_rcv_nxt_draws_a_challenge_ack`                                                                      |
| A forged SYN ends a connection                                             | Off the path | It gets a challenge ACK (RFC 5961 sec 4.2)                                                                              | `test_a_syn_in_a_synchronized_state_draws_a_challenge_ack_not_a_reset`                                                                   |
| The count of the challenge ACKs shows a connection (CVE-2016-5696)         | Off the path | Each connection has its own count                                                                                       | `test_one_connection_does_not_use_up_the_challenges_of_another`                                                                          |
| A guess of the next sequence number                                        | Off the path | A keyed hash gives it (RFC 6528)                                                                                        | `test_a_different_secret_moves_the_isn_space`                                                                                            |
| A forged ICMP error ends or slows a connection                             | Off the path | The quote must name an octet in flight (RFC 5927)                                                                       | `test_an_error_about_no_octet_in_flight_does_nothing`                                                                                    |
| A forged segment turns a connection to another route                       | Off the path | It needs the exact sequence number and a good ACK                                                                       | `test_a_forged_segment_does_not_move_the_route`                                                                                          |
| A forged answer of DNS                                                     | Off the path | The answer must have the identifier, the port, the server and the question. Each question has a new identifier and port | `test_each_question_has_its_own_port_and_id`, `test_a_response_with_another_id_is_invalid`, `test_a_response_to_another_port_is_invalid` |
| A forged segment in a connection that the attacker sees                    | On the path  | TCP-AO, where both ends have a key                                                                                      | `test_a_connection_with_the_option_takes_signed_segments_alone`                                                                          |
| A datagram with a label that is too high                                   | Off the path | An interface with parameters refuses it (RFC 1108)                                                                      | `test_a_label_out_of_range_gets_an_error`                                                                                                |
| A segment of one label in a connection of another                          | The peer     | The label is a part of the name of the connection                                                                       | `test_a_segment_with_another_label_gets_a_reset`                                                                                         |
| A datagram of protocol 41 puts a packet with a forged source into the site | Off the path | The IPv4 source must be the relay, or the router that the IPv6 source names (RFC 5969 sec 9.2)                          | `test_a_packet_that_is_not_for_this_site_or_lies_goes_no_further`                                                                        |
| A packet of the tunnel goes back out to a third host                       | Off the path | The destination must be in the prefix of the site, and the rest of that prefix has no route                             | `test_a_packet_that_is_not_for_this_site_or_lies_goes_no_further`, `test_the_rest_of_the_site_has_no_route`                              |
| A packet of Next Header 4 puts a datagram with a forged source into the site | Off the path | The IPv6 source must be the AFTR of the tunnel, and each other packet counts in `DsliteIfIo::refused` | `test_a_datagram_from_the_aftr_goes_to_the_host`, `test_a_packet_is_one_of_the_aftr` |
| A datagram of the AFTR goes back into its tunnel and goes round | On the path | A datagram that came out of a tunnel has no way back into it | `test_nothing_goes_back_into_the_tunnel` |

### The machine under the program

| Attack                                                                                                                                                                                | From           | What stops it                                                                                                     | Case                                                                                                                                                     |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- | ----------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A glitch or a changed word of the memory puts a wrong twiddle constant into ML-KEM or ML-DSA, and a faulty key or signature gives the secret (IACR ePrint 2022/824, arXiv 2610.30383) | At the machine | With `IDEMIP_ENABLE_TWIDDLE_CHECK`: each constant is proven at its use, and an entry with a fault gives no output | `test_a_fault_of_one_load`, `test_a_fault_of_one_place`, `test_a_fault_in_each_layer`, `test_each_twiddle_at_zero`, `test_the_table_of_a_different_root` |

### The host as a weapon

| Attack                                                            | From         | What stops it                                           | Case                                                                                                                          |
| ----------------------------------------------------------------- | ------------ | ------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| A datagram to a directed broadcast draws an answer from each host | Off the path | A router does not forward it (RFC 2644)                 | `test_a_directed_broadcast_is_blocked_by_default`                                                                             |
| A segment to a group draws a reset from each host                 | On the link  | It gets no answer (RFC 9293 sec 3.9.2.3)                | `test_a_segment_to_an_ipv4_broadcast_or_multicast_address_is_silent`, `test_a_segment_to_an_ipv6_multicast_address_is_silent` |
| A stream of bad datagrams makes a stream of ICMP errors           | Off the path | A token bucket (RFC 1812 sec 4.3.2.8, RFC 4443 sec 2.4) | `test_the_icmp_errors_have_a_rate_limit`                                                                                      |
| Two hosts answer each other with resets or errors                 | Off the path | No reset answers a reset                                | `test_a_reset_that_belongs_to_no_connection_is_not_answered_with_another`                                                     |
| A source route goes past a firewall                               | Off the path | A host forwards none, and the switch of a router is off | `test_a_route_that_goes_on_gets_source_route_failed`                                                                          |

### Configuration from the link

| Attack                                         | From         | What stops it                                     | Case                                                                                                               |
| ---------------------------------------------- | ------------ | ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| A Neighbor Discovery message from another link | Off the path | The Hop Limit must be 255 (RFC 4861 sec 6.1)      | `test_an_advertisement_that_is_not_valid_configures_nothing`, `test_a_solicitation_that_is_not_valid_is_discarded` |
| A Redirect from a node that is not the router  | On the link  | Only the first hop of the destination can send it | `test_a_redirect_from_another_node_than_the_first_hop_is_refused`                                                  |
| Another host takes the address                 | On the link  | The host defends it, or gives it up (RFC 5227)    | `test_defend_once_announces_and_keeps_the_address`                                                                 |
| A forged FORCERENEW of DHCP                    | On the link  | It needs the nonce of the server (RFC 6704)       | `test_a_forcerenew_with_no_nonce_held_is_discarded`, `test_a_forcerenew_that_fails_a_check_is_discarded`           |

### Keys

| Attack                                    | From                             | What stops it                                                                      | Case                                                                                         |
| ----------------------------------------- | -------------------------------- | ---------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| The time of a call shows a key            | A bystander                      | No branch, no index and no divide depends on a key. The memory sanitizer checks it | `test_the_time_of_a_compare_shows_no_secret`, `test_the_time_of_aes_ccm_shows_no_secret`     |
| The memory of a call has a key after it   | A bystander                      | The cell of a `MMGR_MAXIMUM_SECURITY` cellblock zeroes at its release              | `test_the_release_takes_the_key_of_a_mac`, `test_the_release_takes_the_state_of_a_generator` |
| A public key or a signature of a bad form | The peer                         | Each one is checked before its use                                                 | `test_a_public_key_that_is_no_point`, `test_a_signature_out_of_its_range_is_refused`         |
| The compiler takes a check out            | None, but it helps each attacker | CI compares the machine code of each compiler with the IR and with the clauses     | `test/verify/verify.py`                                                                      |

## What nothing here stops

- **A host on the link that lies.** ARP, Router Advertisements and a DHCP server have no proof of who sends them. The library
  has no SEND (RFC 3971). A switch can filter these messages (RFC 6105, RFC 7610).
- **A host on the path** that drops datagrams, or that changes ones with no authentication. The application needs TLS or SSH
  above this library, or TCP-AO.
- **A flood that fills the link.** The host drops what it does not need. It cannot get the capacity back.
- **A peer that keeps its window at zero** for as long as it answers. [SECURITY.md](../SECURITY.md) has the reason, and the
  application closes the connection.
- **A key that somebody can guess.** The caller makes each key. idemIP checks its length alone.
- **A fault in the electric supply, or a measure of the power,** of the machine. The checks of the time do not see them.
  The check of the twiddle constants sees a wrong constant and no other fault. A second fault that goes over the test of the
  verdict itself gets past it.
