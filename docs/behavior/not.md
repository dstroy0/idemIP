# What the library does not do

The decisions of `tools/dev_env/tracematrix.txt` make this page, and `tools/dev_env/behavior.py --write` writes it.

## Shown by a case: 346

| Claim | Case | Positive control | Rules |
| --- | --- | --- | --- |
| Pmtu4 takes one MTU from it, and the library has no Hyperchannel link. | `absent:hyperchannel` | `hyperchannel_mtu` | RFC 1044 |
| Pmtu4 takes one MTU from it, and the library has no serial link. | `absent:slip_\|serial_line\|(^\|_)uart` | `slip_input` | RFC 1144 |
| Pmtu4 takes one MTU from it, and the library has no FDDI link. | `absent:fddi` | `fddi_input` | RFC 1188 |
| Its rules are for a socket interface, and the library has none. | `absent:setsockopt\|getsockopt\|sockaddr\|(^\|_)recvmsg\|(^\|_)sendmsg` | `ip6_setsockopt` | RFC 3493 RFC 3542 |
| The caller supplies the unpredictable octets of each key. | `test_ml_kem.test_a_source_with_no_octets_gives_no_key_and_no_secret` | `test_ecdsa_p256.test_a_new_key_comes_from_the_random_octets` | RFC 4086 |
| The library has no IPsec, and an Authentication Header goes to the caller. | `test_dispatch.test_the_headers_of_ipsec_go_to_the_caller` | `test_dispatch.test_an_unclaimed_ip_protocol_counts_unknown_protos` | RFC 4302 |
| The library has no IPsec, and an Encapsulating Security Payload goes to the caller. | `test_dispatch.test_the_headers_of_ipsec_go_to_the_caller` | `test_dispatch.test_an_unclaimed_ip_protocol_counts_unknown_protos` | RFC 4303 |
| Vlan_defines takes one Ethertype from it, and its rules are for IANA. | `test_vlan.test_the_s_tag_ethertype_is_88a8` | `test_vlan.test_the_c_tag_ethertype_is_8100` | RFC 5342 |
| Tcp_pcb takes one rule from it, that a label is a part of the name of a connection, and the library has no CALIPSO option of IPv6. | `absent:calipso` | `ip6_calipso_read` | RFC 5570 |
| Its rules are for the text of an address, and the library writes none. | `absent:ntop\|pton\|addr\w*_(to_text\|from_text\|print\|parse_text)` | `ip6_ntop` | RFC 5952 |
| Ip6_select takes the kind of an address from the caller, and the library has no Mobile IPv6. | `absent:mobile_?ip\|home_agent\|binding_update` | `home_agent_find` | RFC 6275 |
| Vlan_defines and icmp_probe take code points from it, and its rules are for IANA. | `test_icmp_probe.test_the_extension_structure_of_a_query` | `test_vlan.test_the_c_tag_ethertype_is_8100` | RFC 7042 |
| Udp_options takes the CRC32c polynomial from it, and the library has no iSCSI. | `absent:iscsi` | `iscsi_login` | RFC 7143 |
| The library has no SCTP. | `absent:sctp` | `sctp_input` | RFC 9260 RFC4821-10.2-SHOULD-1 RFC4821-10.2-SHOULD-2 RFC8899-6.2-SHOULD-1 and 8 more |
| Permute.c has the Feistel structure of FF1 with SHA-256 as its round function, which gives an unpredictable number and no confidential text. It is no mode of this document, and no comment says that it is. | `test_permute.test_the_places_match_the_independent_model` | `test_permute.test_each_value_has_its_own_place` | RFC SP800-38G |
| The library is a stub resolver and has no name server. | `absent:authorit(y\|ative)_(answer\|zone)\|dns_server_(input\|answer)` | `dns_server_answer` | RFC1034-4 RFC1034-6 RFC1035-6 RFC6333-4.2-SHOULD-5 and 1 more |
| The library is a stub resolver and has no master file. | `absent:master_file\|zone_file` | `dns_master_file_read` | RFC1035-5 |
| The application stack is above this library. | `absent:(^\|_)(http\|mqtt\|ftp\|smtp\|tls\|ssh\|telnet)_(connect\|session\|server\|request\|login\|handshake)` | `http_request` | RFC1123-2 RFC1123-3 RFC1123-4 RFC1123-5 and 3 more |
| The library has no BOOTP relay agent. | `absent:bootp_relay\|dhcp4_relay` | `bootp_relay` | RFC1542-4 |
| The library has no BOOTP server. | `absent:bootps?_server\|bootp_reply_send` | `bootp_server` | RFC1542-5 |
| The library has no PPP link. | `absent:(^\|_)ppp(oe)?(_\|$)` | `ppp_input` | RFC1812-3.3.5 RFC7084-4.4.1-MUST-3 |
| The packet filter is above this library. | `absent:firewall\|packet_filter\|(^\|_)pf_rule\|netfilter` | `packet_filter_rule` | RFC1812-5.3.9 RFC4890-2.3-MUST-1 RFC4890-2.4-MUST-1 RFC4890-4-MUST-1 and 11 more |
| A routing protocol is above this library, and gives its routes to the routing table. | `absent:(^\|_)(ospf\|ripng\|rip2\|bgp\|isis\|eigrp\|babel)(_\|$)` | `ospf_input` | RFC1812-7 |
| The SNMP agent is above this library, and reads the counters of stats. | `absent:snmp_(input\|agent\|get\|set\|trap)` | `snmp_agent` | RFC1812-8 |
| The operator interface of a router is above this library. | `absent:(^\|_)(cli\|telnet\|console)_` | `cli_input` | RFC1812-10 |
| The library has no DHCP server. | `absent:dhcp(4\|6)?s_\|dhcp\w*_server_(input\|lease\|offer\|bind)\|dhcp(4\|6)?_server$` | `dhcp4_server_offer` | RFC2131-4.3 RFC4702-4 RFC9915-18.3 RFC9915-13.1-MUST-1 and 69 more |
| The library has the option for Forcerenew alone, as RFC 6704 uses it. | `test_dhcp4.test_a_forcerenew_with_no_nonce_held_is_discarded` | `test_dhcp4.test_the_nonce_follows_the_server_that_gave_it` | RFC3118-4 RFC3118-5 |
| The library has no SEND, and takes the Nonce option alone from this document. | `absent:(^\|_)cga(_\|$)\|send_rsa\|secure_nd` | `cga_verify` | RFC3971-5.1 RFC3971-5.2 RFC3971-6 RFC3971-7 and 34 more |
| The library has no routing bridge, and takes the VLAN tag alone from this document. | `absent:trill\|rbridge` | `trill_input` | RFC6325-2 RFC6325-3 RFC6325-4.2 RFC6325-4.3 and 7 more |
| The library has no DHCP relay agent. | `absent:(dhcp\w*_)?relay_(input\|output\|send\|find\|write\|read)` | `dhcp6_relay_input` | RFC9915-19 RFC9915-9.1-MUST-1 RFC9915-9.2-MUST-1 RFC8504-14.3-SHOULD-1 |
| Sec 6.1 permits this method in place of the one of sec 6.1.2, which the library has. | `test_sha1.test_the_digests_that_nist_publishes` | `test_sha1.test_the_parts_of_a_message_do_not_change_its_digest` | FIPS180-4-6.1.3 |
| It permits an application to truncate a digest, and the library gives the complete one. | `absent:digest_trunc\|trunc\w*_digest` | `sha256_digest_truncate` | FIPS180-4-7 |
| CMAC uses the forward cipher alone (SP 800-38B sec 5.2), so the library has no inverse cipher. | `absent:aes\w*(decrypt_block\|inv_)\|inv_?s_?box\|inv_?cipher` | `aes_inv_cipher` | FIPS197-5.3 |
| It permits later key lengths, and asks nothing of the cipher. | `test_aes_gcm.test_a_key_of_another_length_is_a_refusal` | `test_aes_gcm.test_the_cases_of_the_specification` | FIPS197-6.3 |
| The library has no key of 192 bits. | `absent:aes_?192\|KEY_?(LEN_)?192` | `IDEMIP_AES192_KEY_LEN` | FIPS197-A.2 SP800-38A-F.5.3 SP800-38A-F.5.4 |
| The library has no RawSHAKE. | `absent:raw_?shake` | `sha3_rawshake256` | FIPS202-6.3 |
| It converts hexadecimal digits, and the library takes octets. | `absent:from_hex\|hex_to\|unhex` | `hex_to_octets` | FIPS202-B.1 |
| It gives the lengths for modes that the library does not have, and the counter mode takes a text of each length. | `absent:(^\|_)(cbc\|cfb\d*\|ofb\|ecb)(_\|$)` | `aes_cbc_encrypt` | SP800-38A-5.2 |
| It gives the initialization vector of modes that the library does not have. | `absent:(^\|_)(cbc\|cfb\d*\|ofb)(_\|$)` | `aes_cbc_encrypt` | SP800-38A-5.3 SP800-38A-C |
| The library has the cipher of blocks, and no mode ECB for a message. | `absent:(^\|_)ecb(_\|$)` | `aes_ecb_encrypt` | SP800-38A-6.1 |
| The library has no mode CBC. | `absent:(^\|_)cbc(_\|$)` | `aes_cbc_encrypt` | SP800-38A-6.2 |
| The library has no mode CFB. | `absent:(^\|_)cfb(\d\|_\|$)` | `aes_cfb128` | SP800-38A-6.3 |
| The library has no mode OFB. | `absent:(^\|_)ofb(_\|$)` | `aes_ofb_encrypt` | SP800-38A-6.4 |
| It gives the padding of modes that the library does not have. | `absent:(^\|_)(cbc\|cfb\d*\|ecb)(_\|$)` | `aes_ecb_encrypt` | SP800-38A-A |
| The library has no Triple DES. | `absent:(^\|_)(3des\|tdes\|des3\|des_ede)\|triple_?des` | `tdes_encrypt` | SP800-38A-E |
| It gives examples of the mode ECB, which the library does not have. | `absent:(^\|_)ecb(_\|$)` | `aes_ecb_encrypt` | SP800-38A-F.1 |
| It gives examples of the mode CBC, which the library does not have. | `absent:(^\|_)cbc(_\|$)` | `aes_cbc_encrypt` | SP800-38A-F.2 |
| It gives examples of the mode CFB, which the library does not have. | `absent:(^\|_)cfb(\d\|_\|$)` | `aes_cfb128` | SP800-38A-F.3 |
| It gives examples of the mode OFB, which the library does not have. | `absent:(^\|_)ofb(_\|$)` | `aes_ofb_encrypt` | SP800-38A-F.4 |
| It gives examples, and test_aes_ccm has the operands of three of them. | `test_aes_ccm.test_the_operands_of_the_examples` | `test_aes_ccm.test_a_record_that_is_not_right_does_not_open` | SP800-38C-C |
| It is for tags of 32 and 64 bits, and the library has the tag of 128 bits alone. | `test_aes_gcm.test_the_cases_of_the_specification` | `test_aes_gcm.test_a_record_that_is_not_right_does_not_open` | SP800-38D-C |
| The library has no feedback mode. | `absent:kdf_feedback` | `kdf_feedback_derive` | SP800-108-4.2 |
| The library has no double-pipeline iteration mode. | `absent:double_pipeline` | `kdf_double_pipeline` | SP800-108-4.3 |
| The library has no KMAC. | `absent:kmac` | `sha3_kmac128` | SP800-108-4.4 |
| It is for the function CMAC, and the library derives keys with HMAC. | `absent:kdf\w*_cmac\|cmac_kdf` | `kdf_counter_cmac` | SP800-108-B |
| The library has no Hash_DRBG. | `absent:hash_drbg` | `hash_drbg_update` | SP800-90A-10.1.1 SP800-90A-10.1-STEP-1 |
| The library has no CTR_DRBG. | `absent:ctr_drbg` | `ctr_drbg_update` | SP800-90A-10.2 SP800-90C-5.2.1-SHALL-1 SP800-90C-5.2.1-SHALL-2 SP800-90C-5.2.3-STEP-1b and 2 more |
| It is for Hash_DRBG and CTR_DRBG, which the library does not have. | `absent:(hash\|ctr)_drbg` | `ctr_drbg_update` | SP800-90A-10.3 |
| The source has no conditioning component. | `absent:conditioner\|conditioning_` | `entropy_conditioner` | SP800-90B-3.2.3 |
| The source has the approved health tests of section 4.4, and no other one in their place. | `test_entropy_source.test_a_source_with_too_many_zeros_stops` | `test_entropy_source.test_the_startup_test_comes_first` | SP800-90B-4.5 |
| It lists the constructions, and the library has the RBG2 of section 5. | `absent:rbg[13c](_\|$)` | `rbg3_draw` | SP800-90C-2.2 |
| The library has no RBG3 construction. | `absent:rbg3` | `rbg3_draw` | SP800-90C-2.8.3 SP800-90C-6 SP800-90C-8.2-SHALL-4 |
| The library has no external conditioning function. | `absent:conditioner\|conditioning_` | `entropy_conditioner` | SP800-90C-3.2 |
| The library has no RBG1 construction. | `absent:rbg1` | `rbg1_draw` | SP800-90C-4 SP800-90C-8.2-MUST-1 |
| The library has no RBGC construction. | `absent:rbgc` | `rbgc_draw` | SP800-90C-7 SP800-90C-2.4.2-SHOULD-1 |
| It withdraws the DSA, and the library has none. | `absent:dsa(1024\|2048\|3072)\|dsa_(subprime\|pqg)` | `dsa2048_verify` | FIPS186-5-4 |
| Its rules are for the owner of a key and for the application that verifies, and the library keeps no key. | `absent:key_?store\|stored_private_key\|key_vault` | `rsa_key_store` | FIPS186-5-5.2 |
| The application gets the assurances of sec 3 before it calls rsa. | `test_rsa.test_a_key_that_is_not_valid_is_refused` | `test_rsa.test_pkcs1_gives_the_signatures_of_openssl` | FIPS186-5-5.3 |
| The library makes the number with the method of sec 6.3.2. | `test_ecdsa_p256.test_the_published_signatures` | `test_ecdsa_p256.test_a_signature_and_a_key_out_of_their_range_are_refused` | FIPS186-5-6.3.1 |
| The application gets the assurances of sec 3 before it calls ecdsa_p256. | `test_ecdsa_p256.test_a_signature_and_a_key_out_of_their_range_are_refused` | `test_ecdsa_p256.test_the_published_signatures` | FIPS186-5-6.5 |
| It points to sec 6.2.2, and the library keeps no key. | `absent:key_?store\|stored_private_key\|key_vault` | `rsa_key_store` | FIPS186-5-7.5 |
| The library has no variant with a hash in front of the signature. | `absent:ed25519_?ph\|prehash_sign` | `ed25519ph_sign` | FIPS186-5-7.8 RFC8032-8.5-SHOULD-1 |
| The library makes no key pair of RSA. | `absent:rsa_?(key_?gen\|key_?pair\|make_key)` | `rsa_keygen` | FIPS186-5-A.1 FIPS186-5-5.1-SHALL-4 FIPS186-5-5.1-SHALL-6 FIPS186-5-5.1-SHALL-7 and 5 more |
| Sec A.2 permits one of two methods, and the library has the one of sec A.2.2. | `test_ecdsa_p256.test_a_new_key_comes_from_the_random_octets` | `test_ecdsa_p256.test_a_private_key_out_of_its_range_is_refused` | FIPS186-5-A.2.1 |
| Sec A.3 permits another approved method, and the library has the one of sec A.3.3. | `test_ecdsa_p256.test_the_published_signatures` | `test_ecdsa_p256.test_forty_keys_give_the_signatures_of_openssl` | FIPS186-5-A.3.1 FIPS186-5-A.3.2 |
| Sec A.2.2 uses the method of sec A.4.2. | `test_ecdsa_p256.test_a_new_key_comes_from_the_random_octets` | `test_ecdsa_p256.test_a_private_key_out_of_its_range_is_refused` | FIPS186-5-A.4.1 |
| It permits another algorithm with an equivalent result, and the library has the power of the prime less 2. | `test_ecdsa_p256.test_the_published_signatures` | `test_ecdsa_p256.test_forty_keys_give_the_signatures_of_openssl` | FIPS186-5-B.1 |
| The library makes no primes. | `absent:miller\|is_prime\|next_prime\|prime_test` | `miller_rabin` | FIPS186-5-B.3 FIPS186-5-B.4 FIPS186-5-B.5 FIPS186-5-B.6 and 5 more |
| The library has no encryption with RSA. | `absent:oaep\|rsaes\|rsa_(en\|de)crypt` | `rsa_oaep_encrypt` | RFC8017-7 RFC8017-6-SHOULD-1 RFC8017-B.1-SHOULD-5 |
| The caller gives the numbers of a key, and the library reads no ASN.1 of one. | `absent:asn1\|x509\|(^\|_)der_` | `asn1_read` | RFC8017-A RFC8017-C |
| It has the parameter sets of XMSS, and the library has LMS and HSS. | `absent:xmss(?!$)` | `xmss_verify` | SP800-208-5 |
| It is for a module that makes keys and signatures, and lms verifies. | `absent:(lms\|hss\|lmots\|ots)_?(sign\|keygen\|key_?pair)` | `lms_keygen` | SP800-208-6 SP800-208-7 SP800-208-8.1 |
| It is for the keeper of a private key, and lms verifies. | `absent:(lms\|hss\|lmots\|ots)_?(sign\|keygen\|key_?pair)` | `hss_sign` | SP800-208-9 RFC8554-6-MUST-1 |
| It has the forms of XMSS, and the library has LMS and HSS. | `absent:xmss(?!$)` | `xmss_verify` | SP800-208-B |
| The client puts no option in the sname field or in the file field, so no option goes in two of them. | `test_ip4_config_link.test_a_lease_comes_and_its_address_is_tested` | `test_wire_audit.test_the_audit_catches_the_other_fields_of_dhcp` | RFC3396-4-MUST-2 |
| The library does not prevent a new connection from a deprecated address. | `test_ip6_path.test_the_source_is_an_assigned_address_of_the_interface` | `test_ip6_select.test_rule3_avoid_deprecated_addresses` | RFC4862-5.5.4-MUST-2 RFC4862-5.5.4-MUST-3 |
| The loopback interface has the loopback address alone, and no global one. | `test_loopif.test_owns6_answers_for_the_one_loopback_address` | `test_dispatch.test_an_ipv6_address_the_loopback_interface_does_not_own_is_not_ours` | RFC6724-4-MUST-1 |
| The library has no IP/ICMP translation. | `absent:(^\|_)siit\|nat64_(input\|output\|translate)\|clat` | `nat64_translate` | RFC6724-4-MUST-5 |
| No interface has a home address, because the library has no Mobile IPv6. | `absent:mobile_?ip\|home_agent\|binding_update` | `home_agent_address` | RFC6724-5-MUST-2 |
| There is such an option, and it is Ip6SelectIo::public_first. | `test_ip6_select.test_rule7_an_application_or_the_administrator_prefers_public_addresses` | `test_ip6_select.test_rule7_prefer_temporary_addresses` | RFC6724-5-MUST-6 |
| Each call sorts with the tables of that moment, and no order is kept. | `test_output6.test_the_addresses_of_a_name_have_the_order_of_rfc_6724` | `test_ip6_select.test_a_sort_has_the_preference_of_its_application` | RFC6724-8-MUST-1 |
| The library has Path MTU Discovery. | `test_output6.test_a_packet_too_big_lowers_the_path` | `test_pmtu6.test_an_mtu_below_the_minimum_is_no_message` | RFC8201-1-MUST-1 |
| Each interface is Ethernet, so no link is a point-to-point one. | `absent:p2p\|point_to_point\|nbma\|802_?11\|802_?15\|lowpan\|(^\|_)wifi` | `netif_point_to_point` | RFC4443-3.1-MUST-2 RFC7084-4.1-MUST-2 |
| RFC 1122 sec 3.2.1.8 has each layer ignore the options that it does not know. | `test_dispatch.test_a_datagram_for_this_host_goes_up_with_its_header` | `test_security_router.test_a_missing_option_gets_an_error` | RFC791-3.2-MUST-20 |
| An application that called TcpOut.close continues to read, so the close is not the half-duplex one of MAY-1. | `test_tcp_in.test_text_and_urg_are_taken_in_both_fin_wait_states` | `test_dispatch.test_a_segment_for_a_pcb_in_closed_answers_with_a_reset` | RFC9293-3.6.1-SHOULD-1 |
| The library has no extension of the interface. | `absent:aead\w*_ext(ension)?(_\|$)\|key_wrap_aead` | `aead_extension` | RFC5116-2-MUST-1 |
| No algorithm here takes a nonce of no octets. | `test_aes_gcm.test_a_record_that_gcm_does_not_have` | `test_aes_gcm.test_the_cases_of_the_specification` | RFC5116-2.1-SHOULD-2 RFC5116-2.1-MUST-6 |
| It is for the feedback mode, which the library does not have. | `absent:kdf_feedback` | `kdf_feedback_derive` | SP800-108-4-SHOULD-1 SP800-108-4-STEP-5 |
| It is for the feedback mode and the double-pipeline mode, which the library does not have. | `absent:kdf_feedback\|double_pipeline` | `kdf_double_pipeline` | SP800-108-4-SHALL-3 |
| All the functions of the generator are in one boundary. | `absent:drbg_(channel\|remote\|distributed)` | `drbg_distributed_generate` | SP800-90A-8.5-SHALL-8 SP800-90A-8.5-SHALL-9 |
| The nonce of a draw is a random value, and has no timestamp and no sequence number. | `test_hmac_drbg.test_the_draws_take_their_seeds` | `test_hmac_drbg.test_a_draw_uses_the_personalization_string` | SP800-90A-8.6.7-MUST-1 SP800-90A-8.6.7-STEP-2 SP800-90A-8.6.7-STEP-3 SP800-90A-8.6.7-STEP-4 |
| The generator has one strength, 256 bits. | `absent:security_strength\|strength_(request\|wanted)` | `drbg_security_strength` | SP800-90A-9.1-STEP-2 SP800-90A-9.1-STEP-4e |
| The working set of the caller is the handle. | `test_hmac_drbg.test_no_octet_of_a_seed_stays` | `test_hmac_drbg.test_the_self_test_leaves_no_instantiation` | SP800-90A-9.1-STEP-6 SP800-90A-9.1-STEP-2d SP800-90A-9.1-STEP-10e SP800-90A-9.3.1-STEP-1 and 1 more |
| The generator has one strength, 256 bits, and the document needs no parameter then. | `absent:security_strength\|strength_(request\|wanted)` | `drbg_security_strength` | SP800-90A-9.1-STEP-1b SP800-90A-9.1-STEP-1e SP800-90A-9.3.1-STEP-3 SP800-90A-9.3.1-STEP-3d |
| The generator has no prediction resistance, and the document needs no parameter then. | `absent:prediction_res\|predict` | `drbg_prediction_resistance` | SP800-90A-9.1-STEP-2b SP800-90A-9.1-STEP-2e SP800-90A-9.2-STEP-2d SP800-90A-9.3.1-STEP-4 and 1 more |
| The count of the requests tells of a new seed, and there is no flag. | `test_hmac_drbg.test_the_number_of_requests_from_one_seed` | `test_hmac_drbg.test_a_new_seed_on_request` | SP800-90A-9.3.1-STEP-6d |
| The generator has no prediction resistance. | `absent:prediction_res\|predict` | `drbg_prediction_resistance` | SP800-90A-9.3.3-DEF-1 SP800-90A-11.3.2-SHALL-2 SP800-90A-11.3.3-SHALL-2 SP800-90A-11.3.4-SHALL-3 |
| The working set of the caller is the handle, and each state of it can end. | `test_hmac_drbg.test_no_octet_of_a_seed_stays` | `test_hmac_drbg.test_the_self_test_leaves_no_instantiation` | SP800-90A-9.4-STEP-1 SP800-90A-9.4-STEP-1e |
| The release of a cell has no failure. | `test_hmac_drbg.test_no_octet_of_a_seed_stays` | `test_hmac_drbg.test_the_self_test_leaves_no_instantiation` | SP800-90A-9.4-STEP-1c SP800-90A-9.4-STEP-3e |
| The generator has one strength and no prediction resistance, so its state has no field for them. | `absent:prediction_res\|predict` | `drbg_prediction_resistance` | SP800-90A-10.1.2.1-STEP-2 |
| The source has the approved health tests, and no other one in their place. | `test_entropy_source.test_a_source_with_too_many_zeros_stops` | `test_entropy_source.test_the_startup_test_comes_first` | SP800-90B-4.3-SHALL-3 |
| The cutoffs come from the min-entropy, and no application changes them. | `test_entropy_source.test_the_cutoffs` | `test_entropy_source.test_the_exact_cutoff_of_the_repetitions` | SP800-90B-4.3-SHALL-5 |
| The seed comes from an entropy source, and not from a generator. | `test_hmac_drbg.test_a_draw_with_no_entropy` | `test_hmac_drbg.test_the_draws_take_their_seeds` | SP800-90C-2.4.2-MUST-2 SP800-90C-2.4.2-MUST-3 |
| A draw has one entropy source. | `test_hmac_drbg.test_a_draw_with_no_entropy` | `test_hmac_drbg.test_the_draws_take_their_seeds` | SP800-90C-2.6-STEP-1 SP800-90C-2.6-STEP-8 SP800-90C-3.1-SHALL-3 SP800-90C-3.1-SHALL-9 and 6 more |
| It is an assumption of the document, or it is for a construction that the library does not have. | `absent:rbg[13c](_\|$)` | `rbg3_draw` | SP800-90C-2.6-STEP-3 SP800-90C-2.6-STEP-9 SP800-90C-2.6-STEP-11 SP800-90C-2.6-STEP-12 and 5 more |
| The library has no Ed25519ctx. | `absent:ed25519_?(ctx_?sign\|ctx_?verify\|context\|ph)` | `ed25519ph_sign` | RFC8032-5.1-SHOULD-1 |
| The library has Ed25519 alone, which has no context. | `absent:ed25519_?(ctx_?sign\|ctx_?verify\|context\|ph)\|ed448` | `ed25519ctx_sign` | RFC8032-8.3-SHOULD-1 RFC8032-8.3-SHOULD-2 RFC8032-8.3-SHOULD-3 RFC8032-8.3-SHOULD-4 and 1 more |
| The library adds no data to the generation of k. | `test_ecdsa_p256.test_the_published_signatures` | `test_ecdsa_p256.test_forty_keys_give_the_signatures_of_openssl` | RFC6979-3.6-MUST-1 |
| The clause gives names to numbers, and the library writes the number of a hash that it has. | `test_rsa.test_pkcs1_gives_the_signatures_of_openssl` | `test_rsa.test_a_message_with_no_hash_is_refused` | RFC8017-B.1-MUST-1 |
| The caller gives the numbers of a key, and the library reads no AlgorithmIdentifier. | `absent:asn1\|algorithm_identifier\|(^\|_)der_` | `asn1_algorithm_identifier` | RFC8017-B.1-MUST-2 |
| Rsa has no MD4. | `absent:rsa\w*_md4\|md4\w*_rsa` | `rsa_md4_sign` | RFC8017-B.1-SHOULD-3 |
| It is the text that the section replaces, and dh_group14 obeys the new one. | `test_dh_group14.test_a_public_number_out_of_its_range_is_refused` | `test_dh_group14.test_the_public_number_and_the_shared_secret` | RFC8268-4-MUST-1 |
| The library is no certification authority. | `absent:x509\|(^\|_)csr(_\|$)\|issue_cert` | `x509_sign` | FIPS186-5-5.1-SHOULD-2 FIPS186-5-5.1-SHOULD-3 FIPS186-5-6.1.1-SHOULD-1 FIPS186-5-6.1.1-SHOULD-2 |
| Rsa has no SHAKE. | `absent:rsa\w*_shake\|shake\w*_rsa` | `rsa_pss_shake256` | FIPS186-5-5.4-SHALL-3 |
| SHA-256 and the order of the curve have 256 bits each. | `test_ecdsa_p256.test_the_published_signatures` | `test_ecdsa_p256.test_a_signature_and_a_key_out_of_their_range_are_refused` | FIPS186-5-6.1.1-SHALL-2 FIPS186-5-6.4-SHALL-6 |
| The library makes no secret number before its signature. | `absent:precompute\w*_k\|(^\|_)k_precomp` | `ecdsa_k_precompute` | FIPS186-5-6.3-SHALL-3 FIPS186-5-6.4.1-SHALL-3 |
| Ecdsa_p256 has SHA-256 alone. | `absent:ecdsa\w*sha(1\|384\|512\|3)` | `ecdsa_p256_sha384` | FIPS186-5-6.4-SHALL-4 |
| The library has no Ed448. | `absent:ed448\|curve448` | `ed448_sign` | FIPS186-5-7.1-SHALL-3 FIPS186-5-7.6-STEP-4 FIPS186-5-7.7-STEP-4 |
| It is a note to Table A.1, and the library makes no key pair of RSA. | `absent:rsa_?(key_?gen\|key_?pair\|make_key)` | `rsa_keygen` | FIPS186-5-A.2-SHALL-1 FIPS186-5-A.2-SHALL-2 |
| The library keeps no seed, and writes the decapsulation key alone. | `absent:kem\w*_seed_(keep\|kept\|out\|write)\|(keep\|kept)_seed` | `ml_kem_seed_keep` | FIPS203-3.3-SHALL-9 |
| The library uses neither exception, and keeps no seed and no matrix. | `absent:keep_seed\|seed_kept\|matrix_kept\|expanded_matrix` | `ml_kem_expanded_matrix` | FIPS203-3.3-STEP-1 FIPS203-3.3-STEP-2 |
| The library keeps no seed, and no octet of it goes out. | `absent:kem\w*_seed_(keep\|kept\|out\|write)\|(keep\|kept)_seed` | `ml_kem_seed_write` | FIPS203-7.1-SHALL-2 |
| The loop of the samples has no limit. | `absent:kem\w*(sample\|xof)_(limit\|max)\|SAMPLE_NTT_MAX` | `kem_sample_limit` | FIPS203-B-SHALL-1 FIPS203-B-SHALL-2 FIPS203-B-SHALL-3 |
| The library has no deterministic signature, and a message goes into the hash alone, with no branch on it. | `absent:sign_deterministic\|deterministic_sign` | `ml_dsa_sign_deterministic` | FIPS204-3.6.3-MUST-1 |
| The library keeps no matrix. | `absent:matrix_kept\|expanded_matrix` | `ml_dsa_expanded_matrix` | FIPS204-3.6.3-STEP-2 |
| It is a note on the sequence of the octets in a document that the library obeys in sha512 and sha256. | `test_sha512.test_sha512` | `test_sha512.test_each_cut_of_a_message_gives_one_digest` | FIPS204-3.7-SHOULD-1 |
| The loops of the samples have no limit. | `absent:dsa\w*(sample\|xof\|reject)_(limit\|max)` | `dsa_sample_limit` | FIPS204-C-SHALL-1 FIPS204-C-SHALL-2 FIPS204-C-SHALL-3 FIPS204-C-MUST-1 |
| The document gives 3 for each parameter set, and slh_dsa.c has that number. | `test_slh_dsa.test_the_signatures_agree_with_openssl` | `test_slh_dsa.test_an_unknown_set_and_a_wrong_length` | FIPS205-3.1-ALG-1-STEP-1 FIPS205-3.1-ALG-1-STEP-2 FIPS205-3.1-ALG-1-STEP-3 FIPS205-3.1-ALG-1-STEP-4 and 6 more |
| It is for a signer, and lms verifies. | `absent:(lms\|hss\|lmots\|ots)_?(sign\|keygen\|key_?pair)` | `hss_sign` | RFC8554-1.1-MUST-1 RFC8554-1.1-MUST-2 RFC8554-2-MUST-1 RFC8554-4-MUST-1 and 7 more |
| It is for LM-OTS alone, and lms verifies it in a tree. | `test_lms.test_the_signatures_of_the_documents` | `test_lms.test_a_one_time_type_that_the_key_does_not_have` | RFC8554-4-MUST-2 |
| It is for the maker of a key, and lms verifies. | `absent:(lms\|hss\|lmots\|ots)_?(sign\|keygen\|key_?pair)` | `lms_keygen` | RFC8554-4.2-MUST-2 RFC8554-5.2-MUST-1 RFC8554-5.2-MUST-2 RFC8554-6-MUST-2 and 2 more |
| It is for a signer, and one signature does not show the parameter sets of another. | `absent:(lms\|hss\|lmots\|ots)_?(sign\|keygen\|key_?pair)` | `hss_sign` | RFC8554-6-MUST-4 SP800-208-4-SHALL-5 |
| It is for XMSS, and the library has LMS and HSS. | `absent:xmss(?!$)` | `xmss_verify` | SP800-208-8.2-SHALL-3 SP800-208-8.2-SHALL-4 |
| A host discards each of these packets. | `test_router_link.test_a_router_takes_a_directed_broadcast_with_the_option_alone` | `test_dispatch.test_the_directed_broadcast_of_our_subnet_is_local` | RFC3021-3.1-MUST-2 |
| The library has no such option and discards each of them. | `test_router_link.test_a_router_takes_a_directed_broadcast_with_the_option_alone` | `test_dispatch.test_the_directed_broadcast_of_our_subnet_is_local` | RFC3021-3.3-SHOULD-4 |
| The library has no such option and sends none of them. | `test_ip4_path.test_no_datagram_goes_to_the_address_of_a_network` | `test_output.test_a_tick_resolves_an_address_and_sends_the_datagram` | RFC3021-3.3-SHOULD-6 |
| The library sends no Address Mask Reply, which RFC 6918 sec 2.1 makes historic. | `test_ip4_config_link.test_a_host_asks_for_the_routers_of_its_link` | `test_wire_audit.test_the_audit_catches_a_retired_icmp_message` | RFC3021-3.3-MUST-9 |
| It is for a monitor of a network, which the library is not. | `absent:promisc\|arp_monitor` | `netif_promiscuous` | RFC826-0-MUST-4 |
| It is for the ICMP Address Mask Request, which the library does not send. | `absent:icmp\w*(addr\|address)_?mask\|(^\|_)mask_(request\|reply)` | `ICMP_ADDRESS_MASK_REQUEST` | RFC950-3-MUST-1 |
| The library has no trailer protocol. | `absent:trailer` | `eth_trailer_input` | RFC1122-2.3.1-MUST-1 RFC1122-2.3.1-MUST-2 RFC1812-3.3.1-SHOULD-1 RFC1812-3.3.1-MUST-1 and 1 more |
| The library sends the encapsulation of RFC 894 alone. | `test_ip4_config_link.test_a_lease_comes_and_its_address_is_tested` | `test_wire_audit.test_the_audit_catches_a_frame_of_802_3` | RFC1122-2.3.3-MUST-2 RFC1122-2.3.3-MUST-3 RFC1122-2.3.3-MUST-4 |
| Ethernet has no use for the TOS, and the driver gets the whole frame with the TOS in its header. | `test_output.test_the_header_has_what_the_caller_asked_for` | `test_raw_pcb.test_set_opts_writes_the_tos_ttl_and_flags` | RFC1122-2.4-MUST-2 |
| The library maps no TOS to a link layer. | `absent:tos_to_\|link_tos\|tos_map` | `eth_tos_map` | RFC1122-3.2.1.6-SHOULD-2 |
| The library sends no Timestamp option of its own, and RFC 6274 sec 3.13.2.7 has a host ignore one by default. | `test_security_host.test_a_label_goes_out_where_the_link_does_not_read_it` | `test_wire_audit.test_the_audit_catches_a_timestamp_option` | RFC1122-3.2.1.8-MUST-10 RFC1122-3.2.1.8-MUST-11 RFC1122-3.2.1.8-MUST-12 |
| RFC 3021 sec 3.1 takes the place of this rule for the forms with a zero, and has a host discard them. | `test_router_link.test_a_router_takes_a_directed_broadcast_with_the_option_alone` | `test_dispatch.test_the_directed_broadcast_of_our_subnet_is_local` | RFC1122-3.3.6-SHOULD-1 |
| RFC 6633 sec 3 takes the place of this rule, and the IP layer discards each Source Quench message. | `test_icmp_in.test_a_source_quench_is_discarded_and_reaches_no_transport` | `test_icmp_in.test_time_exceeded_and_parameter_problem_reach_the_transport` | RFC1122-3.2.2.3-MUST-1 RFC1122-3.2.2.3-SHOULD-1 |
| The library has no Timestamp messages, which this section leaves open. | `test_icmp_in.test_a_timestamp_request_is_discarded` | `test_icmp_in.test_echo_request_is_answered_with_an_echo_reply` | RFC1122-3.2.2.8-MUST-1 RFC1122-3.2.2.8-SHOULD-1 RFC1122-3.2.2.8-MUST-2 RFC1122-3.2.2.8-MUST-3 and 4 more |
| The library has no Address Mask messages, which RFC 6918 sec 2.4 and sec 2.5 have as obsolete. | `absent:icmp\w*(addr\|address)_?mask\|(^\|_)mask_(request\|reply)` | `ICMP_ADDRESS_MASK_REQUEST` | RFC1122-3.2.2.9-MUST-2 RFC1122-3.2.2.9-MUST-3 RFC1122-3.2.2.9-MUST-4 RFC1122-3.2.2.9-SHOULD-1 and 6 more |
| The library divides a datagram that is too long for the link. | `test_output.test_a_long_datagram_goes_in_fragments` | `test_output.test_a_long_datagram_with_df_is_refused` | RFC1122-3.3.3-MUST-2 |
| The library sends the standard form alone. | `test_ip4_path.test_no_datagram_goes_to_the_address_of_a_network` | `test_ip4_config_link.test_a_lease_of_an_address_of_another_host_is_declined` | RFC1122-3.3.6-SHOULD-2 |
| The library makes no Timestamp option of its own. | `test_security_host.test_a_label_goes_out_where_the_link_does_not_read_it` | `test_wire_audit.test_the_audit_catches_a_timestamp_option` | RFC1812-4.2.2.1-MUST-9 |
| An interface with no address is no way out for a datagram of another host, so no option is without an address. | `test_forward.test_an_interface_with_no_address_is_no_way_out` | `test_ip4_forward_options.test_record_route_takes_the_address_of_the_outgoing_interface` | RFC1812-4.2.2.2-MUST-2 RFC1812-4.2.2.2-MUST-3 RFC1812-4.2.2.2-MUST-4 RFC1812-4.2.2.2-MUST-5 |
| It is about a document that the library does not have. | `absent:tos_to_\|link_tos\|tos_map\|service_map` | `eth_tos_map` | RFC1812-4.2.2.4-SHOULD-1 |
| RFC 6633 takes the Source Quench message away. | `test_icmp_in.test_a_source_quench_is_discarded_and_reaches_no_transport` | `test_icmp_in.test_time_exceeded_and_parameter_problem_reach_the_transport` | RFC1812-4.3.2.5-MUST-2 RFC1812-4.3.3.3-MUST-1 |
| The messages are optional and the library has none of them. | `test_icmp_in.test_a_timestamp_request_is_discarded` | `test_icmp_in.test_echo_request_is_answered_with_an_echo_reply` | RFC1812-4.3.3.8-MUST-1 RFC1812-4.3.3.8-SHOULD-1 RFC1812-4.3.3.8-MUST-2 RFC1812-4.3.3.8-MUST-3 and 4 more |
| RFC 6918 sec 2.4 and sec 2.5 take the Address Mask messages away. | `absent:icmp\w*(addr\|address)_?mask\|(^\|_)mask_(request\|reply)` | `ICMP_ADDRESS_MASK_REQUEST` | RFC1812-4.3.3.9-MUST-1 RFC1812-4.3.3.9-SHOULD-1 RFC1812-4.3.3.9-MUST-2 RFC1812-4.3.3.9-MUST-3 and 8 more |
| The library sends the Redirect for a host alone. | `test_router_link.test_an_ipv4_router_redirects_a_host` | `test_wire_audit.test_the_audit_catches_a_redirect_for_a_network` | RFC1812-5.2.7.2-MUST-3 RFC1812-5.2.7.2-MUST-4 RFC1812-5.2.7.2-SHOULD-1 |
| The option is not required, and the library does not have it. | `test_ip4_forward.test_a_ttl_of_one_expires_with_time_exceeded` | `test_dispatch.test_an_interface_can_send_no_destination_unreachable` | RFC1812-5.2.7.3-MUST-2 |
| An Ethernet link has no error about the precedence. | `absent:p2p\|point_to_point\|nbma\|802_?11\|802_?15\|lowpan\|(^\|_)wifi` | `netif_point_to_point` | RFC1812-5.3.3.3-MUST-6 RFC1812-5.3.3.3-SHOULD-4 |
| The library has no DHCP server and no relay agent. | `absent:dhcp(4\|6)?s_\|dhcp\w*_server_(input\|lease\|offer\|bind)\|(dhcp\w*_)?relay_(input\|output\|send\|find\|write\|read)` | `dhcp4_server_offer` | RFC9915-7.2-MUST-2 RFC9915-7.2-MUST-4 RFC9915-7.2-MUST-5 RFC9915-16-SHOULD-2 and 11 more |
| The client has 0 for the MRC and the MRD of a Solicit. | `test_dhcp6.test_sol_max_rt_is_taken_from_a_discarded_advertise` | `test_dhcp6.test_the_request_gives_up_after_req_max_rc_transmissions` | RFC9915-18.2.1-MUST-7 RFC9915-18.2.1-SHOULD-4 |
| The client does not send the option. | `test_ip6_config_link.test_a_router_with_the_m_flag_gives_an_address` | `test_wire_audit.test_the_audit_catches_an_option_of_dhcpv6_that_is_not_sent` | RFC9915-21.15-MUST-1 RFC9915-21.15-MUST-2 RFC9915-21.16-MUST-1 RFC9915-21.17-MUST-1 and 9 more |
| Ethernet has one MTU for each link, and the application can give another one to the router. | `absent:p2p\|point_to_point\|nbma\|802_?11\|802_?15\|lowpan\|(^\|_)wifi` | `netif_point_to_point` | RFC4861-4.2-SHOULD-2 |
| Ethernet has multicast, so it is no link of that kind. | `absent:p2p\|point_to_point\|nbma\|802_?11\|802_?15\|lowpan\|(^\|_)wifi` | `netif_point_to_point` | RFC4861-4.5-MUST-6 |
| The link-local address stays the same while the interface is up. | `absent:link_local_(change\|replace)\|(change\|replace)_link_local` | `ndp_change_link_local` | RFC4861-6.2.8-SHOULD-1 RFC4861-6.2.8-SHOULD-2 |
| Each advertisement follows the test of its own address, and none follows a change of the hardware address. | `absent:hwaddr_chang\|chang\w*_hwaddr\|mac_changed` | `netif_hwaddr_changed` | RFC4861-7.2.6-SHOULD-1 |
| No node is a proxy for the address of another one. | `absent:proxy_(arp\|nd\|na)\|(arp\|nd6?)_proxy` | `nd6_proxy_add` | RFC4861-7.2.8-MUST-1 RFC4861-7.2.8-SHOULD-1 RFC4861-7.2.8-MUST-2 |
| The Neighbor Cache hears nothing from the driver of the link. | `absent:link_confirm\|driver_reach\|phy_reach` | `nd6_link_confirm` | RFC4861-7.3.3-MUST-4 |
| The stack has no IPsec. | `absent:ipsec\|isakmp\|(^\|_)(esp\|ah)_(in\|out\|input\|output\|encap\|decap\|sa)` | `esp_output` | RFC4861-11.2-MUST-1 RFC4861-11.2-MUST-2 RFC8504-13-SHOULD-1 RFC8504-13.1-SHOULD-1 and 4 more |
| The client puts no option in the 'sname' and 'file' fields. | `test_ip4_config_link.test_a_lease_comes_and_its_address_is_tested` | `test_wire_audit.test_the_audit_catches_the_other_fields_of_dhcp` | RFC2131-4.1-MUST-4 RFC2131-4.1-MUST-5 RFC2131-4.1-MUST-6 RFC2131-4.1-MUST-7 and 1 more |
| No step of the forwarding uses the Flow Label. | `test_router_link.test_a_router_sends_on_what_it_does_not_read` | `test_router_link.test_a_router_reads_the_same_packets_when_they_are_for_itself` | RFC8504-5.1-MUST-8 |
| The library has no Mobile IPv6. | `absent:mobile_?ip\|home_agent\|binding_update` | `home_agent_find` | RFC8504-14.2-SHOULD-1 |
| The library sends no UNSAFE option. | `test_udp_out.test_a_datagram_goes_with_its_options` | `test_wire_audit.test_the_audit_catches_the_udp_options_that_are_not_sent` | RFC9868-10-MUST-13 RFC9868-10-MUST-14 RFC9868-12-MUST-2 |
| The library sends no EXP option. | `test_udp_out.test_a_datagram_goes_with_its_options` | `test_wire_audit.test_the_audit_catches_the_udp_options_that_are_not_sent` | RFC9868-10-SHOULD-5 |
| The library has no AUTH and no UENC. | `absent:(^\|_)uenc\|udp_opt\w*_auth` | `IDEMIP_UDP_OPT_UENC` | RFC9868-10-MUST-23 |
| No part of the library answers a REQ. | `test_dispatch.test_the_options_of_a_datagram_go_to_its_user` | `test_udp_out.test_a_datagram_goes_with_its_options` | RFC9868-11.7-MUST-1 |
| A forwarder of this library does not read the payload of a datagram. | `test_router_link.test_a_router_sends_on_what_it_does_not_read` | `test_router_link.test_a_router_reads_the_same_packets_when_they_are_for_itself` | RFC9868-16-MUST-1 |
| It is a rule of ROHC, which is not in the library. | `absent:rohc` | `rohc_compress` | RFC9868-22-MUST-1 |
| The ISN of a connection is in its TCB, and RFC 9293 sec 3.10.1 has the clause for each SYN. | `test_tcp_send.test_a_syn_with_no_answer_comes_again_and_then_ends` | `test_tcp_send.test_an_active_open_sends_its_syn` | RFC9768-3.1.4.1-MUST-1 |
| The library keeps no cache of the paths that failed, so it asks each time. | `absent:path_(failed\|blocked\|blackhole_list)\|accecn_(cache\|failed_path)` | `accecn_failed_path` | RFC9768-3.1.4.1-SHOULD-4 |
| It is a rule for a specification that allows ECT on a pure ACK, and the library sends none. | `test_tcp_send.test_an_ack_has_the_echo_of_a_mark` | `test_wire_audit.test_the_audit_catches_ecn_on_a_segment_with_no_data` | RFC9768-3.2.2.5.1-MUST-4 |
| It is for a host that looks for the loss of its pure ACKs, which is a MAY, and the library does not. | `absent:ack_loss\|lost_ack\|pure_ack_lost` | `tcp_pure_ack_lost` | RFC9768-3.2.3.2.2-SHOULD-5 |
| The library is no middlebox that ends or changes TCP, and forward changes no octet of a segment. | `test_router_link.test_a_router_sends_on_what_it_does_not_read` | `test_router_link.test_a_router_reads_the_same_packets_when_they_are_for_itself` | RFC9768-3.3.2-MUST-1 |
| The library has the Kinds 172 and 174 alone. | `absent:accecn\w*exp\|ACC_ECN_EXP` | `TCP_OPT_ACCECN_EXPERIMENT` | RFC9768-7-SHOULD-1 |
| The library has no PPP interface. | `absent:(^\|_)ppp(oe)?(_\|$)` | `ppp_input` | RFC7084-4.2-MUST-9 RFC7084-4.2-MUST-10 |
| The library has no dynamic routing protocol. | `absent:(^\|_)(ospf\|ripng\|rip2\|bgp\|isis\|eigrp\|babel)(_\|$)` | `ospf_input` | RFC7084-4.2-MUST-24 |
| The receiver keeps each octet that it reported until the application takes it, so it discards no reported data. | `test_tcp_link.test_a_link_that_loses` | `test_tcp_send.test_an_ack_has_the_blocks_above_a_hole` | RFC2018-8-MUST-1 RFC2018-8-MUST-2 RFC2018-8-MUST-3 |
| The client sends no Authentication option. | `test_ip6_config_link.test_a_router_with_the_m_flag_gives_an_address` | `test_wire_audit.test_the_audit_catches_an_option_of_dhcpv6_that_is_not_sent` | RFC9915-20.2-MUST-1 |
| A server sends the value, and the library has no DHCP server. | `absent:dhcp(4\|6)?s_\|dhcp\w*_server_(input\|lease\|offer\|bind)` | `dhcp6_server_offer` | RFC9915-20.3-MUST-1 RFC9915-20.3-MUST-5 |
| The library has no Secure Neighbor Discovery, so each option has one level of trust. | `absent:(^\|_)cga(_\|$)\|secure_nd` | `cga_verify` | RFC8106-5.3.1-MUST-2 RFC8106-5.3.1-MUST-3 |
| The client reads no option of text. | `test_ip4_config_link.test_a_lease_comes_and_its_address_is_tested` | `test_wire_audit.test_the_audit_catches_the_other_fields_of_dhcp` | RFC2132-2-SHOULD-1 RFC2132-2-MUST-1 RFC2132-2-MUST-2 |
| The client does not ask for the option, and it passes over one that comes. | `test_ip4_config_link.test_a_lease_comes_and_its_address_is_tested` | `test_wire_audit.test_the_audit_catches_the_other_fields_of_dhcp` | RFC2132-3.6-SHOULD-1 RFC2132-3.6-MUST-1 RFC2132-3.7-SHOULD-1 RFC2132-3.7-MUST-1 and 39 more |
| The client asks for no vendor-specific information. | `test_ip4_config_link.test_a_lease_comes_and_its_address_is_tested` | `test_wire_audit.test_the_audit_catches_the_other_fields_of_dhcp` | RFC2132-8.4-SHOULD-1 |
| The identifier is the one of RFC 4361 sec 6.1, which has 255 as its type. | `test_dhcp4.test_every_message_carries_the_rfc_4361_client_identifier` | `test_dhcp4.test_a_reply_with_another_client_identifier_is_discarded` | RFC2132-9.14-SHOULD-2 |
| Each interface is Ethernet, which is faster than the links of this clause. | `absent:p2p\|point_to_point\|nbma\|802_?11\|802_?15\|lowpan\|(^\|_)wifi` | `netif_point_to_point` | RFC3927-1.3-MUST-1 |
| The library has no DNS server. | `absent:authorit(y\|ative)_(answer\|zone)\|dns_server_(input\|answer)` | `dns_server_answer` | RFC3927-1.4-MUST-1 RFC3927-1.4-MUST-3 RFC3927-2.9-MUST-1 RFC1123-6.1.2.4-MUST-1 and 26 more |
| The resolver sends a question to a server of its own network, and that server keeps it from the global DNS. | `test_resolver_link.test_a_static_address_gets_the_servers_of_its_network` | `test_resolver_link.test_a_question_for_another_server_has_another_connection` | RFC4193-4.4-MUST-1 |
| A stub resolver asks the servers of its network, and it selects no authoritative server. | `absent:authorit(y\|ative)_(select\|server)` | `dns_authority_select` | RFC5452-9.2-SHOULD-3 |
| A stub resolver asks no server of a zone, and its recursive server has this rule. | `absent:authorit(y\|ative)_(select\|server)` | `dns_authority_server` | RFC9520-3.3-MUST-1 RFC9520-3.3-MUST-2 |
| The library does no DNSSEC validation, so it has no failure of one. | `absent:dnssec\|rrsig\|dnskey` | `dnssec_validate` | RFC9520-3.4-MUST-1 |
| The resolver asks with QCLASS=IN alone. | `test_resolver_link.test_a_name_has_the_answer_of_the_server_of_the_lease` | `test_wire_audit.test_the_audit_catches_another_question` | RFC1123-6.1.2.2-SHOULD-1 |
| The library has a stub resolver, and this is a rule for a full-service resolver. | `absent:recursi\w*_(resolve\|serve)\|iterative_query\|root_hint` | `dns_iterative_query` | RFC1123-6.1.3.1-MUST-1 RFC1123-6.1.3.1-MUST-2 RFC1123-6.1.3.1-SHOULD-2 |
| The library has no zone transfer. | `absent:axfr\|ixfr` | `dns_axfr` | RFC1123-6.1.3.2-MUST-5 |
| The resolver sends each question to one server, and no question to a group or a broadcast address. | `test_resolver_link.test_a_name_has_the_answer_of_the_server_of_the_lease` | `test_wire_audit.test_the_audit_catches_a_question_to_a_group` | RFC1123-6.1.3.2-MUST-7 RFC1123-6.1.3.2-SHOULD-5 |
| The resolver asks for the types A, AAAA and PTR, and each one has its own format. | `test_resolver_link.test_a_name_has_the_answer_of_the_server_of_the_lease` | `test_wire_audit.test_the_audit_catches_another_question` | RFC1123-6.1.3.5-MUST-1 |
| The library has no MD type and no MF type. | `absent:TYPE_(MD\|MF)$` | `DNS_TYPE_MD` | RFC1123-6.1.3.6-MUST-2 |
| The library has no IPsec. | `absent:ipsec\|isakmp\|(^\|_)(esp\|ah)_(in\|out\|input\|output\|encap\|decap\|sa)` | `esp_input` | RFC4821-5.3-MUST-1 RFC3168-9.2-MUST-1 RFC3168-9.2-SHOULD-1 RFC3168-9.2.1-SHOULD-1 and 12 more |
| The sender does not delay data for a probe. | `absent:probe_(delay\|hold)_data\|delay_for_probe` | `tcp_probe_hold_data` | RFC4821-7.4-SHOULD-3 |
| A probe of TCP and the segments behind it share no data, so the other method of the section is in use. | `absent:probe_overlap\|overlap_probe` | `tcp_probe_overlap` | RFC4821-10.1-SHOULD-1 |
| The library has no DCCP. | `absent:dccp` | `dccp_input` | RFC8899-1.3-MUST-1 |
| The sender counts the octets that each ACK acknowledges, and the formula of this rule is the other way of the section. | `test_tcp_out.test_congestion_avoidance_counts_bytes_acked_per_rfc_3465` | `test_tcp_out.test_slow_start_grows_cwnd_by_the_lesser_of_n_and_smss` | RFC5681-3.1-SHOULD-6 |
| The forwarder has no active queue management, so it never sets CE. | `absent:(^\|_)(aqm\|codel\|pie_drop\|red_drop)` | `forward_codel` | RFC3168-5-SHOULD-2 RFC3168-5-MUST-2 RFC3168-5-MUST-3 |
| It is about a use of ECT(1) that the library does not have. | `absent:l4s\|ect1_(send\|mark)\|dualq` | `tcp_ect1_send` | RFC3168-20.2-SHOULD-1 |
| The library has no TCP MD5 option. | `absent:tcp_md5\|md5_sig(?!nature)` | `tcp_md5_sign` | RFC5925-1.2-MUST-1 RFC5925-8-MUST-1 RFC5925-8-SHOULD-1 RFC5925-8-MUST-2 and 1 more |
| The library has no Binary Labels. | `absent:binary_label\|bit_?string` | `dns_bitstring_label` | RFC6891-5-MUST-1 |
| The cache has a place for addresses alone, so no OPT record goes into it. | `absent:cache\w*_opt(_\|$)\|opt_(rr_)?cache` | `dns_cache_opt_record` | RFC6891-6.1.1-MUST-2 RFC6891-6.2.1-MUST-1 |
| The library sends no option and reads none. | `test_resolver_link.test_a_name_has_the_answer_of_the_server_of_the_lease` | `test_wire_audit.test_the_audit_catches_an_edns_option` | RFC6891-6.1.2-MUST-2 RFC6891-6.1.2-MUST-3 |
| It is a rule for a responder, and the library has no DNS server. | `absent:authorit(y\|ative)_(answer\|zone)\|dns_server_(input\|answer)` | `dns_server_answer` | RFC6891-6.1.1-MUST-1 RFC6891-6.1.1-MUST-4 RFC6891-6.1.2-MUST-5 RFC6891-6.1.3-MUST-1 and 11 more |
| It is a rule for a middlebox, and the library forwards no DNS message. | `absent:dns_(forward\|proxy\|relay)` | `dns_forward` | RFC6891-6.2.6-MUST-1 RFC6891-6.2.6-MUST-2 RFC6891-6.2.6-MUST-3 RFC6891-6.2.6-SHOULD-1 and 1 more |
| It is about a link with no hardware address, and each interface is Ethernet. | `absent:p2p\|point_to_point\|nbma\|802_?11\|802_?15\|lowpan\|(^\|_)wifi` | `netif_point_to_point` | RFC7844-3.5-SHOULD-1 |
| The client sends no Host Name option. | `test_ip4_config_link.test_a_lease_comes_and_its_address_is_tested` | `test_wire_audit.test_the_audit_catches_the_name_of_a_host_in_dhcp` | RFC7844-3.7-SHOULD-1 RFC7844-3.7-MUST-1 RFC7844-3.7-MUST-2 RFC7844-3.7-SHOULD-2 and 1 more |
| The client has no such option. | `absent:(^\|_)pxe` | `dhcp4_pxe_option` | RFC7844-3.9-MUST-1 |
| The library has no Authentication header. | `absent:(^\|_)ah_(in\|out\|input\|output\|icv)\|auth_header` | `ip6_auth_header` | RFC8200-4.2-MUST-4 |
| The library processes no Routing header that names a next node. | `absent:routing_header_(run\|step\|next)\|srh_` | `ip6_srh_next` | RFC8200-4.4-MUST-3 |
| The library sends no Routing header in IPv6. | `test_ip6_config_link.test_a_router_with_the_m_flag_gives_an_address` | `test_wire_audit.test_the_audit_catches_a_routing_header` | RFC8200-8.4-MUST-1 |
| The library has no DHCPv4 server. | `absent:dhcp4?s_\|dhcp4?_server_(input\|lease\|offer\|bind)\|dhcp4?_server$` | `dhcp4_server_offer` | RFC4702-2.1-SHOULD-1 RFC4702-2.1-SHOULD-2 RFC4702-2.1-MUST-2 RFC4702-2.1-SHOULD-5 and 31 more |
| It is a rule for the ASCII encoding, and the client uses the wire format alone. | `absent:fqdn\w*ascii` | `dhcp4_fqdn_ascii` | RFC4702-2.3.1-SHOULD-3 RFC4702-2.3.1-SHOULD-4 |
| The client sends no Host Name option and asks for none. | `test_ip4_config_link.test_a_lease_comes_and_its_address_is_tested` | `test_wire_audit.test_the_audit_catches_the_name_of_a_host_in_dhcp` | RFC4702-3.1-MUST-1 RFC4702-3.1-SHOULD-1 |
| The node does not look for the Well-Known Prefix in other answers, and the clause leaves that to it. | `absent:wkp_(watch\|monitor\|snoop)\|nat64_snoop` | `nat64_snoop_answer` | RFC7050-3-SHOULD-3 |
| It is a step for a resolver that validates DNSSEC, and this one is a stub resolver that does not. | `absent:dnssec\|rrsig\|dnskey` | `dnssec_validate` | RFC7050-3.1.2-SHOULD-2 RFC7050-3.1.2-MUST-1 RFC7050-3.1.2-MUST-2 RFC7050-3.1.2-MUST-3 |
| The library sends no connectivity check. | `absent:connectivity\|captive` | `nat64_connectivity_check` | RFC7050-3.2.1-MUST-1 |
| The library makes no option with one of these values. | `test_security_host.test_a_label_goes_out_where_the_link_does_not_read_it` | `test_wire_audit.test_the_audit_catches_an_unknown_ipv4_option` | RFC7126-4.22.1-MUST-1 |
| The library has no BOOTP relay agent and no BOOTP server. | `absent:bootp_relay\|bootps?_server` | `bootp_relay` | RFC1542-2.3-MUST-1 RFC1542-2.3-MUST-2 |
| It is a rule for a token ring, and each interface is Ethernet. | `absent:token_ring\|802_?5` | `token_ring_input` | RFC1542-2.4-SHOULD-1 RFC1542-2.4-SHOULD-2 |
| RFC 2131 Table 5 has an address in the field only for a client that uses the address, and the interface then answers for it. | `test_dhcp4.test_each_message_keeps_to_table_5` | `test_dhcp4.test_the_discover_carries_the_table_5_fields` | RFC1542-3.3-MUST-1 |
| The client takes the first offer, and it waits for no other. | `test_dhcp4.test_bound_discards_an_offer_an_ack_and_a_nak` | `test_dhcp4.test_an_offer_records_the_parameters_and_moves_to_requesting` | RFC8925-3.2-MUST-6 |
| The library has no VPN. | `absent:(^\|_)vpn(_\|$)` | `vpn_up` | RFC8335-8-MUST-3 |
| The library has no PIM-SSM. | `absent:(^\|_)pim(6\|_\|$)` | `pim_input` | RFC4607-5.2-MUST-4 |
| The router part tells no other router what a host asked for. | `absent:(igmp\|mld\|mcast\|querier)\w*_(proxy\|upstream)` | `igmp_proxy_join` | RFC4607-5.2-MUST-6 |
| The library has no routing protocol for groups, and the forwarding of a group has the check itself. | `absent:(^\|_)pim(6\|_\|$)\|dvmrp\|mospf\|cbt_` | `dvmrp_probe` | RFC4607-7.4-SHOULD-1 |
| The library has no IPv4/IPv6 translator. It makes and reads the addresses of one. | `absent:(^\|_)siit\|nat64_(input\|output\|translate)\|clat` | `nat64_translate` | RFC6052-3.1-MUST-2 RFC6052-3.1-MUST-3 |
| The library has no provisioning domains. | `absent:(^\|_)pvd(_\|$)\|provisioning_domain` | `nd6_pvd_find` | RFC8781-5.1-MUST-1 RFC8781-5.2-MUST-1 |
| The resolver does not ask for a WKS record. | `absent:(^\|_)wks(_\|$)` | `DNS_TYPE_WKS` | RFC1035-3.4.2-MUST-1 |
| The routing takes no value from the DNS. | `absent:route\w*_dns\|dns\w*_route` | `ip4_route_from_dns_route` | RFC1035-3.5-MUST-1 |
| The library is a stub resolver and has no zone. | `absent:zone_(file\|load\|find)\|(^\|_)soa_` | `dns_zone_find` | RFC1035-4.2-MUST-1 RFC1035-7.1-MUST-2 |
| The resolver takes no round trip time from a response. | `absent:(dns\|rslv\|resolver)\w*_rtt\|(dns\|rslv\|resolver)\w*round_trip` | `dns_server_rtt` | RFC1035-7.3-MUST-1 |
| The library has one next hop for a packet, and it does not divide a load over paths. | `absent:ecmp\|multipath\|equal_cost` | `ip4_route_ecmp` | RFC8900-3.5-MUST-1 RFC8900-3.5-SHOULD-1 RFC8900-6.4-SHOULD-1 RFC8900-6.4-SHOULD-2 |
| The library is no middlebox. Its fragments have the behavior of RFC 791 and of RFC 8200. | `test_ip4_frag.test_every_fragment_verifies_and_fits_the_mtu` | `test_ip4_frag.test_df_on_an_oversized_datagram_is_refused` | RFC8900-6.3-SHOULD-1 RFC8900-6.3-MUST-1 |
| A router of the library reads no Hop-by-Hop option of a packet that it sends on. | `test_router_link.test_a_router_sends_on_what_it_does_not_read` | `test_router_link.test_a_router_reads_the_same_packets_when_they_are_for_itself` | RFC9673-5.1-SHOULD-1 RFC9673-5.1-SHOULD-2 RFC9673-5.2-SHOULD-2 RFC9673-5.2-SHOULD-3 and 2 more |
| A host of the library processes the header. | `test_router_link.test_a_router_reads_the_same_packets_when_they_are_for_itself` | `test_router_link.test_a_router_sends_on_what_it_does_not_read` | RFC9673-5.1-MUST-3 |
| The one option that the library sends is the Router Alert, which RFC 9777 sec 5 has in each message of MLD. | `test_ip6_config_link.test_a_router_with_the_m_flag_gives_an_address` | `test_wire_audit.test_the_audit_catches_a_hop_by_hop_option` | RFC9673-5.2-SHOULD-1 |
| A router of the library does not look at the Router Alert of a packet that it sends on. | `test_router_link.test_a_router_sends_on_what_it_does_not_read` | `test_router_link.test_a_router_reads_the_same_packets_when_they_are_for_itself` | RFC9673-5.2.1-SHOULD-1 RFC9673-5.2.1-MUST-1 RFC9673-5.2.1-SHOULD-2 RFC9673-5.2.1-SHOULD-3 and 4 more |
| The library has no ipIfStatsTable, a group that sec 5 has as optional for each system. | `absent:ip_?if_?stats` | `ipIfStatsInReceives` | RFC4293-5-MUST-6 RFC4293-5-MUST-7 RFC4293-5-MUST-8 RFC4293-5-MUST-9 |
| The library has no objects of the last change, which sec 5 has as optional for each agent. | `absent:last_change` | `ip4_addr_last_change` | RFC4293-5-SHOULD-10 RFC4293-5-MUST-12 |
| A router of the library does not read the UDP header of a packet that it sends on. | `test_router_link.test_a_router_sends_on_what_it_does_not_read` | `test_router_link.test_a_router_reads_the_same_packets_when_they_are_for_itself` | RFC6936-5-MUST-5 RFC6936-5-MUST-6 |
| The library sends the encapsulation of RFC 894 alone, and it takes a frame of this document as RFC 1122 sec 2.3.3 has it. | `test_ip4_config_link.test_a_lease_comes_and_its_address_is_tested` | `test_wire_audit.test_the_audit_catches_a_frame_of_802_3` | RFC1042-0-MUST-1 RFC1042-0-MUST-6 RFC1042-0-MUST-7 RFC1042-0-MUST-9 and 2 more |
| The library has no LLC station. It reads the SNAP header of a frame alone. | `absent:llc_(xid\|test\|station\|input)` | `llc_xid_reply` | RFC1042-0-MUST-10 RFC1042-0-MUST-11 RFC1042-0-MUST-12 |
| The library has no IEEE 802.5. | `absent:token_ring\|802_?5` | `token_ring_input` | RFC1042-0-MUST-13 RFC1042-0-MUST-14 RFC1042-0-MUST-15 RFC1042-0-MUST-16 and 1 more |
| The library has no SEND. | `absent:(^\|_)cga(_\|$)\|send_rsa\|secure_nd` | `cga_verify` | RFC4890-4.3.3-MUST-3 |
| The library has no Multicast Router Discovery. | `absent:(^\|_)mrd_(input\|adv\|sol)\|(mcast\|multicast)_router_adv` | `mrd_input` | RFC4890-4.3.3-MUST-4 |
| The library has no option 254. | `absent:EXPERIMENT_?254\|tcp\w*_exid\|tcp\w*OPT_EXP` | `TCP_OPT_EXPERIMENT_254` | RFC7413-9-SHOULD-2 |
| The clause is for a DHCPv4 server, and the library has the client. | `absent:dhcp4?s_\|dhcp4?_server_(input\|lease\|offer\|bind)\|dhcp4?_server$` | `dhcp4_server_offer` | RFC4361-6.3-MUST-1 RFC4361-6.4-MUST-2 RFC4361-6.4-MUST-3 RFC4361-6.4-MUST-8 and 18 more |
| The clause is for a multicast router with PIM-SM, and the library has no PIM. | `absent:(^\|_)pim(6\|_\|$)` | `pim_join` | RFC7371-4.2.2-SHOULD-1 RFC7371-4.2.3-MUST-1 RFC7371-4.2.3-MUST-2 RFC7371-4.2.4-MUST-1 and 14 more |
| The clause is for a management application. | `absent:snmp_(input\|agent\|get\|set\|trap)` | `snmp_get` | RFC2863-3.1.18-MUST-4 RFC3635-3.2.4-SHOULD-1 RFC1213-6-MUST-3 RFC1213-6-MUST-4 and 1 more |
| The library has no function that reads a Flow Label, such as the distribution of load. | `test_router_link.test_a_router_sends_on_what_it_does_not_read` | `test_router_link.test_a_router_reads_the_same_packets_when_they_are_for_itself` | RFC6437-2-MUST-2 RFC6437-2-MUST-3 RFC6437-6.2-SHOULD-1 |
| The library forwards a label of zero with no change, and RFC 6437 sec 3 makes the new label optional. | `test_router_link.test_a_router_sends_on_what_it_does_not_read` | `test_router_link.test_a_router_reads_the_same_packets_when_they_are_for_itself` | RFC6437-3-SHOULD-5 RFC6437-3-MUST-2 |
| The library has no stateful scheme for labels. | `absent:flow_?label_(state\|table\|lease)` | `flow_label_lease` | RFC6437-4-MUST-1 RFC6437-4-MUST-2 |
| The library changes no label of another node. | `test_router_link.test_a_router_sends_on_what_it_does_not_read` | `test_router_link.test_a_router_reads_the_same_packets_when_they_are_for_itself` | RFC6437-6.1-SHOULD-1 RFC6437-6.1-MUST-1 |
| The clause is for a delegating router, and the library has the client. | `absent:delegat\w*_(pool\|assign)\|dhcp6s_` | `dhcp6_delegation_pool` | RFC6603-5.2-MUST-1 RFC6603-6.2-MUST-1 |
| The library has no text form of an address. | `absent:(ntop\|pton\|addr\w*_(to_text\|from_text\|print\|parse_text))` | `ip6_ntop` | RFC4291-2.2-MUST-1 RFC4007-11-SHOULD-1 RFC4007-11.2-SHOULD-1 RFC4007-11.2-MUST-1 and 2 more |
| The clause is for an implementation of IPsec, and the library has none. | `absent:ipsec\|isakmp\|(^\|_)(esp\|ah)_(in\|out\|input\|output\|encap\|decap\|sa)` | `esp_input` | RFC5927-2.3-MUST-1 RFC5927-2.3-MUST-2 RFC5927-2.3-SHOULD-1 |
| The library adds no extension structure to an error message. | `absent:icmp\w*_ext(ension)?_(add\|struct\|object\|write)` | `icmp_extension_add` | RFC4884-3-MUST-2 RFC4884-3-MUST-3 RFC4884-4-MUST-1 RFC4884-4-MUST-2 and 4 more |
| The clause is for a TRACEROUTE program, and the library has none. | `absent:trace_?route` | `traceroute_step` | RFC4884-5.5-MUST-2 |
| The clause is for a name server or for the design of a database, and the library has a stub resolver. | `absent:dns_server_(input\|answer)\|zone_(file\|load\|find)` | `dns_server_input` | RFC1034-2.2-MUST-1 RFC1034-2.4-MUST-2 RFC1034-2.4-MUST-3 RFC1034-3.3-MUST-1 and 4 more |
| The library has nothing of RFC 1016. | `absent:squid\|quench_(delay\|rate\|introduce)` | `tcp_quench_delay` | RFC6633-7-MUST-1 |
| The clause is for an RBridge, and the library has no TRILL. | `absent:trill\|rbridge` | `trill_input` | RFC6325-1.4-MUST-1 RFC6325-1.4-MUST-2 RFC6325-4.1.1-SHOULD-1 RFC6325-4.1.1-MUST-2 and 7 more |
| The clause is for a client that does not support the option or a route on the link, and this one does. | `test_ip4_config_link.test_the_routes_of_a_lease_are_in_the_table` | `test_dhcp4.test_a_route_table_past_its_bound_reports_no_routes` | RFC3442-0-MUST-1 RFC3442-0-MUST-2 |
| The clause is for an access concentrator that blocks a modem, and the library is none. | `absent:modem_(block\|port)` | `modem_block` | RFC7527-5-SHOULD-1 |
| The clause is for a middlebox that writes addresses or ports again, and the library is none. | `absent:(^\|_)napt\|(^\|_)nat44\|nat_(table\|input\|output\|bind)` | `nat44_input` | RFC6935-5-MUST-7 RFC6864-5.3.1-MUST-1 |
| The library has no configuration token protocol. | `absent:config\w*_token\|token_protocol` | `config_token_read` | RFC3118-6-MUST-1 |
| The clause is about how a server makes its keys, and the library has the nonce that the server sends. | `absent:dhcp(4\|6)?s_\|master_key\|dhcp\w*_server_(input\|lease\|offer\|bind)` | `dhcp4_master_key` | RFC3118-A-MUST-1 RFC3118-A-SHOULD-1 RFC3118-A-SHOULD-2 |
| An estimate that goes up tells the transport nothing, so no transport sends on it. | `absent:pmtu_(raised\|rose\|increased)\|mtu_up_(resend\|event)` | `tcp_pmtu_raised` | RFC1191-6.3-MUST-1 |
| PRR runs on a connection with SACK alone. | `test_tcp_out.test_the_third_duplicate_ack_sets_ssthresh_and_inflates_cwnd` | `test_tcp_out.test_prr_paces_loss_recovery_by_the_octets_that_each_ack_delivers` | RFC9937-6.2-MUST-2 |
| Ssthresh comes from the flight size, and not from cwnd. | `test_tcp_out.test_the_timeout_cuts_ssthresh_and_drops_cwnd_to_one_segment` | `test_tcp_out.test_a_segment_already_retransmitted_holds_ssthresh_constant` | RFC9438-4.6-MUST-2 |
| The library has no QUIC. | `absent:quic(?!k)` | `quic_input` | RFC9438-4.6-MUST-3 |
| The return to the earlier window after a loss that was none is a MAY. The library does not do it, and it keeps no window for it. | `absent:undo_\|cwnd_undo` | `tcp_undo_cwnd` | RFC9438-4.9.2-SHOULD-1 |
| A router of the library gives no prefix that is for one host alone. | `absent:per_host_prefix\|unique_prefix\|host_prefix` | `ra_unique_prefix_find` | RFC8273-4-MUST-1 RFC8273-4-MUST-2 RFC8273-5-MUST-1 RFC8273-5-MUST-2 and 3 more |
| A router of the library sends each fragment on, and does not read its header chain. | `test_router_link.test_a_router_sends_on_what_it_does_not_read` | `test_router_link.test_a_router_reads_the_same_packets_when_they_are_for_itself` | RFC7112-5-SHOULD-3 |
| The output path has the MTU of the path from Path MTU Discovery. | `test_output6.test_a_packet_too_big_lowers_the_path` | `test_pmtu6.test_an_mtu_below_the_minimum_is_no_message` | RFC7112-5-MUST-5 |
| The library runs no Routing header, so no packet gets a next address. | `absent:routing_header_(run\|step\|next)\|srh_` | `ip6_srh_next` | RFC4007-9-MUST-1 |
| A routing protocol is above this library. | `absent:(^\|_)(ospf\|ripng\|rip2\|bgp\|isis\|eigrp\|babel)(_\|$)` | `ospf_input` | RFC4007-10-MUST-1 |
| The library has no RSVP. | `absent:rsvp` | `rsvp_input` | RFC2711-3-MUST-2 |
| It is a rule for a packet filter. The library has none, and the packet filter of the caller drops and counts. | `absent:firewall\|packet_filter\|(^\|_)pf_rule\|netfilter` | `firewall_drop` | RFC5095-4.2-MUST-1 RFC5095-4.2-MUST-2 |
| The library has no address translation. | `absent:(^\|_)napt\|(^\|_)nat44\|nat_(table\|input\|output\|bind)` | `nat44_input` | RFC6056-4-SHOULD-1 RFC6056-4-SHOULD-2 RFC6056-4-SHOULD-3 |
| The ports that a draw cannot take are those of the connection tables, which are a small part of the pool. | `test_resolver.test_a_question_does_not_have_the_port_of_a_binding` | `test_resolver.test_each_question_has_its_own_port_and_id` | RFC6056-5-MUST-1 |
| The library uses no number of an experimental range. | `test_ip6_config_link.test_a_router_with_the_m_flag_gives_an_address` | `test_wire_audit.test_the_audit_catches_an_experimental_number` | RFC3692-1-MUST-1 RFC3692-1.1-MUST-1 RFC3692-1.1-MUST-2 RFC3692-1.1-MUST-3 and 2 more |
| The library makes the Subnet-Router anycast address alone, and none of the reserved ones. | `absent:anycast_id\|reserved_anycast` | `reserved_anycast_make` | RFC2526-2-MUST-1 RFC2526-2-MUST-2 |
| Each link of the library is one of Ethernet, which has multicast. | `absent:p2p\|point_to_point\|nbma\|802_?11\|802_?15\|lowpan\|(^\|_)wifi` | `netif_point_to_point` | RFC7559-2.1-MUST-2 |
| The SNMP agent is above this library. | `absent:snmp_(input\|agent\|get\|set\|trap)` | `snmp_agent` | RFC4022-6-SHOULD-1 RFC4022-6-SHOULD-2 RFC4022-6-SHOULD-3 RFC4113-6-SHOULD-1 and 1 more |
| The router part has the whole of IGMPv3 and of MLDv2, and not the lightweight form. | `absent:lw_?(igmp\|mld)\|lightweight` | `lw_igmpv3_join` | RFC5790-6.1.2-MUST-1 RFC5790-7.1-MUST-1 |
| The library has no translator between IPv6 and IPv4. | `absent:(^\|_)siit\|nat64_(input\|output\|translate)\|clat` | `nat64_translate` | RFC7739-4-MUST-1 |
| The largest window of TCP is below 2^30 octets, so no segment is half of the sequence space ahead. | `test_tcp_window.test_the_window_stays_within_what_the_field_can_offer` | `test_tcp_out.test_a_zero_offered_window_sends_nothing` | RFC9187-4-MUST-1 |
| It is a rule for the Border Relay of a provider, and the library is the router of a site. | `test_sixrd.test_a_packet_for_another_site_does_not_go_on` | `test_sixrd.test_the_two_source_addresses_of_a_packet_agree` | RFC5969-7.2-MUST-1 RFC5969-7.2-MUST-2 RFC5969-8-MUST-2 RFC5969-9.1-MUST-1 and 1 more |
| The library has the static MTU of a tunnel, and RFC 4213 sec 3.2 has the dynamic one as OPTIONAL. | `test_sixrd_link.test_a_packet_of_the_site_goes_to_the_relay` | `test_sixrd_link.test_a_short_link_divides_the_datagram` | RFC4213-3.2-SHOULD-1 RFC4213-3.2.2-SHOULD-1 RFC4213-3.2.2-SHOULD-2 |
| The library has no check of the link that a datagram of a tunnel came by, which RFC 4213 sec 3.6 has as a MAY. | `test_sixrd_link.test_a_datagram_of_the_tunnel_can_come_by_another_link` | `test_sixrd_link.test_a_packet_that_is_not_for_this_site_or_lies_goes_no_further` | RFC4213-3.6-SHOULD-2 RFC4213-3.6-SHOULD-3 RFC4213-3.6-SHOULD-4 |
| The router does not test if its relay answers, and RFC 5969 sec 8 has that as not necessary for the operation of 6rd. | `test_sixrd_link.test_a_quiet_tunnel_sends_nothing` | `test_sixrd_link.test_the_probe_of_a_neighbor_has_an_answer` | RFC5969-8-MUST-1 RFC4213-3.8-SHOULD-1 |
| The library counts the pairs of ECN fields that no tunnel makes, and it raises no alarm. | `test_sixrd_link.test_a_mark_of_congestion_comes_through_the_tunnel` | `test_sixrd_link.test_a_packet_that_is_not_for_this_site_or_lies_goes_no_further` | RFC6040-4.2-SHOULD-2 RFC6040-4.2-MUST-6 |
| The two ends of a 6rd tunnel have their configuration, and no protocol finds one. | `test_sixrd_if.test_a_tunnel_that_is_down_has_no_peer` | `test_sixrd_if.test_the_row_and_the_route_go_with_the_domain` | RFC6040-4.3-MUST-3 RFC6040-4.3-MUST-4 RFC6040-4.3-MUST-5 |
| No protocol of a 6rd tunnel asks for a mode of the ECN field. | `absent:tunnel_ecn\|ecn_(request\|negotiat)` | `tunnel_ecn_mode_request` | RFC6040-4.4-MUST-1 RFC6040-4.4-MUST-2 RFC6040-4.4-SHOULD-1 RFC6040-4.4-SHOULD-2 |
| The caller names the type of the records in each question, so the resolver has no choice to make. | `test_dns.test_query_refuses_a_type_it_cannot_ask` | `test_dns.test_an_aaaa_answer_is_sixteen_octets` | RFC4213-2.2-MUST-2 |
| It is a rule for the AFTR of a provider, and the library is the router of a site. | `absent:(^\|_)napt\|(^\|_)nat44\|nat_(table\|input\|output\|bind)\|(^\|_)aftr_(input\|pool\|bind)` | `aftr_input` | RFC6333-6.3-MUST-1 RFC6333-6.3-MUST-2 RFC6333-6.3-MUST-3 RFC6333-6.3-SHOULD-1 and 5 more |
| RFC 4291 sec 2.5.7 has a new implementation treat the prefix as Global Unicast, so a router sends its packets on. | `test_forward.test_a_router_sends_a_site_local_destination_on` | `test_forward.test_the_check_of_an_ipv6_source_address` | RFC3879-4-SHOULD-1 |
| A datagram with a step at this router goes no further by default, as RFC 7126 sec 4.3.5 and RFC 1122 sec 3.3.5 have it. DispatchIfArgs::source_routing turns it on. | `test_router_link.test_no_source_route_leads_to_a_group` | `test_router_link.test_a_source_route_takes_each_step_of_this_router` | RFC1812-5.3.13.4-MUST-2 |
| The library has the part of a router that the hosts talk to, and no protocol between routers, as PIM is. | `absent:(^\|_)pim(6\|_\|$)\|dvmrp\|mospf\|cbt_` | `pim_join` | RFC4607-5.2-MUST-1 |
| The first estimate is the MTU of the first hop, as RFC 1191 sec 3 has it, and RFC 1191 sec 1 says that 576 octets waste resources. | `test_output.test_a_long_datagram_goes_in_fragments` | `test_ip4_route.test_lookup_reports_the_cached_pmtu` | RFC1122-3.3.3-SHOULD-1 |
| RFC 2474 takes the place of the Type of Service. An error has the codepoint CS6. | `test_icmp_in.test_an_error_has_the_precedence_of_network_control` | `test_icmp_in.test_a_reply_has_the_precedence_of_its_request` | RFC1812-4.3.2.5-SHOULD-1 RFC1812-4.3.2.5-MUST-1 |
| The first advertisements of an address have the Override flag at zero (RFC 9131 sec 6.1.2). | `test_ndp_link.test_an_address_of_the_caller_gets_its_test` | `test_ndp_link.test_the_owner_defends_its_address` | RFC4861-4.4-SHOULD-2 |
| A new connection asks for AccECN and falls back after one more SYN, so no part of the library keeps the paths that failed. | `test_tcp_accecn.test_the_handshake_falls_back_when_no_answer_comes` | `test_tcp_accecn.test_the_first_syn_ack_sets_the_mode_of_a_client` | RFC9768-3.1.4.1-SHOULD-3 |
| The output path selects the source address of a question, by the rules for each datagram of the host. | `test_ip6_path.test_the_source_is_an_assigned_address_of_the_interface` | `test_ip6_select.test_rule3_avoid_deprecated_addresses` | RFC5452-9.2-SHOULD-1 |
| The library has no TSIG and no IPsec. | `absent:tsig` | `dns_tsig_verify` | RFC5452-9.2-SHOULD-4 |
| RFC 9776 sec 4.1.12 has a system take a Query at each address of the interface. | `test_dispatch.test_a_general_query_to_the_address_of_the_host_counts` | `test_dispatch.test_an_igmp_query_of_ten_octets_is_silently_ignored` | RFC1112-7.5-MUST-1 |
| RFC 9776 sec 4.2.15 has a system take a Report at each address of the interface. | `test_dispatch.test_an_older_report_to_each_address_of_the_interface_counts` | `test_dispatch.test_an_unrecognized_igmp_type_is_silently_ignored` | RFC1112-7.5-MUST-2 |
| RFC 6633 sec 3 has a host ignore each Source Quench. | `test_icmp_in.test_a_source_quench_is_discarded_and_reaches_no_transport` | `test_icmp_in.test_time_exceeded_and_parameter_problem_reach_the_transport` | RFC1123-6.1.3.3-SHOULD-5 |
| A fragment of IPv4 goes with no DF bit, so a router can divide it where the host does not know the MTU of the path. | `test_output.test_a_long_datagram_goes_in_fragments` | `test_output.test_a_long_datagram_with_df_is_refused` | RFC4821-4-SHOULD-1 RFC4821-4-SHOULD-2 RFC4821-4-SHOULD-3 RFC4821-8-SHOULD-3 and 1 more |
| A datagram starts at the MTU of the link, as RFC 1191 sec 3 has it, and an application gives a smaller size itself. | `test_output.test_a_long_datagram_goes_in_fragments` | `test_ip4_route.test_lookup_reports_the_cached_pmtu` | RFC4821-4-SHOULD-8 RFC4821-10.3-SHOULD-2 |
| The limits are one configuration for each build. | `absent:pmtu\w*_per_(route\|protocol)\|per_(route\|protocol)_pmtu` | `tcp_pmtu_per_route` | RFC4821-4-SHOULD-9 RFC4821-7.2-SHOULD-4 |
| The library has no adjunct protocol that probes the path for a datagram. | `absent:pmtu\w*_(icmp_echo\|adjunct)\|packetization_adjunct` | `pmtu_adjunct_probe` | RFC4821-10.3-SHOULD-1 |
| A question starts at 1232 octets, which no link of IPv6 divides, and an answer that is longer comes over TCP. | `test_dns.test_a_question_carries_an_opt_record` | `test_dns.test_a_question_without_an_opt_record_takes_512_octets_at_most` | RFC6891-6.2.3-SHOULD-3 RFC6891-6.2.5-SHOULD-1 RFC6891-6.2.5-SHOULD-2 |
| The resolver is a stub resolver, and it does not validate DNSSEC. | `absent:dnssec\|rrsig\|dnskey` | `dnssec_validate` | RFC7050-7-SHOULD-2 |
| A datagram that only passes through with the option goes on by default, as RFC 1812 sec 5.3.13 has it. IdemIpIp4OptionRule has the drop. | `test_forward.test_a_timestamp_has_the_time_by_default` | `test_forward.test_the_options_of_a_datagram` | RFC7126-4.3.5-SHOULD-2 RFC7126-4.4.5-SHOULD-2 RFC7126-4.5.5-SHOULD-2 RFC7126-4.3.5-MUST-1 and 3 more |
| RFC 9406 sec 4.3 has L at 8 in the first slow start, and it is a Proposed Standard. | `test_tcp_out.test_hystart_grows_cwnd_by_up_to_l_segments_for_each_ack` | `test_tcp_out.test_hystart_ends_at_a_congestion_event` | RFC3465-2.3-MUST-1 |
| RFC 6298 sec 2 takes the first sample that comes, and the round trip of a SYN that went one time is one. | `test_tcp_send.test_the_answer_of_a_syn_starts_the_connection` | `test_tcp_out.test_a_sample_taken_across_a_retransmission_is_refused` | RFC3390-6-SHOULD-1 |
| RFC 9776 has a listener take a Query with the option alone, so the library reads the option in IGMP. | `test_dispatch.test_an_igmp_query_the_rfc_9776_security_rules_ignore_reaches_no_table` | `test_dispatch.test_an_igmp_query_with_a_good_checksum_is_processed` | RFC2113-2.2-MUST-1 |
| RFC 8415 took the delayed authentication protocol away, so no message has what the clause asks for. | `absent:delayed_auth` | `dhcp6_delayed_auth` | RFC3646-6-SHOULD-1 RFC3646-6-SHOULD-4 |
| A 6rd tunnel has no link-local address. RFC 5969 sec 9 has one only where it is needed, and no communication with such an address. | `test_sixrd_link.test_no_group_and_no_link_local_address_is_in_the_tunnel` | `test_sixrd_link.test_a_packet_of_the_site_goes_to_the_relay` | RFC4213-3.7-MUST-1 |
| RFC 6040 updates this document, and its sec 4.2 has one table for the way out of a tunnel, whatever the mode of the way in is. | `test_sixrd_link.test_a_mark_of_congestion_comes_through_the_tunnel` | `test_sixrd_link.test_a_packet_that_is_not_for_this_site_or_lies_goes_no_further` | RFC3168-9.1.1-SHOULD-2 RFC3168-9.1.2-SHOULD-1 |

## Not shown by a case yet: 0

| Claim | Rules |
| --- | --- |

## Shown by the words of the rule: 211

| Claim | Rules |
| --- | --- |
| It defines the keywords of the other documents. | RFC 2119 |
| Its rules are for the text of a MIB module. | RFC 2579 |
| It is a survey of research. | RFC 2760 |
| Its rules are for the writer of a document. | RFC 5737 |
| It says what the key words mean, and has no rule. | RFC3396-3 |
| It lists the changes from RFC 1981, and the sections before it have each rule. | RFC8201-B |
| It lists the changes from RFC 2463, and the sections before it have each rule. | RFC4443-A |
| RFC 9293 takes the place of the TCP requirements of this document. | RFC1122-4.2 |
| It gives the meaning of the words, and no step. | RFC1812-1.1.2 RFC1812-1.1.3 RFC2131-1.4-MUST-1 RFC2131-1.4-SHOULD-1 and 2 more |
| It describes routing protocols of the past. | RFC1812-F |
| Its rules are for IANA. | RFC6335-7 RFC6335-8 RFC6335-10 |
| It explains the labels of the document. | RFC9293-2.1 |
| It names the algorithms, and no operation. | FIPS180-4-1 FIPS186-5-1 |
| It defines words and signs, and no operation. | FIPS180-4-2 FIPS180-4-3 FIPS197-2 FIPS197-3.1 and 15 more |
| It gives references and the changes of the document. | FIPS180-4-A |
| It names the ciphers, and no operation. | FIPS197-1 |
| It explains the matrix that sec 5.1.3 uses, and sec 5.1.3 has the operation. | FIPS197-4.3 |
| It states that no key is weak, and asks nothing of the cipher. | FIPS197-6.2 |
| It points to the documents of the modes. | FIPS197-6.5 |
| It gives the changes of the document. | FIPS197-D SP800-108-A SP800-108-E FIPS186-5-E and 3 more |
| It gives the purpose of the document. | SP800-38B-1 |
| It gives the authority of the document. | SP800-38B-2 |
| It introduces the mode, and no operation. | SP800-38B-3 SP800-38C-3 SP800-38D-3 |
| It introduces the two processes, and sec 6.2 and sec 6.3 have the operations. | SP800-38B-5.4 |
| It explains a replay, and asks nothing. | SP800-38B-C |
| It points to the examples. | SP800-38B-D |
| It gives references. | SP800-38B-E FIPS202-D SP800-38A-G SP800-38C-D and 1 more |
| The table repeats the rules that the sections state. | RFC9293-B |
| It names the functions, and no operation. | FIPS202-1 |
| It names the parts of the state, and no operation. | FIPS202-3.1.1 |
| It gives the coordinates of the figures, and no operation. | FIPS202-3.1.4 |
| It gives the conditions of a validation, and no operation. | FIPS202-7 |
| It gives the strength of the functions, and no operation. | FIPS202-A |
| It points to the object identifiers. | FIPS202-C |
| It gives the use of the algorithm, and no operation. | RFC1320-1 |
| It is the licence of the reference source, which the library does not have. | RFC1320-4 RFC6234-8 |
| It defines the keywords. | RFC4231-2 |
| It gives object identifiers, and no operation. | RFC4231-3 |
| It gives the purpose of the document, and no operation. | SP800-38A-1 SP800-38C-1 SP800-38D-1 SP800-108-1 and 1 more |
| It gives the authority of the document, and no operation. | SP800-38A-2 SP800-38C-2 SP800-38D-2 |
| It introduces the modes, and no operation. | SP800-38A-3 |
| It names the block cipher that each mode takes, and no operation. | SP800-38A-5.1 |
| It gives the effect of a wrong bit, and no operation. | SP800-38A-D |
| It gives examples of operations, and no operation of the mode. | SP800-38C-5.5 |
| It is for the protocol, which finds a message that comes two times. | SP800-38C-B.1 SP800-38D-D |
| It defines signs, and no operation. | SP800-38D-6.1 SP800-108-C SP800-90A-5 SP800-90C-C |
| It is for the protocol, which makes the nonces and the keys and counts them. | SP800-38D-8 |
| It is for the owner of a cryptographic module, which has the nonces and the power supply. | SP800-38D-9 |
| It gives the conditions of conformance, and no operation. | SP800-38D-10 |
| It gives the reason for the uniqueness of a nonce, and no operation. | SP800-38D-A |
| It is for the protocol, which puts the ciphertext and the other data in its message. | RFC5116-2.3 |
| It is for the protocol, which makes the nonces. | RFC5116-3 |
| It is for those who ask IANA for a number. | RFC5116-6 |
| It is for the reader of the registry of IANA. | RFC5116-8 |
| It gives the scope of the document, and no operation. | SP800-108-2 SP800-90A-3 SP800-90B-1 SP800-90C-1 |
| It defines a pseudorandom function, and no operation. | SP800-108-3 |
| It defines words, and no operation. | SP800-108-D SP800-90A-4 SP800-90C-D SP800-208-2.1 |
| It is for the laboratory that validates a module. | SP800-90A-2 SP800-90A-11.2-SHALL-1 SP800-90A-11.2-SHALL-4 SP800-90C-5.3-SHALL-2 and 2 more |
| It gives the parts of the document, and no operation. | SP800-90A-6 |
| It changes random octets into numbers, and the generator gives octets. | SP800-90A-A |
| It gives examples of the operations of section 9 and section 10. | SP800-90A-B |
| It helps to select a type of generator, and has no operation. | SP800-90A-C |
| It gives the model of an entropy source, and section 3 and section 4 have its rules. | SP800-90B-2 |
| It is for the laboratory that estimates the entropy of a noise source. | SP800-90B-3.1 SP800-90B-6 |
| It is for the laboratory that collects the data of a noise source. | SP800-90B-3.2.4 |
| It is for the laboratory that tests the data of a noise source. | SP800-90B-5 |
| It gives the mathematics of section 6. | SP800-90B-G |
| It defines the ideal source, and no operation. | SP800-90C-2.1 |
| It defines the two methods to count entropy, and section 5.3 has their rules. | SP800-90C-2.3 |
| It explains the other sections, and has no operation. | SP800-90C-A |
| It gives examples of the operations of section 4 to section 7. | SP800-90C-B |
| It gives the references of the document. | FIPS186-5-D |
| It is the copyright statement of the document. | RFC3526-13 |
| It is a program in Java that shows the algorithm. | RFC6979-A.3 |
| It names the scheme, and no operation. | FIPS203-1 FIPS204-1 FIPS205-1 |
| It tells what a KEM is, and sec 5 to sec 7 have the operations. | FIPS203-3.1 |
| It tells what the security of the scheme is, and no operation. | FIPS204-3.1 |
| It tells how the scheme came from older ones, and sec 5 to sec 7 have the operations. | FIPS204-3.2 |
| It is an overview of the scheme, and sec 5 to sec 7 have the operations. | FIPS204-3.3 |
| Its rules are for the application that keeps the keys and binds them to a person. | FIPS204-3.5 |
| It tells what the document is for, and it has no operation. | SP800-208-1 |
| It gives the names of short forms, and no operation. | SP800-208-2.2 |
| It tells how the schemes work, and sec 4 has the parameter sets. | SP800-208-3 |
| It compares the proofs of the schemes, and it has no operation. | SP800-208-C |
| It lists the changes from RFC 6434, and the sections before it have each rule. | RFC8504-A |
| It lists the changes from RFC 4294, and the sections before it have each rule. | RFC8504-B |
| It has the rules for the authors of later options. | RFC9868-13 |
| It has the rules for the registry of IANA. | RFC9868-26 |
| It lists the changes from RFC 2893, and the sections before it have each rule. | RFC4213-8 |
| It is a rule for the text of a new option, and the place of a split says nothing here. | RFC3396-6-MUST-3 |
| It is about the words of the document, and no step. | RFC8201-1-MUST-2 |
| It is a question that the section answers, and no step. | RFC8201-5-MUST-1 |
| It is a rule for NFS. | RFC8201-5.5-MUST-1 |
| It tells why a datagram is cut, and states no rule. | RFC791-2.3-MUST-4 |
| It tells how to read the field, and states no rule. | RFC791-3.1-MUST-5 RFC791-3.2-MUST-17 |
| It is a goal of the document, and the clauses behind it state the rules. | RFC791-3.2-MUST-1 RFC791-3.2-MUST-2 |
| It is a warning of the authors to the reader. | RFC791-3.3-MUST-1 |
| The clauses of the section state the services. | RFC791-3.3-MUST-2 |
| Erratum 8167 removes the text, because no IRS is known in SYN-SENT. | RFC9293-3.10.7.3-SHOULD-1 |
| It states a fact about collisions, and no rule. | SP800-38B-B-MUST-1 |
| It is for the author of an algorithm. | RFC5116-4-SHOULD-4 RFC5116-4-MUST-8 RFC5116-4-MUST-9 RFC5116-4-MUST-10 and 5 more |
| It is for the author of a formatting function, and the library has the one of appendix A. | SP800-38C-5.4-SHOULD-1 |
| It explains what a tag proves, and it has no operation. | SP800-38D-B-DEF-1 |
| It is for the author of a protocol. | RFC8439-2.6-MUST-1 |
| It is for CMAC, whose key has one length, and HMAC takes a key of each length. | SP800-108-6.2-SHOULD-1 |
| It is for the reader of the document, and names no operation. | SP800-90A-8.5-SHOULD-1 |
| It is a step with no operation. | SP800-90A-9.1-STEP-5e |
| It is for the laboratory that validates a module, and for the owner of the application. | SP800-90A-11-SHALL-1 SP800-90A-11-SHALL-3 SP800-90A-11-SHOULD-1 |
| It says that no test is necessary. | SP800-90A-11.3.5-DEF-1 |
| It is for the author of a new curve, and the library has the curve of section 4.1. | RFC7748-A-MUST-1 RFC7748-A-MUST-2 RFC7748-A-MUST-3 |
| It is the list of the three algorithms, and sec 7 has their operations. | FIPS203-3.2-STEP-1 FIPS203-3.2-STEP-2 FIPS203-3.2-STEP-3 FIPS203-3.2-STEP-1b and 2 more |
| It points to the other rules of the section, and each of them has its own row. | FIPS203-3.3-MUST-1 |
| It is a note on sec 3.2, whose clauses have their own rows. | FIPS205-3.1-SHOULD-1 |
| It is for IANA. | RFC8554-8-MUST-1 |
| It is a property of SHA-256 and SHAKE256, and no step. | RFC8554-9-MUST-1 |
| It is the definition of the words of the document, and no step. | RFC3021-2-SHOULD-1 |
| It describes the rule of RFC 1812 that this document replaces. | RFC2644-1-MUST-1 RFC2644-1-MUST-2 |
| It is for the protocol above IP, and RFC 9293 has the rules of TCP. | RFC792-0-MUST-2 |
| The sentence describes and has no rule for a host or a router. | RFC826-0-MUST-5 RFC919-2-MUST-1 RFC919-3-MUST-1 RFC919-7-MUST-1 and 5 more |
| It introduces the rule of the same section, RFC919-5-MUST-2. | RFC919-5-MUST-1 |
| RFC 2644 sec 3 has the rule for a directed broadcast at a router. | RFC919-6-MUST-1 |
| It is for the reader of the document, and no step. | RFC1122-1.3.2-SHOULD-1 RFC1122-1.3.2-SHOULD-2 RFC1122-1.3.2-MUST-1 RFC1122-1.3.2-MUST-2 and 3 more |
| It is for an application with the addresses of a remote host. | RFC1122-3.1-MUST-2 |
| It names the document of a gateway, and the clauses of RFC 1812 have their own rows. | RFC1122-3.1-MUST-3 |
| It tells of one of two models, and the document leaves the choice open. | RFC1122-3.3.4.2-MUST-3 RFC1122-3.3.4.2-MUST-4 |
| It names a document whose clauses have rows of their own. | RFC1812-3.1-MUST-1 RFC1812-3.1-SHOULD-1 RFC1812-3.3.2-MUST-1 RFC1812-3.3.2-SHOULD-1 and 7 more |
| RFC 791 sec 3.1 has the high bit for a time that is not from midnight UT, and its rows have the link. | RFC1812-4.2.2.1-MUST-12 RFC1812-5.3.13.6-MUST-2 |
| RFC 2644 sec 3 takes the place of this rule, and has the default at no reception. | RFC1812-4.2.2.11-MUST-9 RFC1812-4.2.2.11-MUST-10 |
| It is about the rule of sec 5.3.2, which has a row of its own. | RFC1812-5.2.4.3-SHOULD-1 |
| RFC 9293 takes the place of the TCP requirements that this section names. | RFC1812-6.2-MUST-1 RFC1812-6.2-SHOULD-1 RFC1812-6.2-MUST-2 RFC1812-6.2-MUST-3 and 4 more |
| It is a note about the work on the document, and no step. | RFC1812-11-SHOULD-2 RFC1812-11-SHOULD-3 |
| It is a note about a later document, and no step. | RFC1812-5.3.2-MUST-4 RFC1812-5.3.2-SHOULD-2 |
| RFC 2644 sec 3 takes the place of this rule, and has the default at no forwarding. | RFC1812-5.3.5.2-MUST-2 RFC1812-5.3.5.2-MUST-3 RFC1812-5.3.5.2-MUST-4 |
| It is about the implementations of RFC 8415. | RFC9915-A-MUST-1 |
| It is about the options of later documents. | RFC4861-9-SHOULD-1 RFC4861-9-MUST-4 |
| It is a rule for the authors of later documents. | RFC8504-5.2-MUST-7 |
| It is a consideration for the authors of a constrained node, and gives no step. | RFC8504-15-SHOULD-1 |
| It is a rule for the authors of later options. | RFC9868-10-MUST-22 |
| It points to sec 3.1.4.2, which has the rules of the SYN,ACK that goes again. | RFC9768-3.2.2.1-MUST-3 |
| It names the exception of the clause before it. | RFC9768-3.2.2.1-SHOULD-2 |
| It quotes the text of RFC 3168 that this document replaces. | RFC9768-4-SHOULD-1 |
| It tells why the clause before it is a SHOULD, and it asks for nothing. | RFC7084-4.5-MUST-1 |
| RFC 5681 and RFC 9438 have the congestion control now, and their clauses are in this register. | RFC2018-5.1-MUST-1 |
| It quotes RFC 2018 sec 4, and the register has that clause under RFC 2018. | RFC2883-3-MUST-1 RFC2883-3-SHOULD-1 |
| It is a rule for a document that defines an authentication protocol. | RFC9915-20.3-MUST-2 |
| RFC 4443 has the rules, and the register has its clauses. | RFC7084-4.1-MUST-1 |
| It is a rule for a network device that filters messages, or a note on the words of an earlier document. | RFC8106-7.2-SHOULD-1 RFC8106-A-SHOULD-1 RFC8106-A-SHOULD-2 |
| It is the definition of a key word. | RFC2132-1.1-MUST-1 RFC2132-1.1-SHOULD-1 RFC2132-1.1-SHOULD-2 RFC2132-1.1-SHOULD-3 |
| It is a rule for a document that defines an option. | RFC2132-2-MUST-3 |
| It is a rule for a vendor that defines its own information. | RFC2132-8.4-SHOULD-2 RFC2132-8.4-SHOULD-3 RFC2132-8.4-SHOULD-4 RFC2132-8.4-SHOULD-5 |
| It is a rule for a specification that builds on this one, and RFC 3927 has a broadcast ARP Reply for a link-local address. | RFC5227-2.6-SHOULD-1 |
| It describes the faults of the methods that this document replaces. | RFC1256-2-MUST-2 |
| It quotes RFC 2131, and the register has that clause under RFC 2131. | RFC3927-1.6-SHOULD-2 |
| It says what the document has, and it gives no rule to a resolver. | RFC5452-10-SHOULD-1 RFC5452-10-MUST-1 |
| It is a rule for the shape of a program, and no test can show it. | RFC1123-6.1.3.5-SHOULD-1 |
| It says what the words of the document mean, and it gives no rule to a host. | RFC1123-1.3.2-SHOULD-1 RFC1123-1.3.2-SHOULD-2 RFC1123-1.3.2-MUST-1 RFC1123-1.3.2-MUST-2 and 5 more |
| It is about routers that divide each long datagram. | RFC4821-8-SHOULD-2 |
| It says which word another document has for the rule, and the rule itself has a clause of its own. | RFC5681-4.2-SHOULD-3 RFC5681-4.2-SHOULD-4 RFC5681-4.2-MUST-3 RFC5681-4.2-SHOULD-5 and 2 more |
| It is a rule for the text of another specification. | RFC3168-5.3-SHOULD-1 RFC3168-5.3-MUST-5 RFC6891-1-SHOULD-1 RFC6891-3-SHOULD-1 and 17 more |
| It is a rule for BGP, which is an application. | RFC5925-7.7-SHOULD-2 RFC5925-7.7-SHOULD-3 RFC5925-7.7-SHOULD-4 |
| It is a list of the changes, and each change has a clause of its own. | RFC7766-B-SHOULD-1 RFC7766-B-SHOULD-2 RFC7766-B-SHOULD-3 RFC7766-B-SHOULD-4 and 1 more |
| It quotes RFC 4361, and the register has that clause under RFC 4361. | RFC7844-3.5-MUST-1 |
| It says which rules an interface has, and each rule has a clause of its own. | RFC8200-2-MUST-1 RFC8200-2-MUST-2 |
| It says what RFC 2460 had. | RFC8200-4-MUST-2 |
| It says what an erratum proposed. | RFC8200-B-MUST-3 |
| It is a rule for the operator of a network or of a server. | RFC7050-3.1-SHOULD-2 RFC7050-3.1.1-MUST-1 RFC7050-3.1.1-MUST-2 RFC7050-3.1.1-MUST-3 and 45 more |
| It quotes RFC 1812, and the register has that clause under RFC 1812. | RFC7126-4.12.2-SHOULD-1 |
| It quotes RFC 1122, and the register has that clause under RFC 1122. | RFC7126-4.23.1-MUST-1 |
| It is the meaning of a key word. | RFC1542-1.1-MUST-1 RFC1542-1.1-SHOULD-1 RFC1542-1.1-SHOULD-2 RFC1542-1.1-SHOULD-3 |
| It asks for a repair of another implementation. | RFC1542-3.1.1-SHOULD-4 RFC1542-3.2-SHOULD-4 |
| It is a rule for the text of a PHB specification. | RFC2474-2-SHOULD-2 RFC2474-3-MUST-5 RFC2474-3-MUST-6 RFC2474-5-SHOULD-1 and 3 more |
| It is a rule for the assignment of codepoints. | RFC2474-2-SHOULD-1 RFC2474-5-MUST-2 RFC2474-5-SHOULD-4 RFC2474-6-SHOULD-1 and 6 more |
| It says what the document changed, and sec 3.4 has the rule. | RFC8981-5-MUST-1 RFC8981-5-SHOULD-1 |
| It is a rule for IANA. | RFC4607-9-MUST-1 |
| It is a rule for the numbers of the types and the classes. | RFC1035-3.6-MUST-1 |
| It is a rule for the design of a protocol above this library. | RFC8900-6.1-SHOULD-1 RFC8900-6.1-SHOULD-2 RFC8900-6.1-SHOULD-3 |
| It says which devices the document is for. | RFC5961-1.1-SHOULD-1 |
| It tells the levels of the other sections. | RFC5961-6-SHOULD-1 RFC5961-6-SHOULD-2 |
| It tells what the document changes in RFC 1122. | RFC6298-0-SHOULD-1 RFC6298-0-MUST-1 RFC6298-1-SHOULD-1 RFC6298-1-MUST-1 |
| It gives the reason for the word SHOULD of the sentence before it. | RFC7413-4.1.2-SHOULD-2 |
| The clause is for the writer of a media-specific MIB module. | RFC2863-3.1.2-MUST-1 RFC2863-4-MUST-1 RFC2863-4-MUST-2 RFC2863-4-MUST-3 and 5 more |
| The clause is for the writer of a later algorithm. | RFC5926-2.3-SHOULD-1 RFC5926-3-MUST-1 |
| The word is in the name of a set of algorithms, and the sentence has no requirement. | RFC5926-4-MUST-1 |
| The clause is about the routes of a site or of the Internet, which their operator configures. | RFC4291-2.6-MUST-2 RFC4291-2.6-MUST-3 RFC4291-2.7-MUST-2 |
| The clause is for the writer of a document that defines interface identifiers for a type of link. | RFC4291-A-MUST-1 RFC4291-A-MUST-2 |
| It tells the text of RFC 4861 that the document changes. | RFC9131-1-SHOULD-1 RFC9131-4.2-SHOULD-1 RFC9131-6.1.1-SHOULD-1 |
| It tells the rule of RFC 4861 sec 7.2.2. | RFC9131-2-MUST-1 |
| It tells what RFC 1122 has. | RFC5927-2.2-MUST-1 RFC5927-5.1-SHOULD-1 RFC5927-5.1-SHOULD-2 RFC5927-5.1-MUST-1 and 6 more |
| It tells what RFC 1812 has. | RFC5927-3-SHOULD-1 RFC5927-6.2-SHOULD-1 |
| It tells what RFC 6724 has. | RFC10076-3.2-MUST-1 |
| It tells what RFC 4191 sec 4 has. | RFC10076-3.3-SHOULD-2 |
| It is a line of the list of changes. | RFC10076-12-MUST-1 |
| The clause is for the writer of a later ICMP message. | RFC4884-3-SHOULD-1 |
| It tells the reasons and the machine code of a checksum, and has no rule of the protocol. | RFC1071-4.4-MUST-1 RFC1071-4.4-MUST-2 RFC1071-4.4-MUST-3 RFC1071-4.4-MUST-4 and 7 more |
| It tells what RFC 1122 and RFC 1812 have. | RFC6633-2-MUST-1 RFC6633-2-SHOULD-1 RFC6633-2-SHOULD-2 |
| It gives the reason of the sentence before it. | RFC6633-3-MUST-3 |
| It tells what a word of the document means. | RFC1213-3.1-MUST-1 RFC1213-3.14-MUST-1 |
| It tells what RFC 2131 has. | RFC6842-1-MUST-1 RFC6842-2-MUST-1 |
| The clause is for the writer of a protocol who registers a name or a port. | RFC6335-3-SHOULD-1 RFC6335-5-SHOULD-1 RFC6335-5.1-MUST-1 RFC6335-5.1-MUST-2 and 5 more |
| It tells what RFC 4861 has. | RFC5942-3-SHOULD-1 RFC5942-3-MUST-1 RFC5942-3-SHOULD-2 |
| It tells what RFC 2460 has. | RFC6935-1-MUST-1 |
| It names the clauses of RFC 6936, and each of them has its own line. | RFC6935-5-MUST-1 RFC6935-5-MUST-5 RFC6935-5-MUST-6 |
| It is a rule for a link layer. | RFC3828-1-MUST-1 RFC3828-4-MUST-1 RFC3828-4-MUST-2 RFC3828-4-MUST-3 and 1 more |
| It is about copies of the document, and the code of the library is its own. | RFC3692-7-MUST-1 RFC3596-A-MUST-1 RFC1321-5-MUST-1 RFC1321-5-MUST-2 and 3 more |
| It tells the use of the hash, and gives no rule for its value. | RFC1321-1-MUST-1 |
| It tells of an attack or of another protocol, and gives no rule to a TCP. | RFC4987-2.2-MUST-1 RFC4987-2.2-MUST-2 RFC4987-2.2-MUST-3 RFC4987-4-MUST-1 |
| It is a rule for a switch. | RFC3590-4-MUST-4 |
| It tells how an attack or an algorithm works, and gives no rule. | RFC815-3-MUST-1 RFC1337-5.2-MUST-1 RFC1858-3.2.2-MUST-1 RFC3128-2.2-MUST-1 |
| It tells what an earlier document has, and the clause of that document has its own row. | RFC1858-3-MUST-1 RFC1858-4.2-MUST-1 RFC6274-3.13.2.12-SHOULD-1 RFC6274-4.2.1-MUST-1 and 2 more |
| It is a rule for the provider, who gives the domain its prefix. | RFC5969-4-SHOULD-1 RFC5969-11-MUST-1 |
| It is a rule for the author of another marking scheme. | RFC6040-4-SHOULD-1 |
