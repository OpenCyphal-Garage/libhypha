//-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=
/// @file
/// The Hypha IP Test implementation.
//-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=

#include "hypha_ip/hypha_internal.h"
#include "hypha_ip/hypha_ip.h"
#include "stdarg.h"
#include "string.h"
#include "unity.h"

HyphaIpContext_t context;

char const *boolean(bool value) { return value ? "true" : "false"; }

#define ANNOUNCE printf("In %s @ file %s:%u\r\n", __func__, __FILE__, __LINE__)

/// We, the client, must define this
struct HyphaIpExternalContext {
    HyphaIpTimestamp_t timestamp;
};

HyphaIpStatus_e expected_status = HyphaIpStatusOk;
HyphaIpMetaData_t expected_metadata;
HyphaIpSpan_t expected_payload;
HyphaIpEthernetAddress_t expected_ethernet_source_address;
HyphaIpEthernetAddress_t expected_ethernet_destination_address;
uint16_t expected_reversed_ethertype;
bool expected_receive_udp;
bool actual_receive_udp;
bool expected_receive_icmp;
bool actual_receive_icmp;
HyphaIpEthernetFrame_t *expected_frame;
bool expect_arp_transmit = false;
HyphaIpArpOperation_e expected_arp_operation = HyphaIpArpOperationRequest;
HyphaIpIPv4Address_t expected_arp_sender_ip;
HyphaIpIPv4Address_t expected_arp_target_ip;
bool simulate_receive_failure = false;
bool relaxed_report = false;

void report(HyphaIpExternalContext_t mine, HyphaIpStatus_e status, const char *const func, const char *const file,
            unsigned int line) {
    TEST_ASSERT_NOT_NULL(mine);
    if (status != HyphaIpStatusOk) {
        printf("[TEST] %p Error %d in %s @ %s:%u\r\n", (void *)mine, (int)status, func, file, line);
    }
    if (relaxed_report == false) {
        TEST_ASSERT_EQUAL(expected_status, status);
    }
}

HyphaIpTimestamp_t get_timestamp(HyphaIpExternalContext_t mine) {
    TEST_ASSERT_NOT_NULL(mine);
    return ++mine->timestamp;
}

HyphaIpEthernetFrame_t *acquire(HyphaIpExternalContext_t mine) {
    TEST_ASSERT_NOT_NULL(mine);
    HyphaIpEthernetFrame_t *frame = nullptr;
    frame = (HyphaIpEthernetFrame_t *)malloc(sizeof(HyphaIpEthernetFrame_t));
    return frame;
}

HyphaIpStatus_e release(HyphaIpExternalContext_t mine, HyphaIpEthernetFrame_t *frame) {
    TEST_ASSERT_NOT_NULL(mine);
    TEST_ASSERT_NOT_NULL(frame);
    free(frame);
    return HyphaIpStatusOk;
}

uint8_t const test_frame[] = {
    0x01, 0x00, 0x5e, 0x00, 0x00, 0x9b,  // mac (6 bytes)
    0x80, 0x90, 0xa0, 0x12, 0x34, 0x56,  // mac (6 bytes)
#if (HYPHA_IP_USE_VLAN == 1)
    0x81, 0x00, 0x00, 0x01,  // vlan tag (4 bytes)
#endif
    0x08, 0x00,  // ethertype (2)

    0x45, 0x00, 0x00, 0x46, 0x00, 0x00, 0x00, 0x00, 0x80, 0x11, 0x9e, 0xf4,  // ipv4 header (20 bytes)
    172, 16, 0, 7,                                                           // source
    239, 0, 0, 155,                                                          // destination

    // udp header (8 bytes)
    0x04, 0x01, 0x24, 0xa6, 0x00, 0x32, 0xb0, 0xea,
    // cyphal header (24 bytes)
    0x01, 0x04, 0x2e, 0x00, 0xff, 0xff, 0x9b, 0x00, 0x98, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x80, 0x00, 0x00, 0xd0, 0xa1,
    // cyphal payload
    0x08, 0x90, 0x00, 0x00, 0x90, 0x6a, 0x01, 0x00, 0x38, 0xa9, 0x00, 0x00, 0x00, 0x11,  // end payload
    0x54, 0x0f, 0x30, 0x59                                                               // CRC32 (last 4)
};

size_t const HYPHA_IP_UDP_PAYLOAD_OFFSET =
    (sizeof(HyphaIpEthernetHeader_t) + sizeof(HyphaIpIPv4Header_t) + sizeof(HyphaIpUDPHeader_t));

void hyphaip_expected_test_values() {
    HyphaIpIPv4Address_t source = {172, 16, 0, 7};
    expected_metadata.source_address = source;
    HyphaIpIPv4Address_t destination = {239, 0, 0, 155};
    expected_metadata.destination_address = destination;
    expected_metadata.source_port = 1025;
    expected_metadata.destination_port = 9382;
    expected_payload.pointer = (void *)&test_frame[HYPHA_IP_UDP_PAYLOAD_OFFSET];
    expected_payload.count = (uint32_t)((sizeof(test_frame) - HYPHA_IP_UDP_PAYLOAD_OFFSET) & 0x0FFFFFFFU);
    expected_payload.type = HyphaIpSpanTypeUint8_t;
    expected_ethernet_destination_address = (HyphaIpEthernetAddress_t){{0x01, 0x00, 0x5e}, {0x00, 0x00, 0x9b}};
    expected_ethernet_source_address = (HyphaIpEthernetAddress_t){{0x80, 0x90, 0xa0}, {0x12, 0x34, 0x56}};
    expected_reversed_ethertype = 0x0008;
    expected_receive_udp = true;
    actual_receive_udp = false;
    expected_receive_icmp = false;
    actual_receive_icmp = false;
    expected_frame = (HyphaIpEthernetFrame_t *)&test_frame[0];
}

HyphaIpStatus_e receive(HyphaIpExternalContext_t mine, HyphaIpEthernetFrame_t *frame) {
    TEST_ASSERT_NOT_NULL(mine);
    TEST_ASSERT_NOT_NULL(frame);
    if (simulate_receive_failure == true) {
        printf("[TEST] Simulating no frame available\r\n");
        return HyphaIpStatusFailure;
    }
    // TODO make a bunch more frames and send them in
    memcpy(frame, test_frame, sizeof(test_frame));
    printf("[TEST] Receiving frame %p\r\n", (void *)frame);
    return HyphaIpStatusOk;
}

HyphaIpStatus_e transmit(HyphaIpExternalContext_t mine, HyphaIpEthernetFrame_t *frame) {
    TEST_ASSERT_NOT_NULL(mine);
    TEST_ASSERT_NOT_NULL(frame);
    printf("[TEST] Transmitting frame %p\r\n", (void *)frame);

    // Check if we're expecting an ARP packet
    if (expect_arp_transmit) {
        // Verify ethertype is ARP (0x0608 in reversed byte order)
        TEST_ASSERT_EQUAL(0x0608, frame->header.type);

        // Verify Ethernet header for ARP
        TEST_ASSERT_EQUAL_MEMORY(&expected_ethernet_destination_address, &frame->header.destination,
                                 sizeof(HyphaIpEthernetAddress_t));
        TEST_ASSERT_EQUAL_MEMORY(&expected_ethernet_source_address, &frame->header.source,
                                 sizeof(HyphaIpEthernetAddress_t));

        // Extract and verify ARP packet
        HyphaIpArpPacket_t arp_packet;
        HyphaIpCopyArpPacketFromFrame(&arp_packet, frame);

        // Verify basic ARP packet structure
        TEST_ASSERT_EQUAL(HyphaIpArpHardwareTypeEthernet, arp_packet.hardware_type);
        TEST_ASSERT_EQUAL(HyphaIpArpProtocolTypeIPv4, arp_packet.protocol_type);
        TEST_ASSERT_EQUAL(6, arp_packet.hardware_length);
        TEST_ASSERT_EQUAL(4, arp_packet.protocol_length);

        // Verify ARP operation type
        TEST_ASSERT_EQUAL(expected_arp_operation, arp_packet.operation);

        // Verify sender hardware address matches our interface MAC
        TEST_ASSERT_EQUAL_MEMORY(&expected_ethernet_source_address, &arp_packet.sender_hardware,
                                 sizeof(HyphaIpEthernetAddress_t));

        // Verify sender protocol address if set
        if (expected_arp_sender_ip.a != 0 || expected_arp_sender_ip.b != 0 || expected_arp_sender_ip.c != 0 ||
            expected_arp_sender_ip.d != 0) {
            TEST_ASSERT_EQUAL_MEMORY(&expected_arp_sender_ip, &arp_packet.sender_protocol,
                                     sizeof(HyphaIpIPv4Address_t));
        }

        // Verify target protocol address if set
        if (expected_arp_target_ip.a != 0 || expected_arp_target_ip.b != 0 || expected_arp_target_ip.c != 0 ||
            expected_arp_target_ip.d != 0) {
            TEST_ASSERT_EQUAL_MEMORY(&expected_arp_target_ip, &arp_packet.target_protocol,
                                     sizeof(HyphaIpIPv4Address_t));
        }

        printf("[TEST] ARP packet validated: operation=%d, sender=" PRIuIPv4Address ", target=" PRIuIPv4Address "\r\n",
               arp_packet.operation, arp_packet.sender_protocol.a, arp_packet.sender_protocol.b,
               arp_packet.sender_protocol.c, arp_packet.sender_protocol.d, arp_packet.target_protocol.a,
               arp_packet.target_protocol.b, arp_packet.target_protocol.c, arp_packet.target_protocol.d);
    } else {
        // Verify that the ETH header is right for non-ARP packets
        TEST_ASSERT_EQUAL_MEMORY(&expected_ethernet_destination_address, &frame->header.destination,
                                 sizeof(HyphaIpEthernetAddress_t));
        TEST_ASSERT_EQUAL_MEMORY(&expected_ethernet_source_address, &frame->header.source,
                                 sizeof(HyphaIpEthernetAddress_t));
        TEST_ASSERT_EQUAL(expected_reversed_ethertype, frame->header.type);  // reversed
        // TODO verify that the IP header is right
        // TODO verify that the UDP header is right, if it's got UDP, could be IGMP or ICMP
    }

    return HyphaIpStatusOk;
}

HyphaIpStatus_e receive_udp(HyphaIpExternalContext_t mine, HyphaIpMetaData_t *meta, HyphaIpSpan_t span) {
    TEST_ASSERT_NOT_NULL(mine);
    TEST_ASSERT_NOT_NULL(meta);
    TEST_ASSERT_NOT_NULL(span.pointer);
    TEST_ASSERT_NOT_EQUAL(0, span.count);  // this may be empty
    printf("[TEST] Receiving UDP @ %llu ms from " PRIuIPv4Address ":%" PRIu16 " to " PRIuIPv4Address ":%" PRIu16
           " Span " PRIuSpan "\r\n",
           meta->timestamp, meta->source_address.a, meta->source_address.b, meta->source_address.c,
           meta->source_address.d, meta->source_port, meta->destination_address.a, meta->destination_address.b,
           meta->destination_address.c, meta->destination_address.d, meta->destination_port, span.pointer, span.count,
           span.type);

    // verify that the metadata has the correct fields from the ethernet frame above
    uint32_t source_address = HyphaIpIPv4AddressToValue(meta->source_address);
    uint32_t expected_address = HyphaIpIPv4AddressToValue(expected_metadata.source_address);
    TEST_ASSERT_EQUAL(expected_address, source_address);
    TEST_ASSERT_EQUAL(expected_metadata.source_port, meta->source_port);
    uint32_t destination_address = HyphaIpIPv4AddressToValue(meta->destination_address);
    expected_address = HyphaIpIPv4AddressToValue(expected_metadata.destination_address);
    TEST_ASSERT_EQUAL(expected_address, destination_address);
    TEST_ASSERT_EQUAL(expected_metadata.destination_port, meta->destination_port);

    // verify that the bytes to the payload are the expected ones
    TEST_ASSERT_EQUAL(expected_payload.count, span.count);
    TEST_ASSERT_EQUAL(42, HyphaIpSpanSize(span));  // 42 is the size of the payload in the test frame
    TEST_ASSERT_EQUAL(expected_payload.type, span.type);
    // Print the payload for debugging
    printf("[TEST] Expected payload:\r\n");
    HyphaIpSpanPrint(context, expected_payload);
    printf("[TEST] Actual payload:\r\n");
    HyphaIpSpanPrint(context, span);
    // TEST_ASSERT_EQUAL_PTR(expected_payload.pointer, span.pointer); // This won't be true because the pointer is not
    // the same
    TEST_ASSERT_EQUAL_MEMORY(expected_payload.pointer, span.pointer, HyphaIpSpanSize(span));
    actual_receive_udp = true;
    return HyphaIpStatusOk;
}

#if defined(HYPHA_IP_USE_ICMP)
HyphaIpStatus_e receive_icmp(HyphaIpExternalContext_t mine, HyphaIpMetaData_t *meta, HyphaIpSpan_t span) {
    TEST_ASSERT_NOT_NULL(mine);
    TEST_ASSERT_NOT_NULL(meta);
    TEST_ASSERT_NOT_NULL(span.pointer);
    printf("[TEST] Receiving ICMP Echo Reply @ %llu ms from " PRIuIPv4Address " id=%" PRIu16 " seq=%" PRIu16
           " Span " PRIuSpan "\r\n",
           meta->timestamp, meta->source_address.a, meta->source_address.b, meta->source_address.c,
           meta->source_address.d, meta->source_port, meta->destination_port, span.pointer, span.count, span.type);
    actual_receive_icmp = true;
    return HyphaIpStatusOk;
}
#endif

int printer(HyphaIpExternalContext_t mine, char const *const format, ...) {
    TEST_ASSERT_NOT_NULL(mine);
    TEST_ASSERT_NOT_NULL(format);
    va_list args;
    va_start(args, format);
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wformat-nonliteral"
#endif
    int ret = vprintf(format, args);
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
    va_end(args);
    return ret;
}

HyphaIpExternalInterface_t externals = {
    .acquire = acquire,
    .release = release,
    .transmit = transmit,
    .receive = receive,
    .print = printer,
    .get_monotonic_timestamp = get_timestamp,
    .report = report,
    .receive_udp = receive_udp,
#if defined(HYPHA_IP_USE_ICMP)
    .receive_icmp = receive_icmp,
#endif
};

HyphaIpNetworkInterface_t interface = {
    .mac = {{0x80, 0x90, 0xA0}, {0x12, 0x34, 0x56}},
    .address = {172, 16, 0, 7},
    .netmask = {255, 255, 255, 0},
    .gateway = {172, 16, 0, 1},
};

bool use_good_setup = false;
bool bad_setup_passed = false;
bool use_prepopulated_arp = false;
bool use_prepare_multicast = false;
bool use_prepopulated_ip_filter = false;

struct HyphaIpExternalContext mine;

void hyphaip_setUp(void) {
    // Set up code for each test
    expected_status = HyphaIpStatusOk;
    expect_arp_transmit = false;
    expected_arp_operation = HyphaIpArpOperationRequest;
    expected_arp_sender_ip = (HyphaIpIPv4Address_t){0, 0, 0, 0};
    expected_arp_target_ip = (HyphaIpIPv4Address_t){0, 0, 0, 0};
    // Set default expectations for transmit (used during IGMP, etc.)
    expected_ethernet_source_address = interface.mac;
    expected_ethernet_destination_address = hypha_ip_ethernet_multicast;
    expected_reversed_ethertype = 0x0008;  // IPv4 in reversed byte order

    if (use_good_setup == true) {
        HyphaIpStatus_e status = HyphaIpInitialize(&context, &interface, &mine, &externals);
        TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
        TEST_ASSERT_NOT_NULL(context);

        if (use_prepopulated_arp) {
            HyphaIpAddressMatch_t matches[] = {
                {{{0x80, 0x90, 0xA0}, {0x12, 0x34, 0x57}}, {172, 16, 0, 11}},
            };
            status = HyphaIpPopulateArpTable(context, HYPHA_IP_DIMOF(matches), matches);
            TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
        }

        if (use_prepopulated_ip_filter) {
            HyphaIpIPv4Address_t addresses[] = {
                {172, 16, 0, 11},
                {172, 16, 0, 12},
                {172, 16, 0, 13},
            };
            status = HyphaIpPopulateIPv4Filter(context, HYPHA_IP_DIMOF(addresses), addresses);
            TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
        }

        if (use_prepare_multicast) {
            HyphaIpIPv4Address_t address = {239, 0, 0, 155};
            status = HyphaIpPrepareUdpReceive(context, address, 9382);
            TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
        }
    }
}

void hyphaip_tearDown(void) {
    HyphaIpStatus_e status;
    if (use_good_setup == true) {
        status = HyphaIpDeinitialize(&context);
        TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
    }
    if (bad_setup_passed == true) {
        use_good_setup = true;
    }
    // Reset flags for next test
    use_prepopulated_arp = false;
    use_prepare_multicast = false;
    use_prepopulated_ip_filter = false;
    simulate_receive_failure = false;
    relaxed_report = false;
}

void hyphaip_test_Constants(void) {
    // Test the constants defined in hypha_ip.h
    TEST_ASSERT_EQUAL(HYPHA_IP_MTU, HyphaIpGetCompiledMTU());
    TEST_ASSERT_EQUAL(HYPHA_IP_TTL, HyphaIpGetCompiledTTL());
    TEST_ASSERT_EQUAL(HYPHA_IP_VLAN_ID, HyphaIpGetCompiledVLANID());
    TEST_ASSERT_TRUE(HyphaIpGetCompiledIPv4Filtering());

    TEST_ASSERT_TRUE(HyphaIpIsSuccess(HyphaIpStatusOk));
    TEST_ASSERT_TRUE(HyphaIpIsFailure(HyphaIpStatusFailure));
    TEST_ASSERT_TRUE(HyphaIpIsFailure(HyphaIpStatusNotAvailable));
    TEST_ASSERT_EQUAL(-29, HyphaIpStatusNotAvailable);

    HyphaIpIPv4Address_t addr = HyphaIpValueToIPv4Address(0x7f000001);
    TEST_ASSERT_EQUAL_MEMORY_ARRAY(&hypha_ip_localhost, &addr, sizeof(HyphaIpIPv4Address_t), 1);
}

void hyphaip_test_Span(void) {
    // Test the HyphaIpSpan_t structure and its functions
    HyphaIpSpan_t empty = HYPHA_IP_DEFAULT_SPAN;
    TEST_ASSERT_EQUAL(0, empty.count);
    TEST_ASSERT_NULL(empty.pointer);
    TEST_ASSERT_EQUAL(HyphaIpSpanTypeUndefined, empty.type);

    // Basic Span
    uint8_t test_data[] = {0x01, 0x02, 0x03, 0x04};
    HyphaIpSpan_t span = {
        .pointer = test_data,
        .count = HYPHA_IP_DIMOF(test_data),
        .type = HyphaIpSpanTypeUint8_t,
    };
    TEST_ASSERT_EQUAL(HYPHA_IP_DIMOF(test_data), span.count);
    TEST_ASSERT_EQUAL(HyphaIpSpanTypeUint8_t, span.type);
    TEST_ASSERT_EQUAL_MEMORY(test_data, span.pointer, HYPHA_IP_DIMOF(test_data));

    // a Test frame
    HyphaIpEthernetFrame_t frame = {0};

    // Span for UDP Header
    HyphaIpSpan_t udp_header = HyphaIpSpanUdpHeader(&frame);
    TEST_ASSERT_NOT_NULL(udp_header.pointer);
    TEST_ASSERT_EQUAL(sizeof(HyphaIpUDPHeader_t) / sizeof(uint16_t), udp_header.count);
    TEST_ASSERT_EQUAL(HyphaIpSpanTypeUint16_t, udp_header.type);
    TEST_ASSERT_EQUAL(sizeof(HyphaIpUDPHeader_t), HyphaIpSpanSize(udp_header));

    // Span for UDP Datagram
    HyphaIpSpan_t udp_payload = HyphaIpSpanUdpPayload(&frame);
    TEST_ASSERT_NOT_NULL(udp_payload.pointer);
    TEST_ASSERT_EQUAL(HYPHA_IP_MAX_UDP_PAYLOAD_SIZE / sizeof(uint16_t), udp_payload.count);
    TEST_ASSERT_EQUAL(HyphaIpSpanTypeUint16_t, udp_payload.type);
    TEST_ASSERT_EQUAL(HYPHA_IP_MAX_UDP_PAYLOAD_SIZE, HyphaIpSpanSize(udp_payload));

    // Resize the Span
    uint32_t new_size = 8;  // Resize to 8 uint16_ts
    bool resized = HyphaIpSpanResize(&udp_payload, new_size);
    TEST_ASSERT_TRUE(resized);
    TEST_ASSERT_EQUAL(new_size, udp_payload.count);
    TEST_ASSERT_EQUAL(HyphaIpSpanTypeUint16_t, udp_payload.type);
    TEST_ASSERT_EQUAL(16, HyphaIpSpanSize(udp_payload));

    new_size = 16;  // Try to resize to a larger size
    resized = HyphaIpSpanResize(&udp_payload, new_size);
    TEST_ASSERT_FALSE(resized);               // Should fail since we can't resize to a larger size
    TEST_ASSERT_EQUAL(8, udp_payload.count);  // Should still be 8
    TEST_ASSERT_EQUAL(16, HyphaIpSpanSize(udp_payload));
}

void hyphaip_test_NormalChecksum(void) {
    HyphaIpSpan_t empty = HYPHA_IP_DEFAULT_SPAN;
    uint16_t normal_test[] = {0x0001, 0xf203, 0xf4f5, 0xf6f7};
    HyphaIpSpan_t normal_payload = {
        .pointer = normal_test,
        .count = HYPHA_IP_DIMOF(normal_test),
        .type = HyphaIpSpanTypeUint16_t,
    };
    TEST_ASSERT_EQUAL_HEX16(0xddf2, HyphaIpComputeChecksum(empty, normal_payload));
}

void hyphaip_test_FlippedChecksum(void) {
    HyphaIpSpan_t empty = HYPHA_IP_DEFAULT_SPAN;
    uint16_t flipped_test[] = {0x0100, 0x03f2, 0xf5f4, 0xf7f6};
    HyphaIpSpan_t flipped_payload = {
        .pointer = flipped_test,
        .count = HYPHA_IP_DIMOF(flipped_test),
        .type = HyphaIpSpanTypeUint16_t,
    };
    TEST_ASSERT_EQUAL_HEX16(0xf2dd, HyphaIpComputeChecksum(empty, flipped_payload));
}

void hyphaip_test_NormalChecksum2(void) {
    HyphaIpSpan_t empty = HYPHA_IP_DEFAULT_SPAN;
    uint16_t normal_test[] = {0x0001, 0xf203, 0xf4f5, 0xf6f7,
                              0x220d};  // last element is the ~ of the checksum from previous
    HyphaIpSpan_t normal_payload = {
        .pointer = normal_test,
        .count = HYPHA_IP_DIMOF(normal_test),
        .type = HyphaIpSpanTypeUint16_t,
    };
    TEST_ASSERT_EQUAL_HEX16(0xffff, HyphaIpComputeChecksum(empty, normal_payload));
}

void hyphaip_test_FlippedChecksum2(void) {
    HyphaIpSpan_t empty = HYPHA_IP_DEFAULT_SPAN;
    uint16_t flipped_test[] = {0x0100, 0x03f2, 0xf5f4, 0xf7f6,
                               0x0d22};  // last element is the ~ of the checksum from previous
    HyphaIpSpan_t flipped_payload = {
        .pointer = flipped_test,
        .count = HYPHA_IP_DIMOF(flipped_test),
        .type = HyphaIpSpanTypeUint16_t,
    };
    TEST_ASSERT_EQUAL_HEX16(0xffff, HyphaIpComputeChecksum(empty, flipped_payload));
}

void hyphaip_test_BadContext(void) {
    HyphaIpStatus_e status = HyphaIpInitialize(nullptr, &interface, &mine, &externals);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidContext, status);
}

void hyphaip_test_BadInterfacePointer(void) {
    HyphaIpStatus_e status = HyphaIpInitialize(&context, nullptr, &mine, &externals);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidArgument, status);
}

void hyphaip_test_BadInterfaceMac(void) {
    HyphaIpNetworkInterface_t bad_interface = {
        .mac = {{0x01, 0x00, 0x5e}, {0x78, 0x90, 0xAB}},  // can't use multicast address
        .address = {172, 16, 0, 42},
        .netmask = {255, 255, 255, 0},
        .gateway = {172, 16, 0, 1},
    };
    HyphaIpStatus_e status = HyphaIpInitialize(&context, &bad_interface, &mine, &externals);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidMacAddress, status);
}

void hyphaip_test_BadInterfaceGateway(void) {
    HyphaIpNetworkInterface_t bad_interface = {
        .mac = {{0x12, 0x34, 0x56}, {0x78, 0x90, 0xAB}},
        .address = {172, 16, 0, 42},
        .netmask = {255, 255, 255, 0},
        .gateway = {172, 17, 0, 1},  // not on the same network
    };
    HyphaIpStatus_e status = HyphaIpInitialize(&context, &bad_interface, &mine, &externals);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidNetwork, status);
}

void hyphaip_test_BadInterfaceAddress(void) {
    HyphaIpNetworkInterface_t bad_interface = {
        .mac = {{0x12, 0x34, 0x56}, {0x78, 0x90, 0xAB}},
        .address = {239, 0, 0, 155},  // can't use a Multicast as your network interface
        .netmask = {255, 255, 255, 0},
        .gateway = {239, 0, 0, 1},
    };
    HyphaIpStatus_e status = HyphaIpInitialize(&context, &bad_interface, &mine, &externals);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidIpAddress, status);
}

void hyphaip_test_BadInterfaceAddress2(void) {
    HyphaIpNetworkInterface_t bad_interface = {
        .mac = {{0x12, 0x34, 0x56}, {0x78, 0x90, 0xAB}},
        .address = {127, 7, 9, 2},  // can't use a Localhost as your network interface
        .netmask = {255, 255, 255, 0},
        .gateway = {239, 0, 0, 1},
    };
    HyphaIpStatus_e status = HyphaIpInitialize(&context, &bad_interface, &mine, &externals);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidIpAddress, status);
}

void hyphaip_test_BadExternalPointer(void) {
    HyphaIpStatus_e status = HyphaIpInitialize(&context, &interface, &mine, nullptr);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidArgument, status);
}

void hyphaip_test_BadExternalFunctions(void) {
    // Bad external structure
    HyphaIpExternalInterface_t bad_external = {.acquire = nullptr,
                                               .release = nullptr,
                                               .transmit = nullptr,
                                               .receive = nullptr,
                                               .print = nullptr,
                                               .get_monotonic_timestamp = nullptr,
                                               .report = nullptr,
                                               .receive_udp = nullptr};

    HyphaIpStatus_e status = HyphaIpInitialize(&context, &interface, &mine, &bad_external);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidArgument, status);
}

void hyphaip_test_BadDeinitialize(void) {
    HyphaIpStatus_e status = HyphaIpDeinitialize(nullptr);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidContext, status);

    bad_setup_passed = true;
}

void hyphaip_test_GoodLifeCycle() {
    TEST_ASSERT_TRUE(use_good_setup);
    // do nothing as the setup and teardown should do the work
    hyphaip_expected_test_values();  // set the expected values for the next tests
}

void hyphaip_test_Flip16(void) {
    TEST_ASSERT_TRUE(use_good_setup);
    HyphaIpFlipUnit_t flip_test[] = {{sizeof(uint16_t), 3}};
    uint16_t test[] = {0xDEAD, 0xC0DE, 0xFACE};
    uint16_t out[HYPHA_IP_DIMOF(test)] = {};
    // HyphaIpPrintArray(context, test);
    // HyphaIpPrintArray(context, out);
    TEST_ASSERT_EQUAL(6, HyphaIpFlipCopy(HYPHA_IP_DIMOF(flip_test), flip_test, out, test));
    // HyphaIpPrintArray(context, out);
    uint16_t expected[] = {0xADDE, 0xDEC0, 0xCEFA};
    TEST_ASSERT_EQUAL_MEMORY(expected, out, sizeof(expected));
}

void hyphaip_test_Flip32(void) {
    TEST_ASSERT_TRUE(use_good_setup);
    HyphaIpFlipUnit_t flip_test[] = {{sizeof(uint32_t), 3}};
    uint32_t test[] = {0xDEADFFCC, 0xB00CC0DE, 0xAAEEFACE};
    uint32_t out[HYPHA_IP_DIMOF(test)] = {};
    // HyphaIpPrintArray(context, test);
    // HyphaIpPrintArray(context, out);
    TEST_ASSERT_EQUAL(12, HyphaIpFlipCopy(HYPHA_IP_DIMOF(flip_test), flip_test, out, test));
    // HyphaIpPrintArray(context, out);
    uint32_t expected[] = {0xCCFFADDE, 0xDEC00CB0, 0xCEFAEEAA};
    TEST_ASSERT_EQUAL_MEMORY(expected, out, sizeof(expected));
}

void hyphaip_test_Flip64(void) {
    TEST_ASSERT_TRUE(use_good_setup);
    HyphaIpFlipUnit_t flip_test[] = {{sizeof(uint64_t), 3}};
    uint64_t test[] = {0xFACE'CCCC'DEAD'FFFF, 0xBABE'BBBB'FFFF'C0DE, 0xDEAD'9999'EEEE'FACE};
    uint64_t out[HYPHA_IP_DIMOF(test)] = {};
    // HyphaIpPrintArray(context, test);
    // HyphaIpPrintArray(context, out);
    TEST_ASSERT_EQUAL(24, HyphaIpFlipCopy(HYPHA_IP_DIMOF(flip_test), flip_test, out, test));
    // HyphaIpPrintArray(context, out);
    uint64_t expected[] = {0xFFFF'ADDE'CCCC'CEFA, 0xDEC0'FFFF'BBBB'BEBA, 0xCEFA'EEEE'9999'ADDE};
    // HyphaIpPrintArray(context, expected);
    TEST_ASSERT_EQUAL_MEMORY(expected, out, sizeof(expected));
}

void hyphaip_test_Contextless(void) {
    TEST_ASSERT_EQUAL(true, HyphaIpIsLocalhostIPv4Address(hypha_ip_localhost));
    TEST_ASSERT_EQUAL(true, HyphaIpIsMulticastEthernetAddress(hypha_ip_ethernet_multicast));
    TEST_ASSERT_EQUAL(true, HyphaIpIsMulticastIPv4Address(hypha_ip_mdns));
    HyphaIpIPv4Address_t hypha_ip_reserved = {240, 17, 99, 1};
    TEST_ASSERT_EQUAL(true, HyphaIpIsReservedIPv4Address(hypha_ip_reserved));
    TEST_ASSERT_EQUAL(0x7F000001U, HyphaIpIPv4AddressToValue(hypha_ip_localhost));
#if (HYPHA_IP_USE_VLAN == 1)
    TEST_ASSERT_EQUAL(18U, offsetof(HyphaIpEthernetFrame_t, payload));
#else
    TEST_ASSERT_EQUAL(14U, offsetof(HyphaIpEthernetFrame_t, payload));
#endif
    // Test a bunch of addresses for being private
    HyphaIpIPv4Address_t private_addresses[] = {
        {10, 0, 0, 1},      // Class A
        {172, 16, 0, 1},    // Class B
        {192, 168, 0, 1},   // Class C
        {192, 0, 2, 1},     // Documentation
        {198, 51, 100, 1},  // Documentation
        {203, 0, 113, 1},   // Documentation
        {169, 254, 0, 1},   // Link-local
    };
    for (size_t i = 0; i < HYPHA_IP_DIMOF(private_addresses); i++) {
        TEST_ASSERT_TRUE(HyphaIpIsPrivateIPv4Address(private_addresses[i]));
    }
    // Test a bunch of addresses for not being private
    HyphaIpIPv4Address_t non_private_addresses[] = {
        {8, 8, 8, 8},       // Public DNS
        {1, 1, 1, 1},       // Public IP
        {172, 15, 0, 1},    // Class B, not
        {192, 169, 0, 1},   // Class C, not
        {204, 0, 113, 2},   // Close but not it
        {198, 51, 102, 2},  // Close but not it
        hypha_ip_mdns       // mDNS
    };
    for (size_t i = 0; i < HYPHA_IP_DIMOF(non_private_addresses); i++) {
        TEST_ASSERT_FALSE(HyphaIpIsPrivateIPv4Address(non_private_addresses[i]));
    }
}

void hyphaip_test_ConvertMulticast(void) {
    HyphaIpIPv4Address_t ip = {239, 1, 0, 15};
    HyphaIpEthernetAddress_t mac = hypha_ip_ethernet_local;
    HyphaIpConvertMulticast(&mac, ip);
    HyphaIpEthernetAddress_t expected = {{0x01, 0x00, 0x5E}, {0x01, 0x00, 0x0F}};
    TEST_ASSERT_EQUAL_MEMORY(&mac, &expected, 6);
}

void hyphaip_test_CheckOffsets(void) {
    // we're going to check to make sure the assumptions about the offsets in the structures are correct
    HyphaIpEthernetFrame_t frame;
    size_t frame_length = sizeof(test_frame);
    memset(&frame, 0, sizeof(frame));
    memcpy(&frame, test_frame, frame_length);
    printf("[TEST] Frame length: %zu\r\n", frame_length);
    TEST_ASSERT_EQUAL_MEMORY(&frame, &test_frame[0], frame_length);
    // Offsets within the Ethernet frame, not the test_frame array
    TEST_ASSERT_EQUAL(0, HyphaIpOffsetOfIPHeader());
    TEST_ASSERT_EQUAL(20, HyphaIpOffsetOfUDPHeader());
    TEST_ASSERT_EQUAL(24, HyphaIpOffsetOfICMPDatagram());
    TEST_ASSERT_EQUAL(28, HyphaIpOffsetOfUDPPayload());
    size_t remaining = frame_length - HYPHA_IP_UDP_PAYLOAD_OFFSET;
    printf("[TEST] Remaining payload size: %zu\r\n", remaining);
    TEST_ASSERT_EQUAL_MEMORY(&frame.payload[HyphaIpOffsetOfUDPPayload()], &test_frame[HYPHA_IP_UDP_PAYLOAD_OFFSET],
                             remaining);
}

void hyphaip_test_PopulateArpTable(void) {
    TEST_ASSERT_TRUE(use_good_setup);
    HyphaIpStatus_e status;

    // Pre-populate the ARP table with a single entry
    // This is used to test the ARP resolution in the receive and transmit functions

    HyphaIpAddressMatch_t matches[] = {
        {{{0x80, 0x90, 0xA0}, {0x12, 0x34, 0x57}}, {172, 16, 0, 11}},
    };

    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidContext, HyphaIpPopulateArpTable(nullptr, 0, nullptr));
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidArgument, HyphaIpPopulateArpTable(context, 0, nullptr));
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidArgument, HyphaIpPopulateArpTable(context, HYPHA_IP_DIMOF(matches), nullptr));
    status = HyphaIpPopulateArpTable(context, HYPHA_IP_DIMOF(matches), matches);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);

    // Verify that the ARP table has been populated correctly
    HyphaIpIPv4Address_t ipv4 = HyphaIpFindIPv4Address(context, &matches[0].mac);
    HyphaIpEthernetAddress_t mac = HyphaIpFindEthernetAddress(context, &matches[0].ipv4);
    TEST_ASSERT_EQUAL_MEMORY(&mac, &matches[0].mac, sizeof(HyphaIpEthernetAddress_t));
    TEST_ASSERT_EQUAL_MEMORY(&ipv4, &matches[0].ipv4, sizeof(HyphaIpIPv4Address_t));

    use_prepopulated_arp = true;
}

void hyphaip_test_PopulateEthernetFilter(void) {
    TEST_ASSERT_TRUE(use_good_setup);
    HyphaIpEthernetAddress_t addresses[] = {
        {{0x80, 0x90, 0xA0}, {0x12, 0x34, 0x57}},
        {{0x80, 0x90, 0xA1}, {0x12, 0x34, 0x58}},
        {{0x80, 0x90, 0xA2}, {0x12, 0x34, 0x59}},
    };

    bool is_ethernet_filtering_enabled = HyphaIpGetCompiledEthernetFiltering();
    // before the filter has been enabled all addresses are permitted
    TEST_ASSERT_EQUAL(!is_ethernet_filtering_enabled, HyphaIpIsPermittedEthernetAddress(context, addresses[0]));
    TEST_ASSERT_EQUAL(!is_ethernet_filtering_enabled, HyphaIpIsPermittedEthernetAddress(context, addresses[1]));
    TEST_ASSERT_EQUAL(!is_ethernet_filtering_enabled, HyphaIpIsPermittedEthernetAddress(context, addresses[2]));

    TEST_ASSERT_EQUAL(HYPHA_IP_ALLOW_ANY_LOCALHOST == 1,
                      HyphaIpIsPermittedEthernetAddress(context, hypha_ip_ethernet_local));
    TEST_ASSERT_EQUAL(HYPHA_IP_ALLOW_ANY_BROADCAST == 1,
                      HyphaIpIsPermittedEthernetAddress(context, hypha_ip_ethernet_broadcast));
    TEST_ASSERT_EQUAL(HYPHA_IP_ALLOW_ANY_MULTICAST,
                      HyphaIpIsPermittedEthernetAddress(context, hypha_ip_ethernet_multicast));

    HyphaIpStatus_e status = HyphaIpPopulateEthernetFilter(nullptr, HYPHA_IP_DIMOF(addresses), addresses);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidContext, status);

    status = HyphaIpPopulateEthernetFilter(context, 0, addresses);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidArgument, status);

    status = HyphaIpPopulateEthernetFilter(context, HYPHA_IP_DIMOF(addresses), nullptr);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidArgument, status);

    status = HyphaIpPopulateEthernetFilter(context, HYPHA_IP_DIMOF(addresses), addresses);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);

    TEST_ASSERT_TRUE(HyphaIpIsPermittedEthernetAddress(context, addresses[0]));
    TEST_ASSERT_TRUE(HyphaIpIsPermittedEthernetAddress(context, addresses[1]));
    TEST_ASSERT_TRUE(HyphaIpIsPermittedEthernetAddress(context, addresses[2]));
    TEST_ASSERT_EQUAL(HYPHA_IP_ALLOW_ANY_LOCALHOST,
                      HyphaIpIsPermittedEthernetAddress(context, hypha_ip_ethernet_local));
    // broadcasts are a subtype of multicast to the logic internally will hit the multicast check first
    TEST_ASSERT_EQUAL(HYPHA_IP_ALLOW_ANY_BROADCAST,
                      HyphaIpIsPermittedEthernetAddress(context, hypha_ip_ethernet_broadcast));
    TEST_ASSERT_EQUAL(HYPHA_IP_ALLOW_ANY_MULTICAST,
                      HyphaIpIsPermittedEthernetAddress(context, hypha_ip_ethernet_multicast));
}

void hyphaip_test_PopulateIpFilter(void) {
    TEST_ASSERT_TRUE(use_good_setup);
    HyphaIpIPv4Address_t allowed_addresses[] = {
        {172, 16, 0, 11},
        {172, 16, 0, 12},
        {172, 16, 0, 13},
    };
    HyphaIpIPv4Address_t disallowed_addresses[] = {
        {172, 16, 0, 14},
        {172, 16, 0, 15},
        {172, 16, 0, 16},
    };
    TEST_ASSERT_FALSE(HyphaIpIsPermittedIPv4Address(nullptr, allowed_addresses[0]));  // should return false
    // are local host allowed?
    TEST_ASSERT_EQUAL(HYPHA_IP_ALLOW_ANY_LOCALHOST == 1, HyphaIpIsPermittedIPv4Address(context, hypha_ip_localhost));
    // are multicast addresses allowed?
    TEST_ASSERT_EQUAL(HYPHA_IP_ALLOW_ANY_MULTICAST == 1, HyphaIpIsPermittedIPv4Address(context, hypha_ip_mdns));
    // are broadcast addresses allowed?
    TEST_ASSERT_EQUAL(HYPHA_IP_ALLOW_ANY_BROADCAST == 1,
                      HyphaIpIsPermittedIPv4Address(context, hypha_ip_limited_broadcast));
    bool is_ipv4_filtering_enabled = HyphaIpGetCompiledIPv4Filtering();
    // are multicast addresses allowed
    // before the filter has been enabled all addresses are permitted when it's disabled but not when it's enabled
    TEST_ASSERT_EQUAL(!is_ipv4_filtering_enabled, HyphaIpIsPermittedIPv4Address(context, allowed_addresses[0]));
    TEST_ASSERT_EQUAL(!is_ipv4_filtering_enabled, HyphaIpIsPermittedIPv4Address(context, allowed_addresses[1]));
    TEST_ASSERT_EQUAL(!is_ipv4_filtering_enabled, HyphaIpIsPermittedIPv4Address(context, allowed_addresses[2]));
    TEST_ASSERT_EQUAL(!is_ipv4_filtering_enabled, HyphaIpIsPermittedIPv4Address(context, disallowed_addresses[0]));
    TEST_ASSERT_EQUAL(!is_ipv4_filtering_enabled, HyphaIpIsPermittedIPv4Address(context, disallowed_addresses[1]));
    TEST_ASSERT_EQUAL(!is_ipv4_filtering_enabled, HyphaIpIsPermittedIPv4Address(context, disallowed_addresses[2]));
    // add the allowed addresses to the filter
    HyphaIpStatus_e status = HyphaIpPopulateIPv4Filter(nullptr, HYPHA_IP_DIMOF(allowed_addresses), allowed_addresses);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidContext, status);
    status = HyphaIpPopulateIPv4Filter(context, 0, allowed_addresses);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidArgument, status);
    status = HyphaIpPopulateIPv4Filter(context, HYPHA_IP_DIMOF(allowed_addresses), nullptr);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidArgument, status);
    status = HyphaIpPopulateIPv4Filter(context, HYPHA_IP_DIMOF(allowed_addresses), allowed_addresses);
    // verify that the addresses are now permitted
    TEST_ASSERT_TRUE(HyphaIpIsPermittedIPv4Address(context, allowed_addresses[0]));
    TEST_ASSERT_TRUE(HyphaIpIsPermittedIPv4Address(context, allowed_addresses[1]));
    TEST_ASSERT_TRUE(HyphaIpIsPermittedIPv4Address(context, allowed_addresses[2]));
    // verify that the disallowed addresses are NOT permitted
    TEST_ASSERT_FALSE(HyphaIpIsPermittedIPv4Address(context, disallowed_addresses[0]));
    TEST_ASSERT_FALSE(HyphaIpIsPermittedIPv4Address(context, disallowed_addresses[1]));
    TEST_ASSERT_FALSE(HyphaIpIsPermittedIPv4Address(context, disallowed_addresses[2]));
}

void hyphaip_test_BadRunOnce(void) {
    HyphaIpStatus_e status = HyphaIpRunOnce(nullptr);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidContext, status);
}

void hyphaip_test_PrepareMulticast(void) {
    TEST_ASSERT_TRUE(use_good_setup);
    HyphaIpIPv4Address_t address = {239, 0, 0, 155};
    HyphaIpStatus_e status = HyphaIpPrepareUdpReceive(nullptr, address, 9382);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidContext, status);

    TEST_ASSERT_EQUAL(HyphaIpStatusNotSupported, HyphaIpPrepareUdpReceive(context, hypha_ip_localhost, 9382));

    // Set expected destination MAC for multicast address 239.0.0.155 (for IGMP membership report)
    expected_ethernet_destination_address = (HyphaIpEthernetAddress_t){{0x01, 0x00, 0x5e}, {0x00, 0x00, 0x9b}};
    status = HyphaIpPrepareUdpReceive(context, address, 9382);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);

    TEST_ASSERT_EQUAL(HyphaIpStatusNotSupported, HyphaIpPrepareUdpTransmit(context, hypha_ip_localhost, 9382));

    // Set expected destination MAC for multicast address 239.0.0.155
    expected_ethernet_destination_address = (HyphaIpEthernetAddress_t){{0x01, 0x00, 0x5e}, {0x00, 0x00, 0x9b}};
    status = HyphaIpPrepareUdpTransmit(context, address, 9382);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);

    use_prepare_multicast = true;
}

void hyphaip_test_PrepareIpFilter(void) {
    TEST_ASSERT_TRUE(use_good_setup);
    HyphaIpIPv4Address_t addresses[] = {
        {172, 16, 0, 11},
        {172, 16, 0, 12},
        {172, 16, 0, 13},
    };
    HyphaIpStatus_e status = HyphaIpPopulateIPv4Filter(nullptr, HYPHA_IP_DIMOF(addresses), addresses);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidContext, status);

    status = HyphaIpPopulateIPv4Filter(context, 0, addresses);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidArgument, status);

    status = HyphaIpPopulateIPv4Filter(context, HYPHA_IP_DIMOF(addresses), nullptr);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidArgument, status);

    status = HyphaIpPopulateIPv4Filter(context, HYPHA_IP_DIMOF(addresses), addresses);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);

    TEST_ASSERT_TRUE(HyphaIpIsPermittedIPv4Address(context, addresses[0]));
    TEST_ASSERT_TRUE(HyphaIpIsPermittedIPv4Address(context, addresses[1]));
    TEST_ASSERT_TRUE(HyphaIpIsPermittedIPv4Address(context, addresses[2]));

    TEST_ASSERT_EQUAL(HYPHA_IP_ALLOW_ANY_LOCALHOST == 1, HyphaIpIsPermittedIPv4Address(context, hypha_ip_localhost));
    TEST_ASSERT_EQUAL(HYPHA_IP_ALLOW_ANY_MULTICAST == 1, HyphaIpIsPermittedIPv4Address(context, hypha_ip_mdns));
    TEST_ASSERT_EQUAL(HYPHA_IP_ALLOW_ANY_BROADCAST == 1,
                      HyphaIpIsPermittedIPv4Address(context, hypha_ip_limited_broadcast));
    TEST_ASSERT_FALSE(HyphaIpIsPermittedIPv4Address(context, hypha_ip_default_route));

    use_prepopulated_ip_filter = true;
}

void hyphaip_test_ReceiveOneFrame(void) {
    TEST_ASSERT_TRUE(use_good_setup);
    HyphaIpStatus_e status = HyphaIpRunOnce(context);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
}

void hyphaip_test_RunOnceReceiveFailure(void) {
    TEST_ASSERT_TRUE(use_good_setup);
    // Simulate the link being down / no frame available so receive() returns failure.
    simulate_receive_failure = true;
    relaxed_report = true;

    uint64_t mac_rx_before = HyphaIpGetStatistics(context)->counter.mac.rx.count;
    uint64_t ipv4_rx_before = HyphaIpGetStatistics(context)->counter.ipv4.rx.count;
    uint64_t acquires_before = HyphaIpGetStatistics(context)->frames.acquires;
    uint64_t releases_before = HyphaIpGetStatistics(context)->frames.releases;

    HyphaIpStatus_e status = HyphaIpRunOnce(context);

    // The frame was still acquired and released, and the operation reported success.
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
    TEST_ASSERT_EQUAL(acquires_before + 1, HyphaIpGetStatistics(context)->frames.acquires);
    TEST_ASSERT_EQUAL(releases_before + 1, HyphaIpGetStatistics(context)->frames.releases);

    // No frame was parsed, so no MAC or IPv4 receive counters may advance.
    TEST_ASSERT_EQUAL(mac_rx_before, HyphaIpGetStatistics(context)->counter.mac.rx.count);
    TEST_ASSERT_EQUAL(ipv4_rx_before, HyphaIpGetStatistics(context)->counter.ipv4.rx.count);
}

void hyphaip_test_TransmitOneFrame(void) {
    TEST_ASSERT_TRUE(use_good_setup);
    // Set expected destination MAC for multicast address 239.0.0.155
    expected_ethernet_destination_address = (HyphaIpEthernetAddress_t){{0x01, 0x00, 0x5e}, {0x00, 0x00, 0x9b}};
    HyphaIpMetaData_t metadata = {.source_address = hypha_ip_localhost,  // ignored
                                  .source_port = 1025,
                                  .destination_address = {239, 0, 0, 155},
                                  .destination_port = 9382,
                                  .timestamp = 0};  // will be filled in by the transmit function
    HyphaIpSpan_t datagram = {.pointer = (void *)&test_frame[HYPHA_IP_UDP_PAYLOAD_OFFSET],
                              .count = (uint32_t)((sizeof(test_frame) - HYPHA_IP_UDP_PAYLOAD_OFFSET) & 0x0FFFFFFFU),
                              .type = HyphaIpSpanTypeUint8_t};
    HyphaIpStatus_e status = HyphaIpTransmitUdpDatagram(context, &metadata, datagram);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
    TEST_ASSERT_NOT_EQUAL(0U, metadata.timestamp);  // has to fill in the timestamp
    TEST_ASSERT_GREATER_THAN(0U, HyphaIpGetStatistics(context)->udp.accepted);
    TEST_ASSERT_GREATER_THAN(0U, HyphaIpGetStatistics(context)->ip.accepted);
    TEST_ASSERT_GREATER_THAN(0U, HyphaIpGetStatistics(context)->mac.accepted);
}

void hyphaip_test_TransmitReceiveLocalhost(void) {
    TEST_ASSERT_TRUE(use_good_setup);
    // For localhost, the destination MAC should be the interface's own MAC
    expected_ethernet_destination_address = interface.mac;
    expected_metadata.source_address = hypha_ip_localhost;  // ignored
    expected_metadata.source_port = 1025;
    expected_metadata.destination_address = hypha_ip_localhost;
    expected_metadata.destination_port = 9382;
    HyphaIpMetaData_t metadata = {.source_address = hypha_ip_localhost,  // ignored
                                  .source_port = 1025,
                                  .destination_address = hypha_ip_localhost,
                                  .destination_port = 9382,
                                  .timestamp = 0};  // will be filled in by the transmit function
    HyphaIpSpan_t empty = HYPHA_IP_DEFAULT_SPAN;
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidContext, HyphaIpTransmitUdpDatagram(nullptr, &metadata, empty));
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidArgument, HyphaIpTransmitUdpDatagram(context, nullptr, empty));
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidSpan, HyphaIpTransmitUdpDatagram(context, &metadata, empty));

    HyphaIpSpan_t datagram = {.pointer = (void *)&test_frame[HYPHA_IP_UDP_PAYLOAD_OFFSET],
                              .count = (uint32_t)((sizeof(test_frame) - HYPHA_IP_UDP_PAYLOAD_OFFSET) & 0x0FFFFFFFU),
                              .type = HyphaIpSpanTypeUint8_t};
    HyphaIpStatus_e status = HyphaIpTransmitUdpDatagram(context, &metadata, datagram);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
    TEST_ASSERT_NOT_EQUAL(0U, metadata.timestamp);  // has to fill in the timestamp
    TEST_ASSERT_GREATER_THAN(0U, HyphaIpGetStatistics(context)->udp.accepted);
    TEST_ASSERT_GREATER_THAN(0U, HyphaIpGetStatistics(context)->ip.accepted);
    TEST_ASSERT_EQUAL(0U, HyphaIpGetStatistics(context)->mac.accepted);  // localhost doesn't go through MAC layer
}

void hyphaip_test_ReceiveOneLargeFrame(void) {
    TEST_ASSERT_TRUE(use_good_setup);
    TEST_IGNORE_MESSAGE("We need to have a way to generate large frames for this test");
}

void hyphaip_test_TransmitOneLargeFrame(void) {
    TEST_ASSERT_TRUE(use_good_setup);
    TEST_IGNORE_MESSAGE("We need to have a way to generate large frames for this test");
}

// =============================================================================
// Minor Tests: Helper Functions & Edge Cases
// =============================================================================

void hyphaip_test_ValueToIPv4Address(void) {
    // Test conversion from uint32_t to IPv4 address
    HyphaIpIPv4Address_t addr = HyphaIpValueToIPv4Address(0x7F000001);
    TEST_ASSERT_EQUAL(127, addr.a);
    TEST_ASSERT_EQUAL(0, addr.b);
    TEST_ASSERT_EQUAL(0, addr.c);
    TEST_ASSERT_EQUAL(1, addr.d);

    // Test various addresses
    addr = HyphaIpValueToIPv4Address(0xC0A80001);  // 192.168.0.1
    TEST_ASSERT_EQUAL(192, addr.a);
    TEST_ASSERT_EQUAL(168, addr.b);
    TEST_ASSERT_EQUAL(0, addr.c);
    TEST_ASSERT_EQUAL(1, addr.d);

    addr = HyphaIpValueToIPv4Address(0xFFFFFFFF);  // 255.255.255.255
    TEST_ASSERT_EQUAL(255, addr.a);
    TEST_ASSERT_EQUAL(255, addr.b);
    TEST_ASSERT_EQUAL(255, addr.c);
    TEST_ASSERT_EQUAL(255, addr.d);

    addr = HyphaIpValueToIPv4Address(0x00000000);  // 0.0.0.0
    TEST_ASSERT_EQUAL(0, addr.a);
    TEST_ASSERT_EQUAL(0, addr.b);
    TEST_ASSERT_EQUAL(0, addr.c);
    TEST_ASSERT_EQUAL(0, addr.d);
}

void hyphaip_test_IPv4AddressToValueRoundTrip(void) {
    // Test round-trip conversion
    HyphaIpIPv4Address_t original = {172, 16, 0, 7};
    uint32_t value = HyphaIpIPv4AddressToValue(original);
    HyphaIpIPv4Address_t converted = HyphaIpValueToIPv4Address(value);
    TEST_ASSERT_EQUAL_MEMORY(&original, &converted, sizeof(HyphaIpIPv4Address_t));

    // Test edge cases
    HyphaIpIPv4Address_t edge_cases[] = {
        {0, 0, 0, 0}, {255, 255, 255, 255}, {127, 0, 0, 1}, {192, 168, 1, 1}, {10, 0, 0, 1}, {239, 0, 0, 155},
    };

    for (size_t i = 0; i < HYPHA_IP_DIMOF(edge_cases); i++) {
        value = HyphaIpIPv4AddressToValue(edge_cases[i]);
        converted = HyphaIpValueToIPv4Address(value);
        TEST_ASSERT_EQUAL_MEMORY(&edge_cases[i], &converted, sizeof(HyphaIpIPv4Address_t));
    }
}

void hyphaip_test_SpanEdgeCases(void) {
    // Test empty span
    HyphaIpSpan_t empty = HYPHA_IP_DEFAULT_SPAN;
    TEST_ASSERT_TRUE(HyphaIpSpanIsEmpty(empty));
    TEST_ASSERT_EQUAL(0, HyphaIpSpanSize(empty));

    // Test single element spans
    uint8_t single_byte = 0x42;
    HyphaIpSpan_t span_u8 = {.pointer = &single_byte, .count = 1, .type = HyphaIpSpanTypeUint8_t};
    TEST_ASSERT_FALSE(HyphaIpSpanIsEmpty(span_u8));
    TEST_ASSERT_EQUAL(1, HyphaIpSpanSize(span_u8));

    uint16_t single_word = 0x1234;
    HyphaIpSpan_t span_u16 = {.pointer = &single_word, .count = 1, .type = HyphaIpSpanTypeUint16_t};
    TEST_ASSERT_FALSE(HyphaIpSpanIsEmpty(span_u16));
    TEST_ASSERT_EQUAL(2, HyphaIpSpanSize(span_u16));

    uint32_t single_dword = 0x12345678;
    HyphaIpSpan_t span_u32 = {.pointer = &single_dword, .count = 1, .type = HyphaIpSpanTypeUint32_t};
    TEST_ASSERT_FALSE(HyphaIpSpanIsEmpty(span_u32));
    TEST_ASSERT_EQUAL(4, HyphaIpSpanSize(span_u32));

    // Test maximum size calculations
    uint8_t large_buffer[1500];
    HyphaIpSpan_t large_span = {.pointer = large_buffer, .count = 1500, .type = HyphaIpSpanTypeUint8_t};
    TEST_ASSERT_EQUAL(1500, HyphaIpSpanSize(large_span));

    // Test resize to zero
    HyphaIpSpan_t resizable = {.pointer = large_buffer, .count = 100, .type = HyphaIpSpanTypeUint8_t};
    bool result = HyphaIpSpanResize(&resizable, 0);
    TEST_ASSERT_TRUE(result);
    TEST_ASSERT_EQUAL(0, resizable.count);
    TEST_ASSERT_TRUE(HyphaIpSpanIsEmpty(resizable));
}

void hyphaip_test_ArpTableMissingEntries(void) {
    TEST_ASSERT_TRUE(use_good_setup);
    // Try to find addresses that don't exist in the ARP table
    HyphaIpEthernetAddress_t missing_mac = {{0x00, 0x00, 0x00}, {0x00, 0x00, 0x00}};
    HyphaIpIPv4Address_t result_ip = HyphaIpFindIPv4Address(context, &missing_mac);

    // Should return the default route (0.0.0.0) when not found
    TEST_ASSERT_EQUAL_MEMORY(&hypha_ip_default_route, &result_ip, sizeof(HyphaIpIPv4Address_t));

    // Try to find IP that doesn't exist
    HyphaIpIPv4Address_t missing_ip = {192, 168, 99, 99};
    HyphaIpEthernetAddress_t result_mac = HyphaIpFindEthernetAddress(context, &missing_ip);

    // Should return the local Ethernet address when not found
    TEST_ASSERT_EQUAL_MEMORY(&hypha_ip_ethernet_local, &result_mac, sizeof(HyphaIpEthernetAddress_t));
}

void hyphaip_test_ArpTableMultipleEntries(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Add multiple entries to the ARP table
    HyphaIpAddressMatch_t matches[] = {
        {{{0xAA, 0xBB, 0xCC}, {0x11, 0x22, 0x33}}, {192, 168, 1, 100}},
        {{{0xDD, 0xEE, 0xFF}, {0x44, 0x55, 0x66}}, {192, 168, 1, 101}},
        {{{0x11, 0x22, 0x33}, {0x44, 0x55, 0x66}}, {192, 168, 1, 102}},
        {{{0xAA, 0xAA, 0xAA}, {0xBB, 0xBB, 0xBB}}, {192, 168, 1, 103}},
    };

    HyphaIpStatus_e status = HyphaIpPopulateArpTable(context, HYPHA_IP_DIMOF(matches), matches);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);

    // Verify all entries can be found
    for (size_t i = 0; i < HYPHA_IP_DIMOF(matches); i++) {
        HyphaIpIPv4Address_t found_ip = HyphaIpFindIPv4Address(context, &matches[i].mac);
        TEST_ASSERT_EQUAL_MEMORY(&matches[i].ipv4, &found_ip, sizeof(HyphaIpIPv4Address_t));

        HyphaIpEthernetAddress_t found_mac = HyphaIpFindEthernetAddress(context, &matches[i].ipv4);
        TEST_ASSERT_EQUAL_MEMORY(&matches[i].mac, &found_mac, sizeof(HyphaIpEthernetAddress_t));
    }
}

void hyphaip_test_EthernetAddressChecks(void) {
    // Test unicast addresses
    HyphaIpEthernetAddress_t unicast = {{0x00, 0x11, 0x22}, {0x33, 0x44, 0x55}};
    TEST_ASSERT_TRUE(HyphaIpIsUnicastEthernetAddress(unicast));
    TEST_ASSERT_FALSE(HyphaIpIsMulticastEthernetAddress(unicast));

    // Test multicast addresses (LSB of first octet is 1)
    HyphaIpEthernetAddress_t multicast = {{0x01, 0x00, 0x5E}, {0x00, 0x00, 0x01}};
    TEST_ASSERT_TRUE(HyphaIpIsMulticastEthernetAddress(multicast));
    TEST_ASSERT_FALSE(HyphaIpIsUnicastEthernetAddress(multicast));

    // Test locally administered addresses (bit 1 of first octet is 1)
    HyphaIpEthernetAddress_t locally_admin = {{0x02, 0x00, 0x00}, {0x00, 0x00, 0x01}};
    TEST_ASSERT_TRUE(HyphaIpIsLocallyAdministeredEthernetAddress(locally_admin));

    HyphaIpEthernetAddress_t globally_admin = {{0x00, 0x11, 0x22}, {0x33, 0x44, 0x55}};
    TEST_ASSERT_FALSE(HyphaIpIsLocallyAdministeredEthernetAddress(globally_admin));

    // Test same address comparison
    HyphaIpEthernetAddress_t addr1 = {{0xAA, 0xBB, 0xCC}, {0xDD, 0xEE, 0xFF}};
    HyphaIpEthernetAddress_t addr2 = {{0xAA, 0xBB, 0xCC}, {0xDD, 0xEE, 0xFF}};
    HyphaIpEthernetAddress_t addr3 = {{0xAA, 0xBB, 0xCC}, {0xDD, 0xEE, 0xFE}};

    TEST_ASSERT_TRUE(HyphaIpIsSameEthernetAddress(addr1, addr2));
    TEST_ASSERT_FALSE(HyphaIpIsSameEthernetAddress(addr1, addr3));

    // Test broadcast
    TEST_ASSERT_TRUE(HyphaIpIsLocalBroadcastEthernetAddress(hypha_ip_ethernet_broadcast));
    TEST_ASSERT_FALSE(HyphaIpIsLocalBroadcastEthernetAddress(unicast));
}

void hyphaip_test_IPAddressChecks(void) {
    // Test same address comparison
    HyphaIpIPv4Address_t addr1 = {192, 168, 1, 1};
    HyphaIpIPv4Address_t addr2 = {192, 168, 1, 1};
    HyphaIpIPv4Address_t addr3 = {192, 168, 1, 2};

    TEST_ASSERT_TRUE(HyphaIpIsSameIPv4Address(addr1, addr2));
    TEST_ASSERT_FALSE(HyphaIpIsSameIPv4Address(addr1, addr3));

    // Test limited broadcast
    HyphaIpIPv4Address_t broadcast = {255, 255, 255, 255};
    TEST_ASSERT_TRUE(HyphaIpIsLimitedBroadcastIPv4Address(broadcast));
    TEST_ASSERT_FALSE(HyphaIpIsLimitedBroadcastIPv4Address(addr1));

    // Test routable addresses - this function should exist internally
    // Private addresses should not be routable on the public internet
    HyphaIpIPv4Address_t private_10 = {10, 0, 0, 1};
    HyphaIpIPv4Address_t private_172 = {172, 16, 0, 1};
    HyphaIpIPv4Address_t private_192 = {192, 168, 0, 1};

    TEST_ASSERT_TRUE(HyphaIpIsPrivateIPv4Address(private_10));
    TEST_ASSERT_TRUE(HyphaIpIsPrivateIPv4Address(private_172));
    TEST_ASSERT_TRUE(HyphaIpIsPrivateIPv4Address(private_192));

    // Public addresses should not be private
    HyphaIpIPv4Address_t public_addr = {8, 8, 8, 8};
    TEST_ASSERT_FALSE(HyphaIpIsPrivateIPv4Address(public_addr));
}

void hyphaip_test_NetworkCalculations(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Test if addresses are in our network
    HyphaIpIPv4Address_t in_network = {172, 16, 0, 100};
    TEST_ASSERT_TRUE(HyphaIpIsInOurNetwork(context, in_network));

    HyphaIpIPv4Address_t out_of_network = {172, 17, 0, 1};
    TEST_ASSERT_FALSE(HyphaIpIsInOurNetwork(context, out_of_network));

    // Test our own address
    TEST_ASSERT_TRUE(HyphaIpIsOurIPv4Address(context, interface.address));
    TEST_ASSERT_FALSE(HyphaIpIsOurIPv4Address(context, in_network));

    // Test our own MAC
    TEST_ASSERT_TRUE(HyphaIpIsOurEthernetAddress(context, interface.mac));
    HyphaIpEthernetAddress_t other_mac = {{0x00, 0x11, 0x22}, {0x33, 0x44, 0x55}};
    TEST_ASSERT_FALSE(HyphaIpIsOurEthernetAddress(context, other_mac));
}

void hyphaip_test_StatisticsValidation(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Get the statistics pointer
    HyphaIpStatistics_t const *stats = HyphaIpGetStatistics(context);
    TEST_ASSERT_NOT_NULL(stats);

    // Test with null context
    TEST_ASSERT_NULL(HyphaIpGetStatistics(nullptr));

    // Statistics structure should be accessible
    // We can't test exact values since counters are incremented throughout test execution
    // but we can verify the pointer is valid and structure is accessible

    // Verify we can access the statistics members (compile-time check)
    (void)stats->mac.accepted;
    (void)stats->ip.accepted;
    (void)stats->udp.accepted;
    (void)stats->frames.acquires;
    (void)stats->frames.releases;
}

void hyphaip_test_MulticastConversionEdgeCases(void) {
    // Test multicast conversion with various addresses
    HyphaIpIPv4Address_t multicast_base = {224, 0, 0, 0};  // 224.0.0.0
    HyphaIpEthernetAddress_t mac = hypha_ip_ethernet_local;
    bool result = HyphaIpConvertMulticast(&mac, multicast_base);
    TEST_ASSERT_TRUE(result);
    TEST_ASSERT_EQUAL(0x01, mac.oui[0]);
    TEST_ASSERT_EQUAL(0x00, mac.oui[1]);
    TEST_ASSERT_EQUAL(0x5E, mac.oui[2]);

    // Test upper range
    HyphaIpIPv4Address_t multicast_high = {239, 255, 255, 255};  // 239.255.255.255
    mac = hypha_ip_ethernet_local;
    result = HyphaIpConvertMulticast(&mac, multicast_high);
    TEST_ASSERT_TRUE(result);
    TEST_ASSERT_EQUAL(0x01, mac.oui[0]);
    TEST_ASSERT_EQUAL(0x00, mac.oui[1]);
    TEST_ASSERT_EQUAL(0x5E, mac.oui[2]);
    TEST_ASSERT_EQUAL(0x7F, mac.uid[0]);  // Lower 23 bits of IP
    TEST_ASSERT_EQUAL(0xFF, mac.uid[1]);
    TEST_ASSERT_EQUAL(0xFF, mac.uid[2]);

    // Test specific multicast groups
    HyphaIpIPv4Address_t all_hosts = {224, 0, 0, 1};  // All hosts
    mac = hypha_ip_ethernet_local;
    result = HyphaIpConvertMulticast(&mac, all_hosts);
    TEST_ASSERT_TRUE(result);
    HyphaIpEthernetAddress_t expected_all_hosts = {{0x01, 0x00, 0x5E}, {0x00, 0x00, 0x01}};
    TEST_ASSERT_EQUAL_MEMORY(&expected_all_hosts, &mac, sizeof(HyphaIpEthernetAddress_t));
}

// =============================================================================
// ARP Protocol Tests
// =============================================================================

void hyphaip_test_ArpAnnouncementBasic(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Test null context
    HyphaIpStatus_e status = HyphaIpArpAnnouncement(nullptr);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidContext, status);

    // Set up expectations for ARP announcement transmission
    expect_arp_transmit = true;
    expected_arp_operation = HyphaIpArpOperationRequest;
    expected_ethernet_source_address = interface.mac;
    expected_ethernet_destination_address = hypha_ip_ethernet_broadcast;
    expected_reversed_ethertype = 0x0608;  // ARP ethertype in reversed byte order
    expected_arp_sender_ip = interface.address;
    expected_arp_target_ip = interface.address;  // Gratuitous ARP

    // Test valid announcement
    status = HyphaIpArpAnnouncement(context);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);

    // Verify statistics were incremented
    HyphaIpStatistics_t const *stats = HyphaIpGetStatistics(context);
    TEST_ASSERT_GREATER_THAN(0, stats->arp.announces);

    // Reset expectations
    expect_arp_transmit = false;
}

void hyphaip_test_ArpPacketStructure(void) {
    // Test the ARP packet structure size and layout
    TEST_ASSERT_EQUAL(28, sizeof(HyphaIpArpPacket_t));

    // Create a test ARP packet
    HyphaIpArpPacket_t arp = {
        .hardware_type = HyphaIpArpHardwareTypeEthernet,
        .protocol_type = HyphaIpArpProtocolTypeIPv4,
        .hardware_length = 6,
        .protocol_length = 4,
        .operation = HyphaIpArpOperationRequest,
        .sender_hardware = {{0x00, 0x11, 0x22}, {0x33, 0x44, 0x55}},
        .sender_protocol = {192, 168, 1, 10},
        .target_hardware = {{0x00, 0x00, 0x00}, {0x00, 0x00, 0x00}},
        .target_protocol = {192, 168, 1, 1},
    };

    TEST_ASSERT_EQUAL(HyphaIpArpHardwareTypeEthernet, arp.hardware_type);
    TEST_ASSERT_EQUAL(HyphaIpArpProtocolTypeIPv4, arp.protocol_type);
    TEST_ASSERT_EQUAL(6, arp.hardware_length);
    TEST_ASSERT_EQUAL(4, arp.protocol_length);
    TEST_ASSERT_EQUAL(HyphaIpArpOperationRequest, arp.operation);
}

void hyphaip_test_ArpRequestPacket(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Create an ARP request packet
    HyphaIpArpPacket_t arp_request = {
        .hardware_type = HyphaIpArpHardwareTypeEthernet,
        .protocol_type = HyphaIpArpProtocolTypeIPv4,
        .hardware_length = sizeof(HyphaIpEthernetAddress_t),
        .protocol_length = sizeof(HyphaIpIPv4Address_t),
        .operation = HyphaIpArpOperationRequest,
        .sender_hardware = {{0xAA, 0xBB, 0xCC}, {0xDD, 0xEE, 0xFF}},
        .sender_protocol = {192, 168, 1, 100},
        .target_hardware = {{0x00, 0x00, 0x00}, {0x00, 0x00, 0x00}},  // Unknown
        .target_protocol = {192, 168, 1, 1},                          // Who has this?
    };

    // Verify the request structure
    TEST_ASSERT_EQUAL(HyphaIpArpOperationRequest, arp_request.operation);
    TEST_ASSERT_EQUAL(6, arp_request.hardware_length);
    TEST_ASSERT_EQUAL(4, arp_request.protocol_length);
}

void hyphaip_test_ArpReplyPacket(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Create an ARP reply packet
    HyphaIpArpPacket_t arp_reply = {
        .hardware_type = HyphaIpArpHardwareTypeEthernet,
        .protocol_type = HyphaIpArpProtocolTypeIPv4,
        .hardware_length = sizeof(HyphaIpEthernetAddress_t),
        .protocol_length = sizeof(HyphaIpIPv4Address_t),
        .operation = HyphaIpArpOperationReply,
        .sender_hardware = {{0x11, 0x22, 0x33}, {0x44, 0x55, 0x66}},
        .sender_protocol = {192, 168, 1, 1},
        .target_hardware = {{0xAA, 0xBB, 0xCC}, {0xDD, 0xEE, 0xFF}},
        .target_protocol = {192, 168, 1, 100},
    };

    // Verify the reply structure
    TEST_ASSERT_EQUAL(HyphaIpArpOperationReply, arp_reply.operation);
    TEST_ASSERT_EQUAL(6, arp_reply.hardware_length);
    TEST_ASSERT_EQUAL(4, arp_reply.protocol_length);
}

void hyphaip_test_ArpPacketCopyToFrame(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Create an ARP packet
    HyphaIpArpPacket_t arp_packet = {
        .hardware_type = HyphaIpArpHardwareTypeEthernet,
        .protocol_type = HyphaIpArpProtocolTypeIPv4,
        .hardware_length = 6,
        .protocol_length = 4,
        .operation = HyphaIpArpOperationRequest,
        .sender_hardware = {{0x01, 0x02, 0x03}, {0x04, 0x05, 0x06}},
        .sender_protocol = {10, 0, 0, 1},
        .target_hardware = {{0xFF, 0xFF, 0xFF}, {0xFF, 0xFF, 0xFF}},
        .target_protocol = {10, 0, 0, 2},
    };

    // Acquire a frame
    HyphaIpEthernetFrame_t *frame = context->external.acquire(context->theirs);
    TEST_ASSERT_NOT_NULL(frame);

    // Copy ARP packet to frame
    HyphaIpCopyArpPacketToFrame(frame, &arp_packet);

    // Copy back from frame to verify
    HyphaIpArpPacket_t arp_copy;
    HyphaIpCopyArpPacketFromFrame(&arp_copy, frame);

    // Verify all fields match
    TEST_ASSERT_EQUAL(arp_packet.hardware_type, arp_copy.hardware_type);
    TEST_ASSERT_EQUAL(arp_packet.protocol_type, arp_copy.protocol_type);
    TEST_ASSERT_EQUAL(arp_packet.hardware_length, arp_copy.hardware_length);
    TEST_ASSERT_EQUAL(arp_packet.protocol_length, arp_copy.protocol_length);
    TEST_ASSERT_EQUAL(arp_packet.operation, arp_copy.operation);
    TEST_ASSERT_EQUAL_MEMORY(&arp_packet.sender_hardware, &arp_copy.sender_hardware, sizeof(HyphaIpEthernetAddress_t));
    TEST_ASSERT_EQUAL_MEMORY(&arp_packet.sender_protocol, &arp_copy.sender_protocol, sizeof(HyphaIpIPv4Address_t));
    TEST_ASSERT_EQUAL_MEMORY(&arp_packet.target_hardware, &arp_copy.target_hardware, sizeof(HyphaIpEthernetAddress_t));
    TEST_ASSERT_EQUAL_MEMORY(&arp_packet.target_protocol, &arp_copy.target_protocol, sizeof(HyphaIpIPv4Address_t));

    // Release the frame
    HyphaIpStatus_e status = context->external.release(context->theirs, frame);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
}

void hyphaip_test_ArpGratuitous(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Gratuitous ARP is an ARP request where sender IP == target IP
    // Used to announce our presence and update other's caches
    HyphaIpArpPacket_t gratuitous_arp = {
        .hardware_type = HyphaIpArpHardwareTypeEthernet,
        .protocol_type = HyphaIpArpProtocolTypeIPv4,
        .hardware_length = 6,
        .protocol_length = 4,
        .operation = HyphaIpArpOperationRequest,
        .sender_hardware = context->interface.mac,
        .sender_protocol = context->interface.address,
        .target_hardware = hypha_ip_ethernet_broadcast,
        .target_protocol = context->interface.address,  // Same as sender
    };

    // Verify this is a gratuitous ARP
    TEST_ASSERT_TRUE(HyphaIpIsSameIPv4Address(gratuitous_arp.sender_protocol, gratuitous_arp.target_protocol));
    TEST_ASSERT_EQUAL(HyphaIpArpOperationRequest, gratuitous_arp.operation);
}

void hyphaip_test_ArpProbe(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // ARP Probe is used for IPv4 address conflict detection
    // Sender IP is 0.0.0.0, target IP is the address we want to claim
    HyphaIpIPv4Address_t zero_address = {0, 0, 0, 0};
    HyphaIpIPv4Address_t probe_address = {192, 168, 1, 50};

    HyphaIpArpPacket_t arp_probe = {
        .hardware_type = HyphaIpArpHardwareTypeEthernet,
        .protocol_type = HyphaIpArpProtocolTypeIPv4,
        .hardware_length = 6,
        .protocol_length = 4,
        .operation = HyphaIpArpOperationRequest,
        .sender_hardware = context->interface.mac,
        .sender_protocol = zero_address,  // All zeros for probe
        .target_hardware = {{0x00, 0x00, 0x00}, {0x00, 0x00, 0x00}},
        .target_protocol = probe_address,
    };

    // Verify this is an ARP probe
    TEST_ASSERT_TRUE(HyphaIpIsSameIPv4Address(zero_address, arp_probe.sender_protocol));
    TEST_ASSERT_FALSE(HyphaIpIsSameIPv4Address(zero_address, arp_probe.target_protocol));
    TEST_ASSERT_EQUAL(HyphaIpArpOperationRequest, arp_probe.operation);
}

void hyphaip_test_ArpCacheOperations(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Populate ARP table with known entries
    HyphaIpAddressMatch_t entries[] = {
        {{{0x11, 0x22, 0x33}, {0x44, 0x55, 0x66}}, {192, 168, 1, 10}},
        {{{0xAA, 0xBB, 0xCC}, {0xDD, 0xEE, 0xFF}}, {192, 168, 1, 20}},
        {{{0x00, 0x11, 0x22}, {0x33, 0x44, 0x55}}, {192, 168, 1, 30}},
    };

    HyphaIpStatus_e status = HyphaIpPopulateArpTable(context, HYPHA_IP_DIMOF(entries), entries);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);

    // Test forward lookup (IP -> MAC)
    for (size_t i = 0; i < HYPHA_IP_DIMOF(entries); i++) {
        HyphaIpEthernetAddress_t found_mac = HyphaIpFindEthernetAddress(context, &entries[i].ipv4);
        TEST_ASSERT_EQUAL_MEMORY(&entries[i].mac, &found_mac, sizeof(HyphaIpEthernetAddress_t));
    }

    // Test reverse lookup (MAC -> IP)
    for (size_t i = 0; i < HYPHA_IP_DIMOF(entries); i++) {
        HyphaIpIPv4Address_t found_ip = HyphaIpFindIPv4Address(context, &entries[i].mac);
        TEST_ASSERT_EQUAL_MEMORY(&entries[i].ipv4, &found_ip, sizeof(HyphaIpIPv4Address_t));
    }
}

void hyphaip_test_ArpInvalidPackets(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Test with null context
    HyphaIpEthernetFrame_t *frame = context->external.acquire(context->theirs);
    TEST_ASSERT_NOT_NULL(frame);

    HyphaIpStatus_e status = HyphaIpArpProcessPacket(nullptr, frame, 0);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidContext, status);

    // Test with null frame
    status = HyphaIpArpProcessPacket(context, nullptr, 0);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidArgument, status);

    // Zero the frame to produce an invalid ARP packet (hardware_type=0)
    memset(frame, 0, sizeof(HyphaIpEthernetFrame_t));
    status = HyphaIpArpProcessPacket(context, frame, 0);
    TEST_ASSERT_EQUAL(HyphaIpStatusNotSupported, status);

    // Verify statistics were incremented
    HyphaIpStatistics_t const *stats = HyphaIpGetStatistics(context);
    TEST_ASSERT_GREATER_THAN(0, stats->counter.arp.rx.count);

    status = context->external.release(context->theirs, frame);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
}

void hyphaip_test_ArpTableBoundary(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Test boundary conditions for ARP table population
    // Empty array
    HyphaIpStatus_e status = HyphaIpPopulateArpTable(context, 0, nullptr);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidArgument, status);

    // Single entry
    HyphaIpAddressMatch_t single[] = {
        {{{0xDE, 0xAD, 0xBE}, {0xEF, 0xCA, 0xFE}}, {172, 16, 1, 100}},
    };
    status = HyphaIpPopulateArpTable(context, 1, single);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);

    // Verify the single entry
    HyphaIpEthernetAddress_t found_mac = HyphaIpFindEthernetAddress(context, &single[0].ipv4);
    TEST_ASSERT_EQUAL_MEMORY(&single[0].mac, &found_mac, sizeof(HyphaIpEthernetAddress_t));
}

void hyphaip_test_ArpProcessRequestAndReply(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    HyphaIpEthernetAddress_t requester_mac = {{0xAA, 0xBB, 0xCC}, {0xDD, 0xEE, 0xFF}};
    HyphaIpIPv4Address_t requester_ip = {172, 16, 0, 1};

    HyphaIpEthernetFrame_t *frame = context->external.acquire(context->theirs);
    TEST_ASSERT_NOT_NULL(frame);

    expect_arp_transmit = true;
    expected_arp_operation = HyphaIpArpOperationReply;
    expected_ethernet_source_address = context->interface.mac;
    expected_ethernet_destination_address = requester_mac;
    expected_arp_sender_ip = context->interface.address;
    expected_arp_target_ip = requester_ip;

    HyphaIpEthernetHeader_t ethernet_header = {
        .destination = hypha_ip_ethernet_broadcast,
        .source = requester_mac,
#if (HYPHA_IP_USE_VLAN == 1)
        .tpid = HyphaIpEtherType_VLAN,
        .priority = 0,
        .drop_eligible = 0,
        .vlan = HYPHA_IP_VLAN_ID,
#endif
        .type = HyphaIpEtherType_ARP,
    };
    HyphaIpCopyEthernetHeaderToFrame(frame, &ethernet_header);

    HyphaIpArpPacket_t arp_request = {
        .hardware_type = HyphaIpArpHardwareTypeEthernet,
        .protocol_type = HyphaIpArpProtocolTypeIPv4,
        .hardware_length = sizeof(HyphaIpEthernetAddress_t),
        .protocol_length = sizeof(HyphaIpIPv4Address_t),
        .operation = HyphaIpArpOperationRequest,
        .sender_hardware = requester_mac,
        .sender_protocol = requester_ip,
        .target_hardware = {{0, 0, 0}, {0, 0, 0}},
        .target_protocol = context->interface.address,
    };
    HyphaIpCopyArpPacketToFrame(frame, &arp_request);

    HyphaIpStatus_e status = HyphaIpArpProcessPacket(context, frame, 5);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);

    expect_arp_transmit = false;

    HyphaIpStatistics_t const *stats = HyphaIpGetStatistics(context);
    TEST_ASSERT_GREATER_THAN(0, stats->arp.replies);

    HyphaIpEthernetAddress_t learned_mac = HyphaIpFindEthernetAddress(context, &requester_ip);
    TEST_ASSERT_EQUAL_MEMORY(&requester_mac, &learned_mac, sizeof(HyphaIpEthernetAddress_t));

    HyphaIpIPv4Address_t learned_ip = HyphaIpFindIPv4Address(context, &requester_mac);
    TEST_ASSERT_EQUAL_MEMORY(&requester_ip, &learned_ip, sizeof(HyphaIpIPv4Address_t));

    status = context->external.release(context->theirs, frame);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
}

//-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-
// ICMP Tests
//-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-

#if defined(HYPHA_IP_USE_ICMP) || defined(HYPHA_IP_USE_ICMPv6)

void hyphaip_test_IcmpEchoRequestBasic(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Set expected MAC for multicast address 224.0.0.1
    expected_ethernet_destination_address = (HyphaIpEthernetAddress_t){{0x01, 0x00, 0x5e}, {0x00, 0x00, 0x01}};

    HyphaIpIPv4Address_t destination = {224, 0, 0, 1};  // All-hosts multicast
    uint16_t identifier = 0x1234;
    uint16_t sequence = 1;
    size_t data_size = 32;

    HyphaIpStatus_e status = HyphaIpTransmitIcmpEchoRequest(context, destination, identifier, sequence, data_size);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);

    // Verify statistics
    TEST_ASSERT_GREATER_THAN(0, HyphaIpGetStatistics(context)->counter.icmp.tx.count);
    TEST_ASSERT_GREATER_THAN(0, HyphaIpGetStatistics(context)->counter.icmp.tx.bytes);
}

void hyphaip_test_IcmpEchoRequestInvalid(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    HyphaIpIPv4Address_t destination = {172, 16, 0, 11};

    // Invalid context
    HyphaIpStatus_e status = HyphaIpTransmitIcmpEchoRequest(nullptr, destination, 1, 1, 32);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidContext, status);
}

void hyphaip_test_IcmpEchoRequestLargeData(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Set expected MAC for multicast address 224.0.0.1
    expected_ethernet_destination_address = (HyphaIpEthernetAddress_t){{0x01, 0x00, 0x5e}, {0x00, 0x00, 0x01}};

    HyphaIpIPv4Address_t destination = {224, 0, 0, 1};  // All-hosts multicast
    uint16_t identifier = 0x5678;
    uint16_t sequence = 2;

    // Request with maximum data size (should be clamped to 56 bytes)
    size_t data_size = 100;  // Larger than max

    HyphaIpStatus_e status = HyphaIpTransmitIcmpEchoRequest(context, destination, identifier, sequence, data_size);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
}

void hyphaip_test_IcmpEchoRequestSequence(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Set expected MAC for multicast address 224.0.0.1
    expected_ethernet_destination_address = (HyphaIpEthernetAddress_t){{0x01, 0x00, 0x5e}, {0x00, 0x00, 0x01}};

    HyphaIpIPv4Address_t destination = {224, 0, 0, 1};  // All-hosts multicast
    uint16_t identifier = 0xABCD;

    // Send multiple pings with incrementing sequence numbers
    for (uint16_t seq = 0; seq < 5; seq++) {
        HyphaIpStatus_e status = HyphaIpTransmitIcmpEchoRequest(context, destination, identifier, seq, 32);
        TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
    }

    // Verify multiple transmissions
    TEST_ASSERT_EQUAL(5, HyphaIpGetStatistics(context)->counter.icmp.tx.count);
}

void hyphaip_test_IcmpPacketStructure(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Verify ICMP header structure size
    TEST_ASSERT_EQUAL(4, sizeof(HyphaIpICMPHeader_t));

    // Verify echo packet structure size
    TEST_ASSERT_EQUAL(60, sizeof(HyphaIpIcmpEchoPacket_t));

    // Verify ICMP type enum values
    TEST_ASSERT_EQUAL(0x00, HyphaIpIcmpTypeEchoReply);
    TEST_ASSERT_EQUAL(0x08, HyphaIpIcmpTypeEchoRequest);
    TEST_ASSERT_EQUAL(0x00, HyphaIpIcmpCodeNoCode);
}

void hyphaip_test_IcmpEchoReplyReceive(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Reset callback flags
    expected_receive_icmp = true;
    actual_receive_icmp = false;

    // Craft an ICMP echo reply packet
    HyphaIpEthernetFrame_t *frame = context->external.acquire(context->theirs);
    TEST_ASSERT_NOT_NULL(frame);

    // Build Ethernet header
    frame->header.destination = interface.mac;
    frame->header.source = (HyphaIpEthernetAddress_t){{0x80, 0x90, 0xA0}, {0x12, 0x34, 0x57}};
    frame->header.type = __builtin_bswap16(HyphaIpEtherType_IPv4);

    // Build IP header
    HyphaIpIPv4Header_t ip_header = {
        .version = 4,
        .IHL = 5,
        .DSCP = 0,
        .ECN = 0,
        .length = sizeof(HyphaIpIPv4Header_t) + sizeof(HyphaIpICMPHeader_t) + 4 + 32,  // IP + ICMP + id/seq + data
        .identification = 0,
        .zero = 0,
        .DF = 0,
        .MF = 0,
        .fragment_offset = 0,
        .TTL = 64,
        .protocol = HyphaIpProtocol_ICMP,
        .checksum = 0,
        .source = {172, 16, 0, 11},
        .destination = interface.address,
    };

    // Copy IP header to frame
    size_t ip_offset = HyphaIpOffsetOfIPHeader();
    HyphaIpCopyIPHeaderToFrame(frame, &ip_header);

    // Build ICMP echo reply
    uint8_t *icmp_ptr = &frame->payload[ip_offset + sizeof(HyphaIpIPv4Header_t)];
    icmp_ptr[0] = HyphaIpIcmpTypeEchoReply;  // type
    icmp_ptr[1] = HyphaIpIcmpCodeNoCode;     // code
    uint16_t *checksum_ptr = (uint16_t *)(icmp_ptr + 2);
    *checksum_ptr = 0;  // checksum (will compute)

    // Add echo packet fields
    uint16_t *id_ptr = (uint16_t *)(icmp_ptr + 4);
    uint16_t *seq_ptr = (uint16_t *)(icmp_ptr + 6);
    *id_ptr = __builtin_bswap16(0x1234);
    *seq_ptr = __builtin_bswap16(1);

    // Add data
    uint8_t *data_ptr = icmp_ptr + 8;
    for (int i = 0; i < 32; i++) {
        data_ptr[i] = (uint8_t)(i & 0xFF);
    }

    // Compute ICMP checksum
    size_t icmp_size = sizeof(HyphaIpICMPHeader_t) + 4 + 32;
    HyphaIpSpan_t icmp_span = {.pointer = icmp_ptr, .count = (uint32_t)(icmp_size & 0x0FFFFFFFU), .type = HyphaIpSpanTypeUint8_t};
    HyphaIpSpan_t empty = HYPHA_IP_DEFAULT_SPAN;
    *checksum_ptr = (uint16_t)(~HyphaIpComputeChecksum(icmp_span, empty));

    // Process the packet
    HyphaIpStatus_e status = HyphaIpIcmpReceivePacket(context, &ip_header, 100, frame);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);

    // Verify callback was invoked
    TEST_ASSERT_TRUE(actual_receive_icmp);

    // Verify statistics
    TEST_ASSERT_GREATER_THAN(0, HyphaIpGetStatistics(context)->counter.icmp.rx.count);

    status = context->external.release(context->theirs, frame);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
}

void hyphaip_test_IcmpEchoRequestReceiveAndReply(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Use localhost as source so auto-reply can work
    expected_ethernet_destination_address = interface.mac;  // localhost reply goes to our own MAC

    // Craft an ICMP echo request - system should auto-reply
    HyphaIpEthernetFrame_t *frame = context->external.acquire(context->theirs);
    TEST_ASSERT_NOT_NULL(frame);

    // Build IP header with localhost as source
    HyphaIpIPv4Header_t ip_header = {
        .version = 4,
        .IHL = 5,
        .DSCP = 0,
        .ECN = 0,
        .length = sizeof(HyphaIpIPv4Header_t) + sizeof(HyphaIpICMPHeader_t) + 4 + 32,
        .identification = 0,
        .zero = 0,
        .DF = 0,
        .MF = 0,
        .fragment_offset = 0,
        .TTL = 64,
        .protocol = HyphaIpProtocol_ICMP,
        .checksum = 0,
        .source = {127, 0, 0, 1},  // localhost
        .destination = interface.address,
    };

    // Copy IP header
    size_t ip_offset = HyphaIpOffsetOfIPHeader();
    HyphaIpCopyIPHeaderToFrame(frame, &ip_header);

    // Build ICMP echo request
    uint8_t *icmp_ptr = &frame->payload[ip_offset + sizeof(HyphaIpIPv4Header_t)];
    icmp_ptr[0] = HyphaIpIcmpTypeEchoRequest;  // type
    icmp_ptr[1] = HyphaIpIcmpCodeNoCode;       // code
    uint16_t *checksum_ptr = (uint16_t *)(icmp_ptr + 2);
    *checksum_ptr = 0;

    // Echo packet fields
    uint16_t *id_ptr = (uint16_t *)(icmp_ptr + 4);
    uint16_t *seq_ptr = (uint16_t *)(icmp_ptr + 6);
    *id_ptr = __builtin_bswap16(0x9999);
    *seq_ptr = __builtin_bswap16(42);

    // Data
    uint8_t *data_ptr = icmp_ptr + 8;
    for (int i = 0; i < 32; i++) {
        data_ptr[i] = (uint8_t)((i * 2) & 0xFF);
    }

    // Compute checksum
    size_t icmp_size = sizeof(HyphaIpICMPHeader_t) + 4 + 32;
    HyphaIpSpan_t icmp_span = {.pointer = icmp_ptr, .count = (uint32_t)(icmp_size & 0x0FFFFFFFU), .type = HyphaIpSpanTypeUint8_t};
    HyphaIpSpan_t empty = HYPHA_IP_DEFAULT_SPAN;
    *checksum_ptr = (uint16_t)(~HyphaIpComputeChecksum(icmp_span, empty));

    // Process the request - should generate a reply
    uint64_t tx_count_before = HyphaIpGetStatistics(context)->counter.icmp.tx.count;
    HyphaIpStatus_e status = HyphaIpIcmpReceivePacket(context, &ip_header, 200, frame);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);

    // Verify that a reply was transmitted
    TEST_ASSERT_EQUAL(tx_count_before + 1, HyphaIpGetStatistics(context)->counter.icmp.tx.count);

    // Verify RX statistics
    TEST_ASSERT_GREATER_THAN(0, HyphaIpGetStatistics(context)->counter.icmp.rx.count);

    status = context->external.release(context->theirs, frame);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
}

void hyphaip_test_IcmpInvalidChecksum(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    // Craft ICMP packet with invalid checksum
    HyphaIpEthernetFrame_t *frame = context->external.acquire(context->theirs);
    TEST_ASSERT_NOT_NULL(frame);

    HyphaIpIPv4Header_t ip_header = {
        .version = 4,
        .IHL = 5,
        .DSCP = 0,
        .ECN = 0,
        .length = sizeof(HyphaIpIPv4Header_t) + sizeof(HyphaIpICMPHeader_t) + 4 + 32,
        .identification = 0,
        .zero = 0,
        .DF = 0,
        .MF = 0,
        .fragment_offset = 0,
        .TTL = 64,
        .protocol = HyphaIpProtocol_ICMP,
        .checksum = 0,
        .source = {172, 16, 0, 11},
        .destination = interface.address,
    };

    size_t ip_offset = HyphaIpOffsetOfIPHeader();
    HyphaIpCopyIPHeaderToFrame(frame, &ip_header);

    // Build ICMP with bad checksum
    uint8_t *icmp_ptr = &frame->payload[ip_offset + sizeof(HyphaIpIPv4Header_t)];
    icmp_ptr[0] = HyphaIpIcmpTypeEchoRequest;
    icmp_ptr[1] = HyphaIpIcmpCodeNoCode;
    uint16_t *checksum_ptr = (uint16_t *)(icmp_ptr + 2);
    *checksum_ptr = 0xDEAD;  // Invalid checksum

    uint16_t *id_ptr = (uint16_t *)(icmp_ptr + 4);
    uint16_t *seq_ptr = (uint16_t *)(icmp_ptr + 6);
    *id_ptr = __builtin_bswap16(1);
    *seq_ptr = __builtin_bswap16(1);

    uint8_t *data_ptr = icmp_ptr + 8;
    for (int i = 0; i < 32; i++) {
        data_ptr[i] = 0xAA;
    }

    // Process should fail due to checksum
    HyphaIpStatus_e status = HyphaIpIcmpReceivePacket(context, &ip_header, 300, frame);
    TEST_ASSERT_EQUAL(HyphaIpStatusIPv4ChecksumRejected, status);

    status = context->external.release(context->theirs, frame);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
}

void hyphaip_test_IcmpInvalidContext(void) {
    TEST_ASSERT_TRUE(use_good_setup);

    HyphaIpIPv4Header_t ip_header = {.protocol = HyphaIpProtocol_ICMP};
    HyphaIpEthernetFrame_t *frame = context->external.acquire(context->theirs);
    TEST_ASSERT_NOT_NULL(frame);

    // Test with null context
    HyphaIpStatus_e status = HyphaIpIcmpReceivePacket(nullptr, &ip_header, 0, frame);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidContext, status);

    // Test with null IP header
    status = HyphaIpIcmpReceivePacket(context, nullptr, 0, frame);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidContext, status);

    // Test with null frame
    status = HyphaIpIcmpReceivePacket(context, &ip_header, 0, nullptr);
    TEST_ASSERT_EQUAL(HyphaIpStatusInvalidContext, status);

    status = context->external.release(context->theirs, frame);
    TEST_ASSERT_EQUAL(HyphaIpStatusOk, status);
}

#endif  // HYPHA_IP_USE_ICMP
