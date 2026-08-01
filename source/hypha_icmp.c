//-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=
/// @file
/// The Hypha IP ICMP implementation.
//-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=

#include "hypha_ip/hypha_internal.h"

#if defined(HYPHA_IP_USE_ICMP) || defined(HYPHA_IP_USE_ICMPv6)

HyphaIpStatus_e HyphaIpTransmitIcmpEchoRequest(HyphaIpContext_t context, HyphaIpIPv4Address_t destination,
                                               uint16_t identifier, uint16_t sequence, size_t data_size) {
    if (context == nullptr) {
        return HyphaIpStatusInvalidContext;
    }

    // Limit data size to fit in echo packet structure
    if (data_size > sizeof(((HyphaIpIcmpEchoPacket_t *)0)->data)) {
        data_size = sizeof(((HyphaIpIcmpEchoPacket_t *)0)->data);
    }

    // Acquire a frame for transmission
    HyphaIpEthernetFrame_t *frame = context->external.acquire(context->theirs);
    if (frame == nullptr) {
        context->statistics.frames.failures++;
        return HyphaIpStatusOutOfMemory;
    }
    context->statistics.frames.acquires++;

    // Build the ICMP echo packet
    HyphaIpIcmpEchoPacket_t echo_packet = {
        .identifier = identifier,
        .sequence = sequence,
    };

    // Fill data with a pattern (can be customized)
    for (size_t i = 0; i < data_size; i++) {
        echo_packet.data[i] = (uint8_t)(i & 0xFF);
    }

    // Calculate total ICMP packet size (header + echo packet)
    size_t icmp_packet_size = sizeof(HyphaIpICMPHeader_t) + sizeof(uint16_t) * 2 + data_size;

    // Get pointer to ICMP header in frame
    size_t ip_header_offset = HyphaIpOffsetOfIPHeader();
    uint8_t *icmp_header_ptr = &frame->payload[ip_header_offset + sizeof(HyphaIpIPv4Header_t)];

    // Build ICMP header
    HyphaIpICMPHeader_t icmp_header = {
        .type = HyphaIpIcmpTypeEchoRequest,
        .code = HyphaIpIcmpCodeNoCode,
        .checksum = 0,  // Will be computed below
    };

    // Copy header to frame (no byte swapping needed for single bytes)
    memcpy(icmp_header_ptr, &icmp_header, sizeof(HyphaIpICMPHeader_t));

    // Copy echo packet fields with proper byte swapping using FlipCopy
    HyphaIpCopyIcmpEchoFieldsToFrame(frame, echo_packet.identifier, echo_packet.sequence);

    // Copy data payload
    uint8_t *data_ptr = icmp_header_ptr + sizeof(HyphaIpICMPHeader_t) + sizeof(uint16_t) * 2;
    memcpy(data_ptr, echo_packet.data, data_size);

    // Compute ICMP checksum over the entire ICMP packet
    HyphaIpSpan_t icmp_span = {
        .pointer = icmp_header_ptr, .count = (uint32_t)(icmp_packet_size & 0x0FFFFFFFU), .type = HyphaIpSpanTypeUint8_t};
    HyphaIpSpan_t empty_span = HYPHA_IP_DEFAULT_SPAN;
    uint16_t checksum = (uint16_t)(~HyphaIpComputeChecksum(icmp_span, empty_span));

    // Write checksum back to frame (network byte order)
    uint16_t *checksum_ptr = (uint16_t *)(icmp_header_ptr + offsetof(HyphaIpICMPHeader_t, checksum));
    *checksum_ptr = checksum;

    // Prepare metadata for IP transmission
    HyphaIpMetaData_t metadata = {
        .source_address = context->interface.address,
        .destination_address = destination,
        .timestamp = 0,  // Will be filled by IP layer
    };

    // Transmit via IP layer
    HyphaIpSpan_t icmp_packet_span = {
        .pointer = icmp_header_ptr, .count = (uint32_t)(icmp_packet_size & 0x0FFFFFFFU), .type = HyphaIpSpanTypeUint8_t};

    HyphaIpStatus_e status =
        HyphaIpIPv4TransmitPacket(context, frame, &metadata, HyphaIpProtocol_ICMP, icmp_packet_span);

    if (HyphaIpIsSuccess(status)) {
        context->statistics.counter.icmp.tx.count++;
        context->statistics.counter.icmp.tx.bytes += icmp_packet_size;
    }

    return status;
}

HyphaIpStatus_e HyphaIpIcmpReceivePacket(HyphaIpContext_t context, HyphaIpIPv4Header_t *ip_header,
                                         HyphaIpTimestamp_t timestamp, HyphaIpEthernetFrame_t *frame) {
    if (context == nullptr || ip_header == nullptr || frame == nullptr) {
        return HyphaIpStatusInvalidContext;
    }

    // Get ICMP header from frame
    size_t ip_header_offset = HyphaIpOffsetOfIPHeader();
    uint8_t *icmp_header_ptr = &frame->payload[ip_header_offset + sizeof(HyphaIpIPv4Header_t)];

    // Parse ICMP header using FlipCopy to handle byte swapping
    HyphaIpICMPHeader_t icmp_header;
    HyphaIpCopyIcmpHeaderFromFrame(&icmp_header, frame);

    // Verify checksum
    size_t icmp_packet_size = ip_header->length - sizeof(HyphaIpIPv4Header_t);
    HyphaIpSpan_t icmp_span = {
        .pointer = icmp_header_ptr, .count = (uint32_t)(icmp_packet_size & 0x0FFFFFFFU), .type = HyphaIpSpanTypeUint8_t};
    HyphaIpSpan_t empty_span = HYPHA_IP_DEFAULT_SPAN;
    uint16_t computed_checksum = HyphaIpComputeChecksum(icmp_span, empty_span);

    if (computed_checksum != HyphaIpChecksumValid) {
        HYPHA_IP_PRINT(context, HyphaIpPrintLevelError, HyphaIpPrintLayerICMP, "ICMP: Invalid checksum 0x%04X\r\n",
                       computed_checksum);
        return HyphaIpStatusIPv4ChecksumRejected;
    }

    context->statistics.counter.icmp.rx.count++;
    context->statistics.counter.icmp.rx.bytes += icmp_packet_size;

    // Handle different ICMP types
    if (icmp_header.type == HyphaIpIcmpTypeEchoRequest) {
        // Echo request - send reply
        HYPHA_IP_PRINT(context, HyphaIpPrintLevelInfo, HyphaIpPrintLayerICMP,
                       "ICMP: Echo Request from " PRIuIPv4Address "\r\n", ip_header->source.a, ip_header->source.b,
                       ip_header->source.c, ip_header->source.d);

        // Parse echo packet using FlipCopy
        uint16_t identifier, sequence;
        HyphaIpCopyIcmpEchoFieldsFromFrame(&identifier, &sequence, frame);

        // Get data size
        size_t echo_data_size = icmp_packet_size - sizeof(HyphaIpICMPHeader_t) - sizeof(uint16_t) * 2;

        // Acquire new frame for reply
        HyphaIpEthernetFrame_t *reply_frame = context->external.acquire(context->theirs);
        if (reply_frame == nullptr) {
            context->statistics.frames.failures++;
            return HyphaIpStatusOutOfMemory;
        }
        context->statistics.frames.acquires++;

        // Build reply ICMP header
        uint8_t *reply_icmp_ptr = &reply_frame->payload[ip_header_offset + sizeof(HyphaIpIPv4Header_t)];
        HyphaIpICMPHeader_t reply_header = {
            .type = HyphaIpIcmpTypeEchoReply,
            .code = HyphaIpIcmpCodeNoCode,
            .checksum = 0,
        };

        // Copy header
        memcpy(reply_icmp_ptr, &reply_header, sizeof(HyphaIpICMPHeader_t));

        // Copy echo packet fields using FlipCopy
        HyphaIpCopyIcmpEchoFieldsToFrame(reply_frame, identifier, sequence);

        // Copy data from request
        uint8_t *request_data_ptr = icmp_header_ptr + sizeof(HyphaIpICMPHeader_t) + sizeof(uint16_t) * 2;
        uint8_t *reply_data_ptr = reply_icmp_ptr + sizeof(HyphaIpICMPHeader_t) + sizeof(uint16_t) * 2;
        memcpy(reply_data_ptr, request_data_ptr, echo_data_size);

        // Compute checksum for reply
        HyphaIpSpan_t reply_icmp_span = {
            .pointer = reply_icmp_ptr, .count = (uint32_t)(icmp_packet_size & 0x0FFFFFFFU), .type = HyphaIpSpanTypeUint8_t};
        uint16_t reply_checksum = (uint16_t)(~HyphaIpComputeChecksum(reply_icmp_span, empty_span));
        uint16_t *reply_checksum_ptr = (uint16_t *)(reply_icmp_ptr + offsetof(HyphaIpICMPHeader_t, checksum));
        *reply_checksum_ptr = reply_checksum;

        // Prepare metadata for reply
        HyphaIpMetaData_t reply_metadata = {
            .source_address = context->interface.address,
            .destination_address = ip_header->source,
            .timestamp = timestamp,
        };

        // Transmit reply via IP layer
        HyphaIpSpan_t reply_span = {
            .pointer = reply_icmp_ptr, .count = (uint32_t)(icmp_packet_size & 0x0FFFFFFFU), .type = HyphaIpSpanTypeUint8_t};

        HyphaIpStatus_e status =
            HyphaIpIPv4TransmitPacket(context, reply_frame, &reply_metadata, HyphaIpProtocol_ICMP, reply_span);

        if (HyphaIpIsSuccess(status)) {
            context->statistics.counter.icmp.tx.count++;
            context->statistics.counter.icmp.tx.bytes += icmp_packet_size;
        }

        return status;

    } else if (icmp_header.type == HyphaIpIcmpTypeEchoReply) {
        // Echo reply received - parse and deliver to callback
        uint16_t identifier, sequence;
        HyphaIpCopyIcmpEchoFieldsFromFrame(&identifier, &sequence, frame);

        HYPHA_IP_PRINT(context, HyphaIpPrintLevelInfo, HyphaIpPrintLayerICMP,
                       "ICMP: Echo Reply from " PRIuIPv4Address " id=%u seq=%u\r\n", ip_header->source.a,
                       ip_header->source.b, ip_header->source.c, ip_header->source.d, identifier, sequence);

        // Deliver to application callback if registered
        if (context->external.receive_icmp != nullptr) {
            // Build metadata for the callback
            HyphaIpMetaData_t metadata = {
                .source_address = ip_header->source,
                .destination_address = ip_header->destination,
                .source_port = identifier,     // Use identifier as "port" for ICMP
                .destination_port = sequence,  // Use sequence as "port" for ICMP
                .timestamp = timestamp,
            };

            // Get data portion
            size_t echo_data_size = icmp_packet_size - sizeof(HyphaIpICMPHeader_t) - sizeof(uint16_t) * 2;
            uint8_t *data_ptr = icmp_header_ptr + sizeof(HyphaIpICMPHeader_t) + sizeof(uint16_t) * 2;
            HyphaIpSpan_t data_span = {
                .pointer = data_ptr, .count = (uint32_t)(echo_data_size & 0x0FFFFFFFU), .type = HyphaIpSpanTypeUint8_t};

            return context->external.receive_icmp(context->theirs, &metadata, data_span);
        }

        return HyphaIpStatusOk;
    }

    // Other ICMP types not implemented
    HYPHA_IP_PRINT(context, HyphaIpPrintLevelWarn, HyphaIpPrintLayerICMP, "ICMP: Unsupported type %u code %u\r\n",
                   icmp_header.type, icmp_header.code);

    return HyphaIpStatusNotImplemented;
}

HyphaIpStatus_e HyphaIpTransmitIcmpDatagram(HyphaIpContext_t context, HyphaIpIcmpType_e type, HyphaIpIcmpCode_e code,
                                            HyphaIpIPv4Address_t destination) {
    if (context == nullptr) {
        return HyphaIpStatusInvalidContext;
    }
    (void)type;         // Suppress unused parameter warning
    (void)code;         // Suppress unused parameter warning
    (void)destination;  // Suppress unused parameter warning
    // TODO Implement other ICMP message types beyond echo request/reply
    return HyphaIpStatusNotImplemented;
}
#endif
