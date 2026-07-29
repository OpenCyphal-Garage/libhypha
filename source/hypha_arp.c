//-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=
/// @file
/// The ARP implementation for the Hypha IP stack.
//-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=
#include "hypha_ip/hypha_internal.h"

HyphaIpStatus_e HyphaIpArpAnnouncement(HyphaIpContext_t context) {
    if (context == nullptr) {
        return HyphaIpStatusInvalidContext;
    }
    HyphaIpIPv4Address_t ipv4 = context->interface.address;

    HYPHA_IP_PRINT(context, HyphaIpPrintLevelInfo, HyphaIpPrintLayerARP, "ARP Announcement for " PRIuIPv4Address "\r\n",
                   ipv4.a, ipv4.b, ipv4.c, ipv4.d);

    HyphaIpEthernetFrame_t *frame = context->external.acquire(context->theirs);
    if (frame == nullptr) {
        return HyphaIpStatusOutOfMemory;
    }

    // Set up the Ethernet header for ARP
    HyphaIpEthernetHeader_t ethernet_header = {
        .destination = hypha_ip_ethernet_broadcast,
        .source = context->interface.mac,
#if (HYPHA_IP_USE_VLAN == 1)
        .tpid = HyphaIpEtherType_VLAN,
        .priority = 0,
        .drop_eligible = 0,
        .vlan = HYPHA_IP_VLAN_ID,
#endif
        .type = HyphaIpEtherType_ARP,
    };
    HyphaIpCopyEthernetHeaderToFrame(frame, &ethernet_header);

    HyphaIpArpPacket_t arp_packet = {
        .hardware_type = HyphaIpArpHardwareTypeEthernet,
        .protocol_type = HyphaIpArpProtocolTypeIPv4,
        .hardware_length = sizeof(HyphaIpEthernetAddress_t),
        .protocol_length = sizeof(HyphaIpIPv4Address_t),
        .operation = HyphaIpArpOperationRequest,
        .sender_hardware = context->interface.mac,
        .sender_protocol = context->interface.address,
        .target_hardware = hypha_ip_ethernet_broadcast,  // we don't know the target MAC yet
        .target_protocol = context->interface.address,   // we are asking for our own address
    };
    HyphaIpCopyArpPacketToFrame(frame, &arp_packet);
    HyphaIpStatus_e status = context->external.transmit(context->theirs, frame);
    HYPHA_IP_REPORT(context, status);
    if (status == HyphaIpStatusOk) {
        context->statistics.arp.announces++;
    }
    status = context->external.release(context->theirs, frame);
    HYPHA_IP_REPORT(context, status);
    return status;
}

static bool arp_is_valid(HyphaIpArpPacket_t const *packet) {
    return packet->hardware_type == HyphaIpArpHardwareTypeEthernet &&
           packet->protocol_type == HyphaIpArpProtocolTypeIPv4 &&
           packet->hardware_length == sizeof(HyphaIpEthernetAddress_t) &&
           packet->protocol_length == sizeof(HyphaIpIPv4Address_t);
}

#if (HYPHA_IP_LEARN_ADDRESSES == 1) && (HYPHA_IP_USE_ARP_CACHE == 1)
static void arp_learn(HyphaIpContext_t context, HyphaIpArpPacket_t const *packet) {
    if (!context->features.allow_arp_cache) {
        return;
    }
    HyphaIpTimestamp_t now = context->external.get_monotonic_timestamp(context->theirs);
    for (size_t i = 0U; i < HYPHA_IP_DIMOF(context->arp_cache); i++) {
        if (context->arp_cache[i].valid &&
            HyphaIpIsSameIPv4Address(context->arp_cache[i].match.ipv4, packet->sender_protocol)) {
            context->arp_cache[i].match.mac = packet->sender_hardware;
            context->arp_cache[i].expiration = now + HYPHA_IP_EXPIRATION_TIME;
            return;
        }
    }
    for (size_t i = 0U; i < HYPHA_IP_DIMOF(context->arp_cache); i++) {
        if (!context->arp_cache[i].valid) {
            context->arp_cache[i].valid = true;
            context->arp_cache[i].match.mac = packet->sender_hardware;
            context->arp_cache[i].match.ipv4 = packet->sender_protocol;
            context->arp_cache[i].expiration = now + HYPHA_IP_EXPIRATION_TIME;
            context->statistics.arp.additions++;
            return;
        }
    }
}
#endif

HyphaIpStatus_e HyphaIpArpProcessPacket(HyphaIpContext_t context, HyphaIpEthernetFrame_t *frame,
                                        HyphaIpTimestamp_t timestamp) {
    if (context == nullptr) {
        return HyphaIpStatusInvalidContext;
    }
    if (frame == nullptr) {
        return HyphaIpStatusInvalidArgument;
    }

    context->statistics.counter.arp.rx.count++;
    context->statistics.counter.arp.rx.bytes += sizeof(HyphaIpArpPacket_t);

    HyphaIpArpPacket_t arp_packet;
    HyphaIpCopyArpPacketFromFrame(&arp_packet, frame);

    if (!arp_is_valid(&arp_packet)) {
        context->statistics.unknown.rejected++;
        return HyphaIpStatusNotSupported;
    }

#if (HYPHA_IP_LEARN_ADDRESSES == 1) && (HYPHA_IP_USE_ARP_CACHE == 1)
    arp_learn(context, &arp_packet);
#endif

    if (arp_packet.operation == HyphaIpArpOperationRequest &&
        HyphaIpIsOurIPv4Address(context, arp_packet.target_protocol)) {
        HyphaIpEthernetFrame_t *reply = context->external.acquire(context->theirs);
        if (reply == nullptr) {
            return HyphaIpStatusOutOfMemory;
        }

        HyphaIpArpPacket_t reply_packet = {
            .hardware_type = HyphaIpArpHardwareTypeEthernet,
            .protocol_type = HyphaIpArpProtocolTypeIPv4,
            .hardware_length = sizeof(HyphaIpEthernetAddress_t),
            .protocol_length = sizeof(HyphaIpIPv4Address_t),
            .operation = HyphaIpArpOperationReply,
            .sender_hardware = context->interface.mac,
            .sender_protocol = context->interface.address,
            .target_hardware = arp_packet.sender_hardware,
            .target_protocol = arp_packet.sender_protocol,
        };

        HyphaIpEthernetHeader_t ethernet_header = {
            .destination = arp_packet.sender_hardware,
            .source = context->interface.mac,
#if (HYPHA_IP_USE_VLAN == 1)
            .tpid = HyphaIpEtherType_VLAN,
            .priority = 0,
            .drop_eligible = 0,
            .vlan = HYPHA_IP_VLAN_ID,
#endif
            .type = HyphaIpEtherType_ARP,
        };

        HyphaIpCopyEthernetHeaderToFrame(reply, &ethernet_header);
        HyphaIpCopyArpPacketToFrame(reply, &reply_packet);

        HyphaIpStatus_e status = context->external.transmit(context->theirs, reply);
        HYPHA_IP_REPORT(context, status);
        if (status == HyphaIpStatusOk) {
            context->statistics.arp.replies++;
        }
        status = context->external.release(context->theirs, reply);
        HYPHA_IP_REPORT(context, status);
    }

    (void)timestamp;
    return HyphaIpStatusOk;
}
