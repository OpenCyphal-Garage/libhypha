//-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=
/// @file
/// The Hypha IP Unity Test Main File.
//-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=

#include "unity.h"

extern void hyphaip_setUp(void);
extern void hyphaip_tearDown(void);

void setUp(void) { hyphaip_setUp(); }

void tearDown(void) { hyphaip_tearDown(); }

extern void hyphaip_test_Constants(void);
extern void hyphaip_test_Span(void);
extern void hyphaip_test_NormalChecksum(void);
extern void hyphaip_test_FlippedChecksum(void);
extern void hyphaip_test_NormalChecksum2(void);
extern void hyphaip_test_FlippedChecksum2(void);
extern void hyphaip_test_BadContext(void);
extern void hyphaip_test_BadInterfacePointer(void);
extern void hyphaip_test_BadInterfaceGateway(void);
extern void hyphaip_test_BadInterfaceAddress(void);
extern void hyphaip_test_BadInterfaceAddress2(void);
extern void hyphaip_test_BadInterfaceMac(void);
extern void hyphaip_test_BadExternalPointer(void);
extern void hyphaip_test_BadExternalFunctions(void);
extern void hyphaip_test_BadDeinitialize(void);
extern void hyphaip_test_GoodLifeCycle(void);
extern void hyphaip_test_Contextless(void);
extern void hyphaip_test_Flip16(void);
extern void hyphaip_test_Flip32(void);
extern void hyphaip_test_Flip64(void);
extern void hyphaip_test_PopulateArpTable(void);
extern void hyphaip_test_PopulateEthernetFilter(void);
extern void hyphaip_test_PopulateIpFilter(void);
extern void hyphaip_test_ConvertMulticast(void);
extern void hyphaip_test_PrepareMulticast(void);
extern void hyphaip_test_BadRunOnce(void);
extern void hyphaip_test_CheckOffsets(void);
extern void hyphaip_test_ReceiveOneFrame(void);
extern void hyphaip_test_RunOnceReceiveFailure(void);
extern void hyphaip_test_TransmitOneFrame(void);
extern void hyphaip_test_TransmitReceiveLocalhost(void);
extern void hyphaip_test_ReceiveOneLargeFrame(void);
extern void hyphaip_test_TransmitOneLargeFrame(void);
// Minor tests: Helper functions and edge cases
extern void hyphaip_test_ValueToIPv4Address(void);
extern void hyphaip_test_IPv4AddressToValueRoundTrip(void);
extern void hyphaip_test_SpanEdgeCases(void);
extern void hyphaip_test_ArpTableMissingEntries(void);
extern void hyphaip_test_ArpTableMultipleEntries(void);
extern void hyphaip_test_EthernetAddressChecks(void);
extern void hyphaip_test_IPAddressChecks(void);
extern void hyphaip_test_NetworkCalculations(void);
extern void hyphaip_test_StatisticsValidation(void);
extern void hyphaip_test_MulticastConversionEdgeCases(void);
// ARP Protocol tests
extern void hyphaip_test_ArpAnnouncementBasic(void);
extern void hyphaip_test_ArpPacketStructure(void);
extern void hyphaip_test_ArpRequestPacket(void);
extern void hyphaip_test_ArpReplyPacket(void);
extern void hyphaip_test_ArpPacketCopyToFrame(void);
extern void hyphaip_test_ArpGratuitous(void);
extern void hyphaip_test_ArpProbe(void);
extern void hyphaip_test_ArpCacheOperations(void);
extern void hyphaip_test_ArpInvalidPackets(void);
extern void hyphaip_test_ArpTableBoundary(void);
extern void hyphaip_test_ArpProcessRequestAndReply(void);
// ICMP Protocol tests
#if defined(HYPHA_IP_USE_ICMP) || defined(HYPHA_IP_USE_ICMPv6)
extern void hyphaip_test_IcmpEchoRequestBasic(void);
extern void hyphaip_test_IcmpEchoRequestInvalid(void);
extern void hyphaip_test_IcmpEchoRequestLargeData(void);
extern void hyphaip_test_IcmpEchoRequestSequence(void);
extern void hyphaip_test_IcmpPacketStructure(void);
extern void hyphaip_test_IcmpEchoReplyReceive(void);
extern void hyphaip_test_IcmpEchoRequestReceiveAndReply(void);
extern void hyphaip_test_IcmpInvalidChecksum(void);
extern void hyphaip_test_IcmpInvalidContext(void);
#endif

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(hyphaip_test_Constants);
    RUN_TEST(hyphaip_test_Span);
    RUN_TEST(hyphaip_test_NormalChecksum);
    RUN_TEST(hyphaip_test_NormalChecksum2);
    RUN_TEST(hyphaip_test_FlippedChecksum);
    RUN_TEST(hyphaip_test_FlippedChecksum2);
    RUN_TEST(hyphaip_test_BadContext);
    RUN_TEST(hyphaip_test_BadInterfacePointer);
    RUN_TEST(hyphaip_test_BadInterfaceGateway);
    RUN_TEST(hyphaip_test_BadInterfaceAddress);
    RUN_TEST(hyphaip_test_BadInterfaceAddress2);
    RUN_TEST(hyphaip_test_BadInterfaceMac);
    RUN_TEST(hyphaip_test_BadExternalPointer);
    RUN_TEST(hyphaip_test_BadExternalFunctions);
    RUN_TEST(hyphaip_test_BadDeinitialize);  // <-- this has to be called before doing "good" cycles
    RUN_TEST(hyphaip_test_GoodLifeCycle);
    RUN_TEST(hyphaip_test_Flip16);
    RUN_TEST(hyphaip_test_Flip32);
    RUN_TEST(hyphaip_test_Flip64);
    RUN_TEST(hyphaip_test_ConvertMulticast);
    RUN_TEST(hyphaip_test_Contextless);
    RUN_TEST(hyphaip_test_BadRunOnce);
    RUN_TEST(hyphaip_test_CheckOffsets);
    RUN_TEST(hyphaip_test_PopulateArpTable);
    RUN_TEST(hyphaip_test_PopulateEthernetFilter);
    RUN_TEST(hyphaip_test_PrepareMulticast);
    RUN_TEST(hyphaip_test_PopulateIpFilter);
    RUN_TEST(hyphaip_test_ReceiveOneFrame);
    RUN_TEST(hyphaip_test_RunOnceReceiveFailure);
    RUN_TEST(hyphaip_test_TransmitOneFrame);
    RUN_TEST(hyphaip_test_TransmitReceiveLocalhost);
    // RUN_TEST(hyphaip_test_ReceiveOneLargeFrame);
    // RUN_TEST(hyphaip_test_TransmitOneLargeFrame);

    // Minor tests: Helper functions and edge cases
    RUN_TEST(hyphaip_test_ValueToIPv4Address);
    RUN_TEST(hyphaip_test_IPv4AddressToValueRoundTrip);
    RUN_TEST(hyphaip_test_SpanEdgeCases);
    RUN_TEST(hyphaip_test_ArpTableMissingEntries);
    RUN_TEST(hyphaip_test_ArpTableMultipleEntries);
    RUN_TEST(hyphaip_test_EthernetAddressChecks);
    RUN_TEST(hyphaip_test_IPAddressChecks);
    RUN_TEST(hyphaip_test_NetworkCalculations);
    RUN_TEST(hyphaip_test_StatisticsValidation);
    RUN_TEST(hyphaip_test_MulticastConversionEdgeCases);

    // ARP Protocol tests
    RUN_TEST(hyphaip_test_ArpAnnouncementBasic);
    RUN_TEST(hyphaip_test_ArpPacketStructure);
    RUN_TEST(hyphaip_test_ArpRequestPacket);
    RUN_TEST(hyphaip_test_ArpReplyPacket);
    RUN_TEST(hyphaip_test_ArpPacketCopyToFrame);
    RUN_TEST(hyphaip_test_ArpGratuitous);
    RUN_TEST(hyphaip_test_ArpProbe);
    RUN_TEST(hyphaip_test_ArpCacheOperations);
    RUN_TEST(hyphaip_test_ArpInvalidPackets);
    RUN_TEST(hyphaip_test_ArpTableBoundary);
    RUN_TEST(hyphaip_test_ArpProcessRequestAndReply);

#if defined(HYPHA_IP_USE_ICMP) || defined(HYPHA_IP_USE_ICMPv6)
    // ICMP Protocol tests
    RUN_TEST(hyphaip_test_IcmpEchoRequestBasic);
    RUN_TEST(hyphaip_test_IcmpEchoRequestInvalid);
    RUN_TEST(hyphaip_test_IcmpEchoRequestLargeData);
    RUN_TEST(hyphaip_test_IcmpEchoRequestSequence);
    RUN_TEST(hyphaip_test_IcmpPacketStructure);
    RUN_TEST(hyphaip_test_IcmpEchoReplyReceive);
    RUN_TEST(hyphaip_test_IcmpEchoRequestReceiveAndReply);
    RUN_TEST(hyphaip_test_IcmpInvalidChecksum);
    RUN_TEST(hyphaip_test_IcmpInvalidContext);
#endif

    return UNITY_END();
}
