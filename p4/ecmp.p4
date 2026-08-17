#include <core.p4>
#include <v1model.p4>

typedef bit<9> port_t;

const bit<16> TYPE_IPV4 = 0x0800;
const bit<8> PROTO_TCP = 6;
const bit<8> PROTO_UDP = 17;

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header ipv4_t {
    bit<4> version;
    bit<4> ihl;
    bit<8> diffserv;
    bit<16> totalLen;
    bit<16> identification;
    bit<3> flags;
    bit<13> fragOffset;
    bit<8> ttl;
    bit<8> protocol;
    bit<16> hdrChecksum;
    bit<32> srcAddr;
    bit<32> dstAddr;
}

header l4_ports_t {
    bit<16> srcPort;
    bit<16> dstPort;
}

struct headers {
    ethernet_t ethernet;
    ipv4_t ipv4;
    l4_ports_t l4;
}

struct metadata {
    bit<16> ecmp_member;
    bit<16> flow_src_port;
    bit<16> flow_dst_port;
}

parser ParserImpl(
        packet_in packet,
        out headers hdr,
        inout metadata meta,
        inout standard_metadata_t standard_metadata) {
    state start {
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            TYPE_IPV4: parse_ipv4;
            default: accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition select(hdr.ipv4.ihl, hdr.ipv4.protocol) {
            (5, PROTO_TCP): parse_l4_ports;
            (5, PROTO_UDP): parse_l4_ports;
            default: accept;
        }
    }

    state parse_l4_ports {
        packet.extract(hdr.l4);
        transition accept;
    }
}

control VerifyChecksumImpl(inout headers hdr, inout metadata meta) {
    apply {
        verify_checksum(
            hdr.ipv4.isValid(),
            {
                hdr.ipv4.version,
                hdr.ipv4.ihl,
                hdr.ipv4.diffserv,
                hdr.ipv4.totalLen,
                hdr.ipv4.identification,
                hdr.ipv4.flags,
                hdr.ipv4.fragOffset,
                hdr.ipv4.ttl,
                hdr.ipv4.protocol,
                hdr.ipv4.srcAddr,
                hdr.ipv4.dstAddr
            },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16);
    }
}

control MyIngress(
        inout headers hdr,
        inout metadata meta,
        inout standard_metadata_t standard_metadata) {
    action drop() {
        mark_to_drop(standard_metadata);
    }

    action set_ecmp(bit<16> base, bit<16> size) {
        hash(
            meta.ecmp_member,
            HashAlgorithm.crc16,
            base,
            {
                hdr.ipv4.srcAddr,
                hdr.ipv4.dstAddr,
                hdr.ipv4.protocol,
                meta.flow_src_port,
                meta.flow_dst_port
            },
            size);
    }

    action set_nhop(bit<48> dst_mac, bit<48> src_mac, port_t port) {
        hdr.ethernet.dstAddr = dst_mac;
        hdr.ethernet.srcAddr = src_mac;
        standard_metadata.egress_spec = port;
    }

    table ipv4_lpm {
        key = {
            hdr.ipv4.dstAddr: lpm;
        }
        actions = {
            set_ecmp;
            drop;
        }
        size = 16;
        default_action = drop();
    }

    table ecmp_nhop {
        key = {
            meta.ecmp_member: exact;
        }
        actions = {
            set_nhop;
            drop;
        }
        size = 16;
        default_action = drop();
    }

    apply {
        meta.flow_src_port = 0;
        meta.flow_dst_port = 0;

        if (hdr.l4.isValid()) {
            meta.flow_src_port = hdr.l4.srcPort;
            meta.flow_dst_port = hdr.l4.dstPort;
        }

        if (!hdr.ipv4.isValid() ||
            standard_metadata.parser_error != error.NoError ||
            standard_metadata.checksum_error == 1 ||
            hdr.ipv4.version != 4 ||
            hdr.ipv4.ihl != 5 ||
            hdr.ipv4.totalLen < 20 ||
            (hdr.l4.isValid() && hdr.ipv4.totalLen < 24) ||
            hdr.ipv4.flags[0:0] == 1 ||
            hdr.ipv4.fragOffset != 0 ||
            hdr.ipv4.ttl <= 1) {
            drop();
        } else if (ipv4_lpm.apply().hit) {
            if (ecmp_nhop.apply().hit) {
                hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
            }
        }
    }
}

control MyEgress(
        inout headers hdr,
        inout metadata meta,
        inout standard_metadata_t standard_metadata) {
    apply { }
}

control ComputeChecksumImpl(inout headers hdr, inout metadata meta) {
    apply {
        update_checksum(
            hdr.ipv4.isValid(),
            {
                hdr.ipv4.version,
                hdr.ipv4.ihl,
                hdr.ipv4.diffserv,
                hdr.ipv4.totalLen,
                hdr.ipv4.identification,
                hdr.ipv4.flags,
                hdr.ipv4.fragOffset,
                hdr.ipv4.ttl,
                hdr.ipv4.protocol,
                hdr.ipv4.srcAddr,
                hdr.ipv4.dstAddr
            },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16);
    }
}

control DeparserImpl(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.l4);
    }
}

V1Switch(
    ParserImpl(),
    VerifyChecksumImpl(),
    MyIngress(),
    MyEgress(),
    ComputeChecksumImpl(),
    DeparserImpl()
) main;
