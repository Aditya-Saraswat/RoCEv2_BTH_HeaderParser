#include "bth_parser.hpp"
#include <cstdint>
#include <optional>

namespace{
    inline uint16_t read_be16(const uint8_t* p) {
        return (static_cast<uint16_t>(p[0]) << 8) |
                static_cast<uint16_t>(p[1]);
    }

    inline uint32_t read_be24(const uint8_t* p) {
        return (static_cast<uint32_t>(p[0]) << 16) |
                (static_cast<uint32_t>(p[1]) << 8)  |
                static_cast<uint32_t>(p[2]);
    }

    inline uint32_t read_be32(const uint8_t* p) {
        return (static_cast<uint32_t>(p[0]) << 24) |
                (static_cast<uint32_t>(p[1]) << 16) |
                (static_cast<uint32_t>(p[2]) << 8)  |
                static_cast<uint32_t>(p[3]);
    }
}

std::optional<RoCEv2Header> parse_rocev2_frame(const uint8_t* frame, size_t len){
    if(!frame || len<34) return std::nullopt;
    if(read_be16(frame+12)!=0x0800) return std::nullopt;

    // Checking ip layer
    const uint8_t* ip = frame + 14;
    if(((ip[0]>>4) & 0x0f) != 4) return std::nullopt;

    size_t ip_header_len = (ip[0] & 0x0f)*4;
    
    if(ip_header_len < 20) return std::nullopt;
    if(ip[9] != 17) return std::nullopt;

    // Checking UDP & BTH layer
    const uint8_t *udp = ip + ip_header_len;
    size_t bth_offset = 14 + ip_header_len + 8;
    if (len < bth_offset + 12) return std::nullopt;

    if(read_be16(udp+2) != 0x12b7) return std::nullopt;

    const uint8_t *bth = udp + 8;

    RoCEv2Header header{};

    header.src_ip = read_be32(ip + 12);
    header.des_ip = read_be32(ip + 16);
    header.ecn_ce = (ip[1] & 0x03) == 0x03;
    header.opcode = bth[0];
    header.pkey = read_be16(bth + 2);
    header.dest_qp = read_be24(bth + 5);
    header.psn = read_be24(bth + 9);

    return header;
}

