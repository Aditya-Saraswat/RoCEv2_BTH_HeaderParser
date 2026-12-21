#pragma once
#include <cstdint>
#include <optional>

struct RoCEv2Header{
    uint32_t src_ip;
    uint32_t des_ip;
    bool ecn_ce;

    uint8_t opcode;
    uint16_t pkey;
    uint32_t dest_qp;
    uint32_t psn;
};

std::optional<RoCEv2Header> parse_rocev2_frame(const uint8_t* frame, size_t len);