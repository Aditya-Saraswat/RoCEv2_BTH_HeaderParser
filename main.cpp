#include "bth_parser.hpp"
#include <iostream>
#include <fstream>
#include <cstdio>
#include <vector>

namespace{
    inline uint32_t read_le32(const uint8_t* p){
        return (static_cast<uint32_t>(p[3]) << 24) | (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[1]) << 8)  |  static_cast<uint32_t>(p[0]);
    }

    std::string format_ipv4(uint32_t ip) {
        char buf[16];
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                    (ip >> 24) & 0xFF, (ip >> 16) & 0xFF,
                    (ip >> 8) & 0xFF, ip & 0xFF);
        return buf;
    }
}


int main(int argc, char** argv){
    if(argc!=2){
        std::cerr<<"Usage: "<<argv[0]<<' '<<"<pcap package>\n";
        return 1;
    }

    std::ifstream file(argv[1], std::ios::binary);
    if(!file) {
        std::cerr<<"Failed to open\n";
        return 1;
    }

    uint8_t global_hdr[24];
    file.read(reinterpret_cast<char*>(global_hdr),24);
    uint32_t tmp = read_le32(global_hdr);
    if(!((file.gcount()==24) && (tmp==0xa1b2c3d4 || tmp==0xa1b23c4d))){
        std::cerr<<"Truncated global header\n";
        return 1;
    }

    size_t total_frames = 0;
    size_t valid_rocev2 = 0;
    size_t skipped_frames = 0;

    uint8_t pkt_hdr[16];
    std::vector<uint8_t> frame;

    while(true){
        file.read(reinterpret_cast<char*>(pkt_hdr), 16);
        if (file.gcount() == 0) break; 
        if (file.gcount() != 16) {
            std::cerr << "Truncated frame header\n";
            break;
        }

        uint32_t incl_len = read_le32(pkt_hdr + 8);

        if (incl_len > 65535){ 
            std::cerr << "Corrupt frame length\n"; 
            break; 
        }
        frame.resize(incl_len);

        file.read(reinterpret_cast<char*>(frame.data()), incl_len);
        if(file.gcount() != static_cast<std::streamsize>(incl_len)){
            std::cerr << "Truncated frame\n";
            break;
        }

        total_frames++;
        auto parsed = parse_rocev2_frame(frame.data(), frame.size());

        if (!parsed) {
            skipped_frames++;
            continue;
        }

        valid_rocev2++;

        char line[256];
        std::snprintf(line, sizeof(line),
                    "[Frame %zu] %s -> %s | Opcode: 0x%02x | P_Key: 0x%04x | "
                    "DestQP: 0x%06x | PSN: %u | ECN-CE: %s\n",
                    total_frames,
                    format_ipv4(parsed->src_ip).c_str(),
                    format_ipv4(parsed->des_ip).c_str(),
                    parsed->opcode,
                    parsed->pkey,
                    parsed->dest_qp,
                    parsed->psn,
                    parsed->ecn_ce ? "true" : "false");

        std::cout << line;
    }
    
    std::cout << "\n--- Summary ---\n"
          << "Total frames:   " << total_frames << "\n"
          << "Valid RoCEv2:   " << valid_rocev2 << "\n"
          << "Skipped frames: " << skipped_frames << "\n";

}