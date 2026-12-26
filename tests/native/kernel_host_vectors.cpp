// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors
// Test-only host execution of the actual OpenCL source. Not a GPU emulator.
#include <cstdint>
#include <iostream>
#include <iomanip>
#include <sstream>
#include <vector>
#include <thread>
using uchar = unsigned char;
using uint = unsigned int;
using ulong = uint64_t;
static_assert(sizeof(ulong) == 8);
static thread_local ulong work_item = 0;
inline ulong get_global_id(int) { return work_item; }
inline int atomic_cmpxchg(volatile int* p, int expected, int desired) {
    __atomic_compare_exchange_n(p, &expected, desired, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}
#define __kernel
#define __global
#define __private
#define __constant
#include "../../crates/atho-node/native/gpu/sha3_384.cl"
static std::vector<uchar> decode(const std::string& s) {
    std::vector<uchar> out;
    if(s == "-") return out;
    for(size_t i=0;i<s.size();i+=2) out.push_back(static_cast<uchar>(std::stoul(s.substr(i,2),nullptr,16)));
    return out;
}
int main() {
    std::string mode, a, b, target;
    uint64_t nonce, batch;
    while(std::cin >> mode >> a >> b >> nonce >> batch >> target) {
        auto prefix=decode(a),suffix=decode(b),threshold=decode(target);
        if(threshold.size()!=48 || (mode=="fixed" && prefix.size()!=HEADER_BYTES) || batch>1024 || batch==0) return 2;
        int found=0; ulong winner=0; uchar hash[48]={0};
        // Include padded work-items to exercise the gid >= batch guard.
        auto run = [&](uint64_t index) {
            work_item = index;
            if(mode=="fixed" || mode=="fixed-parallel") sha3_384_mining(prefix.data(),threshold.data(),&found,&winner,hash,HEADER_BYTES,nonce,batch);
            else sha3_384_mining_template(prefix.data(),prefix.size(),suffix.data(),suffix.size(),threshold.data(),&found,&winner,hash,nonce,batch);
        };
        if(mode.find("parallel") != std::string::npos) {
            std::vector<std::thread> workers;
            for(uint64_t worker=0;worker<8;worker++) workers.emplace_back([&,worker] {
                for(uint64_t index=worker;index<batch+7;index+=8) run(index);
            });
            for(auto& worker:workers) worker.join();
        } else {
            for(uint64_t index=0;index<batch+7;index++) run(index);
        }
        if(!found) {std::cout << "none\n";continue;}
        std::cout << std::dec << winner << " ";
        for(auto byte:hash)std::cout<<std::hex<<std::setw(2)<<std::setfill('0')<<static_cast<uint>(byte);
        std::cout << "\n";
    }
}
