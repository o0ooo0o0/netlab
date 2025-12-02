#ifndef IP_H
#define IP_H

#include "net.h"

#pragma pack(1)
typedef struct ip_hdr {
    uint8_t hdr_len : 4;         // 首部长, 4字节为单位
    uint8_t version : 4;         // 版本号
    uint8_t tos;                 // 服务类型
    uint16_t total_len16;        // 总长度
    uint16_t id16;               // 标识符
    uint16_t flags_fragment16;   // 标志与分段
    uint8_t ttl;                 // 存活时间
    uint8_t protocol;            // 上层协议
    uint16_t hdr_checksum16;     // 首部校验和
    uint8_t src_ip[NET_IP_LEN];  // 源IP
    uint8_t dst_ip[NET_IP_LEN];  // 目标IP
} ip_hdr_t;
#pragma pack()



typedef struct {
    uint32_t vtc_flow;          // 版本(4位)、流量类别(8位)、流标签(20位)合成的32位字段
    uint16_t payload_len;       // 有效载荷长度，包括扩展头和传输层数据
    uint8_t  next_header;       // 下一个头部类型，类似IPv4的协议字段 (比如TCP=6, UDP=17, ICMPv6=58)
    uint8_t  hop_limit;         // 跳数限制（TTL）
    uint8_t  src_addr[16];      // 源IPv6地址，128位
    uint8_t  dst_addr[16];      // 目的IPv6地址，128位
} ipv6_header_t;
#pragma pack()


#define IP_HDR_LEN_PER_BYTE 4       // ip包头长度单位
#define IP_HDR_OFFSET_PER_BYTE 8    // ip分片偏移长度单位
#define IP_VERSION_4 4              // ipv4
#define IP_MORE_FRAGMENT (1 << 13)  // ip分片mf位
#define IP_DF_FRAGMENT (1 << 14)  // ip分片DF位

#define MAX_WAIT_FRAGMENT 10   //等待分片的最长时间
#define REBUILD_BUF_MAX_LEN 65535

extern uint32_t ID_COUNTER;



void ip_in(buf_t *buf, uint8_t *src_mac);
void ip_out(buf_t *buf, uint8_t *ip, net_protocol_t protocol);
void ip_init();



#endif