#include "udp.h"

#include "icmp.h"
#include "ip.h"

/**
 * @brief udp处理程序表
 *
 */
map_t udp_table;

/**
 * @brief 处理一个收到的udp数据包
 *
 * @param buf 要处理的包
 * @param src_ip 源ip地址
 */
void udp_in(buf_t *buf, uint8_t *src_ip) {
    // TO-DOha
    if(buf->len<sizeof(udp_hdr_t)){
        return;
    }
    udp_hdr_t *udp_hdr = (udp_hdr_t *)buf->data;
    if( buf->len<swap16(udp_hdr->total_len16) ){   //////坑：一定要用网络序转换后的值比较
        return;
    }
    uint16_t recv_ck = udp_hdr->checksum16;
    udp_hdr->checksum16 = 0;
    if (recv_ck != swap16(transport_checksum(NET_PROTOCOL_UDP, buf, src_ip, net_if_ip))) {
        return;
    }
    uint16_t dst=swap16(udp_hdr->dst_port16);
    
    net_handler_t * func=map_get(&udp_table,&dst);
    if(func!=NULL){
        buf_remove_header(buf,sizeof(udp_hdr_t));
        uint16_t src=swap16(udp_hdr->src_port16);
        ((udp_handler_t)(*func))(buf->data,buf->len,src_ip,src);
    }
    else{
        /* 没有注册该目的端口的处理程序 -> 发送 ICMP 端口不可达
         * 需要把原始的 IP 头和前 8 字节的负载放入 icmp payload 中。
         * 此处 ip 层已经去掉了原始 IP 头，故在 buf 前补回一个合成的 IP 头
         *（包含 src_ip 和本机 dst）用于 icmp_unreachable 的复制。 */
        buf_add_header(buf, sizeof(ip_hdr_t));
        ip_hdr_t *ip_hdr = (ip_hdr_t *)buf->data;
        /* 填写一个合理的 IP 头作为被包含在 ICMP payload 中的原始头 */
        ip_hdr->version = IP_VERSION_4;
        ip_hdr->hdr_len = sizeof(ip_hdr_t) / 4;
        ip_hdr->tos = 0;
        /* total_len = ip header + udp (当前 buf->len 已经包含 ip_hdr 的长度) */
        ip_hdr->total_len16 = swap16((uint16_t)buf->len);
        ip_hdr->id16 = swap16(0);
        ip_hdr->flags_fragment16 = swap16(0); //// 表示原始包没有分片
        ip_hdr->ttl = IP_DEFALUT_TTL;
        ip_hdr->protocol = (uint8_t)NET_PROTOCOL_UDP;
        ip_hdr->hdr_checksum16 = 0;
        memcpy(ip_hdr->src_ip, src_ip, NET_IP_LEN);
        memcpy(ip_hdr->dst_ip, net_if_ip, NET_IP_LEN);
        /* 计算并写入 IP 头校验和（网络字节序） */
        uint16_t cs = checksum16((uint16_t *)ip_hdr, ip_hdr->hdr_len * 4);
        ip_hdr->hdr_checksum16 = swap16(cs);
        /* 发送 ICMP 端口不可达（icmp_unreachable 会把 ip_hdr + 8 字节复制到 ICMP payload） */
        icmp_unreachable(buf, src_ip, ICMP_CODE_PORT_UNREACH);
    }
}

/**
 * @brief 处理一个要发送的数据包
 *
 * @param buf 要处理的包
 * @param src_port 源端口号
 * @param dst_ip 目的ip地址
 * @param dst_port 目的端口号
 */
void udp_out(buf_t *buf, uint16_t src_port, uint8_t *dst_ip, uint16_t dst_port) {
    // TO-DO
    buf_add_header(buf, sizeof(udp_hdr_t));
    udp_hdr_t *udp_hdr = (udp_hdr_t *)buf->data;
    udp_hdr->src_port16=swap16(src_port);
    udp_hdr->dst_port16=swap16(dst_port);
    udp_hdr->total_len16=swap16(buf->len);
    udp_hdr->checksum16=0;
    udp_hdr->checksum16=swap16(transport_checksum(NET_PROTOCOL_UDP,buf,net_if_ip,dst_ip));
    ip_out(buf,dst_ip,NET_PROTOCOL_UDP);
}

/**
 * @brief 初始化udp协议
 *
 */
void udp_init() {
    map_init(&udp_table, sizeof(uint16_t), sizeof(udp_handler_t), 0, 0, NULL, NULL);
    net_add_protocol(NET_PROTOCOL_UDP, udp_in);
}

/**
 * @brief 打开一个udp端口并注册处理程序
 *
 * @param port 端口号
 * @param handler 处理程序
 * @return int 成功为0，失败为-1
 */
int udp_open(uint16_t port, udp_handler_t handler) {
    return map_set(&udp_table, &port, &handler);
}

/**
 * @brief 关闭一个udp端口
 *
 * @param port 端口号
 */
void udp_close(uint16_t port) {
    map_delete(&udp_table, &port);
}

/**
 * @brief 发送一个udp包
 *
 * @param data 要发送的数据
 * @param len 数据长度
 * @param src_port 源端口号
 * @param dst_ip 目的ip地址
 * @param dst_port 目的端口号
 */
void udp_send(uint8_t *data, uint16_t len, uint16_t src_port, uint8_t *dst_ip, uint16_t dst_port) {
    buf_init(&txbuf, len);
    memcpy(txbuf.data, data, len);
    udp_out(&txbuf, src_port, dst_ip, dst_port);
}