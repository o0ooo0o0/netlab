#include "icmp.h"

#include "ip.h"
#include "net.h"

typedef struct {
    uint16_t id;
    uint16_t seq;
    clock_t send_time;
    int received; // 标记是否收到
} ping_record_t;

static ping_record_t records[4]; // 记录4次请求
static int record_idx = 0;

// 统计数据
static double min_rtt = 1000.0;
static double max_rtt = 0.0;
static double total_rtt = 0.0;
static int recv_count = 0;

/**
 * @brief 发送icmp响应
 *
 * @param req_buf 收到的icmp请求包
 * @param src_ip 源ip地址
 */




static void icmp_resp(buf_t *req_buf, uint8_t *src_ip) {
    buf_init(&txbuf,req_buf->len);
    icmp_hdr_t *req_icmp_hdr = (icmp_hdr_t *)txbuf.data;
    req_icmp_hdr->type = ICMP_TYPE_ECHO_REPLY;
    req_icmp_hdr->code = 0;
    req_icmp_hdr->checksum16 = 0;
    req_icmp_hdr->id16= ((icmp_hdr_t *)req_buf->data)->id16;
    req_icmp_hdr->seq16= ((icmp_hdr_t *)req_buf->data)->seq16;
    memcpy(txbuf.data + sizeof(icmp_hdr_t), req_buf->data + sizeof(icmp_hdr_t), req_buf->len - sizeof(icmp_hdr_t));
    req_icmp_hdr->checksum16 = swap16(checksum16((uint16_t *)txbuf.data, txbuf.len));
    ip_out(&txbuf, src_ip, NET_PROTOCOL_ICMP);
}

/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_ip 源ip地址
 */
void icmp_in(buf_t *buf, uint8_t *src_ip) {
    if (buf->len < sizeof(icmp_hdr_t)) {
        return;
    }
    icmp_hdr_t *icmp_hdr = (icmp_hdr_t *)buf->data;

    if (icmp_hdr->type == ICMP_TYPE_ECHO_REQUEST) {
        icmp_resp(buf, src_ip);
    } else if (icmp_hdr->type == ICMP_TYPE_ECHO_REPLY) {
        // 处理Echo Reply：查找对应发送请求，计算RTT并打印

        uint16_t id = swap16(icmp_hdr->id16);
        uint16_t seq = swap16(icmp_hdr->seq16);

        for (int i = 0; i < record_idx; i++) {
            if (records[i].id == id && records[i].seq == seq && !records[i].received) {
                _sleep(0.5);//
                clock_t now = clock();
                double rtt_ms = 1000.0 * (now - records[i].send_time) / CLOCKS_PER_SEC;
                if (rtt_ms < min_rtt) min_rtt = rtt_ms;
                if (rtt_ms > max_rtt) max_rtt = rtt_ms;
                total_rtt += rtt_ms;
                recv_count++;
                records[i].received = 1; 
                printf("%d bytes from %d.%d.%d.%d: icmp_seq=%d ttl=%d time=%.2f ms\n",
                       buf->len, src_ip[0], src_ip[1], src_ip[2], src_ip[3],
                       seq, 64 , rtt_ms);
                break;
            }
        }
    }
}


/**
 * @brief 发送icmp不可达
 *
 * @param recv_buf 收到的ip数据包
 * @param src_ip 源ip地址
 * @param code icmp code，协议不可达或端口不可达
 */
void icmp_unreachable(buf_t *recv_buf, uint8_t *src_ip, icmp_code_t code) {
    buf_init(&txbuf, sizeof(icmp_hdr_t) + sizeof(ip_hdr_t) + 8);
    icmp_hdr_t *icmp_head = (icmp_hdr_t *)txbuf.data;
    icmp_head->type= ICMP_TYPE_UNREACH;
    icmp_head->code= (uint8_t)code;
    icmp_head->checksum16=0;
    icmp_head->id16=0;
    icmp_head->seq16=0;
    memcpy(txbuf.data + sizeof(icmp_hdr_t), recv_buf->data, sizeof(ip_hdr_t) + 8);
    icmp_head->checksum16=swap16(checksum16((uint16_t *)txbuf.data, txbuf.len));
    ip_out(&txbuf, src_ip, NET_PROTOCOL_ICMP);
}


void icmp_ping(uint8_t *src_ip)
{
    if (record_idx >= 4) return; // 限制只发4次

    buf_init(&txbuf, sizeof(icmp_hdr_t));
    icmp_hdr_t *icmp_head = (icmp_hdr_t *)txbuf.data;
    
    icmp_head->type = ICMP_TYPE_ECHO_REQUEST;//设为8
    icmp_head->code = 0; 
    icmp_head->checksum16 = 0;

    uint16_t current_pid = (uint16_t)getpid();
    uint16_t current_seq = record_idx + 1;
    icmp_head->id16 = swap16(current_pid);
    icmp_head->seq16 = swap16(current_seq); 
    // 记录发送时状态
    records[record_idx].id = current_pid;
    records[record_idx].seq = current_seq;
    records[record_idx].send_time = clock();
    records[record_idx].received = 0;
    record_idx++;
    icmp_head->checksum16 = swap16(checksum16((uint16_t *)txbuf.data, txbuf.len));
    ip_out(&txbuf, src_ip, NET_PROTOCOL_ICMP);
}



void icmp_print_stats() {
    printf("--- Ping statistics ---");
    printf("%d packets transmitted, %d received, %d%% packet loss",
           record_idx, recv_count, 
           (record_idx - recv_count) * 100 / (record_idx > 0 ? record_idx : 1));
    
    if (recv_count > 0) {
        printf("rtt min/avg/max = %.3f/%.3f/%.3f ms",
               min_rtt, total_rtt / recv_count, max_rtt);
    }
}

/**
 * @brief 初始化icmp协议
 *
 */
void icmp_init() {
    net_add_protocol(NET_PROTOCOL_ICMP, icmp_in);
}