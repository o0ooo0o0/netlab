#include "ip.h"

#include "arp.h"
#include "ethernet.h"
#include "icmp.h"
#include "net.h"

uint32_t ID_COUNTER = 0;  // 定义并初始化，仅一次

typedef struct temp/*用于表示每个ip的分片到达的情况*/
{
    int ip_id;
    int is_finished;
    int cur_len; //当前已经加入的分片长度（乘以8之后的）
    int total_len;//要等到接收到mf=0的片段才能确定
    buf_t* rebuild_buf;
}temp_t;

static map_t ip_table;

/**
 * 
 */
void rebuild_ip(temp_t* ip_buf,buf_t*buf){
    ip_hdr_t *head = (ip_hdr_t *)buf->data;
    buf_remove_header(buf,head->hdr_len * 4);
    uint16_t flags=swap16(head->flags_fragment16);
    uint16_t offset=(flags & 0x1FFF)*8;

    
    if((flags& IP_MORE_FRAGMENT)==0)//这里还不清楚要不要使用大小端转换后的来比较
    {
        ip_buf->total_len=offset+swap16(head->total_len16)-head->hdr_len*4;  
    }
    ip_buf->cur_len+=swap16(head->total_len16)-head->hdr_len*4;
    memcpy(ip_buf->rebuild_buf->data+offset,buf->data,swap16(head->total_len16)-head->hdr_len*4);
    
    if(ip_buf->total_len==ip_buf->cur_len)
    {
        buf_t valid_data;
        buf_init(&valid_data,ip_buf->total_len);
        // 从ip_buf->rebuild_buf->data的起始位置拷贝total_len长度的数据到valid_data
        memcpy(valid_data.data, ip_buf->rebuild_buf->data, ip_buf->total_len);
        printf("send");
        if (net_in(&valid_data, head->protocol, head->src_ip) == -1)
            {  
                printf("不可达");/*暂时先不考虑不可达*/
            }
    }
}


/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_mac 源mac地址
 */
void ip_in(buf_t *buf, uint8_t *src_mac) {
    if (buf->len < sizeof(ip_hdr_t)) {
        return;
    }
    ip_hdr_t *head = (ip_hdr_t *)buf->data;
    /* 基本字段合理性检查：版本和 hdr_len */
    if (head->version != IP_VERSION_4) {
        return;
    }
    if (head->hdr_len < 5) { /* 最小 20 字节 */
        return;
    }
    size_t hdr_bytes = head->hdr_len * 4;
    if (hdr_bytes > buf->len) {
        return;
    }
    /* total_len16 在包里是网络序，先转换为主机序再比较 */
    uint16_t total_len = swap16(head->total_len16);
    if (total_len > buf->len || total_len < hdr_bytes) {
        return;
    }
        /* 校验和验证：包内的校验字段为网络序，要与计算结果做相同序比较 */
    uint16_t recv_ck = head->hdr_checksum16; /* 网络序 */
    head->hdr_checksum16 = 0;
    uint16_t calc_ck = checksum16((uint16_t *)head, hdr_bytes); /* host-order result */
    /* 将计算结果转为网络序再与包内字段比较 */
    if (recv_ck != swap16(calc_ck)) {
        return;
    }
    head->hdr_checksum16 = recv_ck;
    /* 目的地址不是本机则丢弃 */
    if (memcmp(head->dst_ip, net_if_ip, NET_IP_LEN) != 0) {
        return;
    }
    /* 按 total_len 去除尾部 padding（注意 total_len 是 host-order） */
    if (total_len < buf->len) {
        buf_remove_padding(buf, buf->len - total_len);
    }


    uint16_t flags=head->flags_fragment16;///????
    uint16_t offset=flags & 0x1fff;

    if((flags & IP_DF_FRAGMENT)==0||offset!=0)/*允许分片或者偏移不为0则进入（注意，最后一片是不允许分片的，但是最后一片也要进入if块里，所以加个offset来判断）*/ ///这里还不清楚要不要使用大小端转换后的来比较
    {
       uint16_t key=head->id16;//不要直接传入&head->id16这样的包内地址作为map_key，先复制成局部变量再传地址
       temp_t* ip_buf=map_get(&ip_table,&key);
       if(ip_buf==NULL)
       {
            ip_buf = malloc(sizeof(temp_t));
            if (!ip_buf) {
                // 申请失败，直接返回或者处理错误
                return;
            }
            memset(ip_buf,0,sizeof(temp_t));
            ip_buf->rebuild_buf = malloc(REBUILD_BUF_MAX_LEN);
            ip_buf->ip_id=swap16(head->id16);
            ip_buf->is_finished=0;
            ip_buf->cur_len=0;
            ip_buf->total_len=0;
            if (!ip_buf->rebuild_buf) {
                free(ip_buf);
                return;
            }
            buf_init(ip_buf->rebuild_buf,REBUILD_BUF_MAX_LEN);
            rebuild_ip(ip_buf,buf);
            map_set(&ip_table,&key,ip_buf);
       }
       else{
            rebuild_ip(ip_buf,buf);
       }
    }
    else{
        /* 去掉 IP 头部 */
        buf_remove_header(buf, hdr_bytes);
        //if (net_in(buf, head->protocol, src_mac) == -1) 原先的代码，只适用于ethernet层，因为只有它调用上层时要传入mac。在更上层调用net_in时要使用ip地址！！！！！
        if (net_in(buf, head->protocol, head->src_ip) == -1) {  
            /* 未知协议 -> 发送 ICMP 不可达 */
            buf_add_header(buf, sizeof(ip_hdr_t));
            ip_hdr_t *new_head = (ip_hdr_t *)buf->data;
            memcpy(new_head, head, hdr_bytes);
            icmp_unreachable(buf, head->src_ip, ICMP_CODE_PROTOCOL_UNREACH);
        }
    }
}


/**
 * @brief 处理一个要发送的ip分片
 *
 * @param buf 要发送的分片
 * @param ip 目标ip地址
 * @param protocol 上层协议
 * @param id 数据包id
 * @param offset 分片offset，必须被8整除
 * @param mf 分片mf标志，是否有下一个分片
 */
void ip_fragment_out(buf_t *buf, uint8_t *ip, net_protocol_t protocol, int id, uint16_t offset, int mf) {
    ip_hdr_t *head = (ip_hdr_t *)buf->data;
    head->version = IP_VERSION_4;
    head->hdr_len = sizeof(ip_hdr_t) / 4;
    head->tos = 0;

    /* total_len16/id 都以网络字节序写入包中 */
    head->total_len16 = swap16((uint16_t)buf->len);
    head->id16 = swap16((uint16_t)id);

    /* flags + fragment offset：offset 参数为字节，放入 8 字节 单位的低13位 */
    uint16_t fo = (uint16_t)((offset / 8) & 0x5FFF);
    if (mf) {
        fo |= IP_MORE_FRAGMENT; /* 假定 IP_MORE_FRAGMENT 为 0x2000 */
    }
    head->flags_fragment16 = swap16(fo);

    head->ttl = 64;
    head->protocol = (uint8_t)protocol;

    memcpy(head->src_ip, net_if_ip, NET_IP_LEN);
    memcpy(head->dst_ip, ip, NET_IP_LEN);

    /* 先置0计算校验，再写回（以网络序保存） */
    head->hdr_checksum16 = 0;
    uint16_t cs = checksum16((uint16_t *)head, head->hdr_len * 4); /* host-order */
    head->hdr_checksum16 = swap16(cs);

    arp_out(buf, ip);
}

/**
 * @brief 处理一个要发送的ip数据包
 *
 * @param buf 要处理的包
 * @param ip 目标ip地址
 * @param protocol 上层协议
 */
void ip_out(buf_t *buf, uint8_t *ip, net_protocol_t protocol) {

    const size_t mtu_payload = ETHERNET_MAX_TRANSPORT_UNIT - sizeof(ip_hdr_t);
    if (mtu_payload == 0) return;

    /* 非尾片长度须为 8 字节对齐 */
    size_t frag_unit = (mtu_payload / 8) * 8;
    if (frag_unit == 0) frag_unit = mtu_payload;

    size_t remaining = buf->len;
    size_t offset_bytes = 0;


    while (remaining > 0) {
        size_t this_len;
        int mf = 0;
        if (remaining > frag_unit) {
            this_len = frag_unit;
            mf = 1;
        } else {
            this_len = remaining;
            mf = 0;
        }

        buf_t fragment_buf;
        buf_init(&fragment_buf, this_len);
        memcpy(fragment_buf.data, buf->data + offset_bytes, this_len);
        buf_add_header(&fragment_buf, sizeof(ip_hdr_t));

        ip_fragment_out(&fragment_buf, ip, protocol, ID_COUNTER++, (uint16_t)offset_bytes, mf);

        offset_bytes += this_len;
        remaining -= this_len;

    }
}

/**
 * @brief 初始化ip协议
 *
 */
void ip_init() {
    net_add_protocol(NET_PROTOCOL_IP, ip_in);
    map_init(&ip_table, 
            2,                    // key_len: uint16_t = 2字节
            sizeof(temp_t),       // value_len
            MAX_WAIT_FRAGMENT,    // max_size: 最大条目数
            3,                    // timeout: 超时时间
            NULL,                 // key_compare: NULL则使用默认memcmp
            NULL);                // value_constuctor: NULL则使用默认memcpy
}