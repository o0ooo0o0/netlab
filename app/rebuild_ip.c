#include "arp.h"
#include "driver.h"
#include "ethernet.h"
#include "ip.h"
#include "icmp.h"
#include "testing/log.h"
#include <string.h>
#include <time.h> 

uint8_t target_ip[4] = {192,168,127,1}; 
uint8_t src_ip[4] = {192,168,127,2}; 


void udp_handler(uint8_t *data, size_t len, uint8_t *src_ip, uint16_t src_port) {
    printf("recv udp packet from %s:%u len=%zu\n", iptos(src_ip), src_port, len);
    for (int i = 0; i < len; i++)
        putchar(data[i]);
    putchar('\n');
    udp_send(data, len, 60000, src_ip, src_port);  // 发送udp包
}

int main(){

    uint8_t* data1;
    memset(data1,1,(ETHERNET_MAX_TRANSPORT_UNIT*5)/2);
    uint8_t* data2;
    memset(data2,1,(ETHERNET_MAX_TRANSPORT_UNIT*5)/2);

    udp_send(data1, (ETHERNET_MAX_TRANSPORT_UNIT*5)/2, 60000, target_ip, 57800);
    udp_send(data2, (ETHERNET_MAX_TRANSPORT_UNIT*5)/2, 60000, target_ip, 57800);

    printf("-----------");



}