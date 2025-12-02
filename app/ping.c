#include "arp.h"
#include "driver.h"
#include "ethernet.h"
#include "ip.h"
#include "icmp.h"
#include "testing/log.h"
#include <string.h>
#include <time.h> 

extern void icmp_print_stats();

// 目标 IP 
uint8_t target_ip[4] = {192,168,127,1}; 

int main(int argc, char const *argv[]) {
    if (net_init() == -1) {
        printf("net init failed.");
        return -1;
    }
    printf("PING %d.%d.%d.%d (%d.%d.%d.%d) 56(84) bytes of data.",
           target_ip[0], target_ip[1], target_ip[2], target_ip[3],
           target_ip[0], target_ip[1], target_ip[2], target_ip[3]);

    time_t last_send_time = 0;
    int send_count = 0;
    int done = 0;
    time_t wait_start = 0;
    while (1) {
        net_poll(); 
        time_t now = time(NULL);
        //每秒一次，共4次
        if (send_count <= 4) {
            if (now - last_send_time >= 1) {
                icmp_ping(target_ip);
                last_send_time = now;
                send_count++;
            }
        } 
        else {
            if (wait_start == 0) wait_start = now;
            // 多等待2秒以接收回复
            if (now - wait_start >= 2) {
                done = 1;
            }
        }
        if (done) break;
    }

    icmp_print_stats();
    return 0;
}
