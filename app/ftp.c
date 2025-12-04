#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <dirent.h>
#include <unistd.h>
#include <time.h>
#include "driver.h"
#include "net.h"
#include "tcp.h"

// ==================== 配置定义 ====================
#define FTP_ROOT_DIR "./ftp_root"
#define BUF_SIZE 4096
#define MAX_PATH_LEN 256
#define DATA_PORT_BASE 3000
#define MAX_FILE_SIZE (100 * 1024 * 1024)  // 最大文件100MB

// ==================== 会话状态定义 ====================
typedef enum {
    FTP_STATE_WAIT_USER,
    FTP_STATE_WAIT_PASS,
    FTP_STATE_LOGGED_IN
} ftp_login_state_t;

typedef enum {
    DATA_MODE_NONE,
    DATA_MODE_PASV,
    DATA_MODE_PORT
} data_mode_t;

typedef enum {
    TRANSFER_NONE,
    TRANSFER_LIST,
    TRANSFER_RETR,
    TRANSFER_STOR
} transfer_type_t;

// FTP会话结构体
typedef struct {
    int welcome_sent;
    ftp_login_state_t login_state;
    char username[64];
    char current_dir[MAX_PATH_LEN];  // 相对于FTP_ROOT_DIR的路径
    
    // 数据连接相关
    data_mode_t data_mode;
    uint16_t data_port;
    tcp_conn_t *data_conn;
    int data_conn_ready;
    
    // 传输状态
    transfer_type_t transfer_type;
    char transfer_filename[MAX_PATH_LEN];
    FILE *transfer_file;
    int data_transfer_finished;
    
    // REST命令支持（断点续传）
    long rest_offset;
} ftp_session_t;

static ftp_session_t g_session = {0};

// ==================== 工具函数 ====================

// 初始化会话
void session_init(ftp_session_t *session) {
    memset(session, 0, sizeof(ftp_session_t));
    session->login_state = FTP_STATE_WAIT_USER;
    strcpy(session->current_dir, "/");
    session->data_mode = DATA_MODE_NONE;
    session->transfer_type = TRANSFER_NONE;
    session->data_transfer_finished=0;
    strcpy(session->username, "anonymous");
}




// 构建完整的文件系统路径
int build_full_path(const char *relative_path, char *full_path, size_t full_path_size) {
    // 安全检查：防止目录穿越攻击
    if (strstr(relative_path, "..") != NULL) {
        return -1;  // 非法路径
    }
    
    if (relative_path[0] == '/') {
        snprintf(full_path, full_path_size, "%s%s", FTP_ROOT_DIR, relative_path);
    } else {
        snprintf(full_path, full_path_size, "%s%s/%s", FTP_ROOT_DIR, g_session.current_dir, relative_path);
    }
    return 0;
}


/*主动发起tcp挥手*/
void tcp_disconnect(uint8_t *src_ip){
    buf_t rxbuf;
    buf_init(&rxbuf,0);
    tcp_out(g_session.data_conn,&rxbuf,g_session.data_port,src_ip,g_session.data_conn->port_remote,TCP_FLG_FIN|TCP_FLG_ACK); ///主动发起断连的要设FIN和ACK
    g_session.data_conn->state=TCP_STATE_FIN_WAIT1;
}


// 检查文件是否存在
int file_exists(const char *path) {
    struct stat st;
    return (stat(path, &st) == 0);
}

// 检查是否是目录
int is_directory(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return S_ISDIR(st.st_mode);
}

// 检查文件是否可读
int file_readable(const char *path) {
    return (access(path, R_OK) == 0);
}

// 检查目录是否可写
int dir_writable(const char *path) {
    return (access(path, W_OK) == 0);
}

// 获取文件大小
long get_file_size(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return st.st_size;
}

// 获取磁盘剩余空间（简化实现）
long get_free_space(const char *path) {
    // 简化实现，返回一个较大的值
    // 实际应该使用 statvfs() 函数
    return 1024 * 1024 * 1024;  // 1GB
}

// 去除命令末尾的\r

void trim_crlf(char *str, size_t *len) {
    while (*len > 0 && (str[*len - 1] == '\r' || str[*len - 1] == '\n')) {
        str[--(*len)] = '\0';
    }
}

// ==================== 数据连接处理 ====================

// 数据连接回调函数
void data_handler(tcp_conn_t *tcp_conn, uint8_t *data, size_t len, uint8_t *src_ip, uint16_t src_port) {

    if (tcp_conn->state == TCP_STATE_ESTABLISHED) {

        if(g_session.data_conn_ready==1)   //
        {
            // 如果是上传模式，接收数据写入文件
            if (g_session.transfer_type == TRANSFER_STOR && g_session.transfer_file != NULL) {
                if (len > 0) {
                    fwrite(data, 1, len, g_session.transfer_file);
                }
            }
        }
        g_session.data_conn = tcp_conn;
        g_session.data_conn_ready = 1;
        
    } 
    else {
        if(tcp_conn->state == TCP_STATE_FIN_WAIT1)//如果是接收到的是第二次挥手
        {
            // 数据连接关闭
            if (g_session.transfer_file != NULL) {
                fclose(g_session.transfer_file);
                g_session.transfer_file = NULL;
            }
            g_session.data_conn_ready = 0;
            g_session.data_conn = NULL;
            g_session.transfer_type = TRANSFER_NONE;
        }
        if(tcp_conn->state == TCP_STATE_CLOSE_WAIT)//如果是收到第一次挥手
        {
            // 数据连接关闭
            if (g_session.transfer_file != NULL) {
                fclose(g_session.transfer_file);
                g_session.transfer_file = NULL;
            }
            g_session.data_conn_ready = 0;
            g_session.transfer_type = TRANSFER_NONE;
            g_session.data_transfer_finished=1;
        }

    }
}

// 打开数据端口监听
int open_data_port(uint16_t port) {
    tcp_open(port, data_handler);
    return 0;
}

// ==================== 目录列表生成 ====================

// 生成目录列表（类似 ls -l 格式）
int generate_dir_list(const char *dir_path, char *buffer, size_t buf_size) {
    DIR *dir = opendir(dir_path);
    if (dir == NULL) {
        return -1;
    }
    
    size_t offset = 0;
    struct dirent *entry;
    
    while ((entry = readdir(dir)) != NULL && offset < buf_size - 256) {
        // 跳过 . 和 ..
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        
        char full_path[MAX_PATH_LEN];
        snprintf(full_path, sizeof(full_path), "%s/%s", dir_path, entry->d_name);
        
        struct stat st;
        if (stat(full_path, &st) != 0) {
            continue;
        }
        
        // 格式化时间
        struct tm *tm_info = localtime(&st.st_mtime);
        char time_str[32];
        strftime(time_str, sizeof(time_str), "%b %d %H:%M", tm_info);
        
        // 生成类似 ls -l 的输出格式
        char perm[11] = "----------";
        if (S_ISDIR(st.st_mode)) perm[0] = 'd';
        if (st.st_mode & S_IRUSR) perm[1] = 'r';
        if (st.st_mode & S_IWUSR) perm[2] = 'w';
        if (st.st_mode & S_IXUSR) perm[3] = 'x';
        if (st.st_mode & S_IRGRP) perm[4] = 'r';
        if (st.st_mode & S_IWGRP) perm[5] = 'w';
        if (st.st_mode & S_IXGRP) perm[6] = 'x';
        if (st.st_mode & S_IROTH) perm[7] = 'r';
        if (st.st_mode & S_IWOTH) perm[8] = 'w';
        if (st.st_mode & S_IXOTH) perm[9] = 'x';
        
        offset += snprintf(buffer + offset, buf_size - offset,
            "%s 1 ftp ftp %8ld %s %s\r",
            perm, (long)st.st_size, time_str, entry->d_name);
    }
    
    closedir(dir);
    return offset;
}

// ==================== FTP命令处理函数 ====================

void send_response(tcp_conn_t *conn, const char *resp, uint8_t *src_ip, uint16_t src_port) {
    tcp_send(conn, (uint8_t*)resp, strlen(resp), 21, src_ip, src_port);
}

// 处理 USER 命令
void handle_USER(tcp_conn_t *conn, char *arg, uint8_t *src_ip, uint16_t src_port) {
    if (arg && strlen(arg) > 0) {
        strncpy(g_session.username, arg, sizeof(g_session.username) - 1);
        g_session.login_state = FTP_STATE_WAIT_PASS;
        //send_response(conn, "331 Please specify the password.\r\n", src_ip, src_port);
        const char *response = "331 Please specify password.\r\n";
        tcp_send(conn, (uint8_t*)response, strlen(response), 21, src_ip, src_port);
    } else {
        send_response(conn, "501 Syntax error in parameters.\r\n", src_ip, src_port);
    }
}

// 处理 PASS 命令
void handle_PASS(tcp_conn_t *conn, char *arg, uint8_t *src_ip, uint16_t src_port) {
    if (g_session.login_state != FTP_STATE_WAIT_PASS) {
        send_response(conn, "503 Login with USER first.\r", src_ip, src_port);
        return;
    }
    
    // 简化验证：匿名登录或任意密码
    if (strcmp(g_session.username, "anonymous") == 0 || strlen(arg) > 0) {
        g_session.login_state = FTP_STATE_LOGGED_IN;
        send_response(conn, "230 Login successful.\r", src_ip, src_port);
    } else {
        send_response(conn, "530 Login incorrect.\r", src_ip, src_port);
        g_session.login_state = FTP_STATE_WAIT_USER;
    }
}

// 处理 SYST 命令
void handle_SYST(tcp_conn_t *conn, uint8_t *src_ip, uint16_t src_port) {
    send_response(conn, "215 UNIX Type: L8\r", src_ip, src_port);
}

//处理 OPT 命令
void handle_OPTS(tcp_conn_t *conn, uint8_t *src_ip, uint16_t src_port)
{
    send_response(conn, "200 UTF8 set to on\r\n",src_ip, src_port);
}

// 处理 FEAT 命令
void handle_FEAT(tcp_conn_t *conn, uint8_t *src_ip, uint16_t src_port) {
    const char *resp = 
        "211-Features:\r"
        " UTF8\r"
        " SIZE\r"
        " MDTM\r"
        " REST STREAM\r"
        " PASV\r"
        "211 End\r";
    send_response(conn, resp, src_ip, src_port);
}

// 处理 PWD 命令
void handle_PWD(tcp_conn_t *conn, uint8_t *src_ip, uint16_t src_port) {
    char resp[128];
    snprintf(resp, sizeof(resp), "257 \"%s\" is current directory\r", g_session.current_dir);
    send_response(conn, resp, src_ip, src_port);
}

// 处理 CWD 命令（切换目录）
void handle_CWD(tcp_conn_t *conn, char *arg, uint8_t *src_ip, uint16_t src_port) {
    if (!arg || strlen(arg) == 0) {
        send_response(conn, "501 Syntax error.\r", src_ip, src_port);
        return;
    }
    
    char full_path[MAX_PATH_LEN];
    if (build_full_path(arg, full_path, sizeof(full_path)) != 0) {
        send_response(conn, "550 Permission denied.\r", src_ip, src_port);
        return;
    }
    
    if (!is_directory(full_path)) {
        send_response(conn, "550 Directory not found.\r", src_ip, src_port);
        return;
    }
    
    // 更新当前目录
    if (arg[0] == '/') {
        strncpy(g_session.current_dir, arg, sizeof(g_session.current_dir) - 1);
    } else {
        if (strcmp(g_session.current_dir, "/") == 0) {
            snprintf(g_session.current_dir, sizeof(g_session.current_dir), "/%s", arg);
        } else {
            strncat(g_session.current_dir, "/", sizeof(g_session.current_dir) - strlen(g_session.current_dir) - 1);
            strncat(g_session.current_dir, arg, sizeof(g_session.current_dir) - strlen(g_session.current_dir) - 1);
        }
    }
    
    send_response(conn, "250 Directory successfully changed.\r", src_ip, src_port);
}

// 处理 CDUP 命令（返回上级目录）
void handle_CDUP(tcp_conn_t *conn, uint8_t *src_ip, uint16_t src_port) {
    // 找到最后一个 /
    char *last_slash = strrchr(g_session.current_dir, '/');
    if (last_slash && last_slash != g_session.current_dir) {
        *last_slash = '\0';
    } else {
        strcpy(g_session.current_dir, "/");
    }
    send_response(conn, "250 Directory successfully changed.\r", src_ip, src_port);
}

// 处理 TYPE 命令
void handle_TYPE(tcp_conn_t *conn, char *arg, uint8_t *src_ip, uint16_t src_port) {
    if (arg && (arg[0] == 'I' || arg[0] == 'i')) {
        send_response(conn, "200 Switching to Binary mode.\r", src_ip, src_port);
    } else if (arg && (arg[0] == 'A' || arg[0] == 'a')) {
        send_response(conn, "200 Switching to ASCII mode.\r", src_ip, src_port);
    } else {
        send_response(conn, "504 Command not implemented for that parameter.\r", src_ip, src_port);
    }
}

// 处理 PASV 命令
/*客户端发起数据连接（而不是服务器）
服务器"被动"等待客户端连接*/
void handle_PASV(tcp_conn_t *conn, uint8_t *src_ip, uint16_t src_port) {
    static uint16_t port_counter = 0;
    g_session.data_port = DATA_PORT_BASE + (port_counter++ % 100);
    g_session.data_mode = DATA_MODE_PASV;
    g_session.data_conn_ready = 0;
    
    // 打开数据端口监听
    open_data_port(g_session.data_port);
    
    uint8_t p1 = g_session.data_port >> 8;
    uint8_t p2 = g_session.data_port & 0xFF;
    
    char resp[128];
    // 假设服务器IP是192.168.127.2
    snprintf(resp, sizeof(resp), "227 Entering Passive Mode (192,168,127,2,%d,%d).\r", p1, p2);
    send_response(conn, resp, src_ip, src_port);
}

// 处理 SIZE 命令
void handle_SIZE(tcp_conn_t *conn, char *arg, uint8_t *src_ip, uint16_t src_port) {
    if (!arg || strlen(arg) == 0) {
        send_response(conn, "501 Syntax error.\r", src_ip, src_port);
        return;
    }
    
    char full_path[MAX_PATH_LEN];
    if (build_full_path(arg, full_path, sizeof(full_path)) != 0) {
        send_response(conn, "550 Permission denied.\r", src_ip, src_port);
        return;
    }
    
    long size = get_file_size(full_path);
    if (size < 0) {
        send_response(conn, "550 Could not get file size.\r", src_ip, src_port);
        return;
    }
    
    char resp[64];
    snprintf(resp, sizeof(resp), "213 %ld\r", size);
    send_response(conn, resp, src_ip, src_port);
}

// 处理 LIST 命令
void handle_LIST(tcp_conn_t *conn, char *arg, uint8_t *src_ip, uint16_t src_port) {
    if (g_session.data_mode == DATA_MODE_NONE) {
        send_response(conn, "425 Use PASV or PORT first.\r\n", src_ip, src_port);
        return;
    }
    
    // 构建目录路径
    char full_path[MAX_PATH_LEN];
    if (arg && strlen(arg) > 0 && arg[0] != '-') {
        if (build_full_path(arg, full_path, sizeof(full_path)) != 0) {
            send_response(conn, "550 Permission denied.\r\n", src_ip, src_port);
            return;
        }
    } else {
        // 当前目录
        if (strcmp(g_session.current_dir, "/") == 0) {
            snprintf(full_path, sizeof(full_path), "%s", FTP_ROOT_DIR);
        } else {
            snprintf(full_path, sizeof(full_path), "%s%s", FTP_ROOT_DIR, g_session.current_dir);
        }
    }
    
    printf("[LIST] Directory: %s\n", full_path);
    
    // 检查目录是否存在
    if (!is_directory(full_path)) {
        send_response(conn, "550 Directory not found.\r", src_ip, src_port);
        return;
    }
    
    // 生成目录列表
    char list_buffer[BUF_SIZE * 4] = {0};
    int list_len = generate_dir_list(full_path, list_buffer, sizeof(list_buffer));
    
    if (list_len < 0) {
        send_response(conn, "550 Failed to open directory.\r", src_ip, src_port);
        return;
    }
    
    printf("[LIST] Generated listing (%d bytes):%s\n", list_len, list_buffer);
    
    // 发送150响应 - 告诉客户端准备接收数据
    send_response(conn, "150 Here comes the directory listing.\r", src_ip, src_port);
    
    // 等待数据连接就绪
    int timeout_ms = 5000;  // 5秒超时
    int elapsed_ms = 0;
    
    while (!g_session.data_conn_ready && elapsed_ms < timeout_ms) {
        net_poll();  // 处理网络事件
        sleep(1);  // 休眠10ms
        elapsed_ms += 10;
    }
    
    if (!g_session.data_conn_ready || !g_session.data_conn) {
        printf("[LIST] Data connection timeout!\n");
        send_response(conn, "425 Can't open data connection.\r\n", src_ip, src_port);
        g_session.data_mode = DATA_MODE_NONE;
        return;
    }
    
    printf("[LIST] Data connection ready, sending data...\n");
    
    // 通过数据连接发送目录列表
    if (list_len > 0) {
        // 注意：这里需要根据你的 tcp_send 函数签名调整参数
        tcp_send(g_session.data_conn, (uint8_t*)list_buffer, list_len, g_session.data_port,src_ip, g_session.data_conn->port_remote);
    }
    
    // 等待数据发送完成
    sleep(1);
    
    // 关闭数据连接（重要！）

    tcp_disconnect(src_ip);

    // 发送226响应 - 传输完成
    send_response(conn, "226 Directory send OK.\r\n", src_ip, src_port);
    sleep(1);
    // 重置数据连接状态
    g_session.data_mode = DATA_MODE_NONE;
    g_session.data_conn_ready = 0;
    //g_session.data_conn = NULL;
    
    printf("[LIST] Complete.\n");
}

//处理MDTM(简化版，返回固定数据)
void handle_MDTM(tcp_conn_t *conn, char *command, uint8_t *src_ip, uint16_t src_port) {
    // 直接返回成功响应（使用当前时间）
    time_t now = time(NULL);
    struct tm *timeinfo = localtime(&now);
    char time_str[15];
    strftime(time_str, sizeof(time_str), "%Y%m%d%H%M%S", timeinfo);
    char response[64];
    snprintf(response, sizeof(response), "213 %s\r\n", time_str);
    send_response(conn, response, src_ip, src_port);
}

// 处理 RETR 命令（文件下载）
void handle_RETR(tcp_conn_t *conn, char *arg, uint8_t *src_ip, uint16_t src_port) {
    if (g_session.login_state != FTP_STATE_LOGGED_IN) {
        send_response(conn, "530 Please login first.\r", src_ip, src_port);
        return;
    }
    
    if (g_session.data_mode == DATA_MODE_NONE) {
        send_response(conn, "425 Use PASV or PORT first.\r", src_ip, src_port);
        return;
    }
    
    if (!arg || strlen(arg) == 0) {
        send_response(conn, "501 Syntax error.\r", src_ip, src_port);
        return;
    }
    
    // 构建完整路径
    char full_path[MAX_PATH_LEN];
    if (build_full_path(arg, full_path, sizeof(full_path)) != 0) {
        send_response(conn, "550 Permission denied.\r", src_ip, src_port);
        return;
    }
    
    // 检查文件是否存在
    if (!file_exists(full_path)) {
        send_response(conn, "550 File not found.\r", src_ip, src_port);
        return;
    }
    
    // 检查是否是目录
    if (is_directory(full_path)) {
        send_response(conn, "550 Not a regular file.\r", src_ip, src_port);
        return;
    }
    
    // 检查文件是否可读
    if (!file_readable(full_path)) {
        send_response(conn, "550 Permission denied.\r", src_ip, src_port);
        return;
    }
    
    // 打开文件
    FILE *fp = fopen(full_path, "rb");
    if (!fp) {
        send_response(conn, "550 Failed to open file.\r", src_ip, src_port);
        return;
    }
    
    // 支持断点续传
    if (g_session.rest_offset > 0) {
        fseek(fp, g_session.rest_offset, SEEK_SET);
        g_session.rest_offset = 0;
    }
    
    // 发送150响应
    long file_size = get_file_size(full_path);
    char resp150[128];
    snprintf(resp150, sizeof(resp150), 
             "150 Opening BINARY mode data connection for %s (%ld bytes).\r", 
             arg, file_size);
    send_response(conn, resp150, src_ip, src_port);  ///150请求是请求创建一条数据通路
    
    // 等待数据连接就绪
    int wait_count = 0;
    while (!g_session.data_conn_ready && wait_count < 100) {
        net_poll();
        wait_count++;
    }
    
    if (g_session.data_conn_ready && g_session.data_conn) {
        // 读取文件并发送
        char buffer[BUF_SIZE];
        size_t bytes_read;
        
        while ((bytes_read = fread(buffer, 1, sizeof(buffer), fp)) > 0) {
            tcp_send(g_session.data_conn, (uint8_t*)buffer, bytes_read,
                     g_session.data_port, src_ip, g_session.data_conn->port_remote);  //通过数据路传
        }
        
        send_response(conn, "226 Transfer complete.\r\n", src_ip, src_port);
    } else {
        send_response(conn, "425 Failed to establish data connection.\r", src_ip, src_port);
    }

    tcp_disconnect(src_ip);
    fclose(fp);
    g_session.data_mode = DATA_MODE_NONE;
    g_session.data_conn_ready = 0;
}

// 处理 STOR 命令（文件上传）
void handle_STOR(tcp_conn_t *conn, char *arg, uint8_t *src_ip, uint16_t src_port) {
    if (g_session.login_state != FTP_STATE_LOGGED_IN) {
        send_response(conn, "530 Please login first.\r", src_ip, src_port);
        return;
    }
    
    if (g_session.data_mode == DATA_MODE_NONE) {
        send_response(conn, "425 Use PASV or PORT first.\r", src_ip, src_port);
        return;
    }
    
    if (!arg || strlen(arg) == 0) {
        send_response(conn, "501 Syntax error.\r", src_ip, src_port);
        return;
    }
    
    // 构建完整路径
    char full_path[MAX_PATH_LEN];
    if (build_full_path(arg, full_path, sizeof(full_path)) != 0) {
        send_response(conn, "550 Permission denied.\r", src_ip, src_port);
        return;
    }
    
    // 获取目录路径，检查写权限
    char dir_path[MAX_PATH_LEN];
    snprintf(dir_path, sizeof(dir_path), "%s%s", FTP_ROOT_DIR, g_session.current_dir);
    
    if (!dir_writable(dir_path)) {
        send_response(conn, "550 Permission denied.\r", src_ip, src_port);
        return;
    }
    
    // 检查磁盘空间
    if (get_free_space(dir_path) < MAX_FILE_SIZE) {
        send_response(conn, "452 Insufficient storage space.\r", src_ip, src_port);
        return;
    }
    
    // 打开文件准备写入
    FILE *fp = fopen(full_path, "wb");
    if (!fp) {
        send_response(conn, "550 Failed to create file.\r", src_ip, src_port);
        return;
    }
    
    // 支持断点续传
    if (g_session.rest_offset > 0) {
        fseek(fp, g_session.rest_offset, SEEK_SET);
        g_session.rest_offset = 0;
    }
    
    g_session.transfer_file = fp;
    g_session.transfer_type = TRANSFER_STOR;
    strncpy(g_session.transfer_filename, full_path, sizeof(g_session.transfer_filename) - 1);
    
    // 发送150响应
    send_response(conn, "150 Ok to send data.\r", src_ip, src_port);
    

    
    // 数据接收在 data_handler 中处理
    // 传输完成后会在数据连接关闭时发送226响应

    //send_response(conn, "226 Transfer complete.\r",src_ip,src_port);
}

// 处理 DELE 命令（删除文件）
void handle_DELE(tcp_conn_t *conn, char *arg, uint8_t *src_ip, uint16_t src_port) {
    if (g_session.login_state != FTP_STATE_LOGGED_IN) {
        send_response(conn, "530 Please login first.\r", src_ip, src_port);
        return;
    }
    
    if (!arg || strlen(arg) == 0) {
        send_response(conn, "501 Syntax error.\r", src_ip, src_port);
        return;
    }
    
    char full_path[MAX_PATH_LEN];
    if (build_full_path(arg, full_path, sizeof(full_path)) != 0) {
        send_response(conn, "550 Permission denied.\r", src_ip, src_port);
        return;
    }
    
    if (!file_exists(full_path)) {
        send_response(conn, "550 File not found.\r", src_ip, src_port);
        return;
    }
    
    if (remove(full_path) == 0) {
        send_response(conn, "250 Delete operation successful.\r", src_ip, src_port);
    } else {
        send_response(conn, "550 Delete operation failed.\r", src_ip, src_port);
    }
}

// 处理 MKD 命令（创建目录）
void handle_MKD(tcp_conn_t *conn, char *arg, uint8_t *src_ip, uint16_t src_port) {
    if (g_session.login_state != FTP_STATE_LOGGED_IN) {
        send_response(conn, "530 Please login first.\r", src_ip, src_port);
        return;
    }
    
    if (!arg || strlen(arg) == 0) {
        send_response(conn, "501 Syntax error.\r", src_ip, src_port);
        return;
    }
    
    char full_path[MAX_PATH_LEN];
    if (build_full_path(arg, full_path, sizeof(full_path)) != 0) {
        send_response(conn, "550 Permission denied.\r", src_ip, src_port);
        return;
    }
    
    if (mkdir(full_path) == 0) {
        char resp[256];
        snprintf(resp, sizeof(resp), "257 \"%s\" created.\r", arg);
        send_response(conn, resp, src_ip, src_port);
    } else {
        send_response(conn, "550 Create directory failed.\r", src_ip, src_port);
    }
}

// 处理 RMD 命令（删除目录）
void handle_RMD(tcp_conn_t *conn, char *arg, uint8_t *src_ip, uint16_t src_port) {
    if (g_session.login_state != FTP_STATE_LOGGED_IN) {
        send_response(conn, "530 Please login first.\r", src_ip, src_port);
        return;
    }
    
    if (!arg || strlen(arg) == 0) {
        send_response(conn, "501 Syntax error.\r", src_ip, src_port);
        return;
    }
    
    char full_path[MAX_PATH_LEN];
    if (build_full_path(arg, full_path, sizeof(full_path)) != 0) {
        send_response(conn, "550 Permission denied.\r", src_ip, src_port);
        return;
    }
    
    if (rmdir(full_path) == 0) {
        send_response(conn, "250 Remove directory successful.\r", src_ip, src_port);
    } else {
        send_response(conn, "550 Remove directory failed.\r", src_ip, src_port);
    }
}

// 处理 REST 命令（断点续传偏移）
void handle_REST(tcp_conn_t *conn, char *arg, uint8_t *src_ip, uint16_t src_port) {
    if (!arg || strlen(arg) == 0) {
        send_response(conn, "501 Syntax error.\r", src_ip, src_port);
        return;
    }
    
    g_session.rest_offset = atol(arg);
    char resp[64];
    snprintf(resp, sizeof(resp), "350 Restart position accepted (%ld).\r", g_session.rest_offset);
    send_response(conn, resp, src_ip, src_port);
}

// 处理 QUIT 命令
void handle_QUIT(tcp_conn_t *conn, uint8_t *src_ip, uint16_t src_port) {
    send_response(conn, "221 Goodbye.\r", src_ip, src_port);
    session_init(&g_session);
}

// 处理 NOOP 命令
void handle_NOOP(tcp_conn_t *conn, uint8_t *src_ip, uint16_t src_port) {
    send_response(conn, "200 NOOP ok.\r", src_ip, src_port);
}

// ==================== 主命令分发器 ====================

void ftp_command_handler(tcp_conn_t *tcp_conn, uint8_t *data, size_t len, uint8_t *src_ip, uint16_t src_port) {
    char cmd_buffer[BUF_SIZE];
    if (len >= sizeof(cmd_buffer)) len = sizeof(cmd_buffer) - 1;
    memcpy(cmd_buffer, data, len);
    cmd_buffer[len] = '\0';
    
    // 去除末尾的\r

    trim_crlf(cmd_buffer, &len);
    
    if (len == 0) return;
    
    // 分离命令和参数
    char *cmd = cmd_buffer;
    char *arg = strchr(cmd_buffer, ' ');
    if (arg) {
        *arg = '\0';
        arg++;
        // 跳过多余空格
        while (*arg == ' ') arg++;
    }
    
    // 命令转大写便于比较
    for (char *p = cmd; *p; p++) {
        if (*p >= 'a' && *p <= 'z') *p -= 32;
    }
    
    printf("[FTP] Command: %s, Arg: %s\n", cmd, arg ? arg : "(none)");
    
    // 命令分发
    if (strcmp(cmd, "USER") == 0) {
        handle_USER(tcp_conn, arg, src_ip, src_port);
    } else if (strcmp(cmd, "PASS") == 0) {
        handle_PASS(tcp_conn, arg, src_ip, src_port);
    } else if (strcmp(cmd, "SYST") == 0) {
        handle_SYST(tcp_conn, src_ip, src_port);
    } else if (strcmp(cmd, "FEAT") == 0) {
        handle_FEAT(tcp_conn, src_ip, src_port);
    } else if (strcmp(cmd, "PWD") == 0 || strcmp(cmd, "XPWD") == 0) {
        handle_PWD(tcp_conn, src_ip, src_port); 
    } else if (strcmp(cmd, "OPTS") == 0){
        handle_OPTS(tcp_conn, src_ip, src_port);
    }else if (strcmp(cmd, "CWD") == 0 || strcmp(cmd, "XCWD") == 0) {
        handle_CWD(tcp_conn, arg, src_ip, src_port);
    } else if (strcmp(cmd, "CDUP") == 0 || strcmp(cmd, "XCUP") == 0) {
        handle_CDUP(tcp_conn, src_ip, src_port);
    } else if (strcmp(cmd, "TYPE") == 0) {
        handle_TYPE(tcp_conn, arg, src_ip, src_port);
    } else if (strcmp(cmd, "PASV") == 0) {
        handle_PASV(tcp_conn, src_ip, src_port);
    } else if (strcmp(cmd, "LIST") == 0 || strcmp(cmd, "NLST") == 0) {
        handle_LIST(tcp_conn, arg, src_ip, src_port);
    }else if (strcmp(cmd, "MDTM") == 0) {
        handle_MDTM(tcp_conn, (char*)data, src_ip, src_port);
        return;
    }else if (strcmp(cmd, "SIZE") == 0) {
        handle_SIZE(tcp_conn, arg, src_ip, src_port);
    } else if (strcmp(cmd, "RETR") == 0) {
        handle_RETR(tcp_conn, arg, src_ip, src_port);
    } else if (strcmp(cmd, "STOR") == 0) {
        handle_STOR(tcp_conn, arg, src_ip, src_port);
    } else if (strcmp(cmd, "DELE") == 0) {
        handle_DELE(tcp_conn, arg, src_ip, src_port);
    } else if (strcmp(cmd, "MKD") == 0 || strcmp(cmd, "XMKD") == 0) {
        handle_MKD(tcp_conn, arg, src_ip, src_port);
    } else if (strcmp(cmd, "RMD") == 0 || strcmp(cmd, "XRMD") == 0) {
        handle_RMD(tcp_conn, arg, src_ip, src_port);
    } else if (strcmp(cmd, "REST") == 0) {
        handle_REST(tcp_conn, arg, src_ip, src_port);
    } else if (strcmp(cmd, "NOOP") == 0) {
        handle_NOOP(tcp_conn, src_ip, src_port);
    } else if (strcmp(cmd, "QUIT") == 0) {
        handle_QUIT(tcp_conn, src_ip, src_port);
    } else if (strcmp(cmd, "AUTH") == 0) {
        send_response(tcp_conn, "502 Command not implemented.\r\n", src_ip, src_port);
    } else {
        printf("unKnown");
        return;
    }
}

// ==================== TCP处理入口 ====================

void tcp_handler(tcp_conn_t *tcp_conn, uint8_t *data, size_t len, uint8_t *src_ip, uint16_t src_port) {
    
    if(g_session.data_transfer_finished==1)
    {   
        g_session.data_transfer_finished=0;
        send_response(tcp_conn, "226 Transfer complete.\r",src_ip,src_port);
    }
    
    if (tcp_conn->state == TCP_STATE_ESTABLISHED) {
        if (len > 0&&tcp_conn->enter_establish==0&&strcmp((char*)data, "established!!!") != 0) {
            ftp_command_handler(tcp_conn, data, len, src_ip, src_port);
        }
        // 发送欢迎消息
        if (tcp_conn->enter_establish==1) {
            tcp_conn->enter_establish=0;
            const char *welcome = "220 Simple FTP Server Ready\r\n";
            tcp_send(tcp_conn, (uint8_t*)welcome, strlen(welcome), 21, src_ip, src_port);
            g_session.welcome_sent = 1;
            session_init(&g_session);
            g_session.welcome_sent = 1;  // 保持欢迎消息标志
        }
        
    } else {
        session_init(&g_session);
    }
}

// ==================== 主函数 ====================

void ftp_server_run(int port) {
    // 创建FTP根目录
    mkdir(FTP_ROOT_DIR);
    
    session_init(&g_session);
    tcp_open(port, tcp_handler);
    
    printf("FTP Server started on port %d\n", port);
    printf("Root directory: %s\n", FTP_ROOT_DIR);
    char cwd[1024];
    getcwd(cwd, sizeof(cwd));
    printf("directory:%s   ---  %s\n", cwd,FTP_ROOT_DIR);
    
    while (1) {
        net_poll();
        if(g_session.data_conn!=NULL&&g_session.data_conn->state==TCP_STATE_CLOSE_WAIT)
        {
            buf_t rxbuf;
            buf_init(&rxbuf,0);
            tcp_out(g_session.data_conn,&rxbuf,g_session.data_port,g_session.data_conn->ip_remote,g_session.data_conn->port_remote,TCP_FLG_FIN|TCP_FLG_ACK); ///主动发起断连的要设FIN和ACK
            g_session.data_conn->state=TCP_STATE_FIN_WAIT2;            
        }
    }
}

int main() {
    if (net_init() == -1) {
        printf("net init failed.");
        return -1;
    }
    ftp_server_run(21);

    return 0;
}
