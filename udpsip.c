#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include "sip.h"

static int sockfd = -1;

static void handle_sigint(int sig) {
    (void)sig;
    if (sockfd != -1) close(sockfd);
    fprintf(stderr, "\nExiting udpsip listener\n");
    exit(0);
}

int main(void) {
    struct sockaddr_in srv, cli;
    socklen_t cli_len = sizeof(cli);
    ssize_t n;
    char buf[65536];

    signal(SIGINT, handle_sigint);

    sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        perror("socket");
        return 1;
    }

    int opt = 1;
    if (setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
        perror("setsockopt");
    }

    memset(&srv, 0, sizeof(srv));
    srv.sin_family = AF_INET;
    srv.sin_addr.s_addr = htonl(INADDR_ANY);
    srv.sin_port = htons(5060);

    if (bind(sockfd, (struct sockaddr *)&srv, sizeof(srv)) < 0) {
        perror("bind");
        close(sockfd);
        return 1;
    }

    fprintf(stderr, "Listening for UDP on 0.0.0.0:5060\n");

    while (1) {
        n = recvfrom(sockfd, buf, sizeof(buf), 0, (struct sockaddr *)&cli, &cli_len);
        if (n < 0) {
            if (errno == EINTR) continue;
            perror("recvfrom");
            break;
        }

        char addrstr[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &cli.sin_addr, addrstr, sizeof(addrstr));

        /* Parse the SIP message with network source info */
        sip_message_t msg;
        if (sip_parse_message(buf, (size_t)n, addrstr, ntohs(cli.sin_port), &msg) == 0) {
            /* Print parsed message */
            sip_print_message(&msg);

            /* If it's an INVITE request, send back a 100 Trying response */
            if (msg.is_request && strcmp(msg.method, "INVITE") == 0) {
                sip_message_t resp_msg;
                memset(&resp_msg, 0, sizeof(resp_msg));
                resp_msg.is_request = 0;
                resp_msg.status_code = 100;
                sip_safe_strcpy(resp_msg.reason_phrase, sizeof(resp_msg.reason_phrase), "Trying");
                sip_safe_strcpy(resp_msg.from_uri, sizeof(resp_msg.from_uri), msg.from_uri);
                sip_safe_strcpy(resp_msg.to_uri, sizeof(resp_msg.to_uri), msg.to_uri);
                sip_safe_strcpy(resp_msg.call_id, sizeof(resp_msg.call_id), msg.call_id);
                resp_msg.cseq_number = msg.cseq_number;
                sip_safe_strcpy(resp_msg.cseq_method, sizeof(resp_msg.cseq_method), msg.cseq_method);
                /* Echo back the Via header from the request (including all parameters) */
                sip_safe_strcpy(resp_msg.via_full, sizeof(resp_msg.via_full), msg.via_full);
                sip_safe_strcpy(resp_msg.src_ip, sizeof(resp_msg.src_ip), addrstr);
                resp_msg.src_port = ntohs(cli.sin_port);

                if (sip_send_message(sockfd, (struct sockaddr *)&cli, sizeof(cli), &resp_msg) < 0) {
                    fprintf(stderr, "[SIP] Failed to send 100 Trying response\n");
                } else {
                    sip_print_message(&resp_msg);
                }
            }
        }
    }

    close(sockfd);
    return 0;
}
