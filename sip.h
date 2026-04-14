#ifndef SIP_H
#define SIP_H

#include <stddef.h>
#include <stdint.h>
#include <arpa/inet.h>

/**
 * Maximum lengths for various SIP fields.
 */
#define SIP_MAX_URI          256
#define SIP_MAX_CALL_ID      128
#define SIP_MAX_VIA_HOST     64
#define SIP_MAX_METHOD       16
#define SIP_MAX_REASON       64
#define SIP_MAX_BODY         8192

/**
 * Safe string copy that null-terminates and avoids truncation warnings.
 */
void sip_safe_strcpy(char *dest, size_t dest_size, const char *src);

/**
 * Representation of a parsed SIP message.
 */
typedef struct {
    /* Source network address where this message came from */
    char src_ip[INET_ADDRSTRLEN];
    uint16_t src_port;

    /* Message type: 1 = request, 0 = response */
    int is_request;

    /* For requests */
    char method[SIP_MAX_METHOD];          /* e.g., "INVITE", "BYE" */
    char request_uri[SIP_MAX_URI];        /* e.g., "sip:bob@example.com" */

    /* For responses */
    int status_code;                      /* e.g., 200, 404, 500 */
    char reason_phrase[SIP_MAX_REASON];   /* e.g., "OK", "Not Found" */

    /* Common headers */
    char via_host[SIP_MAX_VIA_HOST];      /* From Via header (host only) */
    uint16_t via_port;                    /* From Via header (port only) */
    char via_full[SIP_MAX_URI];           /* Full Via header value with all parameters */
    char from_uri[SIP_MAX_URI];
    char to_uri[SIP_MAX_URI];
    char call_id[SIP_MAX_CALL_ID];
    int cseq_number;
    char cseq_method[SIP_MAX_METHOD];

    /* Optional */
    char contact_uri[SIP_MAX_URI];
    size_t content_length;

    /* Message body */
    char body[SIP_MAX_BODY];
} sip_message_t;

/**
 * Parse a raw SIP message buffer into a structured sip_message_t.
 *
 * @param raw_data      Pointer to the raw SIP message data
 * @param data_len      Length of the raw data in bytes
 * @param src_ip        Source IP address (will be copied to msg->src_ip)
 * @param src_port      Source UDP port
 * @param msg           Pointer to sip_message_t struct to fill (output)
 *
 * @return              0 on success, -1 on parse error
 */
int sip_parse_message(const char *raw_data, size_t data_len, const char *src_ip, uint16_t src_port, sip_message_t *msg);

/**
 * Print a parsed SIP message structure in a human-readable format.
 * Prints all information to stderr.
 *
 * @param msg       Pointer to parsed sip_message_t structure
 */
void sip_print_message(const sip_message_t *msg);

/**
 * Build a raw SIP message from a sip_message_t struct.
 *
 * @param msg           Pointer to populated sip_message_t structure
 * @param buffer        Pointer to output buffer where raw SIP data will be written
 * @param buffer_size   Size of the output buffer in bytes
 *
 * @return              Number of bytes written on success, or -1 on error
 */
int sip_build_message(const sip_message_t *msg, char *buffer, size_t buffer_size);

/**
 * Send a SIP message to a destination address.
 *
 * @param sockfd        UDP socket file descriptor
 * @param dest_addr     Pointer to destination sockaddr structure
 * @param dest_len      Length of dest_addr structure
 * @param msg           Pointer to sip_message_t to send
 *
 * @return              Number of bytes sent on success, or -1 on error
 */
int sip_send_message(int sockfd, const struct sockaddr *dest_addr, socklen_t dest_len, const sip_message_t *msg);

/**
 * Generate a SIP response and write it to the provided buffer.
 *
 * @param buffer        Pointer to output buffer where SIP message will be written
 * @param buffer_size   Size of the output buffer in bytes
 * @param status_code   HTTP-like status code (e.g., 100, 200, 404)
 * @param reason_phrase Reason phrase (e.g., "Trying", "OK", "Not Found")
 * @param from_uri      SIP URI for the From header
 * @param to_uri        SIP URI for the To header
 * @param call_id       Call-ID value from the incoming request
 * @param cseq_number   CSeq number from the incoming request
 * @param cseq_method   CSeq method (e.g., "INVITE")
 * @param via_host      IP or hostname for the Via header
 * @param via_port      Port for the Via header
 *
 * @return              Number of bytes written to buffer on success, or -1 on error
 */
int sip_generate_response(char *buffer, size_t buffer_size,
                          int status_code,
                          const char *reason_phrase,
                          const char *from_uri,
                          const char *to_uri,
                          const char *call_id,
                          int cseq_number,
                          const char *cseq_method,
                          const char *via_host,
                          uint16_t via_port);

#endif /* SIP_H */
