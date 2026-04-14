#include "sip.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <sys/socket.h>

/**
 * Safe string copy that null-terminates and avoids truncation warnings.
 */
void sip_safe_strcpy(char *dest, size_t dest_size, const char *src)
{
    if (!dest || dest_size < 1) return;
    size_t len = src ? strlen(src) : 0;
    size_t copy_len = (len < dest_size - 1) ? len : dest_size - 1;
    if (copy_len > 0) {
        memcpy(dest, src, copy_len);
    }
    dest[copy_len] = '\0';
}

void sip_print_message(const sip_message_t *msg)
{
    if (!msg) return;

    const char *type_label = msg->is_request ? "REQUEST" : "RESPONSE";
    fprintf(stderr, "[%s] (%s:%u)\n", type_label, msg->src_ip, msg->src_port);
    fprintf(stderr, "  Type: %s\n", type_label);

    if (msg->is_request) {
        fprintf(stderr, "  Method: %s\n", msg->method);
        fprintf(stderr, "  Request-URI: %s\n", msg->request_uri);
    } else {
        fprintf(stderr, "  Status: %d %s\n", msg->status_code, msg->reason_phrase);
    }

    fprintf(stderr, "  From: %s\n", msg->from_uri);
    fprintf(stderr, "  To: %s\n", msg->to_uri);
    fprintf(stderr, "  Call-ID: %s\n", msg->call_id);
    fprintf(stderr, "  CSeq: %d %s\n", msg->cseq_number, msg->cseq_method);
    
    if (msg->via_full[0]) {
        fprintf(stderr, "  Via: %s\n", msg->via_full);
    } else if (msg->via_host[0]) {
        fprintf(stderr, "  Via: SIP/2.0/UDP %s:%u\n", msg->via_host, msg->via_port);
    }

    if (msg->contact_uri[0]) {
        fprintf(stderr, "  Contact: %s\n", msg->contact_uri);
    }

    if (msg->content_length > 0) {
        fprintf(stderr, "  Content-Length: %zu\n", msg->content_length);
        if (msg->body[0]) {
            fprintf(stderr, "  Body:\n");
            fwrite(msg->body, 1, msg->content_length < strlen(msg->body) ? msg->content_length : strlen(msg->body), stdout);
            putchar('\n');
        }
    }

    fflush(stdout);
    fprintf(stderr, "----------------------------------------\n");
}

/**
 * Helper: Extract a header value by name.
 * Returns pointer to value in the original buffer, or NULL if not found.
 */
static const char *sip_get_header(const char *data, size_t data_len, const char *header_name)
{
    if (!data || !header_name) return NULL;

    size_t hlen = strlen(header_name);
    const char *end = data + data_len;

    for (const char *p = data; p < end; ) {
        /* Look for the header at the start of a line (after \r\n or at the beginning) */
        if (p == data || (p >= data + 2 && *(p - 2) == '\r' && *(p - 1) == '\n')) {
            if (p + hlen < end && strncasecmp(p, header_name, hlen) == 0) {
                /* Found the header. Now find the colon and skip whitespace */
                p += hlen;
                while (p < end && isspace(*p) && *p != '\n') p++;
                if (p < end && *p == ':') {
                    p++;
                    while (p < end && isspace(*p) && *p != '\n') p++;
                    return p;
                }
            }
        }
        /* Move to next line */
        while (p < end && *p != '\n') p++;
        if (p < end && *p == '\n') p++;
    }

    return NULL;
}

/**
 * Helper: Extract a header value into a buffer, stopping at \r or \n only.
 * This preserves parameters after semicolons.
 */
static int sip_extract_header_value(const char *start, size_t max_len, char *out_buf, size_t out_size)
{
    if (!start || !out_buf || out_size < 1) return -1;

    size_t i = 0;
    while (i < max_len && i < out_size - 1) {
        char c = start[i];
        if (c == '\r' || c == '\n' || c == '\0') {
            break;
        }
        out_buf[i] = c;
        i++;
    }
    out_buf[i] = '\0';

    /* Trim trailing whitespace */
    while (i > 0 && isspace((unsigned char)out_buf[i - 1])) {
        out_buf[--i] = '\0';
    }

    return 0;
}

int sip_parse_message(const char *raw_data, size_t data_len, const char *src_ip, uint16_t src_port, sip_message_t *msg)
{
    if (!raw_data || !msg || data_len < 10 || !src_ip) {
        return -1;
    }

    memset(msg, 0, sizeof(*msg));

    /* Set network source address */
    sip_safe_strcpy(msg->src_ip, sizeof(msg->src_ip), src_ip);
    msg->src_port = src_port;

    const char *end = raw_data + data_len;

    /* Parse the first line */
    const char *p = raw_data;
    char first_line[256];
    size_t i = 0;
    while (p < end && i < sizeof(first_line) - 1 && *p != '\r' && *p != '\n') {
        first_line[i++] = *p++;
    }
    first_line[i] = '\0';

    /* Determine if this is a request or response */
    if (strncmp(first_line, "SIP/2.0", 7) == 0) {
        /* Response line: SIP/2.0 <code> <reason> */
        msg->is_request = 0;
        sscanf(first_line, "SIP/2.0 %d", &msg->status_code);
        const char *reason_start = first_line + 7;
        while (*reason_start && !isspace(*reason_start)) reason_start++;
        while (*reason_start && isspace(*reason_start)) reason_start++;
        sip_safe_strcpy(msg->reason_phrase, sizeof(msg->reason_phrase), reason_start);
    } else {
        /* Request line: <method> <uri> SIP/2.0 */
        msg->is_request = 1;
        char *space1 = strchr(first_line, ' ');
        char *space2 = space1 ? strchr(space1 + 1, ' ') : NULL;

        if (space1 && space2) {
            size_t method_len = space1 - first_line;
            if (method_len < sizeof(msg->method)) {
                memcpy(msg->method, first_line, method_len);
                msg->method[method_len] = '\0';
            } else {
                memcpy(msg->method, first_line, sizeof(msg->method) - 1);
                msg->method[sizeof(msg->method) - 1] = '\0';
            }
            size_t uri_len = space2 - space1 - 1;
            memcpy(msg->request_uri, space1 + 1, uri_len >= sizeof(msg->request_uri) ? sizeof(msg->request_uri) - 1 : uri_len);
            msg->request_uri[uri_len >= sizeof(msg->request_uri) ? sizeof(msg->request_uri) - 1 : uri_len] = '\0';
        } else {
            return -1;
        }
    }

    /* Parse Via header - capture full value with all parameters */
    const char *via_val = sip_get_header(raw_data, data_len, "Via");
    if (via_val) {
        /* Store the full Via header value (including parameters like branch, rport, received, etc.) */
        sip_extract_header_value(via_val, 512, msg->via_full, sizeof(msg->via_full));
        
        /* Also parse out just the host and port for convenience */
        const char *host_start = via_val;
        while (host_start < end && *host_start && !isdigit(*host_start) && *host_start != '[') {
            host_start++;
        }
        const char *port_start = host_start;
        while (port_start < end && *port_start && *port_start != ':' && *port_start != '\r' && *port_start != ';') {
            port_start++;
        }
        if (port_start > host_start) {
            size_t host_len = port_start - host_start;
            if (host_len < sizeof(msg->via_host)) {
                memcpy(msg->via_host, host_start, host_len);
                msg->via_host[host_len] = '\0';
            }
        }
        if (port_start < end && *port_start == ':') {
            msg->via_port = (uint16_t)atoi(port_start + 1);
        }
    }

    /* Parse From header */
    const char *from_val = sip_get_header(raw_data, data_len, "From");
    if (from_val) {
        sip_extract_header_value(from_val, 512, msg->from_uri, sizeof(msg->from_uri));
    }

    /* Parse To header */
    const char *to_val = sip_get_header(raw_data, data_len, "To");
    if (to_val) {
        sip_extract_header_value(to_val, 512, msg->to_uri, sizeof(msg->to_uri));
    }

    /* Parse Call-ID header */
    const char *callid_val = sip_get_header(raw_data, data_len, "Call-ID");
    if (callid_val) {
        sip_extract_header_value(callid_val, 512, msg->call_id, sizeof(msg->call_id));
    }

    /* Parse CSeq header */
    const char *cseq_val = sip_get_header(raw_data, data_len, "CSeq");
    if (cseq_val) {
        sscanf(cseq_val, "%d", &msg->cseq_number);
        const char *method_start = cseq_val;
        while (method_start < end && isdigit(*method_start)) method_start++;
        while (method_start < end && isspace(*method_start)) method_start++;
        sip_extract_header_value(method_start, 256, msg->cseq_method, sizeof(msg->cseq_method));
    }

    /* Parse Contact header (optional) */
    const char *contact_val = sip_get_header(raw_data, data_len, "Contact");
    if (contact_val) {
        sip_extract_header_value(contact_val, 512, msg->contact_uri, sizeof(msg->contact_uri));
    }

    /* Parse Content-Length header */
    const char *clen_val = sip_get_header(raw_data, data_len, "Content-Length");
    if (clen_val) {
        msg->content_length = (size_t)atoi(clen_val);
    }

    /* Find body: look for \r\n\r\n (empty line separating headers from body) */
    const char *body_start = NULL;
    for (const char *q = raw_data; q + 3 < end; q++) {
        if (q[0] == '\r' && q[1] == '\n' && q[2] == '\r' && q[3] == '\n') {
            body_start = q + 4;
            break;
        }
    }

    if (body_start && msg->content_length > 0) {
        size_t to_copy = msg->content_length < SIP_MAX_BODY ? msg->content_length : SIP_MAX_BODY;
        memcpy(msg->body, body_start, to_copy);
    }

    return 0;
}

int sip_build_message(const sip_message_t *msg, char *buffer, size_t buffer_size)
{
    if (!msg || !buffer || buffer_size < 1) {
        return -1;
    }

    int len;

    if (msg->is_request) {
        /* Build a SIP request line */
        /* Use full Via if available (with parameters), otherwise use host:port format */
        const char *via_header = msg->via_full[0] ? msg->via_full : NULL;
        if (via_header) {
            len = snprintf(buffer, buffer_size,
                "%s %s SIP/2.0\r\n"
                "Via: %s\r\n"
                "From: %s\r\n"
                "To: %s\r\n"
                "Call-ID: %s\r\n"
                "CSeq: %d %s\r\n"
                "Content-Length: %zu\r\n"
                "\r\n",
                msg->method, msg->request_uri,
                via_header,
                msg->from_uri,
                msg->to_uri,
                msg->call_id,
                msg->cseq_number, msg->cseq_method,
                msg->content_length);
        } else {
            len = snprintf(buffer, buffer_size,
                "%s %s SIP/2.0\r\n"
                "Via: SIP/2.0/UDP %s:%u\r\n"
                "From: %s\r\n"
                "To: %s\r\n"
                "Call-ID: %s\r\n"
                "CSeq: %d %s\r\n"
                "Content-Length: %zu\r\n"
                "\r\n",
                msg->method, msg->request_uri,
                msg->via_host, msg->via_port,
                msg->from_uri,
                msg->to_uri,
                msg->call_id,
                msg->cseq_number, msg->cseq_method,
                msg->content_length);
        }
    } else {
        /* Build a SIP response line - MUST echo back the Via header exactly as received */
        const char *via_header = msg->via_full[0] ? msg->via_full : NULL;
        if (via_header) {
            len = snprintf(buffer, buffer_size,
                "SIP/2.0 %d %s\r\n"
                "Via: %s\r\n"
                "From: %s\r\n"
                "To: %s\r\n"
                "Call-ID: %s\r\n"
                "CSeq: %d %s\r\n"
                "Content-Length: %zu\r\n"
                "\r\n",
                msg->status_code, msg->reason_phrase,
                via_header,
                msg->from_uri,
                msg->to_uri,
                msg->call_id,
                msg->cseq_number, msg->cseq_method,
                msg->content_length);
        } else {
            len = snprintf(buffer, buffer_size,
                "SIP/2.0 %d %s\r\n"
                "Via: SIP/2.0/UDP %s:%u\r\n"
                "From: %s\r\n"
                "To: %s\r\n"
                "Call-ID: %s\r\n"
                "CSeq: %d %s\r\n"
                "Content-Length: %zu\r\n"
                "\r\n",
                msg->status_code, msg->reason_phrase,
                msg->via_host, msg->via_port,
                msg->from_uri,
                msg->to_uri,
                msg->call_id,
                msg->cseq_number, msg->cseq_method,
                msg->content_length);
        }
    }

    if (len < 0 || (size_t)len >= buffer_size) {
        return -1;
    }

    /* Append the body if present */
    if (msg->content_length > 0 && msg->body[0]) {
        size_t body_len = msg->content_length < strlen(msg->body) ? msg->content_length : strlen(msg->body);
        size_t available = buffer_size - len;
        if (body_len > available) {
            return -1;
        }
        memcpy(buffer + len, msg->body, body_len);
        len += body_len;
    }

    return len;
}

int sip_send_message(int sockfd, const struct sockaddr *dest_addr, socklen_t dest_len, const sip_message_t *msg)
{
    if (sockfd < 0 || !dest_addr || !msg) {
        return -1;
    }

    char buffer[8192];
    int msg_len = sip_build_message(msg, buffer, sizeof(buffer));
    if (msg_len < 0) {
        return -1;
    }

    ssize_t sent = sendto(sockfd, buffer, (size_t)msg_len, 0, dest_addr, dest_len);
    if (sent < 0) {
        return -1;
    }

    return (int)sent;
}

int sip_generate_response(char *buffer, size_t buffer_size,
                          int status_code,
                          const char *reason_phrase,
                          const char *from_uri,
                          const char *to_uri,
                          const char *call_id,
                          int cseq_number,
                          const char *cseq_method,
                          const char *via_host,
                          uint16_t via_port)
{
    if (!buffer || !reason_phrase || !from_uri || !to_uri || !call_id || !cseq_method || !via_host) {
        return -1;
    }

    int len = snprintf(buffer, buffer_size,
        "SIP/2.0 %d %s\r\n"
        "Via: SIP/2.0/UDP %s:%u\r\n"
        "From: %s\r\n"
        "To: %s\r\n"
        "Call-ID: %s\r\n"
        "CSeq: %d %s\r\n"
        "Content-Length: 0\r\n"
        "\r\n",
        status_code, reason_phrase,
        via_host, via_port,
        from_uri,
        to_uri,
        call_id,
        cseq_number, cseq_method);

    if (len < 0 || (size_t)len >= buffer_size) {
        return -1;
    }

    return len;
}

int sip_generate_200_ok(char *buffer, size_t buffer_size,
                        const char *from_uri,
                        const char *to_uri,
                        const char *call_id,
                        int cseq_number,
                        const char *via_host,
                        uint16_t via_port)
{
    if (!buffer || !from_uri || !to_uri || !call_id || !via_host) {
        return -1;
    }

    int len = snprintf(buffer, buffer_size,
        "SIP/2.0 200 OK\r\n"
        "Via: SIP/2.0/UDP %s:%u\r\n"
        "From: %s\r\n"
        "To: %s\r\n"
        "Call-ID: %s\r\n"
        "CSeq: %d INVITE\r\n"
        "Contact: <sip:%s:%u>\r\n"
        "Content-Length: 0\r\n"
        "\r\n",
        via_host, via_port,
        from_uri,
        to_uri,
        call_id,
        cseq_number,
        via_host, via_port);

    /* snprintf returns the number of characters that would have been written.
     * If it exceeds buffer_size, the buffer wasn't large enough. */
    if (len < 0 || (size_t)len >= buffer_size) {
        return -1;
    }

    return len;
}
