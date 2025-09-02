#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/ip.h>     
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <netinet/if_ether.h>
#include <linux/if_ether.h>
#include <net/if_arp.h>

#define BUF_MAX 65536
#define MIN_IP_HEADER_LEN 20
#define MIN_TCP_HEADER_LEN 20
#define UDP_HEADER_LEN 8

static uint32_t packet_counter = 0;

// Check if running as root
int check_privileges() {
    if (geteuid() != 0) {
        fprintf(stderr,
            "Error: This program requires root privileges to create raw sockets.\n");
        fprintf(stderr, "Please run with sudo or as root user.\n");
        return -1;
    }
    return 0;
}

void print_timestamp() {
    time_t now;
    struct tm *local_time;
    char time_str[64];
    
    time(&now);
    local_time = localtime(&now);
    strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", local_time);
    
    printf("\n[Packet #%u] Timestamp: %s", ++packet_counter, time_str);
}

void print_mac(uint8_t* mac) {
    for (int i = 0; i < 6; i++) {
        printf("%02x", mac[i]);
        if (i != 5) {
            printf(":");
        }
    }
}

void print_ethhdr(struct ethhdr *eth) {
    printf("\nEthernet Header\n");

    printf("  -Src Address: ");
    print_mac(eth->h_source);
    printf("\n");

    printf("  -Dst Address: ");
    print_mac(eth->h_dest);
    printf("\n");

    uint16_t proto = ntohs(eth->h_proto);
    printf("  -Protocol: 0x%04x", proto);
    
    // Decode common protocol types
    switch (proto) {
        case ETH_P_IP:
            printf(" (IPv4)\n");
            break;
        case ETH_P_IPV6:
            printf(" (IPv6)\n");
            break;
        case ETH_P_ARP:
            printf(" (ARP)\n");
            break;
        default:
            printf(" (Other)\n");
            break;
    }
}

void print_iphdr(struct iphdr *ip) {
    printf("\nIP Header\n");
    printf("  -Version: %u\n", (unsigned int)ip->version);
    printf("  -Header Length: %u bytes\n", ip->ihl * 4);
    printf("  -Type of Service: %u\n", (unsigned int)ip->tos);
    printf("  -Total Length: %u\n", ntohs(ip->tot_len));
    printf("  -Identification: %u\n", ntohs(ip->id));
    printf("  -Fragment Offset: %u\n", ntohs(ip->frag_off) & 0x1FFF);
    printf("  -Time to Live: %u\n", (unsigned int)ip->ttl);
    printf("  -Protocol: %u", (unsigned int)ip->protocol);
    
    // Decode protocol types
    switch (ip->protocol) {
        case IPPROTO_TCP:
            printf(" (TCP)\n");
            break;
        case IPPROTO_UDP:
            printf(" (UDP)\n");
            break;
        case IPPROTO_ICMP:
            printf(" (ICMP)\n");
            break;
        default:
            printf(" (Other)\n");
            break;
    }
    
    printf("  -Header Checksum: 0x%04x\n", ntohs(ip->check));

    struct sockaddr_in src_addr, dst_addr; 
    memset(&src_addr, 0, sizeof(src_addr));
    src_addr.sin_addr.s_addr = ip->saddr;
    memset(&dst_addr, 0, sizeof(dst_addr));
    dst_addr.sin_addr.s_addr = ip->daddr;
    printf("  -Source IP: %s\n", inet_ntoa(src_addr.sin_addr));
    printf("  -Destination IP: %s\n", inet_ntoa(dst_addr.sin_addr));
}

void print_tcphdr(struct tcphdr *tcp) {
    printf("\nTCP Header\n");
    printf("  -Source Port: %u\n", ntohs(tcp->source));
    printf("  -Destination Port: %u\n", ntohs(tcp->dest));
    printf("  -Sequence Number: %u\n", ntohl(tcp->seq));
    printf("  -Acknowledgment Number: %u\n", ntohl(tcp->ack_seq));
    printf("  -Header Length: %u bytes\n", tcp->doff * 4);
    printf("  -Flags: ");
    if (tcp->urg) printf("URG ");
    if (tcp->ack) printf("ACK ");
    if (tcp->psh) printf("PSH ");
    if (tcp->rst) printf("RST ");
    if (tcp->syn) printf("SYN ");
    if (tcp->fin) printf("FIN ");
    printf("\n");
    printf("  -Window Size: %u\n", ntohs(tcp->window));
    printf("  -Checksum: 0x%04x\n", ntohs(tcp->check));
    printf("  -Urgent Pointer: %u\n", ntohs(tcp->urg_ptr));
}

void print_udphdr(struct udphdr *udp) {
    printf("\nUDP Header\n");
    printf("  -Source Port: %u\n", ntohs(udp->source));
    printf("  -Destination Port: %u\n", ntohs(udp->dest));
    printf("  -Length: %u\n", ntohs(udp->len));
    printf("  -Checksum: 0x%04x\n", ntohs(udp->check));
}

void print_icmphdr(struct icmphdr *icmp) {
    printf("\nICMP Header\n");
    printf("  -Type: %u", icmp->type);
    
    switch (icmp->type) {
        case ICMP_ECHOREPLY:
            printf(" (Echo Reply)\n");
            break;
        case ICMP_DEST_UNREACH:
            printf(" (Destination Unreachable)\n");
            break;
        case ICMP_ECHO:
            printf(" (Echo Request)\n");
            break;
        case ICMP_TIME_EXCEEDED:
            printf(" (Time Exceeded)\n");
            break;
        default:
            printf(" (Other)\n");
            break;
    }
    
    printf("  -Code: %u\n", icmp->code);
    printf("  -Checksum: 0x%04x\n", ntohs(icmp->checksum));
    printf("  -ID: %u\n", ntohs(icmp->un.echo.id));
    printf("  -Sequence: %u\n", ntohs(icmp->un.echo.sequence));
}

void print_arphdr(struct arphdr *arp, uint8_t *arp_data) {
    printf("\nARP Header\n");
    printf("  -Hardware Type: %u\n", ntohs(arp->ar_hrd));
    printf("  -Protocol Type: 0x%04x\n", ntohs(arp->ar_pro));
    printf("  -Hardware Length: %u\n", arp->ar_hln);
    printf("  -Protocol Length: %u\n", arp->ar_pln);
    printf("  -Operation: %u", ntohs(arp->ar_op));
    
    switch (ntohs(arp->ar_op)) {
        case ARPOP_REQUEST:
            printf(" (Request)\n");
            break;
        case ARPOP_REPLY:
            printf(" (Reply)\n");
            break;
        default:
            printf(" (Other)\n");
            break;
    }
    
    if (ntohs(arp->ar_hrd) == ARPHRD_ETHER && ntohs(arp->ar_pro) == ETH_P_IP) {
        uint8_t *sha = arp_data;                   // Sender hardware address
        uint8_t *spa = arp_data + 6;               // Sender protocol address
        uint8_t *tha = arp_data + 10;              // Target hardware address  
        uint8_t *tpa = arp_data + 16;              // Target protocol address
        
        printf("  -Sender MAC: ");
        print_mac(sha);
        printf("\n");
        
        printf("  -Sender IP: %u.%u.%u.%u\n", spa[0], spa[1], spa[2], spa[3]);
        
        printf("  -Target MAC: ");
        print_mac(tha);
        printf("\n");
        
        printf("  -Target IP: %u.%u.%u.%u\n", tpa[0], tpa[1], tpa[2], tpa[3]);
    }
}

void print_data_hexdump(uint8_t *data, ssize_t len) {
    if (len <= 0) return;

    printf("\nData Payload (%zd bytes)\n", len);

    ssize_t sz = 0;
    while (sz < len) {
        printf("  %04zx: ", sz);
        
        // Print hex values
        ssize_t line_start = sz;
        for (ssize_t i = 0; i < 16 && sz < len; i++) {
            printf("%02X ", data[sz]);
            sz++;
        }
        
        // Pad with spaces if line is short
        for (int i = (sz - line_start); i < 16; i++) {
            printf("   ");
        }
        
        printf(" | ");
        
        for (ssize_t i = line_start; i < sz; i++) {
            char c = data[i];
            if (c >= 32 && c <= 126) {
                printf("%c", c);
            } else {
                printf(".");
            }
        }
        printf("\n");
    }
}

int validate_packet_bounds(ssize_t recvlen, size_t required_len,
                           const char *header_type) {

    if (recvlen < (ssize_t)required_len) {
        printf("Warning: Packet too small for %s header (got %zd bytes, need %zu)\n", 
               header_type, recvlen, required_len);
        return -1;
    }
    return 0;
}

void process_data(uint8_t *buf, ssize_t recvlen) {
    size_t ethhdrlen = sizeof(struct ethhdr);
    
    // Validate Ethernet header
    if (validate_packet_bounds(recvlen, ethhdrlen, "Ethernet") != 0) {
        return;
    }

    print_timestamp();
    printf("\n*******************START**********************");
    
    struct ethhdr *eth = (struct ethhdr*)buf;
    print_ethhdr(eth);

    uint16_t eth_proto = ntohs(eth->h_proto);
    size_t offset = ethhdrlen;
    
    switch (eth_proto) {
        case ETH_P_IP: {
            // Validate IP header
            if (validate_packet_bounds(recvlen,
                           offset + MIN_IP_HEADER_LEN, "IP") != 0) {
                break;
            }
            
            struct iphdr *ip = (struct iphdr*)(buf + offset);
            size_t ip_header_len = ip->ihl * 4;
            
            // Validate actual IP header length
            if (validate_packet_bounds(recvlen, offset + ip_header_len,
                                       "IP (full)") != 0) {
                break;
            }
            
            print_iphdr(ip);
            offset += ip_header_len;
            
            switch (ip->protocol) {
                case IPPROTO_TCP: {
                    if (validate_packet_bounds(recvlen,
                               offset + MIN_TCP_HEADER_LEN, "TCP") != 0) {
                        break;
                    }
                    
                    struct tcphdr *tcp = (struct tcphdr *)(buf + offset);
                    size_t tcp_header_len = tcp->doff * 4;
                    
                    if (validate_packet_bounds(recvlen,
                               offset + tcp_header_len, "TCP (full)") != 0) {
                        break;
                    }
                    
                    print_tcphdr(tcp);
                    offset += tcp_header_len;
                    break;
                }
                case IPPROTO_UDP: {
                    if (validate_packet_bounds(recvlen,
                                   offset + UDP_HEADER_LEN, "UDP") != 0) {
                        break;
                    }
                    
                    struct udphdr *udp = (struct udphdr *)(buf + offset);
                    print_udphdr(udp);
                    offset += UDP_HEADER_LEN;
                    break;
                }
                case IPPROTO_ICMP: {
                    if (validate_packet_bounds(recvlen,
                                   offset + sizeof(struct icmphdr), "ICMP") != 0) {
                        break;
                    }
                    
                    struct icmphdr *icmp = (struct icmphdr *)(buf + offset);
                    print_icmphdr(icmp);
                    offset += sizeof(struct icmphdr);
                    break;
                }
                default:
                    printf("\nUnsupported IP protocol: %u\n", ip->protocol);
                    break;
            }
            break;
        }
        
        case ETH_P_ARP: {
            if (validate_packet_bounds(recvlen,
                       offset + sizeof(struct arphdr), "ARP") != 0) {
                break;
            }
            
            struct arphdr *arp = (struct arphdr *)(buf + offset);
            uint8_t *arp_data = buf + offset + sizeof(struct arphdr);
            print_arphdr(arp, arp_data);
            offset += sizeof(struct arphdr) + 20; 
            break;
        }
        
        case ETH_P_IPV6:
            printf("\nIPv6 packet detected (parsing not implemented)\n");
            break;
            
        default:
            printf("\nUnsupported Ethernet protocol: 0x%04x\n", eth_proto);
            break;
    }
    
    if ((ssize_t)offset < recvlen) {
        print_data_hexdump(buf + offset, recvlen - offset);
    }
    
    printf("********************END***********************\n");
}

void cleanup_and_exit(int sock, uint8_t *buf) {
    if (buf) {
        free(buf);
    }
    if (sock >= 0) {
        close(sock);
    }
    printf("\nPacket sniffer terminated. Total packets captured: %u\n",
           packet_counter);
}

int main() {
    if (check_privileges() != 0) {
        return EXIT_FAILURE;
    }
    
    printf("Starting packet sniffer...\n");
    printf("Press Ctrl+C to stop\n");
    
    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if(sock == -1) {
        perror("Error creating socket");
        return EXIT_FAILURE;
    }

    uint8_t *buf = calloc(BUF_MAX, 1);
    if (!buf) {
        perror("Error allocating buffer");
        close(sock);
        return EXIT_FAILURE;
    }

    struct sockaddr saddr;
    socklen_t saddr_len = sizeof(saddr);
    memset(&saddr, 0, saddr_len);
    
    while (1) {
        ssize_t recvlen = recvfrom(sock, buf, BUF_MAX, 0, &saddr, &saddr_len);
        if(recvlen == -1) {
            perror("Error in recvfrom");
            cleanup_and_exit(sock, buf);
            return EXIT_FAILURE;
        } 
        process_data(buf, recvlen);
    } 
    
    cleanup_and_exit(sock, buf);
    return EXIT_SUCCESS;
}
