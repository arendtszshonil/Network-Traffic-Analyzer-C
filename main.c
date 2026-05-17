#include <stdio.h>
#include <pcap.h>
#include <winsock2.h>

/* * 1. THE MEMORY MAP (STRUCT)
 * This defines the exact byte-structure of an IPv4 Header. 
 * We use this to translate raw 1s and 0s into readable data.
 */
typedef struct ip_header {
    u_char  ver_ihl;        // Version (4 bits) + Internet header length (4 bits)
    u_char  tos;            // Type of service 
    u_short tlen;           // Total length 
    u_short identification; // Identification
    u_short flags_fo;       // Flags (3 bits) + Fragment offset (13 bits)
    u_char  ttl;            // Time to live
    u_char  proto;          // Protocol (TCP, UDP, ICMP)
    u_short crc;            // Header checksum
    u_char  saddr[4];       // Source IP address (4 bytes)
    u_char  daddr[4];       // Destination IP address (4 bytes)
} ip_header;

/* Function prototype for our packet interceptor */
void packet_handler(u_char *param, const struct pcap_pkthdr *header, const u_char *pkt_data);

int main() {
    pcap_if_t *alldevs, *d;
    pcap_t *adhandle;
    int inum, i = 0;
    char errbuf[PCAP_ERRBUF_SIZE];

    printf("Initializing Npcap driver...\n");

    // Get the list of network devices (LOUD VERSION)
    if (pcap_findalldevs(&alldevs, errbuf) == -1) { 
        printf("\n FATAL ERROR: pcap_findalldevs failed!\n");
        printf("Driver Error: %s\n", errbuf);
        return 1; 
    }
    
// Print the list with descriptions (if available) and ask the user to choose an interface
    for (d = alldevs; d; d = d->next) {
        printf("%d. %s", ++i, d->name);
        if (d->description) {
            printf("\n   -> %s\n", d->description);
        } else {
            printf("\n   -> (No description available)\n");
        }
    }

    if (i == 0) { 
        printf("\n ERROR: Npcap didn't find any network interfaces!\n");
        printf("Did you forget to run VS Code / the Terminal as Administrator?\n");
        return 1; 
    }

    // Ask the user which interface to listen to
    printf("-------------------------------------------------\n");
    printf("Enter the interface number to sniff (1-%d): ", i);
    scanf_s("%d", &inum);

    // Navigate memory to find the user's chosen adapter
    for (d = alldevs, i = 0; i < inum - 1; d = d->next, i++);

    // Open the adapter in Promiscuous Mode
    if ((adhandle = pcap_open_live(d->name, 65536, 1, 1000, errbuf)) == NULL) {
        printf("\n ERROR: Unable to open the adapter!\n");
        printf("Windows Error: %s\n", errbuf);
        pcap_freealldevs(alldevs);
        return 1;
    }

    printf("\n Starting raw packet capture on %s...\n", d->description);
    printf("Press Ctrl+C to stop.\n");
    printf("-------------------------------------------------\n");
    
    pcap_freealldevs(alldevs); 

    // Start the infinite capture loop
    pcap_loop(adhandle, 0, packet_handler, NULL);

    return 0;
}

/* * 2. THE PACKET INTERCEPTOR
 * This runs every single time a packet hits your network card.
 */
void packet_handler(u_char *param, const struct pcap_pkthdr *header, const u_char *pkt_data) {
    
    // An Ethernet header is always exactly 14 bytes long. 
    // We do pointer math to skip the first 14 bytes so we land directly on the IP Header.
    ip_header *ih = (ip_header *)(pkt_data + 14);

    // Print the Source and Destination IP addresses from our struct
    printf("[Captured] IP %d.%d.%d.%d  --->  %d.%d.%d.%d\n",
        ih->saddr[0], ih->saddr[1], ih->saddr[2], ih->saddr[3],
        ih->daddr[0], ih->daddr[1], ih->daddr[2], ih->daddr[3]);
}