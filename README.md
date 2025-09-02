# psniff

This is a basic packet sniffer written in C.  
It grabs packets off your network and **prints them straight to your terminal like a gossiping parrot**.  
No saving, no filtering just raw unfiltered chaos.

### What It Does

-   Sniffs packets: Ethernet, IPv4, TCP, UDP, ICMP, ARP
-   Prints headers and payloads hexdump
-   Shows timestamps for each packet
-   Doesn’t explode on malformed packets (we hope)
    

### What It Doesn’t Do (yet)

-   **It doesn’t save packets** — what you see scroll by is gone forever
-   No filters it dumps everything (your terminal will drown on busy networks)
-   No stats, no summary, no analysis just packet spew
-   No GUI this is pure terminal therapy
    
### How to Run

```bash
make # to compile it
sudo ./psniff

# or, if you don't want to flood your terminal with nonsense:
sudo ./psniff > packets_dump.txt
```
Press **Ctrl+C** to stop before your scroll wheel breaks.


### Sample Output

```
[Packet #1] Timestamp: 2024-09-02 14:23:45
*******************START**********************
Ethernet Header
  -Src Address: aa:bb:cc:dd:ee:ff
  -Dst Address: 11:22:33:44:55:66
  -Protocol: 0x0800 (IPv4)

IP Header
  -Version: 4
  -Header Length: 20 bytes
  -Time to Live: 64
  -Protocol: 6 (TCP)
  -Source IP: 192.168.1.100
  -Destination IP: 10.0.0.1

TCP Header
  -Source Port: 443
  -Destination Port: 52341
  -Flags: ACK PSH
  -Window Size: 1024

Data Payload (1460 bytes)
  0000: 48 54 54 50 2F 31 2E 31 20 32 30 30 20 4F 4B 0D | HTTP/1.1 200 OK.
  ...
********************END***********************
```

### Why Make This?
-   To learn how network packets actually look
-   To play with raw sockets
-   To flood your terminal with bytes you didn’t ask for
    

### Future Upgrades (aka: Stuff It Should Do)
-   Save packets (PCAP or at least a file)
-   Add filters (by port, protocol, or IP)
-   Stats and summaries (because scrolling forever is pain)
-   Proper IPv6 support
-   Interactive controls (pause, resume, dump to file)
   
### Final Words
Right now, this is more of a packet "peeker" than a full sniffer.
If you want serious packet analysis, use Wireshark.

