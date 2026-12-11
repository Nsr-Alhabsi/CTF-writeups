# CTF Writeups

My notes and walkthroughs from CTF practice. The PortSwigger ones explain why each step works, not just the payload.

## PortSwigger Web Security Academy

| Topic | Labs | Folder |
| --- | --- | --- |
| SSRF | 5 | [platforms/portswigger/SSRF](platforms/portswigger/SSRF) |
| JWT attacks | 9 | [platforms/portswigger/JWT](platforms/portswigger/JWT) |
| Authentication | 2 | [platforms/portswigger/Auth](platforms/portswigger/Auth) |

Each lab folder has a `README.md` with the walkthrough.

## Custom labs

Practice labs for things the big platforms don't cover well. Each set has its own README.

- [PCAP object extraction](labs/Networking/ObjectExtraction): 10 labs pulling files and credentials out of FTP, HTTP, Telnet, POP3 and IMAP traffic
- [Protocol literacy](labs/Networking/ProtocolLiteracy): ARP, DHCP, DNS, ICMP and TLS, including decrypting TLS with a key log and with the server's RSA key
- [Traffic patterns and USB HID](labs/Networking/TrafficUsbAndPattern): spotting patterns in traffic and decoding keyboard reports
- [Blind SSTI](labs/Web/SSTI/BlindSSTI): time-based and out-of-band detection, then a filtered variant

## picoCTF

Solve files for 12 picoCTF challenges (crypto, forensics, reversing) in [platforms/picoctf](platforms/picoctf). Written walkthroughs for these are still to come.

## Layout

```
platforms/<platform>/<category>/<challenge>/
labs/<category>/<lab>/
```
