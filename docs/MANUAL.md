[![Web Security Insights](../logo.png)](https://websecurityinsights.my.id/)

# WSI PCAP CTF Generator — User manual

**Maloy Roy Orko | [Web Security Insights](https://websecurityinsights.my.id/)**

## Install and launch

Download the Windows setup EXE from [GitHub releases](https://github.com/Maloyroyorko/PCAP-Generator-For-CTF/releases). Choose your preferred installation folder. Alternatively, open the portable EXE. The application is offline; it writes capture files and does not send network traffic.

## Create a challenge

1. Search the catalogue or filter by protocol. Select one of the 82 templates.
2. In **Flags & traffic**, enter the correct flag, optionally a distinct decoy, difficulty, format, background profile and extra flows.
3. In **Flag puzzle**, optionally select AES-256-GCM or ChaCha20-Poly1305, then up to three encoding layers. Choose the clue mode.
4. In **Advanced & output**, set the seed, batch size, optional base-noise override, stream segmentation and organizer answer-sheet option.
5. Choose the permanent output folder once. Use **Change** to select another folder.
6. Review the live capture size and packet count. Select **Generate capture**.

## Difficulty

| Preset | Base flows | Stream segmentation |
|---|---:|---|
| Beginner | 0 | Full message |
| Easy | 3 | Full message |
| Medium | 18 | Full message |
| Hard | 65 | Full message |
| Advanced | 100 | 64 bytes |
| Expert | 150 | 13 bytes |
| Extreme | 300 | 8 bytes |

Difficulty presets control traffic volume and segmentation, not a guaranteed solve time. Use indexed document templates and reversible puzzle layers to add distinct reasoning tasks.

## Puzzle settings

- **Encoding:** Base64, URL-safe Base64, Base32, hex, percent encoding, ROT13, reverse text, gzip + Base64, bzip2 + Base64.
- **Encryption:** AES-256-GCM and ChaCha20-Poly1305. Keys are deterministic exercise material, not production secrets.
- **Clue mode:** In capture includes a separate puzzle-clue document. Organizer handout writes a distinct clue JSON to distribute intentionally; organizer answers must be enabled.
- **Indexed templates:** Players join the referenced document records in index order. The ZIP variant requires extracting both index and records documents first. The reconstructed value may still require decoding/decryption.
- **Limits:** Up to 200 bytes for the entered flag. Transformed HTTP/TCP values are limited to 2,048 bytes; other templates to 200 bytes.

## Background traffic

The six profiles produce randomized **synthetic** ordinary application conversations from documentation-only IPv4 addresses and example domains: HTTP, DNS, ICMP, telemetry, syslog and NTP where selected. Background content is generated independently of flag material and contains no intentional challenge clues. No real network is contacted and no production traffic is copied. Set the profile to None for a capture without background flows.

## Output and sharing

Each generation creates a unique folder under the saved location:

- public/: PCAP or PCAPNG files for contestants.
- organizer/: optional correct flag, solution metadata, capture SHA-256, evidence frame references and batch checksum manifest.
- organizer/challenge-XX-clue.json: optional separate handout; share only this clue when needed, never the full answer sheet.

The installer and portable app remember the chosen folder per Windows user. If that drive is unavailable, generation stops.

## Verification

Open generated captures in a packet analysis application and check the expected protocol and records. For an organizer test, solve from the public file (and any intended handout) before comparing the result with the private answer sheet. The repository test suite validates both formats, capture-only recovery of representative puzzles, packet lengths, checksums and ordinary background protocol exchanges. It does not measure real-world solve time or reproduce an actual enterprise network.

[Web Security Insights](https://websecurityinsights.my.id/) · [Project repository](https://github.com/Maloyroyorko/PCAP-Generator-For-CTF)
