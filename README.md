<div align="center">

<a href="https://websecurityinsights.my.id/"><img src="logo.png" width="96" alt="WSI PCAP CTF Generator logo"></a>

# PCAP Generator for CTF

**A standalone Windows tool for creating offline PCAP and PCAPNG challenges.**

![Version](https://img.shields.io/badge/version-1.5.0-black)
![Platform](https://img.shields.io/badge/platform-Windows%20x64-black)
![Challenge%20types](https://img.shields.io/badge/challenges-82-black)
![Formats](https://img.shields.io/badge/formats-PCAP%20%7C%20PCAPNG-black)

**Developed by Maloy Roy Orko | [Web Security Insights](https://websecurityinsights.my.id/)**

[![Download Windows installer](https://img.shields.io/badge/Download-Windows%20Installer-black?logo=windows)](https://github.com/Maloyroyorko/PCAP-Generator-For-CTF/releases/download/v1.5.0/WSI-PCAP-Generator-Setup-v1.5.0.exe) [![Download portable EXE](https://img.shields.io/badge/Download-Portable%20EXE-black)](https://github.com/Maloyroyorko/PCAP-Generator-For-CTF/releases/download/v1.5.0/WSI-PCAP-Generator.exe) [![Installer script](https://img.shields.io/badge/Download-Installer%20Script-black?logo=powershell)](https://raw.githubusercontent.com/Maloyroyorko/PCAP-Generator-For-CTF/main/Install-WSI-PCAP-Generator.ps1)

[Windows build status](https://github.com/Maloyroyorko/PCAP-Generator-For-CTF/actions) · [Source code](https://github.com/Maloyroyorko/PCAP-Generator-For-CTF/archive/refs/heads/main.zip) · [Report an issue](https://github.com/Maloyroyorko/PCAP-Generator-For-CTF/issues)

</div>

## Download and install

### Standalone installer script

[Download Install-WSI-PCAP-Generator.ps1](https://raw.githubusercontent.com/Maloyroyorko/PCAP-Generator-For-CTF/main/Install-WSI-PCAP-Generator.ps1). Run it from PowerShell in the download directory:

```powershell
.\Install-WSI-PCAP-Generator.ps1
```

The script downloads the versioned setup EXE and checks its SHA-256 against the published manifest before asking whether to launch the installation wizard. If the Windows release has not been published yet, install Python 3.12 x64 and Inno Setup 6, then build from the pinned source with:

```powershell
.\Install-WSI-PCAP-Generator.ps1 -BuildFromSource
```

If Windows blocks the downloaded script, review the file before running it. The wizard lets you select any writable C:, D:, E: or other drive location.

### Windows EXE (release assets)

Download the Windows installer or the portable application in the [Releases](https://github.com/Maloyroyorko/PCAP-Generator-For-CTF/releases) section. The v1.5.0 Windows release passed automated packaging, GUI control-visibility and live preview regression tests, organizer capture checksum verification, persisted output-folder restart checks, layered puzzle round-trip and encrypted GUI generation tests, capture-only recovery, background protocol validation, bundled manual and logo checks, installation and uninstallation checks.

| File | Purpose |
|---|---|
| `WSI-PCAP-Generator-Setup-v1.5.0.exe` | Installation wizard with custom installation location, Start menu entry, optional desktop shortcut, and uninstaller |
| `WSI-PCAP-Generator.exe` | Portable application; no installation required |
| `SHA256SUMS.txt` | SHA-256 checksums for both executables |

The Windows x64 build is unsigned. Verify the downloaded checksums before running it.

1. Open the setup EXE.
2. Choose your preferred folder on C:, D:, E: or another writable drive.
3. Select the optional desktop shortcut and complete installation.
4. Launch the generator. Select your permanent output folder once; it is remembered for future sessions.

## Features

- 82 searchable challenge variants covering 20 application/protocol categories.
- Beginner, Easy, Medium, Hard, Advanced, Expert and Extreme complexity presets.
- PCAP and PCAPNG capture formats with deterministic seeded generation.
- Main flag and an optional distinct decoy flag.
- Six background traffic profiles, adjustable base noise and extra noise, configurable stream segmentation and batch generation.
- Live capture size, packet count and batch file count calculated from the selected settings.
- Separate organizer-only JSON answer sheets containing the correct flag, capture filename, SHA-256, byte size and evidence frame ranges, plus a batch checksum manifest.
- High-contrast black-and-white desktop interface with Windows DPI awareness, larger typography, protocol filters, dedicated Flags & traffic and Advanced & output tabs, fixed live preview and an output-folder shortcut.
- Persistent per-user output folder shared by installed and portable versions, with no silent fallback to another directory.
- Offline runtime, no capture interface or packet transmission required.

## Build from source

Install [Python 3.12 x64](https://www.python.org/downloads/windows/) with Tk/Tcl and the Python launcher, and [Inno Setup 6](https://jrsoftware.org/isdl.php).

Double-click `Build-Installer.cmd` to build the portable EXE and setup wizard, or `Build-and-Install.cmd` to build and launch the setup wizard. The PowerShell build script checks prerequisites, runs tests, packages the application and writes SHA-256 checksums.

### Run from source (no packaging)
Python with Tk/Tcl is required; runtime dependencies are standard library only.
```text
python app.py
```

## User manual

[Read the complete user manual](docs/MANUAL.md) or select **Manual** in the desktop application.

## Create a challenge
1. Filter by protocol or search the catalogue, then select a variant.
2. Choose Beginner, Easy, Medium, Hard, Advanced, Expert or Extreme, and PCAP or PCAPNG.
3. Enter the main flag (for example, `WSI{training_example}`).
4. Optionally specify a static decoy flag distinct from the main flag.
5. Set the background profile and extra flows on Flags & traffic. Open Advanced & output to set the seed, optional base-noise override, TCP segmentation and batch count. The live preview reports exact capture bytes for valid settings; when the flag is blank it is an estimate using a sample flag.
6. Select an existing output folder on first generation, or use **Advanced & output → Change**. The folder is saved per user in `%LOCALAPPDATA%/WSI-PCAP-Generator/settings.json` and reused across restarts. Every generated challenge set gets a unique subfolder under that location. If the saved drive or folder becomes unavailable, generation stops rather than silently switching locations. Change the folder explicitly to use another location.
7. Generate. Share only files from the `public` folder. If enabled, the `organizer` folder contains JSON answer sheets, including the main flag, decoy, seed, hint, one-based evidence frame ranges, capture filename, byte size and SHA-256 of the complete saved capture. The same folder contains `SHA256SUMS.txt` with the hash for every capture in the batch. Keep the organizer folder private.

Batch generation uses the same variant, level and flags with sequential seeds. Seed controls synthetic timestamps and background traffic ordering/content; the initial timestamp is fixed at a reproducible reference epoch. Flags are ordinary UTF-8 text up to 200 bytes; control characters and identical main/decoy flags are rejected.

## Flag puzzle builder

Open **Flag puzzle** to set optional encryption and up to three reversible encoding layers. The original flag remains in the private organizer answer sheet.

- Encodings: Base64, URL-safe Base64, Base32, hex, percent encoding, ROT13, reverse text, gzip + Base64, and bzip2 + Base64.
- Encryption: AES-256-GCM and ChaCha20-Poly1305 using deterministic exercise keys. These keys are challenge material, not suitable for protecting sensitive data.
- Choose **In capture** to include a separate fictional HTTP clue document, or **Organizer handout** to keep the recipe and key in a shareable clue JSON separate from the answer sheet. The handout requires organizer answer sheets to be enabled.
- Encryption applies first, output as Base64, then encoding layers apply in order. Players reverse the layers and decrypt using the clue. Existing protocol templates may apply their own additional document formatting.
- HTTP and TCP allow puzzle values up to 2,048 bytes. Other templates retain a 200-byte limit. The live preview reports invalid combinations; choose fewer layers or an HTTP/TCP template.
- The capture remains synthetic and offline; nothing is transmitted. The original correct flag, transformation recipe, and capture SHA-256 are stored privately.

For source runs, install the pinned dependency with `python -m pip install -r requirements.txt`. The Windows installer bundles it.

## Challenge catalogue
| Challenge | Intended player activity |
|---|---|
| HTTP indexed document | Join referenced values in index order. |
| HTTP indexed ZIP archive | Extract the index and record documents; reconstruct the referenced values. |
| HTTP response body | Read the response body. |
| HTTP response header | Inspect the custom response header. |
| HTTP JSON document | Read the JSON value in the response. |
| HTTP form submission | Inspect the URL-encoded fictional form. |
| HTTP Base64 document | Decode the Base64 response body. |
| HTTP hexadecimal document | Decode the hexadecimal response body. |
| TCP text conversation | Follow the TCP stream. |
| TCP segmented response | Reassemble the TCP stream. |
| UDP telemetry | Inspect the synthetic telemetry records. |
| UDP JSON records | Read the JSON records in UDP. |
| UDP CSV records | Read the CSV rows in UDP. |
| DNS TXT answer | Inspect the DNS TXT answer. |
| ICMP echo payload | Inspect the echo payload. |
| SMTP fictional message | Read the synthetic email message. |
| HTTP downloadable document | Inspect the downloaded text attachment. |
| HTTP XML document | Parse the XML value in the document. |
| HTTP HTML document | Read the text of the HTML document. |
| HTTP CSV document | Open the CSV response. |
| HTTP nested JSON document | Find the value in the nested JSON object. |
| HTTP query parameter | Inspect the URL query string. |
| HTTP chunked response | Decode the HTTP chunked response. |
| HTTP gzip document | Decompress the HTTP response body. |
| HTTP ZIP attachment | Open the ZIP containing a fictional text document. |
| HTTP multipart form | Read the ordinary multipart form field. |
| HTTP request header | Inspect the custom request header. |
| TCP JSON lines | Read the newline-delimited JSON records. |
| TCP length-prefixed document | Read the length-prefixed text document. |
| TCP CSV conversation | Read the CSV document in the stream. |
| UDP XML record | Parse the XML telemetry record. |
| UDP key-value record | Read the value in the telemetry record. |
| DNS TXT over TCP | Inspect the length-prefixed DNS TXT answer. |
| DNS TXT multi-field record | Inspect the text fields in the DNS answer. |
| Syslog message | Read the fictional syslog message. |
| CoAP content response | Inspect the content of the CoAP reply. |
| TFTP text transfer | Read the synthetic TFTP data block. |
| MQTT training message | Read the MQTT publication payload. |
| POP3 training email | Read the retrieved fictional email. |
| IMAP training email | Inspect the fetched message literal. |
| IRC training message | Read the chat message. |
| SIP training message | Read the message body of the fictional SIP request. |
| HTTP JSON array | Read the array of training records. |
| HTTP JSON lines document | Read the newline-delimited JSON response. |
| HTTP TSV document | Open the tab-separated values response. |
| HTTP UTF-16 document | Read the Unicode text attachment. |
| HTTP YAML document | Read the quoted value in the training document. |
| HTTP RSS feed | Read the fictional feed item description. |
| HTTP HTML comment | Inspect the document source and decode its Base64 training comment. |
| HTTP PNG metadata | Inspect the textual metadata of the PNG attachment. |
| HTTP XML attribute | Read the value attribute in the XML document. |
| HTTP JSON request | Inspect the JSON request body. |
| HTTP GZIP attachment | Extract the fictional compressed text file. |
| TCP XML conversation | Parse the XML response in the stream. |
| TCP TSV conversation | Read the tab-separated record. |
| TCP UTF-16 document | Read the Unicode document in the stream. |
| UDP TSV records | Read the tab-separated telemetry. |
| UDP JSON array | Inspect the list of training records. |
| UDP CBOR text | Decode the CBOR text item. |
| UDP length-prefixed record | Read the binary length and text value. |
| WebSocket training message | Inspect the server text frame after the HTTP upgrade. |
| WHOIS training response | Read the fictional directory record. |
| Gopher training document | Read the fictional text document. |
| Finger training response | Read the fictional directory entry. |
| NNTP training article | Read the fictional news article. |
| HTTP formatted JSON document | Read the formatted JSON training record. |
| HTTP TOML document | Read the quoted value in the TOML document. |
| HTTP INI document | Read the training value in the configuration section. |
| HTTP BZIP2 attachment | Decompress the ordinary BZIP2 text attachment. |
| HTTP XZ attachment | Decompress the ordinary XZ text attachment. |
| HTTP TAR attachment | Open the archive and read training.txt. |
| HTTP SVG document | Read the text value in the SVG image. |
| HTTP JSON gzip response | Decompress and parse the JSON response. |
| HTTP log document | Inspect the fictional application log. |
| TCP formatted JSON response | Read the formatted JSON document in the stream. |
| TCP INI document | Read the training configuration section. |
| TCP little-endian document | Read the little-endian length-prefixed text. |
| UDP nested JSON record | Read the nested telemetry value. |
| UDP Base64 document | Decode the Base64 telemetry document. |
| UDP hexadecimal document | Decode the hexadecimal telemetry document. |
| FTP help response | Inspect the fictional FTP help text. |
| SMTP MIME text attachment | Read the attached fictional text document. |

## Difficulty and traffic settings

| Level | Default background flows | TCP segmentation preset |
|---|---:|---:|
| Beginner | 0 | Full message |
| Easy | 3 | Full message |
| Medium | 18 | Full message |
| Hard | 65 | Full message |
| Advanced | 100 | 64-byte segments |
| Expert | 150 | 13-byte segments |
| Extreme | 300 | 8-byte segments |

| Background profile | Fictional traffic |
|---|---|
| Telemetry | UDP status records and acknowledgements |
| Mixed office | HTTP, DNS, ICMP, JSON telemetry, Syslog, NTP |
| Web browsing | HTTP documents and DNS queries |
| Service monitoring | HTTP health, ping, JSON telemetry, Syslog, NTP |
| DNS and ping | DNS A records and ICMP echo |
| None | No background flows; overrides and extra flows are ignored |

Set a base noise override from 0 to 1,500 and add 0–1,500 extra flows. Select preset or full-message, 128-, 64-, 32- or 16-byte stream segmentation. The optional decoy remains an ordinary fictional draft clue. No traffic is transmitted; all addresses and domains are fictional. The complexity presets are not measured solve-time ratings. Background activity uses seeded, varied normal application records with no intentional flag clues, not captured production traffic.

The live preview calculates actual serialized capture bytes and packet count for the entire batch in a background worker. A placeholder flag is used only for estimates when the main flag is blank. Organizer answer-sheet bytes and filesystem allocation overhead are excluded.

## Architecture
```text
Tkinter desktop GUI
    | validated settings
    v
Synthetic protocol templates -- seeded background records
    |
    v
Ethernet / IPv4 / TCP / UDP / ICMP packet encoder
    |
    +--> PCAP or PCAPNG serializer --> public/*.pcap[ng]
    |
    +--> answer metadata ----------> organizer/*.json (optional)
```

All IP addresses are in the documentation network 192.0.2.0/24. Domains use fictional example names. Synthetic captures are suitable for offline packet analysis exercises, not representative of real production network traffic.

## Verification
```text
python -m unittest discover -s tests -v
```

Tests cover all 1,148 variant/difficulty/format combinations, packet/block lengths, Ethernet/IP framing, IPv4/TCP/UDP/ICMP checksums, flag retrieval, decoys, deterministic output, input limits and equivalent packet contents across PCAP and PCAPNG. The Windows workflow checks portable and installed executable startup, GUI control visibility at default and minimum window sizes, protocol filtering, flag and noise preview updates, and generation through the interface, a custom-location silent installation and uninstallation. The regression suite also checks all traffic profiles and segment settings and compares the preview to actual saved capture bytes, and verifies organizer SHA-256 metadata and manifest against the saved PCAP and PCAPNG files. Capture-only recovery tests solve eight representative generated challenges (four in each format) without organizer metadata and verify ordinary background protocol exchanges. Independent Wireshark interoperability and human solve-time testing are separate from the regression suite.

## Author
**Maloy Roy Orko** — [Web Security Insights](https://websecurityinsights.my.id/) · [GitHub](https://github.com/Maloyroyorko)





