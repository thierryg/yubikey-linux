# Smart cards, CCID and the Linux PC/SC stack

Almost every hardware security key that exposes PIV, OpenPGP, OATH or a
GlobalPlatform applet speaks the same language as a 1990s banking card:
ISO/IEC 7816 application protocol data units (APDUs). On USB, those APDUs are
wrapped in the CCID (Chip/Smart Card Interface Device) class. On Linux, the
CCID device is driven entirely from user space by `libccid`, loaded as a
plug-in by the `pcscd` daemon from pcsc-lite, and applications reach it
through the PC/SC API (`libpcsclite`). GnuPG adds a twist: its `scdaemon`
carries its own CCID driver and can bypass `pcscd`, which is the root cause of
the most common "card not found" problems on Linux desktops.

This chapter walks the stack from the electrical answer-to-reset up to the
tools an engineer uses every day, with byte-level examples throughout.

## ISO/IEC 7816 in one page

ISO/IEC 7816 is a multi-part standard. The parts that matter for security keys
are:

| Part | Title (abridged) | What it defines |
|---|---|---|
| 7816-1 | Physical characteristics | ID-1 card format, bending, torsion |
| 7816-2 | Dimensions and location of contacts | C1–C8 contact positions |
| 7816-3 | Electrical interface and transmission protocols | Reset, ATR, PPS, T=0, T=1 |
| 7816-4 | Organization, security and commands for interchange | APDU format, file system, SELECT, status words, secure messaging |
| 7816-5 | Registration of application providers | AID structure, RID registration |
| 7816-6 | Interindustry data elements | BER-TLV tags |
| 7816-8 | Commands for security operations | PERFORM SECURITY OPERATION, GENERATE ASYMMETRIC KEY PAIR |
| 7816-9 | Commands for card management | CREATE FILE, DELETE FILE, ACTIVATE |
| 7816-15 | Cryptographic information application | PKCS#15-like on-card object directory |

USB security keys have no physical contacts, but they emulate the logical
behavior of 7816-3 (an ATR exists, a protocol is negotiated) and implement
7816-4 commands faithfully. Contactless cards follow ISO/IEC 14443 for the
radio layer and then carry the same 7816-4 APDUs.

### Contacts and activation (7816-2/-3)

| Contact | Signal | Role |
|---|---|---|
| C1 | VCC | Supply: class A 5 V, class B 3 V, class C 1.8 V |
| C2 | RST | Reset, active low |
| C3 | CLK | External clock, typically 1–5 MHz |
| C5 | GND | Ground |
| C6 | VPP / SPU | Historical programming voltage, now standard or proprietary use |
| C7 | I/O | Half-duplex bidirectional serial line |
| C4, C8 | AUX | Used by USB-ICC (ISO/IEC 7816-12) or unused |

The reader activates the card by raising VCC, starting CLK, then releasing RST.
Between 400 and 40,000 clock cycles later the card sends its Answer-To-Reset on
I/O. This is a **cold reset**; asserting RST again while powered is a
**warm reset**, which a card may answer with a different ATR.

### The Answer-To-Reset (ATR)

The ATR is at most 33 bytes. It tells the reader the bit convention, which
transmission protocols the card supports, timing parameters, and up to 15
"historical bytes" that carry free-form card identification.

![Structure of an ATR](diagrams/10-atr-structure.svg)

| Byte | Presence | Meaning |
|---|---|---|
| TS | Mandatory | Initial character. `3B` = direct convention, `3F` = inverse convention |
| T0 | Mandatory | High nibble Y1 = which of TA1/TB1/TC1/TD1 follow; low nibble K = number of historical bytes |
| TA1 | If Y1 bit 0 | Fi (clock rate conversion) and Di (baud rate adjustment) — the maximum speed the card supports |
| TB1 | If Y1 bit 1 | Deprecated programming voltage; should be absent or `00` |
| TC1 | If Y1 bit 2 | Extra guard time N |
| TD1 | If Y1 bit 3 | High nibble Y2 = presence of TA2..TD2; low nibble T = protocol offered (0 or 1, 15 = global) |
| TAi/TBi/TCi/TDi | Chained | Protocol-specific: for T=1, TA3 = IFSC, TB3 = BWI/CWI, TC3 = error detection code (LRC or CRC) |
| T1..TK | K bytes | Historical bytes (compact-TLV per 7816-4, or proprietary) |
| TCK | If any protocol other than T=0 is indicated | Check byte: XOR of all bytes from T0 to TCK inclusive equals 0 |

Worked decode of a YubiKey 5 series ATR over USB (the exact bytes differ
between firmware generations and between USB and NFC — verify against your own
`pcsc_scan` output):

```text
3B FD 13 00 00 81 31 FE 15 80 73 C0 21 C0 57 59 75 62 69 4B 65 79 40

3B          TS   direct convention
FD          T0   Y1=F (TA1,TB1,TC1,TD1 present), K=13 historical bytes
13          TA1  Fi=372 / Di=4  (index 1 / 3)
00          TB1  no VPP
00          TC1  no extra guard time
81          TD1  Y2=8 (TD2 present), T=1
31          TD2  Y3=3 (TA3, TB3 present), T=1
FE          TA3  IFSC = 254 bytes
15          TB3  BWI=1, CWI=5
80 73 C0 21 C0 57 59 75 62 69 4B 65 79   historical bytes (13)
     80          category indicator: compact-TLV follows
     73 C0 21 C0 card capabilities (tag 7, len 3): selection methods, chaining, extended Lc/Le
     57 59 75 62 69 4B 65 79   tag 5 (card issuer data), length 7: ASCII "YubiKey"
40          TCK  XOR check
```

> **Note.** The ATR of a USB token is produced by the firmware, not by a real
> 7816-3 UART, so timing fields such as Fi/Di are cosmetic. The historical
> bytes, however, are what `pcsc_scan` matches against the community
> `smartcard_list.txt` to name the device, and what some middleware (OpenSC
> card drivers, minidrivers on Windows) uses to pick a driver.

For contactless cards, the reader synthesizes a **pseudo-ATR** as defined by
PC/SC Part 3: `3B 8n 80 01` followed by the ATS historical bytes (ISO 14443-4
Type A/B) or, for storage cards, a `4F` application identifier TLV. The YubiKey
over NFC therefore shows a different ATR than over USB.

### Protocol and parameter selection (PPS)

If the card offers several protocols or speeds, the reader may send a PPS
request (`FF PPS0 [PPS1] [PPS2] [PPS3] PCK`) right after the ATR. A card in
**specific mode** (TA2 present) refuses PPS and imposes its parameters. CCID
readers usually perform PPS themselves (automatic parameter negotiation,
signalled in the CCID `dwFeatures` field), so applications rarely see it.

### T=0: character-oriented protocol

T=0 is a half-duplex byte protocol. The reader sends a 5-byte header
`CLA INS P1 P2 P3`; the card replies with a **procedure byte**:

| Procedure byte | Meaning |
|---|---|
| `INS` | Send all remaining data bytes (or: I will send all data) |
| `~INS` (`INS XOR FF`) | Send / receive the next single byte |
| `60` | NULL — wait, more time needed |
| `6X` / `9X` (not `60`) | First byte of the status word SW1, SW2 follows |

T=0 cannot carry case 4 commands (data in and data out) in one exchange. The
card answers case 4 with `61 XX` ("XX bytes available") and the reader issues
`GET RESPONSE` (`00 C0 00 00 XX`). If Le was wrong, the card answers `6C XX`
and the reader repeats the command with Le = XX. This TPDU-to-APDU mapping is
done by the reader driver; on Linux, `libccid` does it when the reader works at
TPDU level.

### T=1: block-oriented protocol

T=1 frames data into blocks:

```text
+------+-----+-----+------------------+-------------+
| NAD  | PCB | LEN | INF (0..IFS)     | EDC (1|2 B) |
+------+-----+-----+------------------+-------------+
  1 B    1 B   1 B   LEN bytes          LRC or CRC
```

| Block | PCB pattern | Purpose |
|---|---|---|
| I-block | `0 N M x xxxx` | Information: carries APDU bytes; N = send sequence number, M = more-data (chaining) |
| R-block | `1 0 0 N 00EE` | Receive-ready: acknowledges a chained block or signals EDC/other error |
| S-block | `1 1 xxxxxx` | Supervisory: `C1`/`E1` IFS request/response, `C3`/`E3` WTX (waiting time extension), `C0`/`E0` RESYNCH, `C2`/`E2` ABORT |

Information field sizes (IFSC for the card, IFSD for the reader) bound the INF
length; longer APDUs are split by **block chaining** (M bit). A card needing
more than the block waiting time (BWT) sends an S(WTX request); the reader must
acknowledge, otherwise it times out. Lost WTX handling was a recurring source
of `SCARD_E_TIMEOUT` with slow RSA key generation on old readers.

## APDU structure (ISO/IEC 7816-4)

A **command APDU** is:

```text
CLA | INS | P1 | P2 | [Lc | data ...] | [Le]
```

| Field | Size | Meaning |
|---|---|---|
| CLA | 1 | Class: `00` interindustry, `80`–`FE` proprietary; bit 5 (`10`) = command chaining; bits 3–2 = secure messaging indication; bits 1–0 = logical channel 0–3 |
| INS | 1 | Instruction code |
| P1, P2 | 1 + 1 | Parameters |
| Lc | 0, 1 or 3 | Length of command data; `00 HH LL` for extended length |
| data | Lc | Command data |
| Le | 0, 1, 2 or 3 | Maximum response data length expected; `00` = 256 (short) or `00 00` = 65,536 (extended) |

The four **cases**:

| Case | Command data | Response data | Encoding |
|---|---|---|---|
| 1 | no | no | `CLA INS P1 P2` |
| 2 | no | yes | `CLA INS P1 P2 Le` |
| 3 | yes | no | `CLA INS P1 P2 Lc Data` |
| 4 | yes | yes | `CLA INS P1 P2 Lc Data Le` |

**Extended length** allows Lc/Le up to 65,535/65,536 bytes. Support is
announced in the ATR (card capabilities historical byte) or in the
`7F66` extended length information DO, and on the reader side in the CCID
`dwFeatures`. RSA-4096 public keys (512-byte modulus) and large certificates
need either extended length or **command chaining** (CLA bit `10` set on every
block except the last). PIV and OpenPGP cards support both; the response side
uses `61 XX` + `GET RESPONSE` for long data.

A **response APDU** is:

```text
[data ...] | SW1 | SW2
```

### Status words reference

| SW1 SW2 | Meaning | Typical cause on a security key |
|---|---|---|
| `90 00` | Success | — |
| `61 XX` | Success, XX more bytes available (`GET RESPONSE`) | Long certificate read |
| `62 83` | Selected file deactivated | Applet in terminated state |
| `63 CX` | Verification failed, X retries left | Wrong PIN; `63 C0` = blocked |
| `64 00` | Execution error, state unchanged | — |
| `65 81` | Memory failure | Flash wear-out, failed write |
| `67 00` | Wrong length | Bad Lc, missing Le |
| `68 81` / `68 82` | Logical channel / secure messaging not supported | — |
| `69 82` | Security status not satisfied | PIN not verified, touch not given in time |
| `69 83` | Authentication method blocked | PIN/PUK blocked |
| `69 84` | Referenced data invalidated | — |
| `69 85` | Conditions of use not satisfied | Wrong state, key slot empty |
| `69 86` | Command not allowed (no current EF) | — |
| `6A 80` | Incorrect data in command | Malformed TLV |
| `6A 81` | Function not supported | Algorithm not supported |
| `6A 82` | File or application not found | Wrong AID in SELECT, applet disabled |
| `6A 84` | Not enough memory | Too many objects |
| `6A 86` | Incorrect P1/P2 | — |
| `6A 88` | Referenced data not found | Empty data object, empty key slot |
| `6B 00` | Wrong parameters P1-P2 | — |
| `6C XX` | Wrong Le, XX is correct | T=0 artifact |
| `6D 00` | INS not supported | Applet does not implement command |
| `6E 00` | CLA not supported | Secure messaging or channel bits wrong |
| `6F 00` | No precise diagnosis | Firmware exception |

### SELECT by AID

Applications on a multi-applet card are addressed by their Application
Identifier (AID): a 5-byte Registered application provider IDentifier (RID)
followed by up to 11 bytes of Proprietary application Identifier eXtension
(PIX). SELECT by name is:

```text
00 A4 04 00 Lc <AID> [00]
   |  |  |
   |  |  +-- P2: first or only occurrence, return FCI
   |  +----- P1=04: select by DF name (AID)
   +-------- INS=A4 SELECT
```

AIDs that appear throughout this book:

| Application | AID (hex) | Notes |
|---|---|---|
| PIV (NIST SP 800-73) | `A0 00 00 03 08 00 00 10 00 01 00` | Truncated `A000000308` is accepted by most implementations |
| OpenPGP card | `D2 76 00 01 24 01` | Full AID adds version, manufacturer, serial |
| FIDO U2F / CTAP over NFC | `A0 00 00 06 47 2F 00 01` | Same applet answers CTAP1 and CTAP2 over NFC/CCID |
| Yubico OATH | `A0 00 00 05 27 21 01` | TOTP/HOTP applet |
| Yubico OTP | `A0 00 00 05 27 20 01` | OTP slots over CCID/NFC |
| Yubico Management | `A0 00 00 05 27 47 11 17` | Enable/disable interfaces (used by `ykman config`) |
| GlobalPlatform ISD (common) | `A0 00 00 01 51 00 00 00` | Card manager; older cards use `A0 00 00 00 03 00 00 00` |
| EMV payment (example) | `A0 00 00 00 04 10 10` | Mastercard credit/debit, for comparison |

A successful SELECT returns `90 00` and, for PIV, an Application Property
Template (`61 ...`) containing the AID and the authority URL; for OpenPGP,
nothing or an FCI depending on the version. A `6A 82` almost always means "the
applet is not installed or the interface is disabled" — on a YubiKey, check
`ykman info` for the enabled-applications matrix.

### Secure messaging and logical channels

Secure messaging (SM) wraps APDUs in cryptograms and MACs between the host and
the card (7816-4 SM, or GlobalPlatform SCP02/SCP03 for management). PIV
in SP 800-73-4 adds an optional **Virtual Contact Interface** with SM over
contactless (opacity-based key establishment). Logical channels (CLA bits 1–0,
`MANAGE CHANNEL 00 70`) let several applications be selected at once; most
security-key middleware ignores channels and re-SELECTs instead, which is why
transactions (below) matter.

## The USB CCID class

The USB Device Class Definition for Integrated Circuit(s) Cards Interface
Devices (CCID), revision 1.1 (2005), defines a reader as a USB function with
interface class `0x0B`. A security key such as a YubiKey enumerates a CCID
interface alongside HID (FIDO, OTP keyboard) interfaces; Linux sees three
independent USB interfaces on one device.

```text
$ lsusb -v -d 1050:0407 | grep -E 'bInterfaceClass|iInterface'
      bInterfaceClass         3 Human Interface Device
      iInterface              0
      bInterfaceClass         3 Human Interface Device
      iInterface              0
      bInterfaceClass        11 Chip/SmartCard
      iInterface              0
```

### Endpoints

| Endpoint | Type | Direction | Role |
|---|---|---|---|
| Bulk-OUT | Bulk | Host to reader | `PC_to_RDR_*` command messages |
| Bulk-IN | Bulk | Reader to host | `RDR_to_PC_*` response messages |
| Interrupt-IN | Interrupt | Reader to host | Optional: slot change and hardware error notifications |

### The CCID class descriptor

The class-specific descriptor (`bDescriptorType = 0x21`, 54 bytes) advertises
the reader's abilities. The fields that drive `libccid` behavior:

| Field | Meaning |
|---|---|
| `bMaxSlotIndex` | Number of slots minus one (multi-slot readers) |
| `bVoltageSupport` | 5 V / 3 V / 1.8 V |
| `dwProtocols` | Bit 0 = T=0, bit 1 = T=1 |
| `dwMaxIFSD` | Maximum IFSD for T=1 |
| `dwFeatures` | Automation level (see below) |
| `dwMaxCCIDMessageLength` | Largest message the reader accepts (header + payload) |
| `bPINSupport` | Bit 0 = PIN verification, bit 1 = PIN modification on a pinpad |
| `bMaxCCIDBusySlots` | Concurrent slot operations |

`dwFeatures` exchange level (bits 16–18) is the key field:

| Value | Level | Who builds T=0/T=1 frames |
|---|---|---|
| `0x00000000` | Character | Host (rare, legacy) |
| `0x00010000` | TPDU | Host (`libccid` implements T=0/T=1) |
| `0x00020000` | Short APDU | Reader; host sends APDUs up to 261 bytes |
| `0x00040000` | Short and extended APDU | Reader; host sends APDUs up to 65,544 bytes |

Security keys normally declare short-and-extended APDU level, so `libccid`
simply passes APDUs through in `XfrBlock` messages.

### Message format

Every CCID bulk message starts with a 10-byte header:

```text
offset 0   bMessageType
offset 1-4 dwLength      (little endian, length of abData)
offset 5   bSlot
offset 6   bSeq          (sequence number, echoed in the response)
offset 7-9 message-specific bytes
offset 10  abData[dwLength]
```

Host-to-reader commands:

| Code | Message | Purpose |
|---|---|---|
| `0x62` | `PC_to_RDR_IccPowerOn` | Power the card; response is a DataBlock with the ATR |
| `0x63` | `PC_to_RDR_IccPowerOff` | Remove power |
| `0x65` | `PC_to_RDR_GetSlotStatus` | Query card presence and state |
| `0x6F` | `PC_to_RDR_XfrBlock` | Carry an APDU or TPDU |
| `0x6C` | `PC_to_RDR_GetParameters` | Read protocol parameters |
| `0x6D` | `PC_to_RDR_ResetParameters` | Reset protocol parameters |
| `0x61` | `PC_to_RDR_SetParameters` | Set T=0/T=1 parameters |
| `0x6B` | `PC_to_RDR_Escape` | Vendor-specific command (e.g. LED, reader firmware) |
| `0x6E` | `PC_to_RDR_IccClock` | Stop/restart the clock |
| `0x6A` | `PC_to_RDR_T0APDU` | Change T=0 GET RESPONSE / ENVELOPE behavior |
| `0x69` | `PC_to_RDR_Secure` | PIN verification/modification on a pinpad reader |
| `0x71` | `PC_to_RDR_Mechanical` | Eject/lock on motorized readers |
| `0x72` | `PC_to_RDR_Abort` | Abort a command (paired with a control request) |
| `0x73` | `PC_to_RDR_SetDataRateAndClockFrequency` | Explicit speed |

Reader-to-host responses and notifications:

| Code | Message | Answers |
|---|---|---|
| `0x80` | `RDR_to_PC_DataBlock` | IccPowerOn, XfrBlock, Secure |
| `0x81` | `RDR_to_PC_SlotStatus` | IccPowerOff, GetSlotStatus, IccClock, T0APDU, Mechanical, Abort |
| `0x82` | `RDR_to_PC_Parameters` | Get/Reset/SetParameters |
| `0x83` | `RDR_to_PC_Escape` | Escape |
| `0x84` | `RDR_to_PC_DataRateAndClockFrequency` | SetDataRateAndClockFrequency |
| `0x50` | `RDR_to_PC_NotifySlotChange` (interrupt) | Card inserted/removed |
| `0x51` | `RDR_to_PC_HardwareError` (interrupt) | Overcurrent, etc. |

Each response carries `bStatus` (bits 1–0 = ICC status: 0 present and active,
1 present and inactive, 2 absent; bits 7–6 = command status: 0 processed,
1 failed, 2 time extension requested) and `bError` (e.g. `0xFE`
ICC_MUTE, `0xFB` HW_ERROR, `0xEF`–`0xE0` slot busy / command not supported
codes). A command status of 2 is the CCID equivalent of T=1 WTX: the reader
asks the host to keep waiting, and `bError` gives a BWT multiplier.

### A SELECT on the wire

The bytes below show a PIV SELECT carried in an `XfrBlock` and the matching
`DataBlock` (trimmed) as seen with `usbmon`/Wireshark:

```text
Bulk-OUT  6F 0F 00 00 00 00 07 00 00 00   | 00 A4 04 00 0A A0 00 00 03 08 00 00 10 00 01
          ^  ^-----------^  ^  ^  ^-----^   ^-- APDU (15 bytes)
          |  dwLength=15    |  |  bBWI, wLevelParameter
          XfrBlock          slot 0, seq 7

Bulk-IN   80 15 00 00 00 00 07 00 00 00   | 61 11 4F 06 00 00 10 00 01 00 79 07 4F 05 A0 00 00 03 08 90 00
          ^  dwLength=21    ^  ^  ^ ^
          DataBlock         |  |  bStatus=0 bError=0
                            slot seq echo
```

![SELECT PIV applet: application, PC/SC, CCID and card](diagrams/10-select-apdu.svg)

## The Linux PC/SC stack

Linux has no kernel driver for CCID. The reader is accessed from user space
through `usbfs` (`/dev/bus/usb/BBB/DDD`) by `libusb`. The architecture mirrors
the Windows PC/SC model (WinSCard), which is why the API is portable.

![Linux PC/SC stack and the GnuPG direct-CCID bypass](diagrams/10-pcsc-stack.svg)

| Layer | Component | Package (Debian / Fedora) | Role |
|---|---|---|---|
| Application | `opensc-pkcs11.so`, `ykman`, `yubico-piv-tool`, browsers, `pcsc_scan` | various | Build APDUs, call `SCard*` |
| PC/SC client | `libpcsclite.so.1` | `libpcsclite1` / `pcsc-lite-libs` | Marshals `SCard*` calls over a UNIX socket |
| Resource manager | `pcscd` | `pcscd` / `pcsc-lite` | Owns readers, arbitrates sharing and transactions, hot-plug |
| IFD handler | `libccid.so` in `ifd-ccid.bundle` | `libccid` / `pcsc-lite-ccid` | CCID driver; implements T=0/T=1 when needed |
| USB access | `libusb-1.0` | `libusb-1.0-0` / `libusb1` | Talks to `usbfs` |
| Kernel | `usbcore`, `usbfs` | kernel | Bulk/interrupt transfers |

### pcscd

`pcscd` is normally started on demand by systemd socket activation:

```bash
systemctl status pcscd.socket pcscd.service
# pcscd.socket listens on /run/pcscd/pcscd.comm
# pcscd.service runs: /usr/sbin/pcscd --foreground --auto-exit
```

With `--auto-exit`, the daemon quits after 60 seconds of inactivity and the
socket restarts it on the next client call. Useful options:

| Option | Effect |
|---|---|
| `-f`, `--foreground` | Do not daemonize; log to stderr |
| `-d`, `--debug` | Debug logging (pair with `--foreground`) |
| `-a`, `--apdu` | Log every APDU in and out — **includes PINs in clear** |
| `--color` | Colored log levels |
| `-H`, `--hotplug` | Re-scan USB readers (sent to a running daemon) |
| `-x`, `--auto-exit` | Exit after inactivity |
| `--disable-polkit` | Disable polkit authorization (if compiled in; verify for your version) |

A debugging session:

```bash
sudo systemctl stop pcscd.socket pcscd.service
sudo LIBCCID_ifdLogLevel=0x000F pcscd --foreground --debug --apdu --color
# in another terminal
pcsc_scan
# when done
sudo systemctl start pcscd.socket
```

`LIBCCID_ifdLogLevel` is a bit mask: `0x0001` critical, `0x0002` info,
`0x0004` periodic, `0x0008` comm (USB bytes). `0x000F` logs everything,
which is the fastest way to see raw CCID frames without `usbmon`.

> **Security.** `--apdu` and `LIBCCID_ifdLogLevel=0x0008` print VERIFY
> commands with the PIN bytes (`00 20 00 80 08 31 32 33 34 35 36 FF FF`).
> Never leave them enabled, and scrub logs before attaching them to a bug
> report.

### libccid and Info.plist

`libccid` ships as a bundle, for example
`/usr/lib/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist` (Debian; Fedora uses
`/usr/lib64/pcsc/drivers/...`). The `Info.plist` is an XML property list with
three parallel arrays: `ifdVendorID`, `ifdProductID` and `ifdFriendlyName`.
`pcscd` loads the bundle for any USB device whose VID:PID is listed, **or**,
in recent versions, for any interface of class `0x0B` (generic CCID class
matching). A device not in the list but CCID-compliant therefore usually
works; one with quirks needs an entry.

```xml
<key>ifdDriverOptions</key>
<string>0x0000</string>
<key>ifdVendorID</key>
<array>
    <string>0x1050</string>
    ...
</array>
<key>ifdProductID</key>
<array>
    <string>0x0407</string>
    ...
</array>
<key>ifdFriendlyName</key>
<array>
    <string>Yubico YubiKey OTP+FIDO+CCID</string>
    ...
</array>
```

`ifdDriverOptions` is a bit field:

| Bit | Name | Effect |
|---|---|---|
| `0x01` | `DRIVER_OPTION_CCID_EXCHANGE_AUTHORIZED` | Allow `SCardControl` escape commands to the reader |
| `0x02` | `DRIVER_OPTION_GEMPC_TWIN_KEY_APDU` | Gemalto pinpad quirk |
| `0x04` | `DRIVER_OPTION_USE_BOGUS_FIRMWARE` | Accept readers with known-broken firmware |
| `0x08` | `DRIVER_OPTION_RESET_ON_CLOSE` | Reset the card on close (removed in later versions — verify) |
| `0x10` / `0x20` / `0x30` | Power-on voltage | 5 V / 3 V / 1.8 V / automatic selection |
| `0x40` | `DRIVER_OPTION_DISABLE_PIN_RETRIES` | Do not send PIN retry-count queries |

Editing `Info.plist` is overwritten by package upgrades; prefer upstream
reports for missing VID:PID pairs. Serial (non-USB) readers are declared in
`/etc/reader.conf.d/*.conf` with `FRIENDLYNAME`, `DEVICENAME`, `LIBPATH` and
`CHANNELID` entries.

### Permissions: udev and polkit

Two authorization layers apply:

1. **USB node access for `pcscd`.** `pcscd` runs as root on most
   distributions, or as a dedicated `pcscd` user on some (verify for your
   distribution). The `libccid` package installs udev rules (for example
   `92_pcscd_ccid.rules`) that grant that user access to CCID interfaces.
2. **Client access to `pcscd`.** Since pcsc-lite 1.8.x, `pcscd` can ask
   **polkit** whether the calling process may use the daemon
   (`org.debian.pcsc-lite.access_pcsc`) and a given card
   (`org.debian.pcsc-lite.access_card`). The default policy allows active local
   sessions and denies remote (SSH) or inactive sessions.

The default policy is a frequent surprise: a YubiKey works on the console but
`pkcs11-tool` fails over SSH, or a system service (`sssd`, a CI runner, a
`systemd` unit) cannot see the token. The client receives
`SCARD_E_NO_READERS_AVAILABLE` or `SCARD_E_NO_SERVICE`, and the journal shows
a polkit denial:

```bash
journalctl -u pcscd -b | grep -i -E 'polkit|access denied'
```

A targeted rule (JavaScript, in `/etc/polkit-1/rules.d/`) grants access to a
group without opening the daemon to everyone:

```javascript
// /etc/polkit-1/rules.d/49-pcscd-smartcard-group.rules
polkit.addRule(function (action, subject) {
    if ((action.id == "org.debian.pcsc-lite.access_pcsc" ||
         action.id == "org.debian.pcsc-lite.access_card") &&
        subject.isInGroup("scard")) {
        return polkit.Result.YES;
    }
});
```

```bash
sudo groupadd --system scard
sudo usermod -aG scard alice
sudo systemctl restart polkit pcscd
```

> **Security.** Granting `access_card` to remote sessions lets anyone logged
> in over SSH use a token physically inserted by another user, subject only to
> the card's own PIN and touch policies. Restrict by group, and remember that
> PIN caching in `gpg-agent` or a PKCS#11 session can make the token usable
> without the PIN.

### The PC/SC API

The API (PC/SC Workgroup specification part 5, implemented by
`winscard.h`/`pcsclite.h`) is small:

| Function | Purpose |
|---|---|
| `SCardEstablishContext` | Open a context with the resource manager |
| `SCardListReaders` | Enumerate reader names (multi-string) |
| `SCardGetStatusChange` | Block until a reader or card state changes; special reader `\\?PnP?\Notification` for reader hot-plug |
| `SCardConnect` | Connect to the card: share mode + preferred protocols |
| `SCardReconnect` | Re-negotiate after a reset by another application |
| `SCardBeginTransaction` / `SCardEndTransaction` | Exclusive access for a sequence of APDUs |
| `SCardTransmit` | Send one APDU, receive the response |
| `SCardControl` | Send a control code to the reader driver (pinpad features, escape) |
| `SCardGetAttrib` | Read reader/card attributes (ATR, vendor name, IFSD) |
| `SCardStatus` | Current state, protocol, ATR |
| `SCardDisconnect` | Release the card: `SCARD_LEAVE_CARD`, `SCARD_RESET_CARD`, `SCARD_UNPOWER_CARD`, `SCARD_EJECT_CARD` |
| `SCardReleaseContext` | Close the context |

Share modes are `SCARD_SHARE_SHARED` (several applications may connect),
`SCARD_SHARE_EXCLUSIVE` (only this application) and `SCARD_SHARE_DIRECT`
(talk to the reader without a card). **Transactions** are what actually
prevent interleaving: two PKCS#11 modules each SELECT a different applet; if
one does not hold a transaction across VERIFY and the signing command, the
other may SELECT in between and the card loses the PIN-verified state. Card
resets (`SCARD_W_RESET_CARD`, `0x80100068`) are the visible symptom.

Common error codes:

| Code | Name | Likely cause |
|---|---|---|
| `0x8010001D` | `SCARD_E_NO_SERVICE` | `pcscd` not running, socket not reachable (containers!), polkit denial |
| `0x8010002E` | `SCARD_E_NO_READERS_AVAILABLE` | No CCID reader visible to `pcscd`; interface disabled; another process holds the USB device |
| `0x8010000C` | `SCARD_E_NO_SMARTCARD` | Reader present, no card |
| `0x8010000B` | `SCARD_E_SHARING_VIOLATION` | Another client connected in exclusive mode (`scdaemon` without `pcsc-shared`) |
| `0x80100068` | `SCARD_W_RESET_CARD` | Card reset by another client — reconnect and re-authenticate |
| `0x80100069` | `SCARD_W_REMOVED_CARD` | Card removed |
| `0x8010000A` | `SCARD_E_TIMEOUT` | Card did not answer in time |
| `0x80100017` | `SCARD_E_READER_UNAVAILABLE` | Reader unplugged |

A minimal C client:

```c
/* gcc pcsc_select.c $(pkg-config --cflags --libs libpcsclite) */
#include <stdio.h>
#include <stdlib.h>
#include <winscard.h>

int main(void) {
    SCARDCONTEXT ctx;
    SCARDHANDLE card;
    DWORD proto, len = 0, rlen;
    BYTE sel_piv[] = {0x00, 0xA4, 0x04, 0x00, 0x09,
                      0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x00};
    BYTE resp[258];
    LPSTR readers;

    if (SCardEstablishContext(SCARD_SCOPE_SYSTEM, NULL, NULL, &ctx) != SCARD_S_SUCCESS)
        return 1;
    SCardListReaders(ctx, NULL, NULL, &len);
    readers = malloc(len);
    SCardListReaders(ctx, NULL, readers, &len);          /* first reader only */
    if (SCardConnect(ctx, readers, SCARD_SHARE_SHARED,
                     SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, &card, &proto) != SCARD_S_SUCCESS)
        return 2;
    SCardBeginTransaction(card);
    rlen = sizeof resp;
    SCardTransmit(card, proto == SCARD_PROTOCOL_T1 ? SCARD_PCI_T1 : SCARD_PCI_T0,
                  sel_piv, sizeof sel_piv, NULL, resp, &rlen);
    printf("SW = %02X %02X\n", resp[rlen - 2], resp[rlen - 1]);
    SCardEndTransaction(card, SCARD_LEAVE_CARD);
    SCardDisconnect(card, SCARD_LEAVE_CARD);
    SCardReleaseContext(ctx);
    free(readers);
    return 0;
}
```

The same in Python with `pyscard`:

```python
from smartcard.System import readers
from smartcard.util import toHexString

r = readers()[0]
conn = r.createConnection()
conn.connect()
print("ATR:", toHexString(conn.getATR()))
SELECT_OPENPGP = [0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01]
data, sw1, sw2 = conn.transmit(SELECT_OPENPGP)
print("SELECT OpenPGP: %02X %02X" % (sw1, sw2))
# GET DATA 6E = Application Related Data
data, sw1, sw2 = conn.transmit([0x00, 0xCA, 0x00, 0x6E, 0x00])
print(toHexString(data), "%02X %02X" % (sw1, sw2))
```

### Containers and sandboxes

Flatpak and Snap applications, and containers, reach `pcscd` by its socket.
Flatpak grants it with `--socket=pcsc`; for Docker or Podman, bind-mount the
socket (`-v /run/pcscd:/run/pcscd`) and use a client library whose protocol
version matches the host daemon. A mismatch between the client `libpcsclite`
and the host `pcscd` protocol version yields `SCARD_E_NO_SERVICE` or
"protocol version mismatch" in the daemon log. Polkit evaluates the
container process as non-local unless the rule says otherwise.

## GnuPG scdaemon: direct CCID versus pcscd

GnuPG's smart card daemon `scdaemon` can reach a reader two ways:

1. **Internal CCID driver** (`ccid-driver.c`), which opens the USB device
   directly through `libusb` and claims the CCID interface.
2. **PC/SC**, through `libpcsclite` and `pcscd`.

By default `scdaemon` tries the internal driver first. That is the root of a
classic conflict:

* If `pcscd` already holds the reader (because Firefox, OpenSC, `ykman` or
  `sssd` used it), the USB interface is claimed; `scdaemon`'s `libusb` claim
  fails with `LIBUSB_ERROR_BUSY` and, depending on version, it may or may not
  fall back to PC/SC. Symptoms: `gpg --card-status` prints
  `gpg: selecting card failed: No such device` or `Card not present`.
* If `scdaemon` holds the USB interface first, `pcscd` loses the reader:
  `pkcs11-tool`, `ykman piv`, browsers and `ssh` with PKCS#11 suddenly see no
  token until `scdaemon` exits.
* If `scdaemon` uses PC/SC in **exclusive** mode (historical default), other
  PC/SC clients get `SCARD_E_SHARING_VIOLATION` while `scdaemon` holds the card
  (it keeps it until `card-timeout` or until killed).

The robust configuration on a desktop that uses both OpenPGP and PIV/PKCS#11
is to make `scdaemon` a polite PC/SC client:

```ini
# ~/.gnupg/scdaemon.conf
disable-ccid
pcsc-shared
# optional: pick a reader when several are present (use the name from pcsc_scan)
# reader-port Yubico YubiKey OTP+FIDO+CCID 00 00
# optional on some distros where scdaemon finds the wrong library
# pcsc-driver /usr/lib/x86_64-linux-gnu/libpcsclite.so.1
```

```bash
gpgconf --kill scdaemon
gpg --card-status
```

| Option | Since | Effect |
|---|---|---|
| `disable-ccid` | long-standing | Never use the internal CCID driver; PC/SC only |
| `pcsc-shared` | GnuPG 2.2.28 / 2.3 (verify) | Connect in `SCARD_SHARE_SHARED` mode and use transactions, so other PC/SC users coexist |
| `reader-port` | long-standing | Select a reader by PC/SC name or USB bus path |
| `card-timeout N` | long-standing (semantics changed over time) | Release the card N seconds after last use |
| `debug-ccid-driver` | long-standing | Trace the internal CCID driver |
| `log-file`, `debug-level guru`, `debug-all` | long-standing | Verbose diagnostics |

The alternative — leaving `scdaemon` on its internal driver and **not**
running `pcscd` at all — is legitimate on a machine that uses the token only
for OpenPGP. It avoids `pcscd` entirely and works even without polkit rules,
but needs a udev rule granting the user access to the USB device. The GnuPG
packages on some distributions ship such rules; Yubico's
`70-u2f.rules`-style `uaccess` rules cover only HID.

> **Warning.** After changing `scdaemon.conf`, always run
> `gpgconf --kill scdaemon`; the old daemon keeps the previous configuration
> and may keep the USB interface claimed. Killing `gpg-agent`
> (`gpgconf --kill gpg-agent`) also restarts `scdaemon` on next use.

Diagnostic checklist:

| Symptom | Check | Fix |
|---|---|---|
| `gpg --card-status`: "No such device" | `pcsc_scan` sees the card? | Add `disable-ccid` (and `pcsc-shared`), kill scdaemon |
| `ykman` works only after `gpgconf --kill scdaemon` | `scdaemon` holds the card exclusively | Add `pcsc-shared` |
| `pcsc_scan` lists no reader while gpg works | `scdaemon` claimed USB | Add `disable-ccid` |
| `scdaemon` log: `ccid open error: skip` / `LIBUSB_ERROR_BUSY` | `pcscd` claimed USB | Add `disable-ccid` |
| Works as root only | udev or polkit | Install `libccid` rules, polkit rule, `uaccess` |
| Works locally, fails over SSH | polkit denies remote session | Polkit rule for a group, or run the operation locally |

## Everyday tools

### pcsc_scan (pcsc-tools)

`pcsc_scan` subscribes to reader and card events and decodes the ATR:

```text
$ pcsc_scan
Using reader plug'n play mechanism
Scanning present readers...
0: Yubico YubiKey OTP+FIDO+CCID 00 00

 Reader 0: Yubico YubiKey OTP+FIDO+CCID 00 00
  Event number: 0
  Card state: Card inserted,
  ATR: 3B FD 13 00 00 81 31 FE 15 80 73 C0 21 C0 57 59 75 62 69 4B 65 79 40

ATR: 3B FD 13 00 00 81 31 FE 15 80 73 C0 21 C0 57 59 75 62 69 4B 65 79 40
+ TS = 3B --> Direct Convention
+ T0 = FD, Y(1): 1111, K: 13 (historical bytes)
  ...
Possibly identified card (using /usr/share/pcsc/smartcard_list.txt):
        Yubico YubiKey 5 ...
```

Run `pcsc_scan -n` to skip the ATR database lookup, and `update-smartcard-list`
(Debian) to refresh the database. The same package provides `scriptor`
(send APDUs from a file or stdin) and `gscriptor` (GUI).

```bash
printf '00 A4 04 00 06 D2 76 00 01 24 01\n00 CA 00 6E 00\n' | scriptor
```

### opensc-tool and opensc-explorer

```bash
opensc-tool --list-readers                 # -l
opensc-tool --reader 0 --atr               # -a
opensc-tool --name                         # card driver chosen by OpenSC
opensc-tool --serial
opensc-tool --send-apdu 00:A4:04:00:09:A0:00:00:03:08:00:00:10:00 \
            --send-apdu 00:CB:3F:FF:05:5C:03:5F:C1:02:00   # SELECT PIV, read CHUID
opensc-explorer                            # interactive file-system browser
```

`opensc-tool -s` takes colon- or space-separated hex; each `-s` is one APDU in
the same connection, so applet selection persists. OpenSC's configuration
lives in `/etc/opensc.conf` (or `/etc/opensc/opensc.conf`); setting
`debug = 3; debug_file = /tmp/opensc.log;` in the `app default` block traces
every APDU, PIN included.

### GlobalPlatformPro (gp.jar)

GlobalPlatform (GP) Card Specification 2.x/2.3 defines card content
management: a privileged **Issuer Security Domain** (ISD) installs, deletes
and personalizes Java Card applets after mutual authentication with a
**Secure Channel Protocol** (SCP02 based on 3DES, SCP03 based on AES). Martin
Paljak's GlobalPlatformPro is the de facto open-source GP client:

```bash
java -jar gp.jar --list                  # -l: list ISD, packages, applets
java -jar gp.jar --info                  # CPLC, card data, key info template
java -jar gp.jar --key default --install openpgp.cap   # load+install an applet
java -jar gp.jar --delete D27600012401 --force
java -jar gp.jar --lock 0102...          # replace the default ISD keys (do it!)
```

| Concept | Description |
|---|---|
| CPLC | Card Production Life Cycle data: IC fabricator, OS ID, dates; read with `GET DATA 9F7F` |
| ISD key set | ENC/MAC/DEK keys; test cards ship with `40 41 42 ... 4F` |
| Life cycle | OP_READY, INITIALIZED, SECURED, CARD_LOCKED, TERMINATED |
| SCP03 | AES-based secure channel with C-MAC, C-DEC, R-MAC options |
| Delegated management | Supplementary security domains with restricted rights |

> **Warning.** Most cards brick permanently (state `TERMINATED` or locked ISD)
> after about ten failed GP authentications. Always know the key set before
> running `--list` against an unfamiliar card; `gp.jar` refuses to try the
> default keys repeatedly for this reason.

Consumer security keys (YubiKey, Nitrokey 3, SoloKeys) do not expose an
open ISD: their applets are fixed at manufacturing, which is a security
property (no applet injection) as much as a limitation. Blank Java Card
smart cards (for example NXP J3R180 or similar development cards — verify
current availability) with an open ISD are the platform for loading
open-source applets such as `SmartPGP`, `PivApplet` or `IsoApplet`.

### Capturing USB CCID traffic

```bash
sudo modprobe usbmon
lsusb -d 1050:           # note the bus number, e.g. Bus 003
sudo wireshark -k -i usbmon3
# display filter
#   usbccid
#   usbccid.bMessageType == 0x6f
```

Wireshark dissects CCID headers and, with "Decode as" → ISO 7816, the APDUs
inside. `usbmon` captures are as sensitive as `pcscd --apdu` logs.

## Troubleshooting reference

| Symptom | Layer | Diagnosis | Remedy |
|---|---|---|---|
| `SCARD_E_NO_SERVICE` | Client to daemon | `systemctl status pcscd.socket`; socket path; container mount | Start/enable `pcscd.socket`; mount `/run/pcscd` |
| No reader listed, `lsusb` shows the key | Driver | CCID interface disabled (`ykman config usb --list`)? VID:PID not in `Info.plist`? `scdaemon` claimed it? | Enable CCID; update `libccid`; `disable-ccid` |
| Reader listed, "no card" | Card/power | Contactless card off-field; device in a bad state | Replug; `SCARD_UNPOWER_CARD` |
| `6A 82` on SELECT | Applet | Applet not present/disabled | `ykman info`; re-enable application |
| `69 82` on sign | Authorization | PIN not verified in this session, touch timeout | Verify PIN in the same transaction; touch within ~15 s |
| `63 C0` / `69 83` | PIN | PIN blocked | Unblock with PUK / reset code / Admin PIN |
| Random `SCARD_W_RESET_CARD` | Concurrency | Another client reset the card | Use transactions; stop competing middleware |
| Slow RSA keygen then timeout | Timing | WTX not handled | Update `libccid`; use a direct-attached port |
| Works as root only | Permissions | udev/polkit | Rules shown above |
| Garbage ATR, intermittent | USB | Hub power, KVM switch, USB 3 port noise | Direct port; powered hub |

## Security considerations

* **APDU logs leak secrets.** PINs travel in clear between host and card
  (unless the card uses secure messaging or a pinpad reader). Anything that
  logs APDUs logs PINs.
* **The host is trusted for the PIN.** A malicious process with access to
  `pcscd` can replay a PIN it observed. Touch policies (user presence) and PIN
  "always" policies limit what a compromised host can sign silently.
* **Shared mode is a trade-off.** `pcsc-shared` improves usability but lets
  other local processes send APDUs between your transactions; it does not let
  them bypass the card's PIN state machine, but a verified PIN state persists
  until reset or deselect on many applets.
* **Pinpad readers** (`bPINSupport`, `PC_to_RDR_Secure`) keep the PIN off the
  host; PC/SC Part 10 `FEATURE_VERIFY_PIN_DIRECT` exposes them, and OpenSC and
  GnuPG use them when available.
* **GlobalPlatform keys** on development cards must be rotated before use in
  production; default keys mean anyone can delete or replace applets.

## Sources

1. ISO/IEC 7816-3:2006 Identification cards — Integrated circuit cards — Part 3: Cards with contacts — Electrical interface and transmission protocols, ISO, https://www.iso.org/standard/38770.html (consulted 2026-12-21)
2. ISO/IEC 7816-4:2020 Identification cards — Integrated circuit cards — Part 4: Organization, security and commands for interchange, ISO, https://www.iso.org/standard/77180.html (consulted 2026-12-21)
3. Device Class: Smart Card CCID, Specification for Integrated Circuit(s) Cards Interface Devices, Revision 1.1, USB Implementers Forum, https://www.usb.org/document-library/smart-card-ccid-version-11 (consulted 2026-12-21)
4. PC/SC Workgroup Specifications (Parts 1–10), PC/SC Workgroup, https://pcscworkgroup.com/specifications/ (consulted 2026-12-21)
5. pcsc-lite — PC/SC middleware for Unix, Ludovic Rousseau, https://pcsclite.apdu.fr/ (consulted 2026-12-21)
6. CCID free software driver, supported readers and Info.plist, Ludovic Rousseau, https://ccid.apdu.fr/ (consulted 2026-12-21)
7. pcsc-lite polkit support, Ludovic Rousseau's blog, https://ludovicrousseau.blogspot.com/ (consulted 2026-12-21)
8. smartcard_list.txt ATR database, Ludovic Rousseau, https://smartcard-atr.apdu.fr/ (consulted 2026-12-21)
9. GnuPG manual — Scdaemon options, The GnuPG Project, https://www.gnupg.org/documentation/manuals/gnupg/Scdaemon-Options.html (consulted 2026-12-21)
10. OpenSC wiki and man pages (opensc-tool, opensc-explorer, opensc.conf), OpenSC project, https://github.com/OpenSC/OpenSC/wiki (consulted 2026-12-21)
11. GlobalPlatformPro, Martin Paljak, https://github.com/martinpaljak/GlobalPlatformPro (consulted 2026-12-21)
12. GlobalPlatform Card Specification v2.3.1, GlobalPlatform, https://globalplatform.org/specs-library/card-specification-v2-3-1/ (consulted 2026-12-21)
13. pyscard — Python smart card library, https://pyscard.sourceforge.io/ (consulted 2026-12-21)
14. NIST SP 800-73-4 Interfaces for Personal Identity Verification, NIST, https://csrc.nist.gov/pubs/sp/800/73/4/upd1/final (consulted 2026-12-21)
15. Yubico developer documentation — Smart card / CCID interface, Yubico, https://docs.yubico.com/ (consulted 2026-12-21)
