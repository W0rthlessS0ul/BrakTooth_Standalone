<div align="center">
  <img src="img/logo.png" width="250" height="auto" />
  <h1>BrakTooth Standalone</h1>
</div>

Welcome to the **BrakTooth Standalone (BrakS)** repository! 🎉 Dive into Bluetooth Classic security research with this standalone port of the BrakTooth framework - running entirely on a single **ESP32** with no PC, external dongles, or soldering required

## 📚 Table of Contents
- [🚀 What Can You Do with This?](#-what-can-you-do-with-this)
- [📋 Hardware Requirements](#-hardware-requirements)
- [📦 Flash Firmware](#-flash-firmware)
- [🌐 Web Interface](#-web-interface)
- [🔌 Serial Interface](#-serial-interface)
- [🎉 Final Outcome](#-final-outcome)
- [🙏 Acknowledgments](#-acknowledgments)
- [❤️ Support the Project](#-support-the-project)
- [⭐ Star History](#-star-history)

-----

## 🚀 What Can You Do with This?
**BrakS** brings the core capabilities of the BrakTooth Bluetooth Classic (BR/EDR) vulnerability research suite directly onto a standalone **ESP32** microcontroller - with this firmware, you can:
- **Scan nearby Bluetooth Classic devices** 📡
- **Easily write or port custom exploits** thanks to a clean syntax and ready-to-use examples in `exploit.c` 🛠️
- **Run BrakTooth exploits portably** with no PC required ⚡

### Supported Exploits

| Vulnerability | Protocol | Type | Description |
| :--- | :---: | :---: | :--- |
| **AU Rand Flooding** | `LMP` | DoS<br>(Flooding) | Floods the target with unsolicited `LMP_au_rand` requests on every RX packet |
| **Duplicated Encapsulated Payload** | `LMP` | DoS<br>(Crash) | Injects a duplicate `LMP_encapsulated_payload` packet during LMP pairing |
| **Duplicated IOCAP** | `LMP` | DoS<br>(Crash) | Injects a duplicate `LMP_io_capability_req` packet during SSP pairing |
| **Feature Request Ping-Pong** | `LMP` | DoS<br>(Flooding) | Floods the target with `LMP_features_req_ext` requests on every RX packet |
| **Feature Response Flooding** | `LMP` | DoS<br>(Flooding) | Floods the target with unsolicited `LMP_features_res` responses on every RX packet |
| **Feature Pages Execution** | `LMP` | ACE&nbsp;/&nbsp;RCE | Sets invalid page `0x62` and an arbitrary address in `LMP_features_res_ext` |
| **Invalid Max Slot Type** | `LMP/Baseband` | DoS<br>(Crash) | Sets `LT_ADDR` to 0 and packet type to `HV1` in `LMP_max_slot` packets |
| **Invalid Setup Complete** | `LMP/Baseband` | DoS<br>(Deadlock) | Sends premature `LMP_setup_complete` and replaces `LMP_features_req_ext` with an invalid opcode |
| **Invalid Timing Accuracy** | `LMP/Baseband` | DoS<br>(Conn&nbsp;Loss) | Replaces `LMP_timing_accuracy_res` header and opcode with invalid values |
| **KNOB** | `LMP` | Downgrade | Forces encryption key entropy negotiation down to 1 byte during LMP pairing |
| **LMP Auto Rate Overflow** | `LMP/ACL` | DoS<br>(Overflow) | Sets an oversized ACL length in `LMP_auto_rate` packets |
| **Invalid LMP Transport** | `LMP/Baseband` | DoS<br>(Crash) | Spoofs `LT_ADDR` to 4 and packet type to `DH1` on extended LMP packets |
| **Max Slot Length Overflow** | `LMP/ACL` | DoS<br>(Overflow) | Sets an oversized ACL length in `LMP_max_slot` packets |
| **LMP 2-DH1 Overflow** | `L2CAP` | DoS<br>(Overflow) | Converts L2CAP packets into oversized LMP payloads over the `2-DH1` channel |
| **LMP DM1 Overflow** | `LMP/ACL` | DoS<br>(Overflow) | Sets an oversized ACL length in `LMP_packet_type_table_req` over `DM1` |
| **Invalid Stop Encryption** | `LMP` | Non&#8209;compliance | Replaces `LMP_max_slot` with invalid opcode `66` after role switch |
| **Paging Scan Deadlock** | `LMP/ACL` | DoS<br>(Conn&nbsp;Loss) | Sets an oversized ACL length and corrupts flow control in `LMP_timing_accuracy_req` |
| **Duplicated Host Connection** | `LMP` | DoS<br>(Crash) | Injects a duplicate `LMP_host_connection_req` packet during connection setup |
| **SDP Oversized Element Size** | `SDP` | DoS<br>(OOB&nbsp;Read) | Sets an invalid oversized Data Element size in SDP Service Search Attribute requests |
| **SDP Unknown Element Type** | `SDP` | DoS<br>(Crash) | Sets an unknown Data Element type in SDP Service Search Attribute requests |
| **Truncated LMP Accepted** | `LMP/ACL` | DoS<br>(OOB&nbsp;Read) | Replaces `LMP_auto_rate` with a truncated 1-byte `LMP_accepted` packet |
| **Truncated SCO Link Request** | `LMP` | DoS<br>(OOB&nbsp;Read) | Replaces `LMP_max_slot_req` with a truncated 2-byte `LMP_SCO_link_req` packet |
| **Wrong Encapsulated Payload** | `LMP` | DoS<br>(Crash) | Corrupts encapsulated payload bytes in extended LMP packets during pairing |

-----

## 📋 Hardware Requirements

| Target | BT Classic | Dual-Core | Supported |
| :---: | :---: | :---: | :---: |
| **ESP-WROOM-32** | ✅ | ✅ | ✅ |
| **ESP-WROOM-32D** | ✅ | ✅ | ✅ |
| **ESP-WROOM-32U / 32E** | ✅ | ✅ | 🚧 |
| **ESP32-WROVER** | ✅ | ✅ | 🚧 |
| **ESP32-PICO-D4** | ✅ | ✅ | 🚧 |
| **ESP32-S3** | ❌ | ✅ | ❌ |
| **ESP32-S2** | ❌ | ❌ | ❌ |
| **ESP32-C3 / C6 / H2** | ❌ | ❌ | ❌ |
| **ESP8266** | ❌ | ❌ | ❌ |

✅ Officially tested &nbsp;•&nbsp; 🚧 Untested (same architecture, likely works) &nbsp;•&nbsp; ❌ Not supported

> 💡 **Tested on a 🚧 module?**  
> Only **ESP-WROOM-32** and **ESP-WROOM-32D** have been officially tested so far - if you successfully run **BrakS** on another ESP32 module, please open an **[Issue](https://github.com/W0rthlessS0ul/BrakTooth_Standalone/issues)** with proof so I can update the table!

-----

## 📦 Flash Firmware

Follow these steps to flash the firmware:

1. Download the firmware from the **[releases](https://github.com/W0rthlessS0ul/BrakTooth_Standalone/releases)** section
2. Navigate to ESPWebTool: **[ESPWebTool](https://esp.huhn.me/)**
3. Arrange the files as per the table below:

| **Address** | **File Name** |
| :---: | :--- |
| `0x1000` | `bootloader.bin` |
| `0x8000` | `partitions.bin` |
| `0x10000` | `firmware.bin` |

4. Click **"Flash"** and once the installation is complete, **restart your board**

-----

## 🌐 Web Interface

> To utilize the web interface, follow the steps below:

1. Power on the **ESP32**
2. Connect to the Wi-Fi network named `BrakS` using the password `W0rthlessS0ul`
3. Open your web browser and navigate to `192.168.4.1`
4. Now you can control **BrakS** through the web interface

![web_interface](img/gif/web_interface.gif)

-----

## 🔌 Serial Interface

> To utilize the serial interface, follow the steps below:

1. Power on the **ESP32**
2. Connect the device to a PC via USB
3. Open any serial terminal that supports **ANSI colors** (for example, **PlatformIO Serial Monitor**, **PuTTY**, or any other)
4. Type `help` to get a list of commands

![serial_interface](img/gif/serial_interface.gif)

-----

## 🎉 Final Outcome

### LMP DM1 Overflow
Right after the exploit triggers, traffic freezes for about a second and then appears to resume normally - the PC adapter keeps transmitting packets, but they never reach the headphones and the audio stays completely silent

![attack_demo](img/gif/attack.gif)

> These exploits are over 5 years old and already patched on most modern devices - in my tests, only **1/23** worked on my PC and **0/23** on my phone. Older or unpatched gadgets can still be vulnerable

-----

## 🙏 Acknowledgments

- **[Matheus Garbelini](https://github.com/Matheus-Garbelini)** - **the entire project is literally built on top of his [ESP32 Bluetooth Classic Attacks](https://github.com/Matheus-Garbelini/braktooth_esp32_bluetooth_classic_attacks) research and [ESP32 ROM patching framework](https://github.com/Matheus-Garbelini/esp32_firmware_patching_framework)**

- **Conny Ohult / EISLAB** - **for the [lightweight Bluetooth stack](https://github.com/lwalkera/lwBT) that powers all L2CAP and SDP packet processing logic**

-----

## ❤️ Support the Project

If you find this project useful and want to support its ongoing development, consider starring the repository ⭐, following the author, or buying a cup of coffee to keep things fueled! ☕

<div align="center">
  <table width="70%">
    <tr>
      <td width="50%" align="center">
        <a href="https://t.me/W0rthlessS0ul" target="_blank" rel="noreferrer noopener">
          <img src="img/svg/telegram_donate.svg" width="100%" alt="Telegram Stars &amp; Gifts" />
        </a>
      </td>
      <td width="50%" align="center">
        <a href="https://nowpayments.io/donation?api_key=6370NCF-SXJ4MMC-N71CVMS-6G52PW9" target="_blank" rel="noreferrer noopener">
          <img src="https://nowpayments.io/images/embeds/donation-button-black.svg" width="100%" alt="NOWPayments Crypto" />
        </a>
      </td>
    </tr>
  </table>
</div>

<br>

<details>
<summary><b>🪙 Direct Cryptocurrency Transfer</b></summary>
<br>

| Coin / Network | Direct Wallet Address |
| :--- | :--- |
| 🟧 **Bitcoin (BTC)** | `bc1qvul4mlxxw5h2hnt8knnxdrxuwgpf4styyk20tm` |
| 🔷 **Ethereum (ETH)** | `0x5c54eAb2acFE1c6C866FB4b050d8B69CfB1138Af` |
| ⚪ **Litecoin (LTC)** | `LbdzCsYbxuD341raar6Cg1yKavaDq7fjuV` |
| ⚫ **Ripple (XRP)** | `rKLLPzoBGfqY3pAQPwTFPRYaWjpHSwHNDw` |
| 🔵 **Cardano (ADA)** | `addr1qyz2aku0ucmxqnl60lza23lkx2xha8zmxz9wqxnrtvpjysgy4mdcle3kvp8l5l7964rlvv5d06w9kvy2uqdxxkcryfqs7pajev` |
| 🟡 **Dogecoin (DOGE)** | `DBzAvD62yQUkP4Cb7C5LuFYQEierF3D3oG` |

</details>

<br>

> Every donation is greatly appreciated and directly contributes to the development, testing, and new hardware revisions of this project!

---

## ⭐ Star History
