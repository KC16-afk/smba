<h1 align="center">
  <img src="assets/stela-icon.png" alt="" width="96"><br>
  smba
</h1>

A continuation of Stela, a translation-based Apple Silicon layer for x86-64
PCs: a UEFI boot program with an arm64-to-x86-64 translator, a Metal driver
for NVIDIA GPUs and a model of Apple silicon hardware. It presents itself as
an M2 Mac mini.

> [!WARNING]
Stela is still in development. It is slow and still may not boot on supported
hardware. Please report your boot logs if you encounter an error.

## Translator

An ahead-of-time and just-in-time compiler translates arm64e code to x86-64.
It covers more than 3,000 AArch64 instruction encodings, maps guest registers
to host registers and caches translated code.

## NVIDIA driver

The Metal driver compiles AIR, Metal's shader IR, directly to NIR, Mesa's IR,
and supports the Metal3 and Apple7 GPU families.

## Hardware requirements

| Part | Requirement |
|---|---|
| CPU | Intel or AMD x86-64-v3 (Intel Haswell, AMD Excavator or newer): this build's host code uses AVX2/FMA/BMI2. |
| Memory | 8 GB or more. |
| Firmware | 64-bit UEFI with Secure Boot off. |
| GPU | NVIDIA GeForce GTX 16 or RTX 20, 30, 40 or 50 series. |
| Disk | NVMe, or SATA in AHCI mode. 60 GB or more for macOS: a GPT partition or a whole disk to erase. |
| USB stick | 8 GB for the Online installer, 32 GB for the Offline installer. |
| Ethernet | macOS gets a USB Ethernet adapter bridged to the host's wired NIC. Intel I225, I226, I210, I211, I350, 82574L, 82575, 82576, 82579, 82580, I217, I218, I219.<br>Realtek RTL8111, RTL8168, RTL8169, RTL8411, RTL8125, RTL8126, Killer E2600, E3000.<br>Broadcom BCM5720, BCM5761, BCM5762.<br>Aquantia AQC100, AQC107, AQC108, AQC109, AQC111, AQC112, AQC113, AQC114, AQC115C, AQC116C.<br>Qualcomm Atheros AR8131, AR8132, AR8151, AR8152, AR8161, AR8162, AR8171, AR8172, Killer E2200, E2400, E2500.<br>USB: Realtek RTL8152, RTL8153, RTL8156, ASIX AX88179, AX88178A, AX88772, CDC ECM and NCM. |
| Wi-Fi | No Wi-Fi device in macOS. Stela's host Wi-Fi driver (`--wifi SSID`) can join a network for the installer and signing; Intel AX200/AX201/AX210/AX211/BE200, MediaTek MT7925/MT7996 and Realtek RTL8822C/RTL8852BE are the host cards it can drive. macOS itself networks through the USB Ethernet adapter below. |
| Bluetooth | A modeled Apple USB module with no radio by default: bluetoothd stays up, but macOS finds no devices. With --bluetooth-host in stela.cfg, the guest gets this computer's controller instead (experimental; the guest may not bring it up). |
| Audio | USB speaker, USB headset or USB sound card playback at 48 kHz (macOS sees "Stela USB Audio"); plug it in before boot. Output only: microphones, motherboard analog (ALC899), HDMI/DisplayPort audio and Bluetooth headsets are not supported yet. |
| Sleep | Sleep turns the display off and parks the guest while the PC stays on; the power button, a key or the pointer wakes it. There is no S3-powered sleep yet. |
| USB | xHCI (USB 3) and EHCI controllers, hubs, USB disks. |
| Input | USB keyboards and mice. PS/2 keyboards, mice and Synaptics or Elantech touchpads. |

## Install

1. Download `stela` from this fork's
   [releases page](https://github.com/KC16-afk/smba/releases).
2. Run `sudo ./stela` (Linux, macOS) or double-click `stela.exe`
   (Windows).
3. Choose the USB stick and the installer, then confirm. This erases the USB
   stick. A wired Ethernet connection needs no setup: any of the chips in the
   table above works from the first boot. Wi-Fi is optional; when the wizard
   asks, pick a network and type its passphrase (or give `--wifi "SSID"`).
4. Boot the PC from the USB stick.

## Sleep

Sleeping macOS turns the display off and parks the guest; the PC stays on.
The power button, a key or a pointer wakes it. There is no S3-powered sleep
yet.

## Update

Download the new `stela`, plug the USB stick in and run:

```sh
sudo ./stela update
```

On Windows, open Terminal with Run as administrator and run:

```
.\stela.exe update
```

## Logs

If Stela does not work, plug the USB stick into any computer with `stela` and
save the boot log. Include `log.txt` in your GitHub Issue. Save it before you
start Stela again many times: the log keeps the start of each of the last
eight boots, but only the latest part of a long run.

```sh
sudo ./stela log --output log.txt
```

On Windows, open Terminal with Run as administrator and run:

```
.\stela.exe log --output log.txt
```

## Build

You need [Rust](https://rustup.rs), git, Python 3.10 or newer, and LLVM 21,
22 or 23 with Clang, LLD and libclang. On macOS, Xcode's Apple clang 21 or
newer also works.

```sh
git clone https://github.com/tylertms/Stela
cd Stela
cargo xtask dist
```

This writes `target/release/stela`. The first build fetches and compiles
Linux, Mesa and LLVM sources and takes a long time.

## Legal

Stela contains no Apple software. You are responsible for following Apple's
software license agreement and terms of use.

Stela's code is GPL-2.0-or-later. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Community

[Discord Server](https://discord.gg/aSkwrJEMYc)
