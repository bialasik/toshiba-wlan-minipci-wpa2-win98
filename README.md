# WPA2 for the Toshiba Wireless LAN Mini PCI Card on Windows 98 SE

This experimental driver brings WPA2-PSK with AES-CCMP to the built-in Lucent/Agere Hermes-I 802.11b card in the Toshiba Tecra 8200. An NDIS 5 miniport connects the card to the Windows 98 SE TCP/IP stack. The companion Wi-Fi app lets you scan for networks, connect, and check signal strength and link statistics.

## Download

**[Download the Windows 98 SE driver package (ZIP)](https://github.com/bialasik/toshiba-wlan-minipci-wpa2-win98/releases/latest/download/HWPA98.zip)** · [Releases](https://github.com/bialasik/toshiba-wlan-minipci-wpa2-win98/releases) · [GitHub Actions builds](https://github.com/bialasik/toshiba-wlan-minipci-wpa2-win98/actions/workflows/build.yml)

The archive includes the driver, INF, graphical manager, command-line tool, shortcut utility, firmware preparation tools, and the original Agere 9.48 firmware with patch g in `vendor/`.

**Before installing, [prepare HWPAFW.IMG for your own card](drv/INSTALL.TXT).** The driver needs the MAC address, channel settings and radio calibration stored on that card. Never use an image made for a different adapter. The driver loads the prepared image into RAM and leaves flash memory unchanged.

## Tested hardware and results

| Item | Tested configuration |
| --- | --- |
| Laptop | Toshiba Tecra 8200 running Windows 98 SE |
| Adapter | Toshiba Wireless LAN Mini PCI Card, Lucent/Agere Hermes-I |
| Hardware ID | `PCMCIA\TOSHIBA-WIRELESS_LAN_CARD-E5D7` |
| Radio | 2.4 GHz, 802.11b |
| Security | WPA2-Personal with CCMP for both pairwise and group traffic |

The laptop obtained an IP address through DHCP and reached the internet over Wi-Fi on both a phone hotspot and a home network. Four pings to `google.pl` averaged 78 ms through the hotspot and about 1.4 seconds on the home network. Connection attempts occasionally needed a retry.

The driver also supports visible open networks. Hardware testing focused on WPA2. Hidden SSIDs, TKIP, WPA3, and networks requiring protected management frames are unsupported.

## Build and test

Install GNU Make, Python 3, the MinGW-w64 cross-compiler for 32-bit x86 (`i686-w64-mingw32-gcc`), and a host C compiler with AddressSanitizer and UndefinedBehaviorSanitizer.

```sh
make -C tests
make -C drv package
```

The host tests cover cryptographic test vectors, network scanning, association, the WPA2 four-way handshake, and rejection of replayed or corrupted frames using a simulated radio.

The package target creates `drv/build/HWPA98.zip` and a SHA-256 checksum. The main files are listed below.

| File | Purpose |
| --- | --- |
| `HWPA.SYS` | NDIS 5 miniport driver |
| `HWPA.INF` | Windows installation file |
| `WIFI.EXE` | Graphical Wi-Fi manager |
| `HWCTL.EXE` | Command-line diagnostics and connection control |

To build the optional hardware test utilities and remote test agent, run the following commands.

```sh
make -C tools/tecra/bench
make -C tools/tecra/agent
```

## Running on Windows 98 SE

Back up the Windows registry before testing. **Installation through the INF remains unverified.** The test laptop reused its existing TCP/IP bindings. Registry keys, device identifiers, I/O ports, and IP addresses in the test notes are specific to that machine. Avoid running utilities that access the card's I/O ports directly while the miniport is active.

Once the driver and firmware are loaded, open `WIFI.EXE`. The current interface is in Polish.

1. Click **Szukaj sieci** (Scan for networks).
2. Select a network and enter the WPA2 passphrase in **Hasło WPA2**.
3. Click **Połącz** (Connect) and wait for an IP address.
4. Click **Rozłącz** (Disconnect) before scanning again.

The app does not save the passphrase. Reconnect after restarting Windows. If Ethernet and Wi-Fi share a subnet, check the Windows routing table before unplugging Ethernet. On the test laptop, Windows continued to prefer the wired interface until the route metrics were adjusted.

## Documentation

The detailed engineering notes are in Polish.

- [Driver, application usage, and hardware test results](docs/05-sterownik.md)
- [Hardware identification](docs/01-sprzet.md)
- [Original project plan](docs/02-plan.md)
- [Test setup and remote agent](docs/03-stanowisko.md)
- [Hermes card and firmware experiments](docs/04-testy-hermes.md)

## License

The project source code is available under the [MIT License](LICENSE). The original Agere firmware is distributed separately under the [vendor terms](vendor/LICENCE.agere). See [firmware provenance](vendor/README.md).
