# Agere Hermes-I 9.48

The unmodified station firmware `agere_sta_fw.bin` and `LICENCE.agere` correspond to the [linux-firmware orinoco distribution](https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/tree/WHENCE). The vendor terms apply to the firmware. It is not covered by the project's MIT license.

Firmware SHA-256 is `69410d6d69dd9b37b81afc168f501ff35f87f14e5208a2e591666cb75161affb`.

`patch-g.txt` is a separate project patch for this exact firmware. It changes five 16-bit words in the RAM image so the host can process WPA2 frames. The image builder checks the original words and excludes factory data fields from patching.

See INSTALL.TXT in the release archive or drv/INSTALL.TXT in the source tree. Keep the factory data dump and generated HWPAFW.IMG private.
