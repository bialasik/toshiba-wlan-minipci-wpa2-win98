"""Build the public ZIP from a fixed list. Never include a PDA or a prepared RAM image."""
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

root = Path(__file__).resolve().parents[1]
build = root / 'drv/build'
bench = root / 'tools/tecra/bench/build'
archive = build / 'HWPA98.zip'
files = {
    'HWPA.SYS': build / 'hwpa.sys',
    'HWPA.INF': build / 'hwpa.inf',
    'WIFI.EXE': build / 'wifi.exe',
    'HWCTL.EXE': build / 'hwctl.exe',
    'FWRAM.EXE': bench / 'fwram.exe',
    'WIFILINK.EXE': bench / 'wifilink.exe',
    'INSTALL.TXT': root / 'drv/INSTALL.TXT',
    'LICENSE.TXT': root / 'LICENSE',
    'hermesfw.py': root / 'tools/hermesfw.py',
    'vendor/agere_sta_fw.bin': root / 'vendor/agere_sta_fw.bin',
    'vendor/LICENCE.agere': root / 'vendor/LICENCE.agere',
    'vendor/patch-g.txt': root / 'vendor/patch-g.txt',
    'vendor/README.md': root / 'vendor/README.md',
}
payload = {name: path.read_bytes() for name, path in files.items()}
if sha256(payload['vendor/agere_sta_fw.bin']).hexdigest() != (
        '69410d6d69dd9b37b81afc168f501ff35f87f14e5208a2e591666cb75161affb'):
    raise SystemExit('Unexpected Agere station firmware')
for name in ('INSTALL.TXT', 'LICENSE.TXT', 'HWPA.INF'):
    payload[name] = payload[name].replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
for name, data in payload.items():
    if not data or (name.endswith(('.SYS', '.EXE')) and not data.startswith(b'MZ')):
        raise SystemExit(f'Invalid file: {name}')
with ZipFile(archive, 'w', compression=ZIP_DEFLATED, allowZip64=False) as z:
    for name, data in payload.items():
        z.writestr(name, data)
with ZipFile(archive) as z:
    if z.namelist() != list(payload) or any(z.read(k) != v for k, v in payload.items()):
        raise SystemExit('ZIP verification failed')
digest = sha256(archive.read_bytes()).hexdigest()
archive.with_suffix('.zip.sha256').write_text(f'{digest}  {archive.name}\n', encoding='ascii')
print(f'{archive.name} SHA-256 {digest}')
