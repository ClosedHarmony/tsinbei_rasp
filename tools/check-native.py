"""Check the binary targets of a staged Linux release job before archiving."""
import plistlib
import struct
import subprocess
import sys
from pathlib import Path


def require(condition, path, detail):
    if not condition:
        raise SystemExit(f'{path}: {detail}')


def elf(path, bits, machine, android=False):
    header = path.read_bytes()[:20]
    require(header[:6] == b'\x7fELF' + bytes([bits // 32, 1]) and
            header[16:] == struct.pack('<HH', 3, machine), path, 'wrong ELF class, type or CPU')
    symbols = subprocess.check_output(['readelf', '-WsD', path], text=True)
    exports = {fields[7] for line in symbols.splitlines() if len(fields := line.split()) >= 8
               and fields[3:6] == ['FUNC', 'GLOBAL', 'DEFAULT'] and fields[6] != 'UND'}
    missing = {'rasp_init', 'rasp_scan', 'rasp_version', 'rasp_string_free'} - exports
    require(not missing, path, f'missing ABI exports {sorted(missing)}')
    if android and bits == 64:
        segments = subprocess.check_output(['readelf', '-lW', path], text=True)
        loads = [line.split() for line in segments.splitlines() if line.strip().startswith('LOAD ')]
        require(loads and all(int(row[-1], 16) >= 16384 and
                              (int(row[1], 16) - int(row[2], 16)) % 16384 == 0 for row in loads),
                path, 'incompatible with Android 16 KiB pages')


def windows(path, machine):
    data = path.read_bytes()
    require(data[:2] == b'MZ' and len(data) >= 64, path, 'missing DOS header')
    offset = struct.unpack_from('<I', data, 60)[0]
    require(data[offset:offset + 6] == b'PE\0\0' + struct.pack('<H', machine) and
            len(data) >= offset + 26 and data[offset + 23] & 0x20 and
            data[offset + 24:offset + 26] == b'\x0b\x02', path, 'wrong PE64 DLL target')


def apple(bundle, targets):
    with (bundle / 'Info.plist').open('rb') as file:
        libraries = plistlib.load(file)['AvailableLibraries']
    require(len(libraries) == len(targets), bundle, 'unexpected slice count')
    for lib in libraries:
        target = (lib['SupportedPlatform'], lib.get('SupportedPlatformVariant'))
        require(targets.pop(target, None) == set(lib['SupportedArchitectures']), bundle, 'wrong platform or slice')
        base = bundle / lib['LibraryIdentifier']
        for part in [base / lib['LibraryPath'], base / 'Headers/rasp_core.h', base / 'Headers/module.modulemap']:
            require(part.is_file() and part.stat().st_size, part, 'missing XCFramework component')


root = Path(sys.argv[1])
for arch, cpu, pe in [('arm64', 183, 0xaa64), ('x64', 62, 0x8664)]:
    elf(root / 'prebuilt' / arch / 'librasp_core.so', 64, cpu)
    windows(root / 'prebuilt' / arch / 'rasp_core.dll', pe)
for abi, bits, cpu in [('arm64-v8a', 64, 183), ('x86_64', 64, 62), ('armeabi-v7a', 32, 40)]:
    elf(root / 'android/src/main/jniLibs' / abi / 'librasp_core.so', bits, cpu, android=True)
elf(root / 'ohos/libs/arm64-v8a/librasp_core.so', 64, 183)
apple(root / 'ios/tsinbei_rasp/rasp_core.xcframework', {
    ('ios', None): {'arm64'}, ('ios', 'simulator'): {'arm64', 'x86_64'}})
apple(root / 'macos/rasp_core.xcframework', {('macos', None): {'arm64', 'x86_64'}})
print('Validated ELF targets and exports, Android page alignment, PE targets and XCFramework manifests')
