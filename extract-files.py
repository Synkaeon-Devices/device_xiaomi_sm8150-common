#!/usr/bin/env -S PYTHONPATH=../../../tools/extract-utils python3
#
# SPDX-FileCopyrightText: The LineageOS Project
# SPDX-License-Identifier: Apache-2.0
#

import os
import tempfile
from hashlib import sha256
from pathlib import Path

from extract_utils.fixups_blob import (
    blob_fixup,
    blob_fixups_user_type,
)
from extract_utils.fixups_lib import (
    lib_fixups,
    lib_fixups_user_type,
)
from extract_utils.main import (
    ExtractUtils,
    ExtractUtilsModule,
)
from extract_utils.tools import (
    DEFAULT_PATCHELF_VERSION,
    patchelf_version_path_map,
)
from extract_utils.utils import run_cmd

# High-speed (slow motion) encoder profiles for the back camera; the stock
# media_profiles only carries them for the other camera ids.
CAMERA0_HIGHSPEED_PROFILES = '''    <EncoderProfile quality="highspeed1080p" fileFormat="mp4" duration="30">
      <Video codec="h264"
             bitRate="42000000"
             width="1920"
             height="1080"
             frameRate="120" />

      <!-- audio setting is ignored -->
      <Audio codec="aac"
             bitRate="96000"
             sampleRate="48000"
             channels="1" />
    </EncoderProfile>

    <EncoderProfile quality="highspeedhigh" fileFormat="mp4" duration="30">
      <Video codec="h264"
             bitRate="24000000"
             width="1280"
             height="720"
             frameRate="240" />

      <!-- audio setting is ignored -->
      <Audio codec="aac"
             bitRate="96000"
             sampleRate="48000"
             channels="1" />
    </EncoderProfile>

    <EncoderProfile quality="highspeed720p" fileFormat="mp4" duration="30">
      <Video codec="h264"
             bitRate="24000000"
             width="1280"
             height="720"
             frameRate="240" />

      <!-- audio setting is ignored -->
      <Audio codec="aac"
             bitRate="96000"
             sampleRate="48000"
             channels="1" />
    </EncoderProfile>

    <EncoderProfile quality="highspeed480p" fileFormat="mp4" duration="30">
      <Video codec="h264"
             bitRate="12000000"
             width="640"
             height="480"
             frameRate="240" />

      <Audio codec="aac"
             bitRate="156000"
             sampleRate="48000"
             channels="2" />
    </EncoderProfile>

'''
CAMERA0_END = '    </CamcorderProfiles>\n    <!-- Front Camera -->'


# SurfaceComposerClient::Transaction imports of libwfdmmsrc_system.so routed to
# libwfd_transaction_shim (device/xiaomi/sm8150-common/compat/wfd_transaction_shim.cpp)
wfd_transaction_symbols = [
    (
        '_ZN7android21SurfaceComposerClient11TransactionC1Ev',
        'wfd_txn_ctor',
    ),
    (
        '_ZN7android21SurfaceComposerClient11Transaction17setDisplaySurfaceERKNS_2spINS_7IBinderEEERKNS2_INS_7SurfaceEEE',
        'wfd_txn_setDisplaySurface',
    ),
    (
        '_ZN7android21SurfaceComposerClient11Transaction20setDisplayLayerStackERKNS_2spINS_7IBinderEEENS_2ui10LayerStackE',
        'wfd_txn_setDisplayLayerStack',
    ),
    (
        '_ZN7android21SurfaceComposerClient11Transaction20setDisplayProjectionERKNS_2spINS_7IBinderEEENS_2ui8RotationERKNS_4RectESB_',
        'wfd_txn_setDisplayProjection',
    ),
    (
        '_ZN7android21SurfaceComposerClient11Transaction5applyEbb',
        'wfd_txn_apply',
    ),
]


def rename_wfd_transaction_symbols(ctx, file, file_path, *args, **kwargs):
    if b'_ZN7android21SurfaceComposerClient11TransactionC1Ev\x00' not in Path(file_path).read_bytes():
        return
    with tempfile.NamedTemporaryFile('w', delete=False) as name_map:
        for old_sym, new_sym in wfd_transaction_symbols:
            name_map.write(f'{old_sym} {new_sym}\n')
    try:
        run_cmd(
            [
                patchelf_version_path_map[DEFAULT_PATCHELF_VERSION],
                '--rename-dynamic-symbols',
                name_map.name,
                file_path,
            ]
        )
    finally:
        os.unlink(name_map.name)


# ARM64 mod_table_close offsets and SHA-256 before and after the fix.
FASTRPC_CLOSE = {
    'libadsprpc.so': (
        0x30604,
        'fc75bcacf4cb2bf89be6dd5ca353f14278786bc025462842cd4d2b6931ff3570',
        '0c19fc204f40590a2762417f867502c7847a43027212ef836a237e4e8c906cbf',
    ),
    'libsdsprpc.so': (
        0x3061C,
        '4cc80d0f14aebbe7cd4d639f216f15870e2421440de5f3aba960a9a2de97feec',
        'd01a65a4fd76b982f8f0c6c97d01b72fbe6367cf745aedaedf754b67821a833b',
    ),
}


def fix_fastrpc_close(ctx, file, file_path, *args, **kwargs):
    offset, original, fixed = FASTRPC_CLOSE[os.path.basename(file.dst)]
    target = Path(file_path)
    data = bytearray(target.read_bytes())
    digest = sha256(data).hexdigest()
    if digest == fixed:
        return
    if digest != original:
        raise ValueError(f'Unexpected FastRPC version for {file.dst}')

    # The stock close reports 512 even after dropping a valid reference.
    # Reuse the flags from subs (overflow already checked) to branch to
    # removal on the last reference. Otherwise mark a shared close in x20,
    # whose high half is zero on lookup failure (mov w20, w2).
    data[offset:offset + 12] = bytes.fromhex('288b00b9 6d090054 14008092')
    # After unlocking, branch to success for a shared close. Keep 512 for
    # missing handles and leave the separate dlclose error path intact.
    data[offset + 0x5C:offset + 0x68] = bytes.fromhex('5406f8b7 00408052 17000014')
    data[offset + 0x124:offset + 0x128] = bytes.fromhex('e0031f2a')  # mov w0, wzr
    if sha256(data).hexdigest() != fixed:
        raise ValueError(f'Invalid FastRPC fixup for {file.dst}')
    target.write_bytes(data)


blob_fixups: blob_fixups_user_type = {
    'system/framework/WfdCommon.jar': blob_fixup()
        .apktool_patch('blob-patches/WfdCommon.patch'),
    # Grow the android::Surface allocation at 0x1c484 from 0x4a0 to 0x600: it is
    # 0x508 in Android 17 QPR2, and our frameworks/native adds more fields. Also
    # NOP the inlined 0x1f8 ~Transaction() call at 0x1c5d0, and route
    # Transaction methods through libwfd_transaction_shim.so.
    'system_ext/lib64/libwfdmmsrc_system.so': blob_fixup()
        .sig_replace(
            '34 0a 00 94 00 94 80 52 ea 06 00 94',
            '34 0a 00 94 00 c0 80 52 ea 06 00 94',
        )
        .sig_replace(
            'e0 43 00 91 79 00 00 94 f3 03 1f 2a',
            'e0 43 00 91 1f 20 03 d5 f3 03 1f 2a',
        )
        .call(rename_wfd_transaction_symbols, need_tmp_dir=False)
        .add_needed('libwfd_transaction_shim.so'),
    'system_ext/lib64/libwfdservice.so': blob_fixup()
        .replace_needed('android.media.audio.common.types-V4-cpp.so', 'android.media.audio.common.types-V6-cpp.so'),
    'vendor/etc/media_profiles_V1_0.xml': blob_fixup()
        .regex_replace(CAMERA0_END, CAMERA0_HIGHSPEED_PROFILES + CAMERA0_END)
        .regex_replace('maxHFRMode="120"  />', 'maxHFRMode="240"  />'),
    'vendor/etc/msm_irqbalance.conf': blob_fixup()
        .regex_replace('IGNORED_IRQ=19,21,39', 'IGNORED_IRQ=19,21,38'),
    'vendor/etc/init/android.hardware.drm@1.3-service.widevine.rc': blob_fixup()
        .regex_replace(r'writepid.*', 'task_profiles ProcessCapacityHigh HighPerformance'),
    'vendor/etc/init/android.hardware.neuralnetworks@1.3-service-qti.rc': blob_fixup()
        .regex_replace(r'writepid.*', 'task_profiles NNApiHALPerformance'),
    'vendor/etc/init/init.mi_thermald.rc': blob_fixup()
        .regex_replace('.*seclabel u:r:mi_thermald:s0\n', ''),
    'vendor/etc/init/vendor.qti.media.c2@1.0-service.rc': blob_fixup()
        .regex_replace(r'writepid.*', 'task_profiles ProcessCapacityHigh HighPerformance'),
    'vendor/etc/seccomp_policy/atfwd@2.0.policy': blob_fixup()
        .add_line_if_missing('gettid: 1'),
    'vendor/etc/wfdconfig.xml': blob_fixup()
        .regex_replace('<AudioStreamInSuspend>0</AudioStreamInSuspend>', '<AudioStreamInSuspend>1</AudioStreamInSuspend>')
        .regex_replace('<HID>0</HID>', '<HID>1</HID>'),
    ('vendor/lib64/libadsprpc.so', 'vendor/lib64/libsdsprpc.so'): blob_fixup()
        .call(fix_fastrpc_close, need_tmp_dir=False),
    'vendor/lib64/mediadrm/libwvdrmengine.so': blob_fixup()
        .add_needed('libcrypto_shim.so'),
    'vendor/lib64/libdpps.so': blob_fixup()
        .replace_needed('libtinyxml2.so', 'libtinyxml2-v34.so'),
    'vendor/lib64/libwvhidl.so': blob_fixup()
        .add_needed('libcrypto_shim.so'),
}  # fmt: skip


def lib_fixup_vendor_suffix(lib: str, partition: str, *args, **kwargs):
    return f'{lib}_{partition}' if partition == 'vendor' else None


def lib_fixup_system_suffix(lib: str, partition: str, *args, **kwargs):
    return f'{lib}_system' if partition in ['system', 'system_ext', 'product'] else None


lib_fixups: lib_fixups_user_type = {
    **lib_fixups,
    (
        'com.qualcomm.qti.dpm.api@1.0',
        'libmmosal',
        'vendor.qti.hardware.fm@1.0',
        'vendor.qti.hardware.wifidisplaysession@1.0',
        'vendor.qti.imsrtpservice@3.0',
    ): lib_fixup_vendor_suffix,
    'libaudiofoundation': lib_fixup_system_suffix,
}

namespace_imports = [
    'device/xiaomi/sm8150-common',
    'hardware/qcom-caf/sm8150',
    'hardware/qcom-caf/wlan',
    'hardware/xiaomi',
    'vendor/qcom/opensource/commonsys-intf/display',
    'vendor/qcom/opensource/commonsys/display',
    'vendor/qcom/opensource/dataservices',
    'vendor/qcom/opensource/display',
]

module = ExtractUtilsModule(
    'sm8150-common',
    'xiaomi',
    blob_fixups=blob_fixups,
    lib_fixups=lib_fixups,
    namespace_imports=namespace_imports,
)

module.add_proprietary_file('proprietary-files-fm.txt').add_copy_files_guard(
    'TARGET_HAS_FM', 'true'
)

module.add_proprietary_file('proprietary-files-phone.txt').add_copy_files_guard(
    'TARGET_IS_TABLET', 'true', invert=True
)

if __name__ == '__main__':
    utils = ExtractUtils.device(module)
    utils.run()
