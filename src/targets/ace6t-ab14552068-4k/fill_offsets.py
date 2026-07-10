#!/usr/bin/env python3
"""
fill_offsets.py - Fill symbol offsets in target.h from a kallsyms file.

Usage: python3 fill_offsets.py kallsyms.txt target.h > target_filled.h
       OR: python3 fill_offsets.py kallsyms.txt --inplace target.h

Extract kallsyms from device:
  adb shell su -c 'cat /proc/kallsyms' > kallsyms.txt
"""

import re
import sys
import os

# Symbol name -> macro name mapping in target.h
SYMBOL_MAP = {
    # ASHMEM
    'ashmem_miscdev_fops': 'ASHMEM_MISC_FOPS_OFF',
    'ashmem_file_operations': 'ASHMEM_FOPS_OFF',  # GKI export name
    'ashmem_shm_fops': 'ASHMEM_FOPS_OFF',          # alternative name
    'ashmem_ioctl':  'ASHMEM_IOCTL_OFF',
    'ashmem_compat_ioctl': 'ASHMEM_COMPAT_IOCTL_OFF',
    'ashmem_mmap':   'ASHMEM_MMAP_OFF',
    'ashmem_open':   'ASHMEM_OPEN_OFF',
    'ashmem_release': 'ASHMEM_RELEASE_OFF',
    'ashmem_show_fdinfo': 'ASHMEM_SHOW_FDINFO_OFF',

    # CONFIGFS
    'configfs_read_iter': 'CONFIGFS_READ_ITER_OFF',
    'configfs_bin_write_iter': 'CONFIGFS_BIN_WRITE_ITER_OFF',

    # GENERIC
    'copy_splice_read': 'COPY_SPLICE_READ_OFF',
    'noop_llseek':      'NOOP_LLSEEK_OFF',
    'default_llseek':   'NOOP_LLSEEK_OFF',

    # CORE DATA
    'init_task':       'INIT_TASK_OFF',
    'init_uts_ns':     'INIT_UTS_NS_OFF',
    'empty_zero_page': 'EMPTY_ZERO_PAGE_OFF',
    'root_task_group': 'ROOT_TASK_GROUP_OFF',

    # SELINUX
    'selinux_blob_sizes':  'SELINUX_BLOB_SIZES_OFF',
    'selinux_enforcing':   'SELINUX_ENFORCING_OFF',
    'security_hook_heads': 'SECURITY_HOOK_HEADS_OFF',

    # SLAB
    'kmalloc_caches': 'KMALLOC_CACHES_OFF',

    # PIPE
    'anon_pipe_buf_ops': 'ANON_PIPE_BUF_OPS_OFF',

    # SLIDE
    'nfulnl_logger':     'SLIDE_NFULNL_LOGGER_OFF',
    'loggers.0':         'SLIDE_LOGGERS_0_1_OFF',
    'random_boot_id_data': 'SLIDE_RANDOM_BOOT_ID_DATA_OFF',
    'sysctl_bootid':     'SLIDE_SYSCTL_BOOTID_OFF',
}

# Fallback: try alternative symbol names
FALLBACK_MAP = {
    'NOOP_LLSEEK_OFF': ['noop_llseek', 'default_llseek'],
    'ASHMEM_FOPS_OFF': ['ashmem_shm_fops', 'ashmem_file_operations'],
    'SLIDE_LOGGERS_0_1_OFF': ['loggers.0', 'nf_loggers'],
}


def parse_kallsyms(filepath):
    """Parse /proc/kallsyms into {name: address} dict."""
    symbols = {}
    with open(filepath, 'r') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) < 3:
                continue
            addr_str = parts[0]
            addr = int(addr_str, 16)
            sym_type = parts[1]
            sym_name = parts[2]

            # Normalize: strip module info
            if '\t' in sym_name:
                sym_name = sym_name.split('\t')[0]

            if sym_name not in symbols:
                symbols[sym_name] = addr
            # Prefer non-module symbols
            elif sym_type not in ('t', 'T', 'd', 'D', 'b', 'B', 'r', 'R'):
                pass
            else:
                symbols[sym_name] = addr

    return symbols


def determine_kimage_text_base(symbols):
    """Determine KIMAGE_TEXT_BASE from _stext or _text symbol."""
    for sym in ['_stext', '_text', 'stext']:
        if sym in symbols:
            return symbols[sym]
    return None


def fill_offsets(target_path, symbols, kimage_text_base):
    """Fill in the TODO offsets in target.h"""
    with open(target_path, 'r') as f:
        content = f.read()

    missing = []
    changes = 0

    # First, fix KIMAGE_TEXT_BASE
    if kimage_text_base:
        pattern = r'#define KIMAGE_TEXT_BASE 0x[0-9a-fA-F]+ULL'
        replacement = f'#define KIMAGE_TEXT_BASE 0x{kimage_text_base:x}ULL'
        content = re.sub(pattern, replacement, content)

    # Fill each symbol offset
    for sym_name, macro_name in SYMBOL_MAP.items():
        if sym_name in symbols:
            sym_addr = symbols[sym_name]
            if kimage_text_base:
                offset = sym_addr - kimage_text_base
            else:
                offset = sym_addr  # raw address, user must fix

            old = f'#define {macro_name} 0xDEAD{changes+1:04X}ULL'
            new = f'#define {macro_name} 0x{offset:x}ULL'

            if old in content:
                content = content.replace(old, new)
                changes += 1
            else:
                # Maybe already filled or different placeholder
                pattern = f'#define {macro_name} 0x[0-9a-fA-F]+ULL'
                match = re.search(pattern, content)
                if match and 'DEAD' in match.group():
                    content = re.sub(pattern, new, content)
                    changes += 1
        else:
            missing.append(macro_name)

    # Try fallbacks
    for macro_name, alt_names in FALLBACK_MAP.items():
        for alt_name in alt_names:
            if alt_name in symbols:
                sym_addr = symbols[alt_name]
                if kimage_text_base:
                    offset = sym_addr - kimage_text_base
                else:
                    offset = sym_addr
                pattern = f'#define {macro_name} 0x[0-9a-fA-F]+ULL'
                new = f'#define {macro_name} 0x{offset:x}ULL'
                old_content = content
                content = re.sub(pattern, new, content)
                if content != old_content:
                    changes += 1
                    if macro_name in missing:
                        missing.remove(macro_name)
                break

    return content, changes, missing


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)

    kallsyms_path = sys.argv[1]
    target_path = sys.argv[2]

    if not os.path.exists(kallsyms_path):
        print(f"ERROR: kallsyms file not found: {kallsyms_path}")
        sys.exit(1)
    if not os.path.exists(target_path):
        print(f"ERROR: target.h not found: {target_path}")
        sys.exit(1)

    print(f"Parsing kallsyms from: {kallsyms_path}")
    symbols = parse_kallsyms(kallsyms_path)
    print(f"  Parsed {len(symbols)} symbols")

    kimage_text_base = determine_kimage_text_base(symbols)
    if kimage_text_base:
        print(f"  Found _stext/_text at: 0x{kimage_text_base:x}")
        # Verify a few known symbols to ensure correct KIMAGE_TEXT_BASE
        for test_sym in ['init_task', 'empty_zero_page', 'kmalloc_caches']:
            if test_sym in symbols:
                off = symbols[test_sym] - kimage_text_base
                if off < 0 or off > 0x4000000:
                    print(f"  WARNING: {test_sym} offset {off:#x} seems wrong!")
                    print(f"  KIMAGE_TEXT_BASE 0x{kimage_text_base:x} might be incorrect")
                    print(f"  Please verify manually and adjust KIMAGE_TEXT_BASE")
                    break
    else:
        print("  WARNING: _stext/_text not found in kallsyms!")
        print("  KIMAGE_TEXT_BASE cannot be determined automatically.")
        print("  You must set KIMAGE_TEXT_BASE manually in target.h")
        print("  Hint: check 'T _stext' or 'T _text' in kallsyms")

    print(f"\nFilling offsets in: {target_path}")
    new_content, changes, missing = fill_offsets(target_path, symbols, kimage_text_base)

    out_path = target_path
    with open(out_path, 'w') as f:
        f.write(new_content)

    print(f"  Filled {changes} symbol offsets")

    if missing:
        print(f"\nWARNING: {len(missing)} symbols NOT found in kallsyms:")
        for m in missing:
            alt_hint = ""
            for fn, alts in FALLBACK_MAP.items():
                if fn == m:
                    alt_hint = f"  (try: {', '.join(alts)})"
                    break
            print(f"  - {m}{alt_hint}")
        print("\nThese symbols may be in kernel modules or have different names.")
        print("Check /proc/kallsyms on device and search manually.")

    if kimage_text_base:
        print(f"\nDone. KIMAGE_TEXT_BASE = 0x{kimage_text_base:x}")
    print(f"Updated: {out_path}")


if __name__ == '__main__':
    main()
