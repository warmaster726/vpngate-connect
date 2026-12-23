// Shared `build.rs` helper: embeds a Windows VERSIONINFO resource (product, publisher and
// version details) into the desktop executables. Code signing requires these attributes and
// they let users and security tools identify the binaries.
//
// The compiled `.res` file is written directly and handed to the MSVC linker, so no extra
// crates or resource compiler are needed. Other targets are left untouched.

use std::{env, fs, path::PathBuf};

const PRODUCT_NAME: &str = "VPN Gate Connect";
const COPYRIGHT: &str = "Copyright (c) 2026 warmaster726. MIT License.";

pub fn embed(file_name: &str, description: &str) {
    println!("cargo:rerun-if-changed=build.rs");
    let var = |name: &str| env::var(name).unwrap_or_default();
    if var("CARGO_CFG_TARGET_OS") != "windows" || var("CARGO_CFG_TARGET_ENV") != "msvc" {
        return;
    }
    let part = |name: &str| {
        var(name)
            .parse::<u16>()
            .expect("numeric Cargo version part")
    };
    let numbers = [
        part("CARGO_PKG_VERSION_MAJOR"),
        part("CARGO_PKG_VERSION_MINOR"),
        part("CARGO_PKG_VERSION_PATCH"),
        0,
    ];
    let version = var("CARGO_PKG_VERSION");
    let strings = [
        ("CompanyName", PRODUCT_NAME),
        ("FileDescription", description),
        ("FileVersion", version.as_str()),
        ("InternalName", file_name),
        ("LegalCopyright", COPYRIGHT),
        ("OriginalFilename", file_name),
        ("ProductName", PRODUCT_NAME),
        ("ProductVersion", version.as_str()),
    ];

    let output = PathBuf::from(var("OUT_DIR")).join("version.res");
    fs::write(&output, res_file(numbers, &strings)).expect("write version resource");
    println!("cargo:rustc-link-arg-bins={}", output.display());
}

fn utf16z(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn align(buffer: &mut Vec<u8>) {
    buffer.resize(buffer.len().next_multiple_of(4), 0);
}

/// One node of the VERSIONINFO tree: `wLength, wValueLength, wType, szKey, Value, Children`,
/// with the value and every child aligned to 32 bits.
fn node(key: &str, value_length: u16, text: bool, value: &[u8], children: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0, 0];
    out.extend(value_length.to_le_bytes());
    out.extend(u16::from(text).to_le_bytes());
    out.extend(utf16z(key));
    align(&mut out);
    out.extend_from_slice(value);
    for child in children {
        align(&mut out);
        out.extend_from_slice(child);
    }
    let length = u16::try_from(out.len()).expect("version resource fits in 64 KiB");
    out[..2].copy_from_slice(&length.to_le_bytes());
    out
}

fn version_info(numbers: [u16; 4], strings: &[(&str, &str)]) -> Vec<u8> {
    let high = (u32::from(numbers[0]) << 16) | u32::from(numbers[1]);
    let low = (u32::from(numbers[2]) << 16) | u32::from(numbers[3]);
    // VS_FIXEDFILEINFO: Windows NT (0x40004), application (1).
    let fixed: Vec<u8> = [
        0xFEEF_04BD,
        0x0001_0000,
        high,
        low,
        high,
        low,
        0x3F,
        0,
        0x0004_0004,
        1,
        0,
        0,
        0,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();

    let entries: Vec<Vec<u8>> = strings
        .iter()
        .map(|(key, value)| {
            let value = utf16z(value);
            // String lengths are counted in UTF-16 units, including the terminator.
            node(key, (value.len() / 2) as u16, true, &value, &[])
        })
        .collect();
    // US English, Unicode code page.
    let table = node("040904B0", 0, true, &[], &entries);
    let string_info = node("StringFileInfo", 0, true, &[], &[table]);
    let translation = node("Translation", 4, false, &[0x09, 0x04, 0xB0, 0x04], &[]);
    let var_info = node("VarFileInfo", 0, true, &[], &[translation]);

    node(
        "VS_VERSION_INFO",
        fixed.len() as u16,
        false,
        &fixed,
        &[string_info, var_info],
    )
}

fn res_entry(out: &mut Vec<u8>, kind: u16, name: u16, flags: u16, language: u16, data: &[u8]) {
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(32_u32.to_le_bytes());
    for ordinal in [0xFFFF, kind, 0xFFFF, name] {
        out.extend(u16::to_le_bytes(ordinal));
    }
    out.extend(0_u32.to_le_bytes()); // DataVersion
    out.extend(flags.to_le_bytes());
    out.extend(language.to_le_bytes());
    out.extend([0; 8]); // Version, Characteristics
    out.extend_from_slice(data);
    align(out);
}

fn res_file(numbers: [u16; 4], strings: &[(&str, &str)]) -> Vec<u8> {
    const RT_VERSION: u16 = 16;
    let mut out = Vec::new();
    // Every 32-bit `.res` file starts with an empty entry.
    res_entry(&mut out, 0, 0, 0, 0, &[]);
    res_entry(
        &mut out,
        RT_VERSION,
        1,
        0x0030,
        0x0409,
        &version_info(numbers, strings),
    );
    out
}
