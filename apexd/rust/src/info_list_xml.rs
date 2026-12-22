// Copyright (C) 2026 The Android Open Source Project / Yasvara OS
//
// `/apex/apex-info-list.xml` formatter and atomic writer matching
// `ApexInfoList.xsd` and AOSP `CollectApexInfoList`.
// Pure `std`, zero external crates.

use std::fmt::Write as _;
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;

use crate::constants::{ApexError, ApexPartition, ApexResult};

/// Single `<apex-info ... />` entry in `/apex/apex-info-list.xml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApexInfoXmlEntry {
    pub module_name: String,
    pub module_path: String,
    pub preinstalled_module_path: Option<String>,
    pub version_code: i64,
    pub version_name: String,
    pub is_factory: bool,
    pub is_active: bool,
    pub last_update_millis: Option<i64>,
    pub provide_shared_apex_libs: bool,
    pub partition: ApexPartition,
}

#[inline]
fn partition_to_xml_str(partition: ApexPartition) -> &'static str {
    match partition {
        ApexPartition::System => "SYSTEM",
        ApexPartition::SystemExt => "SYSTEM_EXT",
        ApexPartition::Product => "PRODUCT",
        ApexPartition::Vendor => "VENDOR",
        ApexPartition::Odm => "ODM",
    }
}

/// Appends `input` to `out` with standard XML attribute entity escaping.
fn write_xml_escaped(out: &mut String, input: &str) {
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
}

/// Formats `entries` into an `ApexInfoList.xsd`-compliant XML document matching
/// AOSP `CollectApexInfoList`.
pub fn format_apex_info_list(entries: &[ApexInfoXmlEntry]) -> String {
    let mut out = String::with_capacity(64 + entries.len() * 256);
    out.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    out.push_str("<apex-info-list>\n");

    for entry in entries {
        out.push_str("    <apex-info moduleName=\"");
        write_xml_escaped(&mut out, &entry.module_name);

        out.push_str("\" modulePath=\"");
        write_xml_escaped(&mut out, &entry.module_path);

        if let Some(ref preinstalled) = entry.preinstalled_module_path {
            out.push_str("\" preinstalledModulePath=\"");
            write_xml_escaped(&mut out, preinstalled);
        }

        let _ = write!(out, "\" versionCode=\"{}\"", entry.version_code);

        out.push_str(" versionName=\"");
        write_xml_escaped(&mut out, &entry.version_name);

        let _ = write!(
            out,
            "\" isFactory=\"{}\" isActive=\"{}\"",
            if entry.is_factory { "true" } else { "false" },
            if entry.is_active { "true" } else { "false" }
        );

        if let Some(millis) = entry.last_update_millis {
            let _ = write!(out, " lastUpdateMillis=\"{}\"", millis);
        }

        let _ = write!(
            out,
            " provideSharedApexLibs=\"{}\" partition=\"{}\"></apex-info>\n",
            if entry.provide_shared_apex_libs {
                "true"
            } else {
                "false"
            },
            partition_to_xml_str(entry.partition)
        );
    }

    out.push_str("</apex-info-list>");
    out
}

/// Writes `entries` directly to `/apex/apex-info-list.xml` (mode `0644`).
/// Must open the target path directly (no `.tmp` rename) to satisfy the
/// SELinux `type_transition apexd apex_mnt_dir:file apex_info_file "apex-info-list.xml"`.
pub fn write_apex_info_list(path: &str, entries: &[ApexInfoXmlEntry]) -> ApexResult<()> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    let xml = format_apex_info_list(entries);
    let write_res: std::io::Result<()> = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(path)?;
        f.write_all(xml.as_bytes())?;
        f.sync_all()?;
        let _ = fs::set_permissions(path, Permissions::from_mode(0o644));
        Ok(())
    })();

    if let Err(e) = write_res {
        return Err(ApexError::new(format!(
            "Failed to write apex-info-list XML to {}: {}",
            path, e
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_apex_info_list_full_and_optional_attrs() {
        let entries = vec![
            ApexInfoXmlEntry {
                module_name: "com.android.art".to_string(),
                module_path: "/system/apex/com.android.art.apex".to_string(),
                preinstalled_module_path: Some("/system/apex/com.android.art.apex".to_string()),
                version_code: 370_000_000,
                version_name: "37.0 & <beta>".to_string(),
                is_factory: true,
                is_active: true,
                last_update_millis: Some(1_760_000_000),
                provide_shared_apex_libs: false,
                partition: ApexPartition::System,
            },
            ApexInfoXmlEntry {
                module_name: "com.vendor.hal".to_string(),
                module_path: "/data/apex/active/com.vendor.hal@2.apex".to_string(),
                preinstalled_module_path: None,
                version_code: 2,
                version_name: "2.0\"quote'".to_string(),
                is_factory: false,
                is_active: false,
                last_update_millis: None,
                provide_shared_apex_libs: true,
                partition: ApexPartition::Vendor,
            },
        ];

        let xml = format_apex_info_list(&entries);
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<apex-info-list>\n"));
        assert!(xml.ends_with("</apex-info-list>"));
        assert!(xml.contains("moduleName=\"com.android.art\""));
        assert!(xml.contains("preinstalledModulePath=\"/system/apex/com.android.art.apex\""));
        assert!(xml.contains("versionName=\"37.0 &amp; &lt;beta&gt;\""));
        assert!(xml.contains("lastUpdateMillis=\"1760000000\""));
        assert!(xml.contains("partition=\"SYSTEM\""));
        assert!(xml.contains("versionName=\"2.0&quot;quote&apos;\""));
        assert!(xml.contains("provideSharedApexLibs=\"true\" partition=\"VENDOR\""));
        // Optional attributes omitted for second entry
        let lines: Vec<&str> = xml.lines().collect();
        assert_eq!(lines.len(), 5);
        assert!(!lines[3].contains("preinstalledModulePath="));
        assert!(!lines[3].contains("lastUpdateMillis="));
    }

    #[test]
    fn test_write_apex_info_list_atomic_and_mode() {
        let dir = std::env::temp_dir().join(format!("apexd_xml_test_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("apex-info-list.xml");
        let path_str = path.to_str().unwrap();

        let entries = vec![ApexInfoXmlEntry {
            module_name: "com.android.runtime".to_string(),
            module_path: "/system/apex/com.android.runtime.apex".to_string(),
            preinstalled_module_path: Some("/system/apex/com.android.runtime.apex".to_string()),
            version_code: 1,
            version_name: "1".to_string(),
            is_factory: true,
            is_active: true,
            last_update_millis: Some(12345),
            provide_shared_apex_libs: false,
            partition: ApexPartition::SystemExt,
        }];

        write_apex_info_list(path_str, &entries).unwrap();
        let content = fs::read_to_string(&path).unwrap();
        assert_eq!(content, format_apex_info_list(&entries));
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);

        let _ = fs::remove_dir_all(&dir);
    }
}
