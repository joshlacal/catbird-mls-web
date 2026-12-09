//! Target-independent security policy helpers compiled on both native host (`cargo test --lib`)
//! and `wasm32-unknown-unknown`.

/// Static raster image MIME types permitted for avatars and image attachments,
/// aligned with `blue.catbird.chat.defs` (`image/png`, `image/jpeg`, `image/webp`,
/// `image/gif`, `image/avif`, `image/heic`). Active or scriptable formats such as
/// `image/svg+xml` and `text/html` are explicitly excluded to prevent same-origin XSS.
pub const ALLOWED_RASTER_IMAGE_MIMES: &[&str] = &[
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
    "image/avif",
    "image/heic",
];

/// Validate and canonicalize a raster image MIME type against [`ALLOWED_RASTER_IMAGE_MIMES`].
///
/// Rejects control characters (including CR/LF/NUL/tabs), MIME parameters (`;`), empty values,
/// and any non-allowlisted media type. Trims leading/trailing ASCII spaces and returns the
/// canonical lowercase static MIME string on success.
pub fn validate_raster_image_mime(raw: &str) -> Result<&'static str, String> {
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err("image content type contains control characters".into());
    }
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() {
        return Err("image content type is empty".into());
    }
    if trimmed.contains(';') {
        return Err("image content type must not include parameters".into());
    }
    let lowered = trimmed.to_ascii_lowercase();
    for &allowed in ALLOWED_RASTER_IMAGE_MIMES {
        if lowered == allowed {
            return Ok(allowed);
        }
    }
    Err(format!("disallowed image content type: {trimmed}"))
}

/// Sanitize an optional avatar MIME type, returning `Ok(None)` when absent and
/// `Ok(Some(canonical))` when present and allowlisted.
pub fn validate_optional_raster_image_mime(
    raw: Option<&str>,
) -> Result<Option<&'static str>, String> {
    match raw {
        None => Ok(None),
        Some(value) => validate_raster_image_mime(value).map(Some),
    }
}

/// Returns `true` only when `roster` is a verified stored roster in which `actor_did` is an
/// active admin. Used to gate `MetadataTransition` loosening of `historyBackup` from `false` to
/// `true` (`17596a00` / SOL `a070d8e3`): both non-admin members and devices with an unverified
/// (`None`) roster fail closed (`false`).
pub fn metadata_transition_may_loosen_history_backup(
    roster: Option<&serde_json::Value>,
    actor_did: &str,
) -> bool {
    let Some(roster) = roster else {
        return false;
    };
    roster[actor_did]["status"].as_str() == Some("active")
        && roster[actor_did]["role"].as_str() == Some("admin")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_and_canonicalizes_static_raster_mimes() {
        assert_eq!(
            validate_raster_image_mime("image/png").unwrap(),
            "image/png"
        );
        assert_eq!(
            validate_raster_image_mime("IMAGE/JPEG").unwrap(),
            "image/jpeg"
        );
        assert_eq!(
            validate_raster_image_mime("  Image/WebP  ").unwrap(),
            "image/webp"
        );
        assert_eq!(
            validate_raster_image_mime("image/gif").unwrap(),
            "image/gif"
        );
        assert_eq!(
            validate_raster_image_mime("image/avif").unwrap(),
            "image/avif"
        );
        assert_eq!(
            validate_raster_image_mime("image/heic").unwrap(),
            "image/heic"
        );
    }

    #[test]
    fn rejects_active_parameterized_and_malformed_mimes() {
        for bad in [
            "",
            "   ",
            "image/",
            "image/svg+xml",
            "IMAGE/SVG+XML",
            "text/html",
            "application/xhtml+xml",
            "application/javascript",
            "application/octet-stream",
            "image/png; charset=utf-8",
            "image/jpeg;base64",
            "image/png\r\n",
            "image/png\0",
            "\timage/png",
        ] {
            assert!(
                validate_raster_image_mime(bad).is_err(),
                "expected MIME `{bad:?}` to be rejected"
            );
        }
    }

    #[test]
    fn metadata_transition_backup_loosening_requires_verified_active_admin() {
        let roster = serde_json::json!({
            "did:plc:admin": { "status": "active", "role": "admin" },
            "did:plc:member": { "status": "active", "role": "member" },
            "did:plc:removed": { "status": "removed", "role": "admin" },
            "did:plc:pending": { "status": "pending", "role": "admin" },
        });
        assert!(metadata_transition_may_loosen_history_backup(
            Some(&roster),
            "did:plc:admin"
        ));
        assert!(!metadata_transition_may_loosen_history_backup(
            Some(&roster),
            "did:plc:member"
        ));
        assert!(!metadata_transition_may_loosen_history_backup(
            Some(&roster),
            "did:plc:removed"
        ));
        assert!(!metadata_transition_may_loosen_history_backup(
            Some(&roster),
            "did:plc:pending"
        ));
        assert!(!metadata_transition_may_loosen_history_backup(
            Some(&roster),
            "did:plc:unknown"
        ));
        assert!(
            !metadata_transition_may_loosen_history_backup(None, "did:plc:admin"),
            "missing stored roster must fail closed even for an admin actor"
        );
    }
}
