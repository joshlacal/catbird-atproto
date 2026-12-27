use atproto_spaces::SpaceUri;

#[test]
fn space_requests_reject_alpha_references_and_record_import_emits_current_uris() {
    for (alpha, current) in [
        (
            "at://did:plc:asdf123/space/com.example.group/default",
            "at:space/did:plc:asdf123/com.example.group/default",
        ),
        (
            "at://did:plc:owner/space/blue.catbird.circle/3abc",
            "at:space/did:plc:owner/blue.catbird.circle/3abc",
        ),
    ] {
        assert!(SpaceUri::parse(alpha).is_err(), "{alpha}");
        let json = serde_json::to_string(alpha).unwrap();
        assert!(serde_json::from_str::<SpaceUri>(&json).is_err(), "{alpha}");

        let canonical = SpaceUri::parse(current).unwrap();
        let imported = SpaceUri::parse_lenient(alpha).unwrap();
        assert_eq!(imported, canonical);
        assert_eq!(imported.as_str(), current);
        let encoded = serde_json::to_string(&imported).unwrap();
        assert_eq!(encoded, serde_json::to_string(current).unwrap());
        assert_eq!(
            serde_json::from_str::<SpaceUri>(&encoded).unwrap(),
            canonical
        );
    }
}
