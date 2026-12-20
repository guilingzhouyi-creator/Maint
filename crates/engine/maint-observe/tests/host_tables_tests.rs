use maint_observe::facade::{
    HOST_TABLE_SPECS, HostTableId, lookup_host_table_spec, query_portable_host_tables,
};

#[test]
fn host_table_catalog_covers_all_enum_variants_read_only() {
    assert_eq!(HOST_TABLE_SPECS.len(), HostTableId::ALL.len());
    for id in HostTableId::ALL {
        let Some(spec) = lookup_host_table_spec(id.as_str()) else {
            assert!(lookup_host_table_spec(id.as_str()).is_some());
            continue;
        };
        assert!(spec.read_only);
        assert!(!spec.otel_entity_type.is_empty());
        assert!(!spec.columns.is_empty());
    }
    assert!(lookup_host_table_spec("ports").is_none());
    assert!(lookup_host_table_spec("nonexistent_table").is_none());
}

#[test]
fn query_portable_host_tables_respects_row_cap_and_schema() {
    let snap = query_portable_host_tables(1);
    assert_eq!(snap.schema, "maint.host_tables.v1");
    assert!(snap.read_only);
    assert!(snap.volumes.len() <= 1);
    assert!(snap.listening_ports.len() <= 1);
    assert_eq!(snap.available_tables.len(), HostTableId::ALL.len());
}
