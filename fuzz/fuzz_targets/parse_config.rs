#![no_main]

use libfuzzer_sys::fuzz_target;
use ophydra_core::config::AuditConfig;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(table) = toml::from_str::<toml::Table>(text) else {
        return;
    };
    let config: Result<AuditConfig, _> = table.try_into();
    if let Ok(config) = config {
        let _ = config.compile();
    }
});
