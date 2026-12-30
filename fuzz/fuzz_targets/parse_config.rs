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
    let Ok(config) = <toml::Table as TryInto<AuditConfig>>::try_into(table) else {
        return;
    };
    let _ = config.compile();
});
