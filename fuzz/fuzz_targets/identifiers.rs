#![no_main]

use libfuzzer_sys::fuzz_target;
use ophydra_core::ids::TargetId;
use ophydra_core::models::TargetLabel;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(id) = TargetId::new(text) else {
        return;
    };
    let label = TargetLabel::new(text).expect("valid identifiers must also be valid labels");
    assert_eq!(label.as_str(), id.as_str());
});
