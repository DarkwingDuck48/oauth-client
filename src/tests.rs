use percent_encoding::{percent_encode, AsciiSet, CONTROLS, NON_ALPHANUMERIC};

#[test]
fn test_encode_from_new_set() {
    const FRAGMENT: &AsciiSet = &CONTROLS.add(b' ').add(b'?');
    assert_eq!(
        percent_encode("Hello-World".as_bytes(), FRAGMENT).to_string(),
        String::from("Hello-World")
    )
}

#[test]
fn test_encode_remove() {
    const NEW_FRAGMENT: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-');
    assert_eq!(
        percent_encode("Hello-World".as_bytes(), NEW_FRAGMENT).to_string(),
        String::from("Hello-World")
    )
}
