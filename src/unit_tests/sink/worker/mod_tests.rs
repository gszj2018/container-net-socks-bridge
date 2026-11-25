use std::io::{self, Cursor, Read};
use std::os::fd::AsRawFd;

use rustix::io::{Errno, fcntl_getfd};

use super::{MAX_CONFIG_BYTES, adopt_descriptors, check_fd, launch_value, read_config};
use crate::common::error::ErrorKind;
use crate::unit_test_kit::support::{engine, example_config};

#[test]
fn inherited_environment_and_descriptor_bounds_validate_without_global_changes() {
    use std::env::VarError;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    assert_eq!(launch_value::<i32>(Ok("3".into())).unwrap(), 3);
    for value in [
        Err(VarError::NotPresent),
        Err(VarError::NotUnicode(OsString::from_vec(vec![0xff]))),
        Ok("not-a-fd".into()),
        Ok("2147483648".into()),
    ] {
        assert!(launch_value::<i32>(value).is_err());
    }
    for (tun, lifeline) in [(-1, 3), (0, 3), (3, 1), (3, 3)] {
        assert_eq!(
            adopt_descriptors(tun, lifeline).unwrap_err().kind(),
            ErrorKind::InvalidDescriptor
        );
    }
}

#[test]
fn raw_fd_validation_preserves_live_descriptors_and_reports_ebadf() {
    let (read, _write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
    let flags = fcntl_getfd(&read).unwrap();
    assert_eq!(check_fd(read.as_raw_fd()).unwrap(), flags);
    assert_eq!(fcntl_getfd(&read).unwrap(), flags);
    for fd in [-1, i32::MAX] {
        assert_eq!(
            check_fd(fd).unwrap_err().raw_os_error(),
            Some(Errno::BADF.raw_os_error())
        );
    }
}

#[test]
fn stdin_configuration_requires_bounded_complete_utf8_input() {
    let mut yaml = engine(&example_config(), 1, 1500).yaml().unwrap();
    yaml.push('#');
    yaml.push_str(&"x".repeat(MAX_CONFIG_BYTES - yaml.len()));
    assert_eq!(read_config(Cursor::new(yaml.as_bytes())).unwrap(), yaml);
    for input in [Vec::new(), b" \n\t".to_vec(), vec![0xff]] {
        assert!(read_config(Cursor::new(input)).is_err());
    }
    let mut oversized = Cursor::new(vec![b'x'; MAX_CONFIG_BYTES * 2]);
    assert!(read_config(&mut oversized).is_err());
    assert_eq!(oversized.position(), (MAX_CONFIG_BYTES + 1) as u64);
    struct Failing;
    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("secret-canary"))
        }
    }
    assert!(!read_config(Failing).unwrap_err().to_string().contains("secret-canary"));
}
