// SPDX-License-Identifier: MIT
use super::*;
use std::{
    os::fd::AsFd,
    process::{Child, Command, Stdio},
};

struct TestChild(Child);

impl Drop for TestChild {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        // The code under test normally reaps this PID with waitpid. Never
        // signal its numeric PID once it has been reaped and could be reused.
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn spawn_child(script: &str) -> TestChild {
    TestChild(
        Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .spawn()
            .expect("spawn helper child"),
    )
}

fn child_pid(child: &TestChild) -> i32 {
    i32::try_from(child.0.id()).expect("Linux child PID fits i32")
}

#[test]
fn wait_for_child_retries_interrupted_wait() {
    const EINTR: i32 = 4;
    let mut attempts = 0;
    let status = wait_for_child_status_with(|status| {
        attempts += 1;
        if attempts == 1 {
            return Err(io::Error::from_raw_os_error(EINTR));
        }
        *status = 42 << 8;
        Ok(123)
    })
    .unwrap();
    assert_eq!(status, Some(42));
    assert_eq!(attempts, 2);
}

#[test]
fn wait_for_child_propagates_echild() {
    const ECHILD: i32 = 10;
    let own_pid = i32::try_from(std::process::id()).expect("Linux PID fits i32");
    let error = wait_for_child(own_pid).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(ECHILD));
}

#[test]
fn creation_rejects_signaled_child() {
    let child = spawn_child("kill -KILL $$");
    let error = wait_for_creation_child(child_pid(&child)).unwrap_err();
    assert!(matches!(error, NetnsCreationError::ForkFailed(error)
        if error.to_string().contains("signal: 9")));
}

#[test]
fn creation_preserves_exit_code_mappings() {
    let child = spawn_child("exit 0");
    wait_for_creation_child(child_pid(&child)).unwrap();

    let child = spawn_child("exit 1");
    let error = wait_for_creation_child(child_pid(&child)).unwrap_err();
    assert!(matches!(error, NetnsCreationError::UnshareFailed(error)
        if error.raw_os_error() == Some(1)));

    let child = spawn_child("exit 129");
    let error = wait_for_creation_child(child_pid(&child)).unwrap_err();
    assert!(matches!(error, NetnsCreationError::MountFailed(error)
        if error.raw_os_error() == Some(1)));
}

#[test]
fn creation_rejects_existing_placeholder() {
    let path = std::env::temp_dir().join(format!("nlrs-placeholder-{}", std::process::id()));
    std::fs::File::create_new(&path).expect("create placeholder");

    let result = create_netns_with_path(&path);
    std::fs::remove_file(&path).expect("placeholder is still present");

    assert!(
        matches!(&result, Err(NetnsCreationError::NetnsFileCreationFailed(error))
        if error.kind() == io::ErrorKind::AlreadyExists),
        "got {result:?}"
    );
}

#[test]
fn creation_checks_existing_namespace_type() {
    create_netns_with_path(Path::new(PROC_NETNS_PATH)).expect("accept existing network namespace");
    let result = create_netns_with_path(Path::new("/proc/self/ns/mnt"));
    assert!(
        matches!(&result, Err(NetnsCreationError::NetnsFileCreationFailed(error))
        if error.kind() == io::ErrorKind::AlreadyExists),
        "got {result:?}"
    );
}

#[test]
fn sync_execution_rejects_signaled_child() {
    let child = spawn_child("kill -KILL $$");
    let status = wait_for_child(child_pid(&child));
    let error = unsafe { execution_result(status, std::ptr::null()) }.unwrap_err();
    assert!(matches!(error, NetnsEnterError::ReadingErrorFailed(error)
        if error.to_string().contains("signal: 9")));
}

#[test]
fn sync_execution_rejects_unexpected_exit_code() {
    let child = spawn_child("exit 42");
    let status = wait_for_child(child_pid(&child));
    let error = unsafe { execution_result(status, std::ptr::null()) }.unwrap_err();
    assert!(matches!(error, NetnsEnterError::ReadingErrorFailed(error)
        if error.to_string().contains("code 42")));
}

#[test]
fn execution_preserves_exit_code_mappings() {
    let child = spawn_child("exit 0");
    let status = wait_for_child(child_pid(&child));
    assert!(matches!(
        unsafe { execution_result(status, std::ptr::null()) },
        Ok(Ok(()))
    ));

    let child = spawn_child("exit 1");
    let status = wait_for_child(child_pid(&child));
    let callback_error = NetnsInnerExecutionError::ResponseErrorProtocolParse;
    assert!(matches!(
        unsafe { execution_result(status, std::ptr::from_ref(&callback_error).cast()) },
        Ok(Err(NetnsExecutionError::ResponseError(
            crate::ResponseError::ProtocolParse(())
        )))
    ));

    let child = spawn_child("exit 2");
    let status = wait_for_child(child_pid(&child));
    assert!(matches!(
        unsafe { execution_result(status, std::ptr::null()) },
        Err(NetnsEnterError::SetNetnsFailed)
    ));
}

// The callback can exit with code 1 itself: the helper then wrote nothing and
// the shared mapping still holds zeroes.
#[test]
fn execution_rejects_unwritten_callback_error() {
    let child = spawn_child("exit 1");
    let status = wait_for_child(child_pid(&child));
    let shared = [0u8; NetnsInnerExecutionError::SIZE];
    let result = unsafe { execution_result(status, shared.as_ptr()) };
    assert!(
        matches!(&result, Err(NetnsEnterError::ReadingErrorFailed(error))
        if error.kind() == io::ErrorKind::InvalidData),
        "got {result:?}"
    );
}

#[test]
fn execution_rejects_out_of_range_discriminant() {
    let child = spawn_child("exit 1");
    let status = wait_for_child(child_pid(&child));
    let mut shared = [0u8; NetnsInnerExecutionError::SIZE];
    shared[..4].copy_from_slice(&(INNER_EXECUTION_ERROR_LAST_TAG + 1).to_ne_bytes());
    let result = unsafe { execution_result(status, shared.as_ptr()) };
    assert!(
        matches!(&result, Err(NetnsEnterError::ReadingErrorFailed(error))
        if error.kind() == io::ErrorKind::InvalidData),
        "got {result:?}"
    );
}

#[test]
fn execution_reads_error_written_by_helper() {
    let child = spawn_child("exit 1");
    let status = wait_for_child(child_pid(&child));
    let mut shared = vec![0u8; NetnsInnerExecutionError::SIZE];
    let inner_error: NetnsInnerExecutionError = NetnsExecutionError::<()>::ResponseError(
        crate::ResponseError::Io(io::Error::new(io::ErrorKind::TimedOut, "no reply")),
    )
    .into();
    unsafe {
        shared
            .as_mut_ptr()
            .cast::<NetnsInnerExecutionError>()
            .write_unaligned(inner_error)
    };
    let result = unsafe { execution_result(status, shared.as_ptr()) };
    assert!(
        matches!(&result, Ok(Err(NetnsExecutionError::ResponseError(crate::ResponseError::Io(error))))
        if error.kind() == io::ErrorKind::TimedOut && error.to_string() == "no reply"),
        "got {result:?}"
    );
}

#[cfg(feature = "tokio-netns")]
#[test]
fn async_wait_rechecks_child_after_ready_notification() {
    use std::{
        future::{Future, poll_fn},
        pin::Pin,
    };

    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("build Tokio runtime");
    let (notify, mut notification) = tokio::sync::oneshot::channel();
    let mut notify = Some(notify);
    let status = runtime.block_on(poll_fn(|cx| {
        let first_poll = poll_child_status(
            || {
                if let Some(notify) = notify.take() {
                    // WNOHANG found a running child. It exits before the signal is polled.
                    notify.send(()).expect("deliver the only notification");
                    Ok(None)
                } else {
                    Ok(Some(42))
                }
            },
            || Pin::new(&mut notification).poll(cx).map(Result::ok),
        );
        // Observe Pending as a failure immediately, since there is no second notification.
        Poll::Ready(first_poll)
    }));
    assert!(matches!(status, Poll::Ready(Ok(42))), "got {status:?}");
}

#[cfg(feature = "tokio-netns")]
fn async_execution_error(script: &str) -> NetnsEnterError {
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
        time::{Duration, Instant},
    };

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .expect("build Tokio runtime");
    let _guard = runtime.enter();
    let mut child = spawn_child(&format!("read -r line; {script}"));
    let mut wait = std::pin::pin!(WaitPidFuture::new(child_pid(&child)));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(wait.as_mut().poll(&mut cx).is_pending());
    drop(child.0.stdin.take());

    // Drive the wait status checks independently of SIGCHLD delivery.
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Poll::Ready(status) = wait.as_mut().poll(&mut cx) {
            break status;
        }
        assert!(Instant::now() < deadline, "helper failed to exit");
        std::thread::sleep(Duration::from_millis(1));
    };
    unsafe { execution_result(status, std::ptr::null()) }.unwrap_err()
}

#[cfg(feature = "tokio-netns")]
#[test]
fn async_execution_rejects_signaled_child() {
    let error = async_execution_error("kill -KILL $$");
    assert!(matches!(error, NetnsEnterError::ReadingErrorFailed(error)
        if error.to_string().contains("signal: 9")));
}

#[cfg(feature = "tokio-netns")]
#[test]
fn async_execution_rejects_unexpected_exit_code() {
    let error = async_execution_error("exit 42");
    assert!(matches!(error, NetnsEnterError::ReadingErrorFailed(error)
        if error.to_string().contains("code 42")));
}

unsafe extern "C" {
    fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
    fn _exit(status: c_int) -> !;
}

const F_GETFD: c_int = 1;

fn is_open(fd: RawFd) -> bool {
    (unsafe { fcntl(fd, F_GETFD) }) >= 0
}

/// Forks, closes the inherited descriptors in the child with `close_between`
/// and returns the child's exit code: 0 when only stdio and the kept
/// descriptor survived.
fn closing_in_child(close_between: unsafe fn(u32, u32)) -> i32 {
    let closed = std::fs::File::open("/dev/null").expect("open /dev/null");
    let kept = std::fs::File::open("/dev/null").expect("open /dev/null");
    let after = std::fs::File::open("/dev/null").expect("open /dev/null");
    let (closed, kept, after) = (closed.as_raw_fd(), kept.as_raw_fd(), after.as_raw_fd());
    match unsafe { fork() } {
        -1 => panic!("fork: {}", io::Error::last_os_error()),
        0 => unsafe {
            close_inherited_descriptors(&[kept], close_between);
            let code = if !(0..3).all(is_open) {
                10
            } else if is_open(closed) || is_open(after) {
                11
            } else if !is_open(kept) {
                12
            } else {
                0
            };
            _exit(code)
        },
        pid => wait_for_child(pid).expect("wait for the child"),
    }
}

#[test]
fn closing_keeps_stdio_and_the_kept_descriptors_only() {
    assert_eq!(closing_in_child(close_range_or_each), 0);
}

#[test]
fn closing_one_by_one_keeps_stdio_and_the_kept_descriptors_only() {
    assert_eq!(closing_in_child(close_each), 0);
}

fn only_the_kept_descriptor_is_open(
    (closed, kept): (RawFd, RawFd),
) -> Result<(), NetnsExecutionError<()>> {
    if is_open(closed) || !is_open(kept) {
        // An exit code no helper uses, reported as `ReadingErrorFailed`.
        unsafe { _exit(42) }
    }
    Ok(())
}

/// Runs inside the `nlrs-descriptors` namespace. Needs a disposable user and
/// mount namespace, for instance:
///
/// ```sh
/// unshare -rnm --propagation private sh -c 'mount -t tmpfs none /run &&
///   mkdir /run/netns && ip netns add nlrs-descriptors &&
///   cargo test --all-features execution_closes_inherited_descriptors -- --ignored'
/// ```
#[test]
#[ignore = "needs the nlrs-descriptors network namespace"]
fn execution_closes_inherited_descriptors() {
    let closed = std::fs::File::open("/dev/null").expect("open /dev/null");
    let kept = std::fs::File::open("/dev/null").expect("open /dev/null");
    let input = (closed.as_raw_fd(), kept.as_raw_fd());
    let result = execute_into_netns_closing_descriptors(
        "nlrs-descriptors",
        only_the_kept_descriptor_is_open,
        input,
        &[kept.as_fd()],
    );
    assert!(matches!(result, Ok(Ok(()))), "got {result:?}");
    #[cfg(feature = "tokio-netns")]
    {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .expect("build Tokio runtime");
        let result = runtime.block_on(async_execute_into_netns_closing_descriptors(
            "nlrs-descriptors",
            only_the_kept_descriptor_is_open,
            input,
            &[kept.as_fd()],
        ));
        assert!(matches!(result, Ok(Ok(()))), "got {result:?}");
    }
    // The plain helpers keep inheriting every descriptor.
    let result = execute_into_netns("nlrs-descriptors", only_the_kept_descriptor_is_open, input);
    assert!(
        matches!(result, Err(NetnsEnterError::ReadingErrorFailed(_))),
        "got {result:?}"
    );
}

fn exit_without_reporting(_: ()) -> Result<(), NetnsExecutionError<()>> {
    unsafe { _exit(1) }
}

/// Runs inside the `nlrs-exit` namespace. Needs a disposable user and mount
/// namespace, for instance:
///
/// ```sh
/// unshare -rnm --propagation private sh -c 'mount -t tmpfs none /run &&
///   mkdir /run/netns && ip netns add nlrs-exit &&
///   cargo test --all-features execution_rejects_callback_exiting_with_one -- --ignored'
/// ```
#[test]
#[ignore = "needs the nlrs-exit network namespace"]
fn execution_rejects_callback_exiting_with_one() {
    let result = execute_into_netns("nlrs-exit", exit_without_reporting, ());
    assert!(
        matches!(&result, Err(NetnsEnterError::ReadingErrorFailed(error))
        if error.kind() == io::ErrorKind::InvalidData),
        "got {result:?}"
    );
    #[cfg(feature = "tokio-netns")]
    {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .expect("build Tokio runtime");
        let result = runtime.block_on(async_execute_into_netns(
            "nlrs-exit",
            exit_without_reporting,
            (),
        ));
        assert!(
            matches!(&result, Err(NetnsEnterError::ReadingErrorFailed(error))
            if error.kind() == io::ErrorKind::InvalidData),
            "got {result:?}"
        );
    }
}

#[test]
fn dump_interrupted_survives_the_helper_error_round_trip() {
    let inner = NetnsInnerExecutionError::from(NetnsExecutionError::<()>::ResponseError(
        crate::ResponseError::HeaderParse(
            crate::netlink::msg::NlMsgHeaderParseError::DumpInterrupted,
        ),
    ));
    assert!(matches!(
        NetnsExecutionError::<()>::from(inner),
        NetnsExecutionError::ResponseError(crate::ResponseError::HeaderParse(
            crate::netlink::msg::NlMsgHeaderParseError::DumpInterrupted
        ))
    ));
}

#[test]
fn execution_reads_dump_interrupted_written_by_helper() {
    let child = spawn_child("exit 1");
    let status = wait_for_child(child_pid(&child));
    let mut shared = vec![0u8; NetnsInnerExecutionError::SIZE];
    let inner_error: NetnsInnerExecutionError =
        NetnsExecutionError::<()>::ResponseError(crate::ResponseError::HeaderParse(
            crate::netlink::msg::NlMsgHeaderParseError::DumpInterrupted,
        ))
        .into();
    unsafe {
        shared
            .as_mut_ptr()
            .cast::<NetnsInnerExecutionError>()
            .write_unaligned(inner_error)
    };
    let result = unsafe { execution_result(status, shared.as_ptr()) };
    assert!(
        matches!(
            &result,
            Ok(Err(NetnsExecutionError::ResponseError(
                crate::ResponseError::HeaderParse(
                    crate::netlink::msg::NlMsgHeaderParseError::DumpInterrupted
                )
            )))
        ),
        "got {result:?}"
    );
}

fn netlink_error(ext_ack: crate::netlink::msg::NlExtAck) -> NetnsExecutionError<()> {
    NetnsExecutionError::ResponseError(crate::ResponseError::HeaderParse(
        crate::netlink::msg::NlMsgHeaderParseError::Netlink(95, ext_ack),
    ))
}

fn transported_ext_ack(error: NetnsExecutionError<()>) -> crate::netlink::msg::NlExtAck {
    let inner: NetnsInnerExecutionError = error.into();
    match NetnsExecutionError::<()>::from(inner) {
        NetnsExecutionError::ResponseError(crate::ResponseError::HeaderParse(
            crate::netlink::msg::NlMsgHeaderParseError::Netlink(95, ext_ack),
        )) => ext_ack,
        other => panic!("expected the netlink error back, got {other:?}"),
    }
}

#[test]
fn netlink_error_carries_its_extended_ack_across_the_transport() {
    let ext_ack = crate::netlink::msg::NlExtAck {
        message: Some("Unknown device type".to_string()),
        offset: Some(36),
    };
    assert_eq!(transported_ext_ack(netlink_error(ext_ack.clone())), ext_ack);
}

#[test]
fn netlink_error_keeps_absent_and_empty_fields_apart() {
    let none = crate::netlink::msg::NlExtAck::default();
    assert_eq!(transported_ext_ack(netlink_error(none.clone())), none);

    let empty = crate::netlink::msg::NlExtAck {
        message: Some(String::new()),
        offset: Some(0),
    };
    assert_eq!(transported_ext_ack(netlink_error(empty.clone())), empty);
}

#[test]
fn netlink_error_message_is_cut_on_a_character_boundary() {
    // "a" then two-byte characters: every character starts at an odd byte, so
    // the even buffer size falls in the middle of one, which is left out
    let message = "é".repeat(NetnsInnerNetlinkError::MESSAGE_BUFFER_SIZE / 2 + 1);
    let mut message = format!("a{message}");
    let ext_ack = crate::netlink::msg::NlExtAck {
        message: Some(message.clone()),
        offset: None,
    };
    let received = transported_ext_ack(netlink_error(ext_ack))
        .message
        .expect("the message is transported");
    message.truncate(NetnsInnerNetlinkError::MESSAGE_BUFFER_SIZE - 1);
    assert_eq!(received, message);
}

#[test]
fn netlink_error_is_read_back_from_the_shared_bytes() {
    let ext_ack = crate::netlink::msg::NlExtAck {
        message: Some("Unknown device type".to_string()),
        offset: Some(36),
    };
    let inner: NetnsInnerExecutionError = netlink_error(ext_ack.clone()).into();
    let mut shared = vec![0u8; NetnsInnerExecutionError::SIZE];
    // as the helper does: the padding of the enum is never read as bytes
    unsafe {
        shared
            .as_mut_ptr()
            .cast::<NetnsInnerExecutionError>()
            .write_unaligned(inner)
    };

    let child = spawn_child("exit 1");
    let status = wait_for_child(child_pid(&child));
    match unsafe { execution_result(status, shared.as_ptr()) } {
        Ok(Err(NetnsExecutionError::ResponseError(crate::ResponseError::HeaderParse(
            crate::netlink::msg::NlMsgHeaderParseError::Netlink(95, received),
        )))) => assert_eq!(received, ext_ack),
        other => panic!("expected the netlink error back, got {other:?}"),
    }
}

/// the message read back through `execution_result` from an error whose
/// `message_len`, written by another process, is past the buffer
fn message_read_with_length_past_the_buffer(message: &[u8], message_len: u32) -> String {
    let mut error = NetnsInnerNetlinkError::new(95);
    error.present = NetnsInnerNetlinkError::HAS_MESSAGE;
    error.message[..message.len()].copy_from_slice(message);
    error.message_len = message_len;
    let mut shared = vec![0u8; NetnsInnerExecutionError::SIZE];
    unsafe {
        shared
            .as_mut_ptr()
            .cast::<NetnsInnerExecutionError>()
            .write_unaligned(NetnsInnerExecutionError::ResponseErrorHeaderParseNetlink(
                error,
            ))
    };

    let child = spawn_child("exit 1");
    let status = wait_for_child(child_pid(&child));
    match unsafe { execution_result(status, shared.as_ptr()) } {
        Ok(Err(NetnsExecutionError::ResponseError(crate::ResponseError::HeaderParse(
            crate::netlink::msg::NlMsgHeaderParseError::Netlink(95, received),
        )))) => {
            assert_eq!(received.offset, None);
            received.message.expect("the message is flagged present")
        }
        other => panic!("expected the netlink error back, got {other:?}"),
    }
}

#[test]
fn netlink_error_message_length_past_the_buffer_falls_back_to_the_written_bytes() {
    let past = NetnsInnerNetlinkError::MESSAGE_BUFFER_SIZE as u32 + 1;
    for message_len in [past, u32::MAX] {
        // the bytes before the zeroes left by the writer, not the zeroes
        assert_eq!(
            message_read_with_length_past_the_buffer(b"Unknown device type", message_len),
            "Unknown device type"
        );
        // a full buffer has no zero: all of it
        let full = [b'x'; NetnsInnerNetlinkError::MESSAGE_BUFFER_SIZE];
        assert_eq!(
            message_read_with_length_past_the_buffer(&full, message_len),
            "x".repeat(NetnsInnerNetlinkError::MESSAGE_BUFFER_SIZE)
        );
    }
}

fn add_unknown_link_kind(_: ()) -> Result<(), NetnsExecutionError<()>> {
    use crate::socket::{NetlinkSocket, RequestBuilder};

    let mut socket =
        NetlinkSocket::new_vectored(crate::netlink::socket::NlSocketType::NETLINK_ROUTE)?;
    let builder: crate::rtnetlink::link::AddLinkMsgBuilder<_> =
        socket.message_builder(("nlrs-extack0".to_string(), "nlrs-no-such-kind".to_string()));
    builder.call().map_err(crate::ResponseError::into_unit)?;
    Ok(())
}

fn assert_unknown_device_type(
    result: Result<Result<(), NetnsExecutionError<()>>, NetnsEnterError>,
) {
    const EOPNOTSUPP: i32 = 95;
    match result {
        Ok(Err(NetnsExecutionError::ResponseError(crate::ResponseError::HeaderParse(
            crate::netlink::msg::NlMsgHeaderParseError::Netlink(EOPNOTSUPP, ext_ack),
        )))) => assert_eq!(ext_ack.message.as_deref(), Some("Unknown device type")),
        other => panic!("expected a netlink error, got {other:?}"),
    }
}

/// Runs inside the `nlrs-extack` namespace. Needs a disposable user and mount
/// namespace, for instance:
///
/// ```sh
/// unshare -rnm --propagation private sh -c 'mount -t tmpfs none /run &&
///   mkdir /run/netns && ip netns add nlrs-extack &&
///   cargo test --all-features execution_reports_the_extended_ack -- --ignored'
/// ```
#[test]
#[ignore = "needs the nlrs-extack network namespace"]
fn execution_reports_the_extended_ack() {
    assert_unknown_device_type(execute_into_netns("nlrs-extack", add_unknown_link_kind, ()));
    #[cfg(feature = "tokio-netns")]
    {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .expect("build Tokio runtime");
        assert_unknown_device_type(runtime.block_on(async_execute_into_netns(
            "nlrs-extack",
            add_unknown_link_kind,
            (),
        )));
    }
}
