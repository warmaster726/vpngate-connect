#[cfg(any(windows, test))]
use std::path::PathBuf;

#[cfg(windows)]
const PROGRESS_TICKS: u32 = 1000;
#[cfg(any(windows, test))]
const PROGRESS_BEFORE_FINISH: u32 = 950;

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActionKind {
    Install,
    Uninstall,
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StageUpdate {
    message: &'static str,
    ticks: u32,
}

#[cfg(any(windows, test))]
fn classify_output(action: ActionKind, line: &str) -> Option<StageUpdate> {
    let line = line
        .strip_prefix("[stdout] ")
        .or_else(|| line.strip_prefix("[stderr] "))
        .unwrap_or(line)
        .to_ascii_lowercase();
    let update = match action {
        ActionKind::Install if line.contains("downloading source archive") => StageUpdate {
            message: "Downloading VPN Gate source...",
            ticks: 100,
        },
        ActionKind::Install if line.contains("downloaded") && line.contains("bytes over https") => {
            StageUpdate {
                message: "Source downloaded. Preparing files...",
                ticks: 180,
            }
        }
        ActionKind::Install if line.contains("extracting source archive") => StageUpdate {
            message: "Extracting and checking source files...",
            ticks: 220,
        },
        ActionKind::Install if line.contains("source checkout validated") => StageUpdate {
            message: "Source verified. Preparing build tools...",
            ticks: 270,
        },
        ActionKind::Install if line.contains("preparing an isolated temporary compiler") => {
            StageUpdate {
                message: "Preparing a temporary Rust toolchain...",
                ticks: 330,
            }
        }
        ActionKind::Install
            if line.contains("installing stable rust")
                || line.contains("downloading temporary rust bootstrap")
                || line.contains("running rustup bootstrap")
                || line.contains("downloading temporary mingw archive") =>
        {
            StageUpdate {
                message: "Installing temporary build tools...",
                ticks: 420,
            }
        }
        ActionKind::Install if line.contains("temporary compiler ready") => StageUpdate {
            message: "Build tools ready. Building the VPN Gate client...",
            ticks: 520,
        },
        ActionKind::Install if line.contains("building the rust cli") => StageUpdate {
            message: "Building the VPN Gate command-line client...",
            ticks: 600,
        },
        ActionKind::Install if line.contains("building the rust gui") => StageUpdate {
            message: "Building the VPN Gate graphical client...",
            ticks: 770,
        },
        ActionKind::Install
            if line.contains("built client binaries")
                || line.starts_with("[plan] install ")
                || line.starts_with("[ok] installed ") =>
        {
            StageUpdate {
                message: "Installing VPN Gate client files...",
                ticks: 870,
            }
        }
        ActionKind::Install if line.contains("install transaction committed") => StageUpdate {
            message: "Finalizing VPN Gate client installation...",
            ticks: PROGRESS_BEFORE_FINISH,
        },
        ActionKind::Uninstall if line.contains("active vpn gate session") => StageUpdate {
            message: "Checking for active VPN Gate sessions...",
            ticks: 180,
        },
        ActionKind::Uninstall
            if line.starts_with("[plan] remove ") || line.starts_with("[ok] removed ") =>
        {
            StageUpdate {
                message: "Removing VPN Gate client files...",
                ticks: 700,
            }
        }
        ActionKind::Uninstall if line.contains("uninstall transaction committed") => StageUpdate {
            message: "Finalizing VPN Gate client removal...",
            ticks: PROGRESS_BEFORE_FINISH,
        },
        _ if line.starts_with("[error]") => StageUpdate {
            message: "The installer reported an error. See the log for details.",
            ticks: PROGRESS_BEFORE_FINISH,
        },
        _ => return None,
    };
    Some(update)
}

#[cfg(any(windows, test))]
fn parse_custom_action_data(value: &str) -> Option<(PathBuf, Vec<String>)> {
    let mut fields = value.split('|');
    let executable = fields.next()?;
    if executable.is_empty() {
        return None;
    }
    let arguments: Vec<String> = fields.map(str::to_owned).collect();
    if arguments.is_empty() || arguments.iter().any(String::is_empty) {
        return None;
    }
    Some((PathBuf::from(executable), arguments))
}

#[cfg(windows)]
mod windows_msi {
    use super::{
        ActionKind, PROGRESS_BEFORE_FINISH, PROGRESS_TICKS, classify_output,
        parse_custom_action_data,
    };
    use std::io::{BufRead, BufReader, Read};
    use std::os::windows::process::CommandExt;
    use std::process::{Command, ExitStatus, Stdio};
    use std::sync::mpsc::{self, RecvTimeoutError, Sender};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    type MsiHandle = u32;

    const ERROR_SUCCESS: u32 = 0;
    const ERROR_INSTALL_FAILURE: u32 = 1603;
    const ERROR_INSTALL_USEREXIT: u32 = 1602;
    const ERROR_MORE_DATA: u32 = 234;
    const IDCANCEL: i32 = 2;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    const INSTALLMESSAGE_INFO: u32 = 0x0400_0000;
    const INSTALLMESSAGE_ACTIONDATA: u32 = 0x0900_0000;
    const INSTALLMESSAGE_PROGRESS: u32 = 0x0A00_0000;

    #[link(name = "msi")]
    unsafe extern "system" {
        fn MsiCreateRecord(field_count: u32) -> MsiHandle;
        fn MsiCloseHandle(handle: MsiHandle) -> u32;
        fn MsiRecordSetStringW(record: MsiHandle, field: u32, value: *const u16) -> u32;
        fn MsiRecordSetInteger(record: MsiHandle, field: u32, value: i32) -> u32;
        fn MsiProcessMessage(install: MsiHandle, message_type: u32, record: MsiHandle) -> i32;
        fn MsiGetPropertyW(
            install: MsiHandle,
            name: *const u16,
            value: *mut u16,
            value_length: *mut u32,
        ) -> u32;
    }

    struct Record(MsiHandle);

    impl Record {
        fn new(field_count: u32) -> Option<Self> {
            let handle = unsafe { MsiCreateRecord(field_count) };
            (handle != 0).then_some(Self(handle))
        }

        fn set_string(&self, field: u32, value: &str) -> bool {
            let value: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
            unsafe { MsiRecordSetStringW(self.0, field, value.as_ptr()) == ERROR_SUCCESS }
        }

        fn set_integer(&self, field: u32, value: i32) -> bool {
            unsafe { MsiRecordSetInteger(self.0, field, value) == ERROR_SUCCESS }
        }
    }

    impl Drop for Record {
        fn drop(&mut self) {
            unsafe {
                MsiCloseHandle(self.0);
            }
        }
    }

    fn read_property(install: MsiHandle, property: &str) -> Option<String> {
        let name: Vec<u16> = property.encode_utf16().chain(std::iter::once(0)).collect();
        // MSI requires a non-null, empty string buffer for the size query.
        let mut length = 0_u32;
        let mut empty_buffer = 0_u16;
        let result =
            unsafe { MsiGetPropertyW(install, name.as_ptr(), &mut empty_buffer, &mut length) };
        if result != ERROR_MORE_DATA && result != ERROR_SUCCESS {
            return None;
        }
        let mut buffer = vec![0_u16; length as usize + 1];
        let mut capacity = buffer.len() as u32;
        let result =
            unsafe { MsiGetPropertyW(install, name.as_ptr(), buffer.as_mut_ptr(), &mut capacity) };
        if result != ERROR_SUCCESS {
            return None;
        }
        buffer.truncate(capacity as usize);
        Some(String::from_utf16_lossy(&buffer))
    }

    fn log_message(install: MsiHandle, message: &str) {
        let Some(record) = Record::new(1) else {
            return;
        };
        let message = sanitize(message);
        if !record.set_string(0, "[1]") || !record.set_string(1, &message) {
            return;
        }
        unsafe {
            MsiProcessMessage(install, INSTALLMESSAGE_INFO, record.0);
        }
    }

    fn show_stage(install: MsiHandle, message: &str) -> bool {
        let Some(record) = Record::new(1) else {
            return false;
        };
        if !record.set_string(1, message) {
            return false;
        }
        unsafe { MsiProcessMessage(install, INSTALLMESSAGE_ACTIONDATA, record.0) == IDCANCEL }
    }

    fn send_progress(install: MsiHandle, ticks: u32) -> bool {
        if ticks == 0 {
            return false;
        }
        let Some(record) = Record::new(2) else {
            return false;
        };
        if !record.set_integer(1, 2) || !record.set_integer(2, ticks as i32) {
            return false;
        }
        unsafe { MsiProcessMessage(install, INSTALLMESSAGE_PROGRESS, record.0) == IDCANCEL }
    }

    fn reserve_progress(install: MsiHandle) -> u32 {
        let Some(record) = Record::new(2) else {
            log_message(install, "[MSI] Could not allocate a progress record.");
            return ERROR_INSTALL_FAILURE;
        };
        if !record.set_integer(1, 3) || !record.set_integer(2, PROGRESS_TICKS as i32) {
            log_message(install, "[MSI] Could not initialize the progress record.");
            return ERROR_INSTALL_FAILURE;
        }
        let result = unsafe { MsiProcessMessage(install, INSTALLMESSAGE_PROGRESS, record.0) };
        if result == IDCANCEL {
            ERROR_INSTALL_USEREXIT
        } else {
            ERROR_SUCCESS
        }
    }

    fn initialize_action_progress(install: MsiHandle) -> u32 {
        // ActionInfo with field 3 set to zero enables our explicit ProgressReport updates.
        let Some(record) = Record::new(3) else {
            log_message(
                install,
                "[MSI] Could not allocate an action progress record.",
            );
            return ERROR_INSTALL_FAILURE;
        };
        if !record.set_integer(1, 1) || !record.set_integer(2, 0) || !record.set_integer(3, 0) {
            log_message(
                install,
                "[MSI] Could not initialize action progress reporting.",
            );
            return ERROR_INSTALL_FAILURE;
        }
        let result = unsafe { MsiProcessMessage(install, INSTALLMESSAGE_PROGRESS, record.0) };
        if result == IDCANCEL {
            ERROR_INSTALL_USEREXIT
        } else {
            ERROR_SUCCESS
        }
    }

    fn sanitize(text: &str) -> String {
        const MAX_MESSAGE_BYTES: usize = 8192;
        let mut sanitized: String = text
            .chars()
            .map(|character| {
                if character == '\0' || (character.is_control() && character != '\t') {
                    ' '
                } else {
                    character
                }
            })
            .collect();
        if sanitized.len() > MAX_MESSAGE_BYTES {
            let mut boundary = MAX_MESSAGE_BYTES;
            while !sanitized.is_char_boundary(boundary) {
                boundary -= 1;
            }
            sanitized.truncate(boundary);
            sanitized.push_str(" [line truncated]");
        }
        sanitized
    }

    fn read_pipe<R: Read + Send + 'static>(
        reader: R,
        stream: &'static str,
        sender: Sender<String>,
    ) {
        let mut reader = BufReader::new(reader);
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    while line.ends_with('\n') || line.ends_with('\r') {
                        line.pop();
                    }
                    let message = format!("[{stream}] {}", sanitize(&line));
                    if sender.send(message).is_err() {
                        break;
                    }
                }
                Err(error) => {
                    let _ = sender.send(format!("[{stream}] output read failed: {error}"));
                    break;
                }
            }
        }
    }

    fn spawn_reader<R: Read + Send + 'static>(
        reader: R,
        stream: &'static str,
        sender: Sender<String>,
    ) -> std::io::Result<JoinHandle<()>> {
        thread::Builder::new()
            .name(format!("vpngate-msi-{stream}"))
            .spawn(move || read_pipe(reader, stream, sender))
    }

    struct Progress {
        current: u32,
        last_pulse: Instant,
    }

    impl Progress {
        fn new() -> Self {
            Self {
                current: 0,
                last_pulse: Instant::now(),
            }
        }

        fn advance_to(&mut self, install: MsiHandle, target: u32) -> bool {
            let target = target.min(PROGRESS_BEFORE_FINISH);
            let increment = target.saturating_sub(self.current);
            if increment == 0 {
                return false;
            }
            self.current = target;
            self.last_pulse = Instant::now();
            send_progress(install, increment)
        }

        fn pulse(&mut self, install: MsiHandle) -> bool {
            if self.current >= PROGRESS_BEFORE_FINISH
                || self.last_pulse.elapsed() < Duration::from_secs(2)
            {
                return false;
            }
            self.current += 1;
            self.last_pulse = Instant::now();
            send_progress(install, 1)
        }

        fn finish(&mut self, install: MsiHandle) -> bool {
            let increment = PROGRESS_TICKS.saturating_sub(self.current);
            self.current = PROGRESS_TICKS;
            send_progress(install, increment)
        }
    }

    fn failure_stage(action: ActionKind) -> &'static str {
        match action {
            ActionKind::Install => "Installation failed. See the MSI log for details.",
            ActionKind::Uninstall => "Removal failed. See the MSI log for details.",
        }
    }

    fn run_action(install: MsiHandle, action: ActionKind) -> u32 {
        match run_action_inner(install, action) {
            Ok(result) => result,
            Err(error) => {
                log_message(install, &format!("[MSI] {error}"));
                show_stage(install, failure_stage(action));
                ERROR_INSTALL_FAILURE
            }
        }
    }

    fn run_action_inner(install: MsiHandle, action: ActionKind) -> Result<u32, String> {
        match initialize_action_progress(install) {
            ERROR_SUCCESS => {}
            result => return Ok(result),
        }

        let data = read_property(install, "CustomActionData")
            .ok_or_else(|| "could not read the deferred action data".to_string())?;
        let (executable, arguments) = parse_custom_action_data(&data)
            .ok_or_else(|| "deferred action data is malformed".to_string())?;
        let expected_verb = match action {
            ActionKind::Install => "install",
            ActionKind::Uninstall => "uninstall",
        };
        if arguments.first().map(String::as_str) != Some(expected_verb) {
            return Err(format!(
                "expected the {expected_verb} action in deferred action data"
            ));
        }
        log_message(
            install,
            &format!(
                "[MSI] Running installer CLI action: {}",
                arguments.join(" ")
            ),
        );

        let mut child = Command::new(&executable)
            .args(&arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|error| format!("could not start {}: {error}", executable.display()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "installer CLI stdout pipe was unavailable".to_string())?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| "installer CLI stderr pipe was unavailable".to_string())?;

        let (sender, receiver) = mpsc::channel();
        let stdout_reader = match spawn_reader(stdout, "stdout", sender.clone()) {
            Ok(reader) => reader,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("could not read installer CLI output: {error}"));
            }
        };
        let stderr_reader = match spawn_reader(stderr, "stderr", sender.clone()) {
            Ok(reader) => reader,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                return Err(format!("could not read installer CLI errors: {error}"));
            }
        };
        drop(sender);

        let mut progress = Progress::new();
        let initial_message = match action {
            ActionKind::Install => "Starting VPN Gate client installation...",
            ActionKind::Uninstall => "Starting VPN Gate client removal...",
        };
        if show_stage(install, initial_message) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Ok(ERROR_INSTALL_USEREXIT);
        }
        if progress.advance_to(install, 40) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Ok(ERROR_INSTALL_USEREXIT);
        }

        let mut child_status: Option<ExitStatus> = None;
        loop {
            match receiver.recv_timeout(Duration::from_millis(500)) {
                Ok(line) => {
                    log_message(install, &format!("[CLI] {line}"));
                    if let Some(update) = classify_output(action, &line) {
                        if show_stage(install, update.message)
                            || progress.advance_to(install, update.ticks)
                        {
                            let _ = child.kill();
                            let _ = child.wait();
                            let _ = stdout_reader.join();
                            let _ = stderr_reader.join();
                            return Ok(ERROR_INSTALL_USEREXIT);
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    if progress.pulse(install) {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = stdout_reader.join();
                        let _ = stderr_reader.join();
                        return Ok(ERROR_INSTALL_USEREXIT);
                    }
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
            if child_status.is_none() {
                child_status = child
                    .try_wait()
                    .map_err(|error| format!("could not monitor installer CLI: {error}"))?;
            }
        }
        let status = match child_status {
            Some(status) => status,
            None => child
                .wait()
                .map_err(|error| format!("could not wait for installer CLI: {error}"))?,
        };
        let _ = stdout_reader.join();
        let _ = stderr_reader.join();
        if !status.success() {
            let exit_code = status.code().unwrap_or(1);
            let message = format!("Installer CLI failed with exit code {exit_code}.");
            log_message(install, &format!("[MSI] {message}"));
            show_stage(install, failure_stage(action));
            return Ok(ERROR_INSTALL_FAILURE);
        }

        let final_message = match action {
            ActionKind::Install => "VPN Gate client installation complete.",
            ActionKind::Uninstall => "VPN Gate client removal complete.",
        };
        let stage_cancelled = show_stage(install, final_message);
        let progress_cancelled = progress.finish(install);
        if stage_cancelled || progress_cancelled {
            log_message(
                install,
                "[MSI] The client action completed; finishing the MSI transaction safely.",
            );
        }
        Ok(ERROR_SUCCESS)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn ReserveClientProgress(install: MsiHandle) -> u32 {
        reserve_progress(install)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn InstallClient(install: MsiHandle) -> u32 {
        run_action(install, ActionKind::Install)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn UninstallClient(install: MsiHandle) -> u32 {
        run_action(install, ActionKind::Uninstall)
    }
}

#[cfg(test)]
mod tests {
    use super::{ActionKind, classify_output, parse_custom_action_data};

    #[test]
    fn install_output_maps_to_concise_msi_stages() {
        let cases = [
            (
                "[*] Downloading source archive: https://example.invalid/repo",
                "Downloading VPN Gate source...",
                100,
            ),
            (
                "[ok] Downloaded 391921 bytes over HTTPS.",
                "Source downloaded. Preparing files...",
                180,
            ),
            (
                "[*] Extracting source archive into C:\\Temp\\vpngate",
                "Extracting and checking source files...",
                220,
            ),
            (
                "[ok] Source checkout validated: C:\\Temp\\vpngate",
                "Source verified. Preparing build tools...",
                270,
            ),
            (
                "[*] Preparing an isolated temporary compiler; it will be removed after the client build.",
                "Preparing a temporary Rust toolchain...",
                330,
            ),
            (
                "[*] Downloading temporary Rust bootstrap from https://example.invalid/rustup-init.exe",
                "Installing temporary build tools...",
                420,
            ),
            (
                "[*] Installing stable Rust into C:\\Temp\\rust",
                "Installing temporary build tools...",
                420,
            ),
            (
                "[ok] Temporary compiler ready for x86_64-pc-windows-msvc.",
                "Build tools ready. Building the VPN Gate client...",
                520,
            ),
            (
                "[*] Building the Rust CLI for x86_64-pc-windows-msvc.",
                "Building the VPN Gate command-line client...",
                600,
            ),
            (
                "[*] Building the Rust GUI for x86_64-pc-windows-msvc.",
                "Building the VPN Gate graphical client...",
                770,
            ),
            (
                "[ok] Built client binaries in the temporary workspace: C:\\Temp\\build",
                "Installing VPN Gate client files...",
                870,
            ),
            (
                "[stdout] [plan] Install bin/vpngate.exe",
                "Installing VPN Gate client files...",
                870,
            ),
            (
                "[stderr] [ok] Install transaction committed.",
                "Finalizing VPN Gate client installation...",
                950,
            ),
        ];

        for (line, message, ticks) in cases {
            assert_eq!(
                classify_output(ActionKind::Install, line),
                Some(super::StageUpdate { message, ticks }),
                "CLI output should map to the expected MSI stage: {line}"
            );
        }
        assert_eq!(
            classify_output(ActionKind::Install, "warning: unused variable: `value`"),
            None
        );
    }

    #[test]
    fn uninstall_output_maps_to_removal_status() {
        assert_eq!(
            classify_output(
                ActionKind::Uninstall,
                "[stderr] [plan] Remove bin/vpngate.exe"
            ),
            Some(super::StageUpdate {
                message: "Removing VPN Gate client files...",
                ticks: 700,
            })
        );
        assert_eq!(
            classify_output(ActionKind::Install, "[stderr] [error] build failed"),
            Some(super::StageUpdate {
                message: "The installer reported an error. See the log for details.",
                ticks: 950,
            })
        );
    }

    #[test]
    fn custom_action_data_preserves_spaces_in_executable_path() {
        let (executable, arguments) = parse_custom_action_data(
            r"C:\Users\Example User\AppData\Local\VPN Gate Connect\Installer\vpngate-installer.exe|install|--user-only|--yes",
        )
        .unwrap();
        assert_eq!(
            executable.to_string_lossy(),
            r"C:\Users\Example User\AppData\Local\VPN Gate Connect\Installer\vpngate-installer.exe"
        );
        assert_eq!(arguments, ["install", "--user-only", "--yes"]);
    }
}
