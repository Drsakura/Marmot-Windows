use crate::Result;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, Cryptography::*, SECURITY_ATTRIBUTES},
    Storage::FileSystem::*,
    System::{JobObjects::*, Pipes::*, Threading::*},
    UI::Shell::*,
};

pub(crate) fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.as_ref().encode_wide().chain([0]).collect()
}
fn last() -> String {
    std::io::Error::last_os_error().to_string()
}
// Query the calling process, not the user's membership of Administrators.
// The GUI and the TUN helper normally have different access tokens.
pub fn elevated() -> Option<bool> {
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    unsafe {
        let mut handle = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) == 0 {
            return None;
        }
        let token = File::from_raw_handle(handle);
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len = 0;
        let ok = GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of_val(&elevation) as u32,
            &mut len,
        );
        (ok != 0).then_some(elevation.TokenIsElevated != 0)
    }
}
pub fn crypt(bytes: &[u8], protect: bool) -> Result<Vec<u8>> {
    let src = CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr() as _,
    };
    unsafe {
        let mut dest = std::mem::zeroed::<CRYPT_INTEGER_BLOB>();
        let ok = if protect {
            CryptProtectData(
                &src,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut dest,
            )
        } else {
            CryptUnprotectData(
                &src,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut dest,
            )
        };
        if ok == 0 {
            return Err(format!(
                "无法使用当前 Windows 账户读取或保护节点库：{}",
                last()
            ));
        }
        let data = std::slice::from_raw_parts(dest.pbData, dest.cbData as usize).to_vec();
        LocalFree(dest.pbData.cast());
        Ok(data)
    }
}
pub fn save(path: &Path, data: &[u8]) -> Result<()> {
    let temp = path.with_extension("tmp");
    let encrypted = crypt(data, true)?;
    fs::write(&temp, encrypted).map_err(|e| e.to_string())?;
    if unsafe {
        MoveFileExW(
            wide(temp).as_ptr(),
            wide(path).as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(last());
    }
    Ok(())
}
pub fn private_dir() -> Result<PathBuf> {
    let path = PathBuf::from(std::env::var_os("ProgramData").ok_or("无法定位 ProgramData")?)
        .join(format!("Tuboshu-{}", std::process::id()));
    unsafe {
        let mut sd = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)").as_ptr(),
            1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return Err(last());
        }
        let attr = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as _,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let ok = CreateDirectoryW(wide(&path).as_ptr(), &attr);
        let err = last();
        LocalFree(sd);
        if ok == 0 {
            return Err(format!("无法创建核心私有目录：{err}"));
        }
    }
    Ok(path)
}
pub fn job() -> Result<File> {
    unsafe {
        let h = CreateJobObjectW(null(), null());
        if h.is_null() {
            return Err(last());
        }
        let file = File::from_raw_handle(h);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            h,
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of_val(&limits) as u32,
        ) == 0
        {
            return Err(last());
        }
        Ok(file)
    }
}
pub fn track(job: &File, child: &std::process::Child) -> Result<()> {
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) } == 0 {
        return Err(last());
    }
    Ok(())
}
fn pipe_name(pid: u32, proxy: bool) -> String {
    format!(r"\\.\pipe\Tuboshu-{pid}-v2-{proxy}")
}
pub fn launch(proxy: bool) -> Result<File> {
    let pid = std::process::id();
    let exe = wide(std::env::current_exe().map_err(|e| e.to_string())?);
    let params = wide(format!("--helper {pid}"));
    let verb = wide("runas");
    unsafe {
        let h = CreateNamedPipeW(
            wide(pipe_name(pid, proxy)).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_REJECT_REMOTE_CLIENTS | PIPE_NOWAIT,
            1,
            262144,
            262144,
            0,
            null(),
        );
        if h == INVALID_HANDLE_VALUE {
            return Err(last());
        }
        let file = File::from_raw_handle(h);
        if proxy {
            use std::os::windows::process::CommandExt;
            let mut child =
                std::process::Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
                    .arg("--proxy-helper")
                    .arg(pid.to_string())
                    .creation_flags(0x08000000)
                    .spawn()
                    .map_err(|e| format!("启动系统代理助手失败：{e}"))?;
            if let Err(e) = accept(&file, child.id()) {
                let _ = child.kill();
                return Err(e);
            }
            return Ok(file);
        }
        let mut info = SHELLEXECUTEINFOW::default();
        info.cbSize = std::mem::size_of_val(&info) as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = exe.as_ptr();
        info.lpParameters = params.as_ptr();
        if ShellExecuteExW(&mut info) == 0 || info.hProcess.is_null() {
            return Err(format!("未取得 TUN 权限：{}", last()));
        }
        let proc = File::from_raw_handle(info.hProcess);
        accept(&file, GetProcessId(proc.as_raw_handle()))?;
        Ok(file)
    }
}
fn accept(file: &File, pid: u32) -> Result<()> {
    let start = Instant::now();
    let h = file.as_raw_handle();
    unsafe {
        loop {
            // In nonblocking mode a successful connect may mean 'listening'.
            ConnectNamedPipe(h, null_mut());
            let mut client = 0;
            if GetNamedPipeClientProcessId(h, &mut client) != 0 && client != 0 {
                if client != pid {
                    return Err("助手身份验证失败".into());
                }
                break;
            }
            if start.elapsed() > Duration::from_secs(12) {
                return Err("管理员助手没有响应".into());
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        if SetNamedPipeHandleState(h, &PIPE_WAIT, null(), null()) == 0 {
            return Err(last());
        }
    }
    Ok(())
}
pub fn client(pid: u32, proxy: bool) -> Result<File> {
    let pipe = OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS)
        .open(pipe_name(pid, proxy))
        .map_err(|e| e.to_string())?;
    unsafe {
        let mut server = 0;
        if GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) == 0 || server != pid {
            return Err("客户端身份不匹配".into());
        }
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return Err(last());
        }
        let process = File::from_raw_handle(handle);
        let mut buf = vec![0; 32768];
        let mut n = buf.len() as u32;
        if QueryFullProcessImageNameW(process.as_raw_handle(), 0, buf.as_mut_ptr(), &mut n) == 0
            || String::from_utf16_lossy(&buf[..n as usize])
                != std::env::current_exe()
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
        {
            return Err("客户端程序不匹配".into());
        }
    }
    Ok(pipe)
}
pub fn send(pipe: &mut File, value: &impl serde::Serialize) -> Result<()> {
    let data = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    if data.len() > 524288 {
        return Err("控制消息过长".into());
    }
    pipe.write_all(&(data.len() as u32).to_le_bytes())
        .and_then(|_| pipe.write_all(&data))
        .map_err(|_| "助手连接已关闭".into())
}
pub fn recv<T: serde::de::DeserializeOwned>(pipe: &mut File) -> Result<T> {
    let mut len = [0u8; 4];
    pipe.read_exact(&mut len).map_err(|_| "助手连接已断开")?;
    let n = u32::from_le_bytes(len) as usize;
    if n > 524288 {
        return Err("控制消息过长".into());
    }
    let mut data = vec![0; n];
    pipe.read_exact(&mut data).map_err(|_| "助手响应不完整")?;
    serde_json::from_slice(&data).map_err(|_| "助手响应无效".into())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dpapi() {
        let data = b"sample profile";
        let enc = super::crypt(data, true).unwrap();
        assert_ne!(enc, data);
        assert_eq!(super::crypt(&enc, false).unwrap(), data);
    }
    #[test]
    fn pipe_roundtrip() {
        let pid = std::process::id();
        let h = unsafe {
            CreateNamedPipeW(
                wide(pipe_name(pid, false)).as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_REJECT_REMOTE_CLIENTS | PIPE_NOWAIT,
                1,
                262144,
                262144,
                0,
                null(),
            )
        };
        assert_ne!(h, INVALID_HANDLE_VALUE);
        let mut file = unsafe { File::from_raw_handle(h) };
        let client = std::thread::spawn(move || {
            let mut f = client(pid, false).unwrap();
            let data = recv::<String>(&mut f).unwrap();
            send(&mut f, &data).unwrap()
        });
        accept(&file, pid).unwrap();
        send(&mut file, &"test").unwrap();
        assert_eq!(recv::<String>(&mut file).unwrap(), "test");
        client.join().unwrap()
    }
}
