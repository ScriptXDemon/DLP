//! The program and the person behind a local connection.
use std::net::SocketAddr;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Who {
    /// `DOMAIN\user`, or empty when the system does not say.
    pub user: String,
    /// `chrome.exe`
    pub process: String,
    /// Its full path.
    pub path: String,
}

impl Who {
    /// Whether the program is listed, by file name or by full path.
    pub fn is_in(&self, programs: &[String]) -> bool {
        programs.iter().map(|program| program.trim()).any(|program| program.eq_ignore_ascii_case(&self.process) || program.eq_ignore_ascii_case(&self.path))
    }

    /// The names a policy may use for this person.
    pub fn names(&self) -> Vec<String> {
        let short = self.user.rsplit('\\').next().unwrap_or_default().to_owned();
        let mut names = vec![self.user.clone(), short];
        names.dedup();
        names.retain(|name| !name.is_empty());
        names
    }
}

#[cfg(windows)]
pub mod system {
    use super::Who;
    use std::{ffi::c_void, net::SocketAddr};
    use windows::{
        Win32::{
            Foundation::{CloseHandle, HANDLE},
            NetworkManagement::IpHelper::{GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS},
            Security::{GetTokenInformation, LookupAccountSidW, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER, TokenUser},
            System::Threading::{OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW},
        },
        core::PWSTR,
    };

    const IPV4: u32 = 2;

    fn owner_of(client: SocketAddr) -> Option<u32> {
        let mut size = 0u32;
        // SAFETY: the first call only asks for the size; the second gets a buffer of that size.
        unsafe { GetExtendedTcpTable(None, &mut size, false, IPV4, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) };
        // Connections open between the two calls, so leave room.
        size += 4096;
        let mut table = vec![0u32; size as usize / 4 + 1];
        if unsafe { GetExtendedTcpTable(Some(table.as_mut_ptr().cast::<c_void>()), &mut size, false, IPV4, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) } != 0 {
            return None;
        }
        let count = table[0] as usize;
        let words = size_of::<MIB_TCPROW_OWNER_PID>() / 4;
        table[1..].chunks_exact(words).take(count).find_map(|row| {
            // state, local address, local port, remote address, remote port, process
            let port = u16::from_be(row[2] as u16);
            (port == client.port() && u32::from_ne_bytes([127, 0, 0, 1]) == row[1]).then_some(row[5])
        })
    }

    pub struct Closing(pub HANDLE);
    impl Drop for Closing {
        fn drop(&mut self) {
            // SAFETY: the handle was opened by this struct's maker and is closed once.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    pub fn who(client: SocketAddr) -> Option<Who> {
        process(owner_of(client)?)
    }

    pub fn process(pid: u32) -> Option<Who> {
        // SAFETY: every buffer below outlives its call, and its size is passed along.
        unsafe {
            let process = Closing(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?);
            let mut path = [0u16; 1024];
            let mut length = path.len() as u32;
            let image = QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, PWSTR(path.as_mut_ptr()), &mut length)
                .map(|()| String::from_utf16_lossy(&path[..length as usize]))
                .unwrap_or_default();
            let name = image.rsplit('\\').next().unwrap_or_default().to_owned();
            Some(Who { user: owner(process.0).unwrap_or_default(), process: name, path: image })
        }
    }

    unsafe fn owner(process: HANDLE) -> Option<String> {
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(process, TOKEN_QUERY, &mut token).ok()?;
            let token = Closing(token);
            let mut buffer = [0u64; 32];
            let mut used = 0;
            GetTokenInformation(token.0, TokenUser, Some(buffer.as_mut_ptr().cast()), size_of_val(&buffer) as u32, &mut used).ok()?;
            let sid = (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            let (mut name, mut domain) = ([0u16; 257], [0u16; 257]);
            let (mut name_length, mut domain_length) = (257, 257);
            let mut kind = SID_NAME_USE::default();
            LookupAccountSidW(None, sid, Some(PWSTR(name.as_mut_ptr())), &mut name_length, Some(PWSTR(domain.as_mut_ptr())), &mut domain_length, &mut kind).ok()?;
            let text = |buffer: &[u16], length: u32| String::from_utf16_lossy(&buffer[..length as usize]);
            Some(format!("{}\\{}", text(&domain, domain_length), text(&name, name_length)))
        }
    }
}

#[cfg(not(windows))]
mod system {
    /// shortcut: names nobody outside Windows, add lsof or proc_pidinfo with the Mac agent
    pub fn who(_: std::net::SocketAddr) -> Option<super::Who> {
        None
    }
}

/// Looks up a connection to this computer's own proxy. Call it while the connection is open.
pub fn who(client: SocketAddr) -> Who {
    system::who(client).unwrap_or_default()
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn names_this_test_as_the_owner_of_its_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_, from) = listener.accept().unwrap();
        let who = who(from);
        assert!(who.process.starts_with("cordon_gate"), "{who:?}");
        assert!(who.names().iter().any(|name| crate::policy::current_user().contains(name)), "{who:?}");
    }
}
