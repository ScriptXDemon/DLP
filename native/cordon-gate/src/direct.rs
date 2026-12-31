//! Closes the way around the agent. Windows' own packet filter refuses web connections of people's
//! programs that do not go through it. The filters live as long as this process: when the agent is
//! gone, so are they.
#![cfg(windows)]
use windows::{
    Win32::{
        Foundation::{HANDLE, HLOCAL, LocalFree},
        NetworkManagement::WindowsFilteringPlatform::{
            FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_UINT8, FWP_UINT16, FWP_UINT32,
            FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
            FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0,
            FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmTransactionBegin0, FwpmTransactionCommit0,
        },
        Security::{Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1}, PSECURITY_DESCRIPTOR},
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::{GUID, HSTRING, PWSTR},
};

const SUBLAYER: GUID = GUID::from_u128(0x6d1b9d0e_53a4_4a7e_9a55_c07d0a9e4760);
const PORTS: [u16; 2] = [80, 443];
/// Company networks: private ranges and link-local addresses.
const PRIVATE_V4: [(u32, u32); 4] = [(0x0a00_0000, 0xff00_0000), (0xac10_0000, 0xfff0_0000), (0xc0a8_0000, 0xffff_0000), (0xa9fe_0000, 0xffff_0000)];
const PRIVATE_V6: [([u8; 2], u8); 2] = [([0xfc, 0], 7), ([0xfe, 0x80], 10)];

fn check(code: u32, what: &str) -> Result<(), String> {
    if code == 0 { Ok(()) } else { Err(format!("{what}: Windows error 0x{code:08x}")) }
}

/// Open while the way around is closed.
pub struct Closed(HANDLE);
// SAFETY: the filter engine's handle may be used and closed from any thread.
unsafe impl Send for Closed {}

impl Drop for Closed {
    fn drop(&mut self) {
        // SAFETY: opened by `close` and closed once. Windows removes this session's filters with it.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

/// `allowed` holds the full paths of programs that may go around the agent, which itself must.
pub fn close(allowed: &[String]) -> Result<Closed, String> {
    let mut title: Vec<u16> = "Cordon: web only through the agent".encode_utf16().chain([0]).collect();
    let display = FWPM_DISPLAY_DATA0 { name: PWSTR(title.as_mut_ptr()), description: PWSTR::null() };
    // SAFETY: everything the filters point to lives until the transaction is committed, and each
    // value's type tag names the union field that is set.
    unsafe {
        let mut engine = HANDLE::default();
        let session = FWPM_SESSION0 { displayData: display, flags: FWPM_SESSION_FLAG_DYNAMIC, ..Default::default() };
        check(FwpmEngineOpen0(None, RPC_C_AUTHN_WINNT, None, Some(&session), &mut engine), "The filter engine did not open")?;
        let closed = Closed(engine);
        check(FwpmTransactionBegin0(engine, 0), "No filter transaction")?;
        let sublayer = FWPM_SUBLAYER0 { subLayerKey: SUBLAYER, displayData: display, weight: 0xffff, ..Default::default() };
        check(FwpmSubLayerAdd0(engine, &sublayer, None), "No filter layer")?;

        let add = |layer: GUID, weight: u8, permit: bool, conditions: &mut [FWPM_FILTER_CONDITION0]| {
            let mut filter = FWPM_FILTER0 { displayData: display, layerKey: layer, subLayerKey: SUBLAYER, numFilterConditions: conditions.len() as u32, filterCondition: conditions.as_mut_ptr(), ..Default::default() };
            filter.weight.r#type = FWP_UINT8;
            filter.weight.Anonymous.uint8 = weight;
            filter.action = FWPM_ACTION0 { r#type: if permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK }, ..Default::default() };
            check(FwpmFilterAdd0(engine, &filter, None, None), "A filter was refused")
        };
        let condition = |field: GUID, matching, kind, value: FWP_CONDITION_VALUE0| {
            let mut one = FWPM_FILTER_CONDITION0 { fieldKey: field, matchType: matching, conditionValue: value };
            one.conditionValue.r#type = kind;
            one
        };

        // Everybody's programs, however they were started, except services such as Windows updates.
        let mut people = PSECURITY_DESCRIPTOR::default();
        let mut length = 0u32;
        ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from("D:(D;;CC;;;SY)(D;;CC;;;LS)(D;;CC;;;NS)(D;;CC;;;SU)(A;;CC;;;WD)"), SDDL_REVISION_1, &mut people, Some(&mut length)).map_err(|e| e.to_string())?;
        let mut people_blob = FWP_BYTE_BLOB { size: length, data: people.0.cast() };

        let mut result = Ok(());
        let own = std::env::current_exe().map_err(|e| e.to_string())?.display().to_string();
        for (layer, v4) in [(FWPM_LAYER_ALE_AUTH_CONNECT_V4, true), (FWPM_LAYER_ALE_AUTH_CONNECT_V6, false)] {
            for port in PORTS {
                let mut at = FWP_CONDITION_VALUE0::default();
                at.Anonymous.uint16 = port;
                let mut who = FWP_CONDITION_VALUE0::default();
                who.Anonymous.sd = &mut people_blob;
                result = result.and_then(|()| add(layer, 1, false, &mut [condition(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, FWP_UINT16, at), condition(FWPM_CONDITION_ALE_USER_ID, FWP_MATCH_EQUAL, FWP_SECURITY_DESCRIPTOR_TYPE, who)]));
            }
            let mut loopback = FWP_CONDITION_VALUE0::default();
            loopback.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
            result = result.and_then(|()| add(layer, 10, true, &mut [condition(FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT32, loopback)]));
            if v4 {
                for (address, mask) in PRIVATE_V4 {
                    let mut range = FWP_V4_ADDR_AND_MASK { addr: address, mask };
                    let mut value = FWP_CONDITION_VALUE0::default();
                    value.Anonymous.v4AddrMask = &mut range;
                    result = result.and_then(|()| add(layer, 10, true, &mut [condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V4_ADDR_MASK, value)]));
                }
            } else {
                for (first, prefix) in PRIVATE_V6 {
                    let mut address = [0u8; 16];
                    address[..2].copy_from_slice(&first);
                    let mut range = FWP_V6_ADDR_AND_MASK { addr: address, prefixLength: prefix };
                    let mut value = FWP_CONDITION_VALUE0::default();
                    value.Anonymous.v6AddrMask = &mut range;
                    result = result.and_then(|()| add(layer, 10, true, &mut [condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V6_ADDR_MASK, value)]));
                }
            }
            // VMware's shared network is a Windows service, which the rule for people's programs lets through.
            let mut app: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
            if FwpmGetAppIdFromFileName0(&HSTRING::from(r"C:\Windows\SysWOW64\vmnat.exe"), &mut app) == 0 {
                for port in PORTS {
                    let (mut at, mut value) = (FWP_CONDITION_VALUE0::default(), FWP_CONDITION_VALUE0::default());
                    at.Anonymous.uint16 = port;
                    value.Anonymous.byteBlob = app;
                    result = result.and_then(|()| add(layer, 1, false, &mut [condition(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, FWP_UINT16, at), condition(FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE, value)]));
                }
                FwpmFreeMemory0((&raw mut app).cast());
            }
            for path in std::iter::once(&own).chain(allowed) {
                let mut app: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
                if FwpmGetAppIdFromFileName0(&HSTRING::from(path.as_str()), &mut app) != 0 {
                    // Not on this laptop. The agent's own path always is, and it must be let through.
                    if *path == own {
                        result = Err("The agent could not name itself to the filter.".into());
                    }
                    continue;
                }
                let mut value = FWP_CONDITION_VALUE0::default();
                value.Anonymous.byteBlob = app;
                result = result.and_then(|()| add(layer, 10, true, &mut [condition(FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE, value)]));
                FwpmFreeMemory0((&raw mut app).cast());
            }
        }
        let _ = LocalFree(Some(HLOCAL(people.0)));
        // Leaving before the commit closes the session, which undoes everything.
        result?;
        check(FwpmTransactionCommit0(engine), "The filters were not taken")?;
        Ok(closed)
    }
}
