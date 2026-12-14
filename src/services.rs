use std::iter;

use windows_sys::{
    Win32::{
        Foundation::GetLastError,
        System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_HANDLE, SC_MANAGER_CONNECT,
            SERVICE_START, StartServiceW,
        },
    },
    core::BOOL,
};

pub struct ServiceManager {
    handle: SC_HANDLE,
}

impl ServiceManager {
    pub fn connect() -> Result<Self, u32> {
        let handle =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };

        if handle.is_null() {
            Err(last_error())
        } else {
            Ok(Self { handle })
        }
    }

    pub fn start_service(&self, service_name: &str, args: &[&str]) -> Result<(), u32> {
        let name = encode_wide(service_name);
        let service = unsafe { OpenServiceW(self.handle, name.as_ptr(), SERVICE_START) };

        if service.is_null() {
            return Err(last_error());
        }

        let wide_args: Vec<Vec<u16>> = args.iter().map(|arg| encode_wide(arg)).collect();
        let arg_ptrs: Vec<*const u16> = wide_args.iter().map(|arg| arg.as_ptr()).collect();

        let result: BOOL = unsafe {
            StartServiceW(
                service,
                arg_ptrs.len() as u32,
                if arg_ptrs.is_empty() {
                    std::ptr::null()
                } else {
                    arg_ptrs.as_ptr()
                },
            )
        };

        let error = if result == 0 {
            Some(last_error())
        } else {
            None
        };
        unsafe { CloseServiceHandle(service) };

        match error {
            Some(code) => Err(code),
            None => Ok(()),
        }
    }
}

impl Drop for ServiceManager {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { CloseServiceHandle(self.handle) };
        }
    }
}

fn encode_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(iter::once(0)).collect()
}

fn last_error() -> u32 {
    unsafe { GetLastError() }
}
