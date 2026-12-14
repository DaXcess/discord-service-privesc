use std::iter;

use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_INVALID_PARAMETER, ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_WRITE_FAULT,
        GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ,
        FILE_GENERIC_WRITE, OPEN_EXISTING, ReadFile, WriteFile,
    },
    System::{
        IO::{GetOverlappedResult, OVERLAPPED},
        Pipes::WaitNamedPipeW,
        Threading::{CreateEventW, INFINITE, WaitForSingleObject},
    },
};

#[derive(Debug, PartialEq, Eq)]
pub enum ReadOutcome {
    Complete(usize),
    MoreData(usize),
}

impl ReadOutcome {
    pub fn bytes_read(&self) -> usize {
        match self {
            &Self::Complete(n) => n,
            &Self::MoreData(n) => n,
        }
    }
}

pub struct Pipe {
    handle: HANDLE,
}

impl Pipe {
    pub fn connect_client(name: &str, timeout_ms: u32) -> Result<Self, u32> {
        let name = encode_wide(name);

        let available = unsafe { WaitNamedPipeW(name.as_ptr(), timeout_ms) };

        if available == 0 {
            return Err(last_error());
        }

        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };

        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            Err(last_error())
        } else {
            Ok(Self { handle })
        }
    }

    pub fn read(&self, buffer: &mut [u8]) -> Result<ReadOutcome, u32> {
        let len = u32::try_from(buffer.len()).map_err(|_| ERROR_INVALID_PARAMETER)?;

        let event = create_event()?;
        let mut overlapped = new_overlapped(event);

        let result = unsafe {
            ReadFile(
                self.handle,
                buffer.as_mut_ptr(),
                len,
                std::ptr::null_mut(),
                &mut overlapped,
            )
        };

        if result == 0 {
            let error = last_error();

            if error != ERROR_IO_PENDING && error != ERROR_MORE_DATA {
                unsafe { CloseHandle(event) };
                return Err(error);
            }
        }

        let completion = finish_overlapped(self.handle, &mut overlapped);

        unsafe { CloseHandle(event) };

        match completion {
            Ok(bytes) => Ok(ReadOutcome::Complete(bytes as usize)),
            Err((ERROR_MORE_DATA, bytes)) => Ok(ReadOutcome::MoreData(bytes as usize)),
            Err((code, _)) => Err(code),
        }
    }

    pub fn write_all(&self, buffer: &[u8]) -> Result<(), u32> {
        let len = u32::try_from(buffer.len()).map_err(|_| ERROR_INVALID_PARAMETER)?;

        let event = create_event()?;
        let mut overlapped = new_overlapped(event);

        let result = unsafe {
            WriteFile(
                self.handle,
                buffer.as_ptr(),
                len,
                std::ptr::null_mut(),
                &mut overlapped,
            )
        };

        if result == 0 {
            let error = last_error();

            if error != ERROR_IO_PENDING {
                unsafe { CloseHandle(event) };
                return Err(error);
            }
        }

        let completion = finish_overlapped(self.handle, &mut overlapped);

        unsafe { CloseHandle(event) };

        let written = completion.map_err(|(code, _)| code)?;

        if written != len {
            return Err(ERROR_WRITE_FAULT);
        }

        Ok(())
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

fn create_event() -> Result<HANDLE, u32> {
    let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };

    if event.is_null() {
        Err(last_error())
    } else {
        Ok(event)
    }
}

fn new_overlapped(event: HANDLE) -> OVERLAPPED {
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };

    overlapped.hEvent = event;

    overlapped
}

fn finish_overlapped(handle: HANDLE, overlapped: &mut OVERLAPPED) -> Result<u32, (u32, u32)> {
    let wait = unsafe { WaitForSingleObject(overlapped.hEvent, INFINITE) };

    if wait != WAIT_OBJECT_0 {
        return Err((last_error(), 0));
    }

    let mut transferred = 0u32;

    let result = unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, 0) };

    if result == 0 {
        let error = last_error();

        if error == ERROR_MORE_DATA {
            Err((error, transferred))
        } else {
            Err((error, transferred))
        }
    } else {
        Ok(transferred)
    }
}

fn encode_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(iter::once(0)).collect()
}

fn last_error() -> u32 {
    unsafe { GetLastError() }
}
