//! The two functions of Windows Installer that are used. `msi.dll` is loaded only
//! for one pass, so programs that use this library do not import it.

use std::mem::transmute;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_INVALID_DATA, ERROR_SUCCESS, FreeLibrary, HMODULE};
use windows_sys::Win32::System::ApplicationInstallationAndServicing::MSIINSTALLCONTEXT;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::core::{PCWSTR, PWSTR};
use windows_sys::{s, w};

use super::{last_error, terminated};
use crate::{Sid, utf16};

/// A product code has 38 units. Windows adds a NUL.
pub const CODE_BUFFER: usize = 39;

/// The longest [`Sid`] has 52 units. Windows adds a NUL.
pub const OWNER_BUFFER: usize = 256;

/// Fills buffers before a call, so that a NUL in them was written by Windows.
pub const UNSET: u16 = u16::MAX;

type EnumProductsExW = unsafe extern "system" fn(
    product: PCWSTR,
    user: PCWSTR,
    context: u32,
    index: u32,
    found_product: PWSTR,
    found_context: *mut MSIINSTALLCONTEXT,
    found_user: PWSTR,
    found_user_length: *mut u32,
) -> u32;

type GetProductInfoExW = unsafe extern "system" fn(
    product: PCWSTR,
    user: PCWSTR,
    context: MSIINSTALLCONTEXT,
    property: PCWSTR,
    value: PWSTR,
    value_length: *mut u32,
) -> u32;

/// Compares both types with the declarations in `windows-sys`.
#[cfg(test)]
const _: (EnumProductsExW, GetProductInfoExW) = {
    use windows_sys::Win32::System::ApplicationInstallationAndServicing as declared;
    (declared::MsiEnumProductsExW, declared::MsiGetProductInfoExW)
};

/// What Windows wrote for one product. Nothing in it has been checked.
pub struct Listed {
    pub code: [u16; CODE_BUFFER],
    pub context: MSIINSTALLCONTEXT,
    pub owner: [u16; OWNER_BUFFER],
    /// Without the NUL.
    pub owner_length: u32,
}

/// A loaded library, released on drop.
struct Library(HMODULE);

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: `self` owns this one reference to the library and releases it once.
        unsafe { FreeLibrary(self.0) };
    }
}

/// Windows Installer, loaded until drop. The functions are only reachable through
/// methods, so they are never called after that.
pub struct Installer {
    enum_products: EnumProductsExW,
    get_product_info: GetProductInfoExW,
    _library: Library,
}

impl Installer {
    /// Loads `msi.dll` from the system directory only.
    pub fn load() -> Result<Self, u32> {
        // SAFETY: the name is NUL-terminated and static, and the file must be null.
        let module =
            unsafe { LoadLibraryExW(w!("msi.dll"), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(last_error());
        }
        let library = Library(module);
        // SAFETY: the library is loaded, and the name is NUL-terminated and static.
        let enum_products = unsafe { GetProcAddress(library.0, s!("MsiEnumProductsExW")) }
            .ok_or_else(last_error)?;
        // SAFETY: as above.
        let get_product_info = unsafe { GetProcAddress(library.0, s!("MsiGetProductInfoExW")) }
            .ok_or_else(last_error)?;
        Ok(Self {
            // SAFETY: this export has exactly this signature in `msi.h`.
            enum_products: unsafe {
                transmute::<unsafe extern "system" fn() -> isize, EnumProductsExW>(enum_products)
            },
            // SAFETY: as above.
            get_product_info: unsafe {
                transmute::<unsafe extern "system" fn() -> isize, GetProductInfoExW>(
                    get_product_info,
                )
            },
            _library: library,
        })
    }

    /// Gives whatever Windows wrote for the product at `index`, or its error code.
    pub fn product(
        &self,
        context: MSIINSTALLCONTEXT,
        user: Option<&Sid>,
        index: u32,
    ) -> Result<Listed, u32> {
        let user = user.map(terminated_sid);
        let mut listed = Listed {
            code: [UNSET; CODE_BUFFER],
            context: 0,
            owner: [UNSET; OWNER_BUFFER],
            owner_length: OWNER_BUFFER as u32,
        };
        // SAFETY: the library is loaded. `user` is null or NUL-terminated and outlives
        // the call. The code has the 39 writable units that Windows expects, the owner
        // has `owner_length`, and the other outputs are writable. Without a product,
        // all of them are listed.
        let code = unsafe {
            (self.enum_products)(
                null(),
                user.as_ref().map_or(null(), |user| user.as_ptr()),
                context.cast_unsigned(),
                index,
                listed.code.as_mut_ptr(),
                &mut listed.context,
                listed.owner.as_mut_ptr(),
                &mut listed.owner_length,
            )
        };
        match code {
            ERROR_SUCCESS => Ok(listed),
            code => Err(code),
        }
    }

    /// Asks for one property of one product. Gives the code from Windows and the
    /// length it reported without the NUL, which only means something after
    /// `ERROR_SUCCESS` or `ERROR_MORE_DATA`.
    pub fn property(
        &self,
        context: MSIINSTALLCONTEXT,
        user: Option<&Sid>,
        product: &str,
        name: &str,
        value: &mut [u16],
    ) -> (u32, u32) {
        let user = user.map(terminated_sid);
        let product = terminated(&utf16(product));
        let name = terminated(&utf16(name));
        let Ok(mut length) = u32::try_from(value.len()) else {
            return (ERROR_INVALID_DATA, 0);
        };
        // SAFETY: the library is loaded. `user` is null or NUL-terminated, the product
        // and the name are NUL-terminated, and all of them outlive the call. `value`
        // has `length` writable units, and `length` is writable.
        let code = unsafe {
            (self.get_product_info)(
                product.as_ptr(),
                user.as_ref().map_or(null(), |user| user.as_ptr()),
                context,
                name.as_ptr(),
                value.as_mut_ptr(),
                &mut length,
            )
        };
        (code, length)
    }
}

fn terminated_sid(sid: &Sid) -> Vec<u16> {
    terminated(&utf16(sid.as_str()))
}
